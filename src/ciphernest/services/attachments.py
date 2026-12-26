"""Streaming chunked attachment encryption (``.cnatt``) and decryption.

Format (v1, big-endian), see docs/ENCRYPTION_DESIGN.md section 9::

    magic "CNATT\\x01" | u32 chunk_size | u64 plaintext_size | 32-byte salt | 36-byte key id
    chunks: AES-256-GCM(plaintext_chunk, nonce=00000000||be64(i),
                        aad=header + "|chunk|<i>|final|<0|1>")

The per-file key is HKDF-SHA256(DEK, salt=file_salt,
info="CipherNest/v1/attachments|<vault_id>|<attachment_id>|<key_id>").
Plaintext is only written to an explicit export destination (via a ``.part`` file);
encryption and key rotation never write plaintext files.
"""

from __future__ import annotations

import contextlib
import hashlib
import math
import os
import secrets
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from ciphernest.core.constants import (
    ATTACHMENT_CHUNK_SIZE,
    ATTACHMENT_HEADER_SIZE,
    ATTACHMENT_MAGIC,
    ATTACHMENT_SUFFIX,
    MAX_ATTACHMENT_BYTES,
)
from ciphernest.core.errors import (
    AttachmentError,
    AttachmentTooLargeError,
    CipherNestError,
    IntegrityError,
)
from ciphernest.platform.permissions import ensure_private_dir, restrict_file
from ciphernest.security.aead import decrypt_aead, encrypt_aead
from ciphernest.security.keys import KeyManager

_INTEGRITY_MESSAGE = "The attachment failed its integrity check."
_READ_BLOCK = 1024 * 1024


@dataclass(frozen=True)
class AttachmentHeader:
    """Parsed, validated ``.cnatt`` header."""

    chunk_size: int
    plaintext_size: int
    salt: bytes
    key_id: str
    raw: bytes


@dataclass(frozen=True)
class AttachmentStored:
    """Result of encrypting or re-encrypting one attachment file."""

    attachment_id: str
    path: Path
    ciphertext_size: int
    plaintext_size: int
    key_id: str


def canonical_attachment_id(value: str) -> str:
    """Return the canonical lowercase UUID used for attachment ids/storage names."""
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("Attachment identifier must be a valid UUID.") from exc
    canonical = str(parsed)
    if value != canonical:
        raise ValueError("Attachment identifier must be canonical lowercase UUID text.")
    return canonical


def expected_ciphertext_size(plaintext_size: int) -> int:
    """Return the exact ``.cnatt`` size for a plaintext byte length."""
    if plaintext_size < 0 or plaintext_size > MAX_ATTACHMENT_BYTES:
        raise ValueError("Attachment plaintext size is out of range.")
    chunks = max(1, math.ceil(plaintext_size / ATTACHMENT_CHUNK_SIZE))
    return ATTACHMENT_HEADER_SIZE + plaintext_size + 16 * chunks


def _chunk_count(plaintext_size: int) -> int:
    return max(1, math.ceil(plaintext_size / ATTACHMENT_CHUNK_SIZE))


def _chunk_nonce(index: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack(">Q", index)


def _chunk_aad(header: bytes, index: int, final: bool) -> bytes:
    flag = "1" if final else "0"
    return header + f"|chunk|{index}|final|{flag}".encode("ascii")


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    """Read exactly ``count`` bytes from a binary stream or return what remains."""
    data = stream.read(count)
    if not data:
        return b""
    parts = [data]
    remaining = count - len(data)
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def _build_header(plaintext_size: int, salt: bytes, key_id: str) -> bytes:
    if len(salt) != 32:
        raise ValueError("Attachment salt must be 32 bytes.")
    key_bytes = key_id.encode("ascii")
    if len(key_bytes) != 36:
        raise ValueError("Attachment key id must be a canonical UUID.")
    header = (
        ATTACHMENT_MAGIC
        + struct.pack(">IQ", ATTACHMENT_CHUNK_SIZE, plaintext_size)
        + salt
        + key_bytes
    )
    if len(header) != ATTACHMENT_HEADER_SIZE:
        raise AssertionError("Unexpected attachment header size.")
    return header


def parse_attachment_header(header: bytes) -> AttachmentHeader:
    """Validate a raw 86-byte header and return its fields."""
    if len(header) != ATTACHMENT_HEADER_SIZE or not header.startswith(ATTACHMENT_MAGIC):
        raise IntegrityError(_INTEGRITY_MESSAGE)
    chunk_size, plaintext_size = struct.unpack(">IQ", header[6:18])
    if chunk_size != ATTACHMENT_CHUNK_SIZE or plaintext_size > MAX_ATTACHMENT_BYTES:
        raise IntegrityError(_INTEGRITY_MESSAGE)
    salt = header[18:50]
    try:
        key_id = header[50:86].decode("ascii")
    except UnicodeDecodeError as exc:
        raise IntegrityError(_INTEGRITY_MESSAGE) from exc
    try:
        if str(uuid.UUID(key_id)) != key_id:
            raise IntegrityError(_INTEGRITY_MESSAGE)
    except ValueError as exc:
        raise IntegrityError(_INTEGRITY_MESSAGE) from exc
    return AttachmentHeader(
        chunk_size=chunk_size,
        plaintext_size=plaintext_size,
        salt=salt,
        key_id=key_id,
        raw=bytes(header),
    )


def _read_header_from_file(source: Path) -> AttachmentHeader:
    try:
        if not source.is_file():
            raise AttachmentError("The attachment file is missing.")
        with source.open("rb") as handle:
            raw = _read_exact(handle, ATTACHMENT_HEADER_SIZE)
    except AttachmentError:
        raise
    except OSError as exc:
        raise AttachmentError("The attachment could not be read.") from exc
    return parse_attachment_header(raw)


def read_attachment_header(source: Path) -> AttachmentHeader:
    """Read and validate the header of a ``.cnatt`` file."""
    return _read_header_from_file(Path(source))


class AttachmentStore:
    """File-level attachment operations rooted at ``<data_dir>/attachments``."""

    def __init__(self, attachments_dir: Path) -> None:
        self.attachments_dir = Path(attachments_dir)

    def path_for(self, attachment_id: str) -> Path:
        """Return ``attachments/<uuid>.cnatt`` after validating the id."""
        canonical = canonical_attachment_id(attachment_id)
        return self.attachments_dir / f"{canonical}{ATTACHMENT_SUFFIX}"

    # ------------------------------------------------------------------ encrypt
    def encrypt_file(
        self,
        source: Path,
        attachment_id: str,
        key_manager: KeyManager,
        *,
        key_id: str | None = None,
    ) -> AttachmentStored:
        """Stream-encrypt ``source`` into the attachment store atomically."""
        canonical_id = canonical_attachment_id(attachment_id)
        source = Path(source)
        selected_key = key_id or key_manager.active_dek_id
        if not key_manager.has_dek(selected_key):
            raise IntegrityError("The data key required for this attachment is not available.")
        try:
            if not source.is_file():
                raise AttachmentError("Choose a regular file to attach.")
            size = source.stat().st_size
        except AttachmentError:
            raise
        except OSError as exc:
            raise AttachmentError("The attachment source could not be read.") from exc
        if size > MAX_ATTACHMENT_BYTES:
            raise AttachmentTooLargeError()
        ensure_private_dir(self.attachments_dir)
        salt = secrets.token_bytes(32)
        header = _build_header(size, salt, selected_key)
        file_key = key_manager.attachment_key(canonical_id, selected_key, salt)
        output = self.path_for(canonical_id)
        temp = self.attachments_dir / f".tmp-{uuid.uuid4().hex}"
        source_handle = None
        temp_handle = None
        try:
            source_handle = source.open("rb")
            temp_handle = temp.open("xb")
            temp_handle.write(header)
            chunks = _chunk_count(size)
            remaining = size
            for index in range(chunks):
                final = index == chunks - 1
                take = min(ATTACHMENT_CHUNK_SIZE, remaining)
                chunk = _read_exact(source_handle, take) if take else b""
                if len(chunk) != take:
                    raise AttachmentError(
                        "The attachment source changed while it was being encrypted."
                    )
                remaining -= take
                ciphertext = encrypt_aead(
                    file_key,
                    _chunk_nonce(index),
                    chunk,
                    _chunk_aad(header, index, final),
                )
                temp_handle.write(ciphertext)
            if source_handle.read(1):
                raise AttachmentError("The attachment source changed while it was being encrypted.")
            temp_handle.flush()
            os.fsync(temp_handle.fileno())
            temp_handle.close()
            temp_handle = None
            source_handle.close()
            source_handle = None
            os.replace(temp, output)
            restrict_file(output)
        except CipherNestError:
            raise
        except OSError as exc:
            raise AttachmentError("The attachment could not be stored.") from exc
        finally:
            if temp_handle is not None:
                with contextlib.suppress(OSError):
                    temp_handle.close()
            if source_handle is not None:
                with contextlib.suppress(OSError):
                    source_handle.close()
            with contextlib.suppress(OSError):
                if temp.exists():
                    temp.unlink()
        ciphertext_size = output.stat().st_size
        return AttachmentStored(
            attachment_id=canonical_id,
            path=output,
            ciphertext_size=ciphertext_size,
            plaintext_size=size,
            key_id=selected_key,
        )

    # ------------------------------------------------------------------ decrypt
    def decrypt_file(
        self,
        source: Path,
        destination: Path,
        attachment_id: str,
        key_manager: KeyManager,
    ) -> int:
        """Authenticate and decrypt ``source`` to ``destination`` atomically.

        The destination is replaced only after every chunk authenticates. Returns the
        plaintext byte count.
        """
        canonical_id = canonical_attachment_id(attachment_id)
        source = Path(source)
        destination = Path(destination)
        header = _read_header_from_file(source)
        expected = expected_ciphertext_size(header.plaintext_size)
        try:
            actual = source.stat().st_size
        except OSError as exc:
            raise AttachmentError("The attachment could not be read.") from exc
        if actual != expected:
            raise IntegrityError(_INTEGRITY_MESSAGE)
        file_key = key_manager.attachment_key(canonical_id, header.key_id, header.salt)
        try:
            if not destination.parent.is_dir():
                raise AttachmentError("The export folder does not exist.")
            if destination.exists() and destination.is_dir():
                raise AttachmentError("Choose a file name for the exported attachment.")
        except OSError as exc:
            raise AttachmentError("The export destination is not accessible.") from exc
        temp = destination.with_name(f".{destination.name}.part-{uuid.uuid4().hex[:12]}")
        source_handle = None
        out_handle = None
        try:
            source_handle = source.open("rb")
            raw_header = _read_exact(source_handle, ATTACHMENT_HEADER_SIZE)
            if raw_header != header.raw:
                raise IntegrityError(_INTEGRITY_MESSAGE)
            out_handle = temp.open("xb")
            restrict_file(temp)
            chunks = _chunk_count(header.plaintext_size)
            remaining = header.plaintext_size
            for index in range(chunks):
                final = index == chunks - 1
                take = min(ATTACHMENT_CHUNK_SIZE, remaining)
                remaining -= take
                encrypted = _read_exact(source_handle, take + 16)
                if len(encrypted) != take + 16:
                    raise IntegrityError(_INTEGRITY_MESSAGE)
                plaintext = decrypt_aead(
                    file_key,
                    _chunk_nonce(index),
                    encrypted,
                    _chunk_aad(header.raw, index, final),
                )
                if len(plaintext) != take:
                    raise IntegrityError(_INTEGRITY_MESSAGE)
                out_handle.write(plaintext)
            if source_handle.read(1):
                raise IntegrityError(_INTEGRITY_MESSAGE)
            out_handle.flush()
            os.fsync(out_handle.fileno())
            out_handle.close()
            out_handle = None
            source_handle.close()
            source_handle = None
            os.replace(temp, destination)
            restrict_file(destination)
        except IntegrityError:
            raise
        except CipherNestError:
            raise
        except OSError as exc:
            raise AttachmentError("The attachment could not be exported.") from exc
        finally:
            if out_handle is not None:
                with contextlib.suppress(OSError):
                    out_handle.close()
            if source_handle is not None:
                with contextlib.suppress(OSError):
                    source_handle.close()
            with contextlib.suppress(OSError):
                if temp.exists():
                    temp.unlink()
        return header.plaintext_size

    # ------------------------------------------------------------------ rotation
    def reencrypt_file(
        self,
        source: Path,
        attachment_id: str,
        key_manager: KeyManager,
        *,
        new_key_id: str,
    ) -> AttachmentStored:
        """Re-encrypt an attachment under ``new_key_id`` without writing plaintext to disk.

        If the file already carries ``new_key_id`` it is left untouched.
        """
        canonical_id = canonical_attachment_id(attachment_id)
        source = Path(source)
        if not key_manager.has_dek(new_key_id):
            raise IntegrityError("The new data key is not available.")
        header = _read_header_from_file(source)
        if header.key_id == new_key_id:
            return AttachmentStored(
                attachment_id=canonical_id,
                path=source,
                ciphertext_size=source.stat().st_size,
                plaintext_size=header.plaintext_size,
                key_id=new_key_id,
            )
        expected = expected_ciphertext_size(header.plaintext_size)
        if source.stat().st_size != expected:
            raise IntegrityError(_INTEGRITY_MESSAGE)
        old_key = key_manager.attachment_key(canonical_id, header.key_id, header.salt)
        new_salt = secrets.token_bytes(32)
        new_header = _build_header(header.plaintext_size, new_salt, new_key_id)
        new_key = key_manager.attachment_key(canonical_id, new_key_id, new_salt)
        temp = source.with_name(f".tmp-{uuid.uuid4().hex}")
        in_handle = None
        out_handle = None
        try:
            in_handle = source.open("rb")
            raw_header = _read_exact(in_handle, ATTACHMENT_HEADER_SIZE)
            if raw_header != header.raw:
                raise IntegrityError(_INTEGRITY_MESSAGE)
            out_handle = temp.open("xb")
            restrict_file(temp)
            out_handle.write(new_header)
            chunks = _chunk_count(header.plaintext_size)
            remaining = header.plaintext_size
            for index in range(chunks):
                final = index == chunks - 1
                take = min(ATTACHMENT_CHUNK_SIZE, remaining)
                remaining -= take
                encrypted = _read_exact(in_handle, take + 16)
                if len(encrypted) != take + 16:
                    raise IntegrityError(_INTEGRITY_MESSAGE)
                plaintext = decrypt_aead(
                    old_key,
                    _chunk_nonce(index),
                    encrypted,
                    _chunk_aad(header.raw, index, final),
                )
                if len(plaintext) != take:
                    raise IntegrityError(_INTEGRITY_MESSAGE)
                out_handle.write(
                    encrypt_aead(
                        new_key,
                        _chunk_nonce(index),
                        plaintext,
                        _chunk_aad(new_header, index, final),
                    )
                )
            if in_handle.read(1):
                raise IntegrityError(_INTEGRITY_MESSAGE)
            out_handle.flush()
            os.fsync(out_handle.fileno())
            out_handle.close()
            out_handle = None
            in_handle.close()
            in_handle = None
            os.replace(temp, source)
            restrict_file(source)
        except CipherNestError:
            raise
        except OSError as exc:
            raise AttachmentError("The attachment could not be re-encrypted.") from exc
        finally:
            if out_handle is not None:
                with contextlib.suppress(OSError):
                    out_handle.close()
            if in_handle is not None:
                with contextlib.suppress(OSError):
                    in_handle.close()
            with contextlib.suppress(OSError):
                if temp.exists():
                    temp.unlink()
        return AttachmentStored(
            attachment_id=canonical_id,
            path=source,
            ciphertext_size=source.stat().st_size,
            plaintext_size=header.plaintext_size,
            key_id=new_key_id,
        )

    def remove_file(self, attachment_id: str) -> None:
        """Best-effort removal of an attachment ciphertext file."""
        with contextlib.suppress(OSError):
            self.path_for(attachment_id).unlink()


def copy_encrypted_attachment(source: Path, destination: Path) -> bytes:
    """Stream-copy an encrypted ``.cnatt`` file and return its SHA-256 digest."""
    digest = hashlib.sha256()
    with source.open("rb") as reader, destination.open("xb") as writer:
        while True:
            block = reader.read(_READ_BLOCK)
            if not block:
                break
            digest.update(block)
            writer.write(block)
        writer.flush()
        os.fsync(writer.fileno())
    return digest.digest()
