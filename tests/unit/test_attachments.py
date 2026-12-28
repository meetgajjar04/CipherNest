"""Chunked attachment encryption, tamper detection, export, and rotation tests."""

from __future__ import annotations

import hashlib
import io
import struct
import uuid
from pathlib import Path
from typing import Any

import pytest

from ciphernest.core.constants import (
    ATTACHMENT_CHUNK_SIZE,
    ATTACHMENT_HEADER_SIZE,
    ATTACHMENT_MAGIC,
    MAX_ATTACHMENT_BYTES,
)
from ciphernest.core.errors import (
    AttachmentError,
    AttachmentTooLargeError,
    IntegrityError,
)
from ciphernest.security.keys import KeyManager, wrap_dek
from ciphernest.services import attachments as attachments_module
from ciphernest.services.attachments import (
    AttachmentStore,
    canonical_attachment_id,
    copy_encrypted_attachment,
    expected_ciphertext_size,
    parse_attachment_header,
    read_attachment_header,
)


def make_key_manager() -> tuple[KeyManager, str]:
    vault_id = str(uuid.uuid4())
    key_id = str(uuid.uuid4())
    vek = b"\x11" * 32
    dek = b"\x22" * 32
    nonce, wrapped = wrap_dek(dek, vek, vault_id=vault_id, key_id=key_id)
    return KeyManager(vault_id, vek, key_id, {key_id: (nonce, wrapped)}), key_id


def add_key(key_manager: KeyManager) -> str:
    key_id = str(uuid.uuid4())
    key_manager.register_dek(key_id, b"\x33" * 32)
    return key_id


class TestAttachmentFormatHelpers:
    def test_canonical_attachment_id_requires_lowercase_uuid(self) -> None:
        value = str(uuid.uuid4())
        assert canonical_attachment_id(value) == value
        for invalid in (
            value.upper(),
            "{" + value + "}",
            str(uuid.uuid4()).replace("-", ""),
            "bad",
        ):
            with pytest.raises(ValueError):
                canonical_attachment_id(invalid)

    def test_expected_ciphertext_size(self) -> None:
        assert expected_ciphertext_size(0) == ATTACHMENT_HEADER_SIZE + 16
        assert expected_ciphertext_size(10) == ATTACHMENT_HEADER_SIZE + 10 + 16
        assert (
            expected_ciphertext_size(ATTACHMENT_CHUNK_SIZE)
            == ATTACHMENT_HEADER_SIZE + ATTACHMENT_CHUNK_SIZE + 16
        )
        assert (
            expected_ciphertext_size(ATTACHMENT_CHUNK_SIZE + 1)
            == ATTACHMENT_HEADER_SIZE + ATTACHMENT_CHUNK_SIZE + 1 + 32
        )
        for invalid in (-1, MAX_ATTACHMENT_BYTES + 1):
            with pytest.raises(ValueError):
                expected_ciphertext_size(invalid)

    def test_read_exact_handles_short_reads(self) -> None:
        class OneByteReader(io.BytesIO):
            def read(self, size: int = -1) -> bytes:
                return super().read(1 if size > 1 else size)

        stream = OneByteReader(b"abcdef")
        assert attachments_module._read_exact(stream, 4) == b"abcd"
        assert attachments_module._read_exact(stream, 10) == b"ef"
        assert attachments_module._read_exact(stream, 1) == b""

    def test_build_and_parse_header_round_trip_and_validation(self) -> None:
        key_id = str(uuid.uuid4())
        salt = b"s" * 32
        header = attachments_module._build_header(123, salt, key_id)
        assert len(header) == ATTACHMENT_HEADER_SIZE
        parsed = parse_attachment_header(header)
        assert parsed.chunk_size == ATTACHMENT_CHUNK_SIZE
        assert parsed.plaintext_size == 123
        assert parsed.salt == salt
        assert parsed.key_id == key_id
        assert parsed.raw == header

        with pytest.raises(ValueError, match="salt"):
            attachments_module._build_header(0, b"s" * 31, key_id)
        with pytest.raises(ValueError, match="key id"):
            attachments_module._build_header(0, salt, "short")

        invalid_headers = [
            b"",
            b"X" * ATTACHMENT_HEADER_SIZE,
            header[:6] + struct.pack(">I", 1024) + header[10:],
            header[:10] + struct.pack(">Q", MAX_ATTACHMENT_BYTES + 1) + header[18:],
            header[:50] + b"\xff" * 36,
            header[:50] + key_id.upper().encode("ascii"),
            header[:50] + b"not-a-uuid".ljust(36, b"x"),
        ]
        for invalid in invalid_headers:
            with pytest.raises(IntegrityError):
                parse_attachment_header(invalid)

    def test_read_header_reports_missing_and_unreadable_files(self, tmp_path: Path) -> None:
        with pytest.raises(AttachmentError, match="missing"):
            read_attachment_header(tmp_path / "missing.cnatt")
        directory = tmp_path / "directory.cnatt"
        directory.mkdir()
        with pytest.raises(AttachmentError, match="missing"):
            read_attachment_header(directory)
        short = tmp_path / "short.cnatt"
        short.write_bytes(b"short")
        with pytest.raises(IntegrityError):
            read_attachment_header(short)


class TestAttachmentStore:
    def test_streaming_round_trip_multichunk_and_atomic_replace(self, tmp_path: Path) -> None:
        key_manager, _key_id = make_key_manager()
        store = AttachmentStore(tmp_path / "attachments")
        marker = b"ATTACHMENT-PLAINTEXT-MARKER-"
        payload = (marker * ((ATTACHMENT_CHUNK_SIZE + 37) // len(marker) + 1))[
            : ATTACHMENT_CHUNK_SIZE + 37
        ]
        source = tmp_path / "source.bin"
        source.write_bytes(payload)
        attachment_id = str(uuid.uuid4())

        stored = store.encrypt_file(source, attachment_id, key_manager)
        assert stored.attachment_id == attachment_id
        assert stored.path == store.path_for(attachment_id)
        assert stored.plaintext_size == len(payload)
        assert stored.ciphertext_size == expected_ciphertext_size(len(payload))
        assert stored.path.stat().st_size == stored.ciphertext_size
        raw = stored.path.read_bytes()
        assert raw.startswith(ATTACHMENT_MAGIC)
        assert marker not in raw
        assert not list(store.attachments_dir.glob(".tmp-*"))

        header = read_attachment_header(stored.path)
        assert header.plaintext_size == len(payload)
        destination = tmp_path / "export.bin"
        destination.write_bytes(b"stale contents")
        written = store.decrypt_file(stored.path, destination, attachment_id, key_manager)
        assert written == len(payload)
        assert destination.read_bytes() == payload
        assert not list(tmp_path.glob(".export.bin.part-*"))

        # A second independent encryption uses a fresh salt and ciphertext.
        second = store.encrypt_file(source, attachment_id, key_manager, key_id=stored.key_id)
        assert second.path.read_bytes() != raw
        assert read_attachment_header(second.path).salt != header.salt

    def test_decrypt_rejects_tampering_wrong_ids_and_bad_destinations(self, tmp_path: Path) -> None:
        key_manager, _key_id = make_key_manager()
        store = AttachmentStore(tmp_path / "attachments")
        source = tmp_path / "small.txt"
        source.write_bytes(b"small attachment payload")
        attachment_id = str(uuid.uuid4())
        stored = store.encrypt_file(source, attachment_id, key_manager)
        destination = tmp_path / "export.txt"
        destination.write_bytes(b"existing destination must survive")

        tampered = tmp_path / "tampered.cnatt"
        raw = bytearray(stored.path.read_bytes())
        raw[-1] ^= 0x01
        tampered.write_bytes(bytes(raw))
        with pytest.raises(IntegrityError):
            store.decrypt_file(tampered, destination, attachment_id, key_manager)
        assert destination.read_bytes() == b"existing destination must survive"
        assert not list(tmp_path.glob(".export.txt.part-*"))

        appended = tmp_path / "appended.cnatt"
        appended.write_bytes(stored.path.read_bytes() + b"x")
        with pytest.raises(IntegrityError):
            store.decrypt_file(appended, destination, attachment_id, key_manager)

        truncated = tmp_path / "truncated.cnatt"
        truncated.write_bytes(stored.path.read_bytes()[:-5])
        with pytest.raises(IntegrityError):
            store.decrypt_file(truncated, destination, attachment_id, key_manager)

        with pytest.raises(IntegrityError):
            store.decrypt_file(stored.path, destination, str(uuid.uuid4()), key_manager)

        # A key manager for a different vault derives a different per-file key.
        other_manager, _ = make_key_manager()
        with pytest.raises(IntegrityError):
            store.decrypt_file(stored.path, destination, attachment_id, other_manager)

        with pytest.raises(AttachmentError, match="export folder"):
            store.decrypt_file(
                stored.path, tmp_path / "missing-folder" / "out.bin", attachment_id, key_manager
            )
        destination_dir = tmp_path / "destination-dir"
        destination_dir.mkdir()
        with pytest.raises(AttachmentError, match="file name"):
            store.decrypt_file(stored.path, destination_dir, attachment_id, key_manager)
        with pytest.raises(AttachmentError, match="missing"):
            store.decrypt_file(tmp_path / "missing.cnatt", destination, attachment_id, key_manager)
        assert destination.read_bytes() == b"existing destination must survive"

    def test_encrypt_validation_errors(self, tmp_path: Path) -> None:
        key_manager, key_id = make_key_manager()
        store = AttachmentStore(tmp_path / "attachments")
        attachment_id = str(uuid.uuid4())
        source = tmp_path / "source.bin"
        source.write_bytes(b"12345")

        with pytest.raises(AttachmentError, match="regular file"):
            store.encrypt_file(tmp_path / "missing.bin", attachment_id, key_manager)
        directory = tmp_path / "directory"
        directory.mkdir()
        with pytest.raises(AttachmentError, match="regular file"):
            store.encrypt_file(directory, attachment_id, key_manager)
        with pytest.raises(ValueError):
            store.encrypt_file(source, "not-a-uuid", key_manager)
        with pytest.raises(IntegrityError, match="data key"):
            store.encrypt_file(source, attachment_id, key_manager, key_id=str(uuid.uuid4()))

        original_limit = attachments_module.MAX_ATTACHMENT_BYTES
        try:
            attachments_module.MAX_ATTACHMENT_BYTES = 4
            with pytest.raises(AttachmentTooLargeError):
                store.encrypt_file(source, attachment_id, key_manager, key_id=key_id)
        finally:
            attachments_module.MAX_ATTACHMENT_BYTES = original_limit

    def test_encrypt_detects_source_changed_mid_stream(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        key_manager, _key_id = make_key_manager()
        store = AttachmentStore(tmp_path / "attachments")
        source = tmp_path / "source.bin"
        source.write_bytes(b"source-data")
        attachment_id = str(uuid.uuid4())
        original_read_exact = attachments_module._read_exact

        def short_read(stream: Any, count: int) -> bytes:
            return original_read_exact(stream, max(0, count - 1))

        monkeypatch.setattr(attachments_module, "_read_exact", short_read)
        with pytest.raises(AttachmentError, match="changed"):
            store.encrypt_file(source, attachment_id, key_manager)
        assert not store.path_for(attachment_id).exists()
        assert not list(store.attachments_dir.glob(".tmp-*"))

    def test_reencrypt_rotation_is_authenticated_and_noop_when_key_matches(
        self, tmp_path: Path
    ) -> None:
        key_manager, old_key_id = make_key_manager()
        new_key_id = add_key(key_manager)
        store = AttachmentStore(tmp_path / "attachments")
        payload = b"ROTATE-ATTACHMENT-" * 500
        source = tmp_path / "attachment.bin"
        source.write_bytes(payload)
        attachment_id = str(uuid.uuid4())
        stored = store.encrypt_file(source, attachment_id, key_manager)
        original_bytes = stored.path.read_bytes()

        unchanged = store.reencrypt_file(
            stored.path, attachment_id, key_manager, new_key_id=old_key_id
        )
        assert unchanged.key_id == old_key_id
        assert unchanged.path.read_bytes() == original_bytes

        rotated = store.reencrypt_file(
            stored.path, attachment_id, key_manager, new_key_id=new_key_id
        )
        assert rotated.key_id == new_key_id
        assert rotated.plaintext_size == len(payload)
        assert rotated.ciphertext_size == len(original_bytes)
        assert read_attachment_header(rotated.path).key_id == new_key_id
        assert rotated.path.read_bytes() != original_bytes
        destination = tmp_path / "export.bin"
        assert store.decrypt_file(rotated.path, destination, attachment_id, key_manager) == len(
            payload
        )
        assert destination.read_bytes() == payload
        assert not list(store.attachments_dir.glob(".tmp-*"))

        with pytest.raises(IntegrityError, match="new data key"):
            store.reencrypt_file(
                stored.path, attachment_id, key_manager, new_key_id=str(uuid.uuid4())
            )

    def test_reencrypt_rejects_tampered_source(self, tmp_path: Path) -> None:
        key_manager, _old_key_id = make_key_manager()
        new_key_id = add_key(key_manager)
        store = AttachmentStore(tmp_path / "attachments")
        source = tmp_path / "attachment.bin"
        source.write_bytes(b"tamper test payload")
        attachment_id = str(uuid.uuid4())
        stored = store.encrypt_file(source, attachment_id, key_manager)
        raw = bytearray(stored.path.read_bytes())
        raw[-1] ^= 0x01
        stored.path.write_bytes(bytes(raw))

        with pytest.raises(IntegrityError):
            store.reencrypt_file(stored.path, attachment_id, key_manager, new_key_id=new_key_id)
        assert stored.path.read_bytes() == bytes(raw)
        assert not list(store.attachments_dir.glob(".tmp-*"))

        truncated = stored.path
        truncated.write_bytes(bytes(raw)[:-10])
        with pytest.raises(IntegrityError):
            store.reencrypt_file(truncated, attachment_id, key_manager, new_key_id=new_key_id)

    def test_remove_and_copy_helpers(self, tmp_path: Path) -> None:
        key_manager, _key_id = make_key_manager()
        store = AttachmentStore(tmp_path / "attachments")
        source = tmp_path / "attachment.bin"
        source.write_bytes(b"copy me")
        attachment_id = str(uuid.uuid4())
        stored = store.encrypt_file(source, attachment_id, key_manager)
        destination = tmp_path / "copied.cnatt"
        digest = copy_encrypted_attachment(stored.path, destination)
        assert digest == hashlib.sha256(stored.path.read_bytes()).digest()
        assert destination.read_bytes() == stored.path.read_bytes()

        store.remove_file(attachment_id)
        assert not stored.path.exists()
        store.remove_file(attachment_id)  # removing a missing file is best effort
        with pytest.raises(ValueError):
            store.path_for("not-a-uuid")
