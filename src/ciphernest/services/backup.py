"""Encrypted backups (``.cnbak``), automatic snapshots (``.cnauto``), and safe restore.

See docs/ENCRYPTION_DESIGN.md sections 10-11 and docs/BACKUP_AND_RECOVERY.md.
Archives contain only already-encrypted vault data plus a hashed manifest.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import struct
import uuid
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Literal

from ciphernest.core.constants import (
    APP_VERSION,
    ATTACHMENT_CHUNK_SIZE,
    ATTACHMENT_HEADER_SIZE,
    ATTACHMENTS_DIRNAME,
    AUTO_BACKUP_PREFIX,
    AUTO_BACKUP_SUFFIX,
    BACKUP_CHUNK_SIZE,
    BACKUP_FORMAT_VERSION,
    BACKUP_MAGIC,
    BACKUP_SUFFIX,
    DB_FILENAME,
    MAX_ATTACHMENT_BYTES,
    MAX_BACKUP_ARCHIVE_BYTES,
    MAX_BACKUP_FILES,
    MAX_BACKUP_KDF_JSON,
    MAX_BACKUP_MANIFEST_BYTES,
    MAX_MASTER_PASSWORD_LEN,
    MAX_SQLITE_SNAPSHOT_BYTES,
)
from ciphernest.core.errors import (
    BackupAuthenticationError,
    BackupError,
    CipherNestError,
    DatabaseError,
    IntegrityError,
    ValidationError,
)
from ciphernest.database.database import Database
from ciphernest.database.migrations import LATEST_SCHEMA_VERSION
from ciphernest.database.repositories import (
    AppStateRepository,
    AttachmentRepository,
    MetaRepository,
    SecurityEventRepository,
)
from ciphernest.models.settings import VaultSettings
from ciphernest.platform.paths import AppPaths
from ciphernest.platform.permissions import ensure_private_dir, restrict_file
from ciphernest.security.aead import decrypt_aead, encrypt_aead
from ciphernest.security.kdf import KdfConfig, current_kdf_config, derive_kek
from ciphernest.security.strength import ensure_backup_passphrase
from ciphernest.services.attachments import copy_encrypted_attachment
from ciphernest.utils.logging import get_logger
from ciphernest.utils.timeutil import now_iso, parse_iso, utc_now

_logger = get_logger("backup")

BackupKind = Literal["manual", "auto"]
_OPEN_ERROR = "Could not open backup. Check the passphrase and that the file is intact."
_ARCHIVE_ERROR = "The backup archive is not valid."
_NEWER_VERSION_MESSAGE = "This backup was created by a newer version of CipherNest."
_CNBAK_FIXED_HEADER = 42
_AUTO_NAME_RE = re.compile(r"^CipherNest-Auto-\d{8}-\d{6}-\d{6}\.cnauto$")
_ATTACHMENT_PATH_RE = re.compile(
    r"^attachments/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.cnatt$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TEMP_DIR_RE = re.compile(r"^\.(restore-stage|restore-safety|staging|verify)-[0-9a-f]{32}$")
_JOURNAL_DIR_RE = {
    "stage_dir": re.compile(r"^\.restore-stage-[0-9a-f]{32}$"),
    "safety_dir": re.compile(r"^\.restore-safety-[0-9a-f]{32}$"),
}
_MAX_ATTACHMENT_CIPHERTEXT = (
    ATTACHMENT_HEADER_SIZE
    + MAX_ATTACHMENT_BYTES
    + 16 * max(1, math.ceil(MAX_ATTACHMENT_BYTES / ATTACHMENT_CHUNK_SIZE))
)
_READ_BLOCK = 1024 * 1024
_BACKUP_KDF_MAX_MEMORY_KIB = 1024 * 1024
_BACKUP_KDF_MAX_ITERATIONS = 10
_BACKUP_KDF_MAX_PARALLELISM = 4


@dataclass(frozen=True)
class BackupInfo:
    """Validated summary of a backup file (contains no secret material)."""

    kind: BackupKind
    created_at: str
    app_version: str
    vault_id: str | None
    files_count: int
    total_plaintext_bytes: int
    archive_bytes: int
    encrypted: bool


@dataclass(frozen=True)
class RestoreResult:
    """Result of a completed, validated restore."""

    kind: BackupKind
    vault_id: str | None
    restored_files: int
    archive_bytes: int


@dataclass(frozen=True)
class ManifestFile:
    path: str
    size: int
    sha256: str


@dataclass(frozen=True)
class ValidatedManifest:
    kind: BackupKind
    created_at: str
    app_version: str
    vault_id: str | None
    files: tuple[ManifestFile, ...]

    @property
    def total_size(self) -> int:
        return sum(item.size for item in self.files)


@dataclass(frozen=True)
class ValidatedArchive:
    manifest: ValidatedManifest
    archive_bytes: int

    @property
    def kind(self) -> BackupKind:
        return self.manifest.kind

    @property
    def vault_id(self) -> str | None:
        return self.manifest.vault_id


@dataclass(frozen=True)
class BackupHeader:
    chunk_size: int
    plaintext_size: int
    salt: bytes
    nonce_prefix: bytes
    config: KdfConfig
    raw: bytes


# ---------------------------------------------------------------------- small helpers
def _read_exact(stream: BinaryIO, count: int) -> bytes:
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


def _sha256_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(_READ_BLOCK)
            if not block:
                break
            size += len(block)
            digest.update(block)
    return size, digest.hexdigest()


def _canonical_uuid_or_none(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("vault_id must be a UUID string or null")
    parsed = uuid.UUID(value)
    canonical = str(parsed)
    if canonical != value:
        raise ValueError("vault_id must be a canonical UUID string")
    return canonical


def _remove_path(path: Path) -> None:
    """Remove a file or directory tree without following symlinks."""
    if not (path.exists() or path.is_symlink()):
        return
    if path.is_symlink() or path.is_file():
        with contextlib.suppress(OSError):
            path.unlink()
        return
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)


def backup_kind_for_path(path: Path) -> BackupKind:
    """Return the backup kind implied by a file extension, or raise BackupError."""
    suffix = Path(path).suffix.lower()
    if suffix == BACKUP_SUFFIX:
        return "manual"
    if suffix == AUTO_BACKUP_SUFFIX:
        return "auto"
    raise BackupError("Only .cnbak and .cnauto backup files are supported.")


# ---------------------------------------------------------------------- container helpers
def _backup_nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">Q", index)


def _backup_aad(header: bytes, index: int, final: bool) -> bytes:
    flag = "1" if final else "0"
    return header + f"|chunk|{index}|final|{flag}".encode("ascii")


def _validate_backup_kdf_config(raw_json: str) -> KdfConfig:
    try:
        config = KdfConfig.from_json(raw_json)
    except ValidationError as exc:
        raise BackupAuthenticationError(_OPEN_ERROR) from exc
    if (
        config.version != 1
        or config.memory_kib > _BACKUP_KDF_MAX_MEMORY_KIB
        or config.iterations > _BACKUP_KDF_MAX_ITERATIONS
        or config.parallelism > _BACKUP_KDF_MAX_PARALLELISM
    ):
        raise BackupAuthenticationError(_OPEN_ERROR)
    return config


def _read_cnbak_header(handle: BinaryIO) -> BackupHeader:
    fixed = _read_exact(handle, _CNBAK_FIXED_HEADER)
    if len(fixed) != _CNBAK_FIXED_HEADER:
        raise BackupAuthenticationError(_OPEN_ERROR)
    try:
        magic, chunk_size, plaintext_size, salt, prefix, kdf_len = struct.unpack(
            ">8sIQ16s4sH", fixed
        )
    except struct.error as exc:
        raise BackupAuthenticationError(_OPEN_ERROR) from exc
    if magic != BACKUP_MAGIC or chunk_size != BACKUP_CHUNK_SIZE:
        raise BackupAuthenticationError(_OPEN_ERROR)
    if plaintext_size > MAX_BACKUP_ARCHIVE_BYTES:
        raise BackupAuthenticationError(_OPEN_ERROR)
    if not 1 <= kdf_len <= MAX_BACKUP_KDF_JSON:
        raise BackupAuthenticationError(_OPEN_ERROR)
    kdf_bytes = _read_exact(handle, kdf_len)
    if len(kdf_bytes) != kdf_len:
        raise BackupAuthenticationError(_OPEN_ERROR)
    try:
        kdf_text = kdf_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BackupAuthenticationError(_OPEN_ERROR) from exc
    config = _validate_backup_kdf_config(kdf_text)
    return BackupHeader(
        chunk_size=chunk_size,
        plaintext_size=plaintext_size,
        salt=salt,
        nonce_prefix=prefix,
        config=config,
        raw=fixed + kdf_bytes,
    )


def _encrypt_zip_to_cnbak(
    zip_path: Path,
    destination: Path,
    passphrase: str,
    config: KdfConfig,
) -> None:
    ensure_backup_passphrase(passphrase)
    zip_size = zip_path.stat().st_size
    if zip_size > MAX_BACKUP_ARCHIVE_BYTES:
        raise BackupError("The backup data is too large.")
    kdf_bytes = config.to_json().encode("utf-8")
    if len(kdf_bytes) > MAX_BACKUP_KDF_JSON:
        raise BackupError("The backup key derivation settings are too large.")
    salt = secrets.token_bytes(16)
    prefix = secrets.token_bytes(4)
    fixed = (
        BACKUP_MAGIC
        + struct.pack(">IQ", BACKUP_CHUNK_SIZE, zip_size)
        + salt
        + prefix
        + struct.pack(">H", len(kdf_bytes))
    )
    header = fixed + kdf_bytes
    backup_key = derive_kek(passphrase.encode("utf-8"), salt, config)
    chunks = max(1, math.ceil(zip_size / BACKUP_CHUNK_SIZE))
    temp = destination.with_name(destination.name + ".part")
    out: BinaryIO | None = None
    try:
        out = temp.open("wb")
        restrict_file(temp)
        out.write(header)
        remaining = zip_size
        with zip_path.open("rb") as reader:
            for index in range(chunks):
                final = index == chunks - 1
                take = min(BACKUP_CHUNK_SIZE, remaining)
                chunk = _read_exact(reader, take) if take else b""
                if len(chunk) != take:
                    raise BackupError("The backup staging archive changed unexpectedly.")
                remaining -= take
                ciphertext = encrypt_aead(
                    backup_key,
                    _backup_nonce(prefix, index),
                    chunk,
                    _backup_aad(header, index, final),
                )
                out.write(ciphertext)
            if reader.read(1):
                raise BackupError("The backup staging archive changed unexpectedly.")
        out.flush()
        os.fsync(out.fileno())
        out.close()
        out = None
        os.replace(temp, destination)
        restrict_file(destination)
    except CipherNestError:
        raise
    except OSError as exc:
        raise BackupError("The encrypted backup could not be written.") from exc
    finally:
        if out is not None:
            with contextlib.suppress(OSError):
                out.close()
        with contextlib.suppress(OSError):
            if temp.exists():
                temp.unlink()


def _decrypt_cnbak_to_zip(source: Path, destination: Path, passphrase: str | None) -> None:
    if not isinstance(passphrase, str) or not passphrase:
        raise BackupAuthenticationError(_OPEN_ERROR)
    if len(passphrase) > MAX_MASTER_PASSWORD_LEN:
        raise BackupAuthenticationError(_OPEN_ERROR)
    try:
        actual_size = source.stat().st_size
    except OSError as exc:
        raise BackupError("The backup file could not be read.") from exc
    out: BinaryIO | None = None
    try:
        with source.open("rb") as handle:
            header = _read_cnbak_header(handle)
            chunks = max(1, math.ceil(header.plaintext_size / BACKUP_CHUNK_SIZE))
            expected_size = len(header.raw) + header.plaintext_size + 16 * chunks
            if actual_size != expected_size:
                raise BackupAuthenticationError(_OPEN_ERROR)
            try:
                backup_key = derive_kek(
                    passphrase.encode("utf-8"),
                    header.salt,
                    header.config,
                )
            except (ValidationError, UnicodeError) as exc:
                raise BackupAuthenticationError(_OPEN_ERROR) from exc
            out = destination.open("xb")
            restrict_file(destination)
            remaining = header.plaintext_size
            for index in range(chunks):
                final = index == chunks - 1
                take = min(BACKUP_CHUNK_SIZE, remaining)
                remaining -= take
                encrypted = _read_exact(handle, take + 16)
                if len(encrypted) != take + 16:
                    raise BackupAuthenticationError(_OPEN_ERROR)
                try:
                    plaintext = decrypt_aead(
                        backup_key,
                        _backup_nonce(header.nonce_prefix, index),
                        encrypted,
                        _backup_aad(header.raw, index, final),
                    )
                except IntegrityError as exc:
                    raise BackupAuthenticationError(_OPEN_ERROR) from exc
                if len(plaintext) != take:
                    raise BackupAuthenticationError(_OPEN_ERROR)
                out.write(plaintext)
            if handle.read(1):
                raise BackupAuthenticationError(_OPEN_ERROR)
        out.flush()
        os.fsync(out.fileno())
        out.close()
        out = None
    except BackupError:
        with contextlib.suppress(OSError):
            if destination.exists():
                destination.unlink()
        raise
    except (OSError, UnicodeError) as exc:
        with contextlib.suppress(OSError):
            if destination.exists():
                destination.unlink()
        raise BackupAuthenticationError(_OPEN_ERROR) from exc
    finally:
        if out is not None:
            with contextlib.suppress(OSError):
                out.close()


# ---------------------------------------------------------------------- manifest/archive
def _manifest_error() -> BackupError:
    return BackupError(_ARCHIVE_ERROR)


def parse_manifest(data: bytes, *, expected_kind: BackupKind | None = None) -> ValidatedManifest:
    """Strictly validate ``manifest.json`` bytes and its file allowlist."""
    if not data or len(data) > MAX_BACKUP_MANIFEST_BYTES:
        raise _manifest_error()
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise _manifest_error() from exc
    if not isinstance(raw, dict):
        raise _manifest_error()
    if set(raw.keys()) != {
        "format",
        "version",
        "kind",
        "created_at",
        "app_version",
        "vault_id",
        "files",
    }:
        raise _manifest_error()
    if raw.get("format") != "CipherNestBackup" or raw.get("version") != BACKUP_FORMAT_VERSION:
        raise _manifest_error()
    if type(raw.get("version")) is not int:
        raise _manifest_error()
    kind = raw.get("kind")
    if kind not in ("manual", "auto"):
        raise _manifest_error()
    if expected_kind is not None and kind != expected_kind:
        raise _manifest_error()
    created_at = raw.get("created_at")
    app_version = raw.get("app_version")
    if not isinstance(created_at, str) or not 1 <= len(created_at) <= 64:
        raise _manifest_error()
    if not isinstance(app_version, str) or not 1 <= len(app_version) <= 32:
        raise _manifest_error()
    try:
        vault_id = _canonical_uuid_or_none(raw.get("vault_id"))
    except ValueError as exc:
        raise _manifest_error() from exc
    raw_files = raw.get("files")
    if not isinstance(raw_files, list) or not 1 <= len(raw_files) <= MAX_BACKUP_FILES:
        raise _manifest_error()

    files: list[ManifestFile] = []
    seen: set[str] = set()
    db_count = 0
    total = 0
    for item in raw_files:
        if not isinstance(item, dict) or set(item.keys()) != {"path", "size", "sha256"}:
            raise _manifest_error()
        path = item["path"]
        size = item["size"]
        sha256 = item["sha256"]
        if not isinstance(path, str) or path in seen:
            raise _manifest_error()
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise _manifest_error()
        if type(size) is not int or size < 0:
            raise _manifest_error()
        if path == DB_FILENAME:
            db_count += 1
            if not 1 <= size <= MAX_SQLITE_SNAPSHOT_BYTES:
                raise _manifest_error()
        elif _ATTACHMENT_PATH_RE.fullmatch(path):
            if not ATTACHMENT_HEADER_SIZE + 16 <= size <= _MAX_ATTACHMENT_CIPHERTEXT:
                raise _manifest_error()
        else:
            raise _manifest_error()
        seen.add(path)
        total += size
        if total > MAX_BACKUP_ARCHIVE_BYTES:
            raise _manifest_error()
        files.append(ManifestFile(path=path, size=size, sha256=sha256))
    if db_count != 1:
        raise _manifest_error()
    return ValidatedManifest(
        kind=kind,
        created_at=created_at,
        app_version=app_version,
        vault_id=vault_id,
        files=tuple(files),
    )


def _validate_zip_info(info: zipfile.ZipInfo) -> None:
    name = info.filename
    if not name or "\\" in name or "\x00" in name or name.startswith("/"):
        raise _manifest_error()
    if name.endswith("/") or info.is_dir():
        raise _manifest_error()
    if ".." in name.split("/") or "." in name.split("/"):
        raise _manifest_error()
    if info.flag_bits & 0x1:
        raise _manifest_error()
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise _manifest_error()
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    file_type = unix_mode & 0o170000
    if file_type not in (0, 0o100000, 0o040000):
        raise _manifest_error()
    if info.file_size < 0:
        raise _manifest_error()


def _read_zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    try:
        with zf.open(info, "r") as handle:
            data = handle.read(limit + 1)
    except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError) as exc:
        raise _manifest_error() from exc
    if len(data) > limit:
        raise _manifest_error()
    return data


def _extract_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    destination: Path,
    entry: ManifestFile,
) -> None:
    digest = hashlib.sha256()
    written = 0
    try:
        with zf.open(info, "r") as reader, destination.open("xb") as writer:
            restrict_file(destination)
            while True:
                block = reader.read(_READ_BLOCK)
                if not block:
                    break
                written += len(block)
                if written > entry.size:
                    raise _manifest_error()
                digest.update(block)
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
    except BackupError:
        raise
    except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError) as exc:
        raise _manifest_error() from exc
    if written != entry.size or not hmac.compare_digest(digest.hexdigest(), entry.sha256):
        raise _manifest_error()


_SQLITE_REQUIRED_TABLES = frozenset(
    {
        "schema_migrations",
        "vault_meta",
        "key_wrappers",
        "vault_keys",
        "records",
        "attachment_blobs",
        "vault_settings",
        "app_settings",
        "app_state",
        "security_events",
    }
)


def validate_staged_database(db_path: Path) -> str | None:
    """Validate a staged SQLite snapshot and return its ``vault_meta.vault_id``."""
    if not db_path.is_file():
        raise _manifest_error()
    if db_path.is_symlink():
        raise _manifest_error()
    try:
        if not 1 <= db_path.stat().st_size <= MAX_SQLITE_SNAPSHOT_BYTES:
            raise _manifest_error()
    except OSError as exc:
        raise _manifest_error() from exc
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(str(db_path))
        integrity = conn.execute("PRAGMA integrity_check").fetchall()
        if len(integrity) != 1 or integrity[0][0] != "ok":
            raise _manifest_error()
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise _manifest_error()
        tables = {
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if not tables >= _SQLITE_REQUIRED_TABLES:
            raise _manifest_error()
        versions = [
            int(row[0]) for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        ]
        if not versions:
            raise _manifest_error()
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if max(versions) > LATEST_SCHEMA_VERSION or user_version > LATEST_SCHEMA_VERSION:
            raise BackupError(_NEWER_VERSION_MESSAGE)
        row = conn.execute("SELECT value FROM vault_meta WHERE key = 'vault_id'").fetchone()
        if row is None:
            return None
        try:
            return _canonical_uuid_or_none(str(row[0]))
        except ValueError as exc:
            raise _manifest_error() from exc
    except BackupError:
        raise
    except (sqlite3.Error, ValueError, TypeError) as exc:
        raise _manifest_error() from exc
    finally:
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.close()


def validate_and_extract_archive(
    archive_path: Path,
    target_dir: Path,
    *,
    expected_kind: BackupKind | None = None,
    archive_bytes: int | None = None,
) -> ValidatedArchive:
    """Validate a backup ZIP completely, then extract allowlisted members into target_dir."""
    archive_path = Path(archive_path)
    try:
        archive_stat = archive_path.stat()
    except OSError as exc:
        raise BackupError("The backup archive could not be read.") from exc
    if archive_stat.st_size > MAX_BACKUP_ARCHIVE_BYTES + 64 * 1024 * 1024:
        raise _manifest_error()
    try:
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    except OSError as exc:
        raise _manifest_error() from exc
    try:
        try:
            zf = zipfile.ZipFile(archive_path, "r")
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            raise _manifest_error() from exc
        with zf:
            infos = zf.infolist()
            if not 2 <= len(infos) <= MAX_BACKUP_FILES + 1:
                raise _manifest_error()
            names = [info.filename for info in infos]
            if len(set(names)) != len(names):
                raise _manifest_error()
            for info in infos:
                _validate_zip_info(info)
            if "manifest.json" not in names:
                raise _manifest_error()
            manifest_info = zf.getinfo("manifest.json")
            if manifest_info.file_size > MAX_BACKUP_MANIFEST_BYTES:
                raise _manifest_error()
            manifest_bytes = _read_zip_member(zf, manifest_info, MAX_BACKUP_MANIFEST_BYTES)
            manifest = parse_manifest(manifest_bytes, expected_kind=expected_kind)
            listed = {entry.path: entry for entry in manifest.files}
            if set(names) != {"manifest.json"} | set(listed):
                raise _manifest_error()
            for entry in manifest.files:
                info = zf.getinfo(entry.path)
                if info.file_size != entry.size:
                    raise _manifest_error()
                if entry.path == DB_FILENAME:
                    destination = target_dir / DB_FILENAME
                else:
                    attachments_dir = target_dir / ATTACHMENTS_DIRNAME
                    attachments_dir.mkdir(mode=0o700, exist_ok=True)
                    destination = target_dir / entry.path
                _extract_zip_member(zf, info, destination, entry)
        db_vault_id = validate_staged_database(target_dir / DB_FILENAME)
        if db_vault_id != manifest.vault_id:
            raise _manifest_error()
        return ValidatedArchive(
            manifest=manifest,
            archive_bytes=archive_bytes if archive_bytes is not None else archive_stat.st_size,
        )
    except Exception:
        _remove_path(target_dir)
        raise


# ---------------------------------------------------------------------- service
class BackupService:
    """Creates, verifies, rotates, and restores encrypted local backups."""

    def __init__(
        self,
        db: Database,
        paths: AppPaths,
        *,
        kdf_config_factory: Callable[[], KdfConfig] = current_kdf_config,
    ) -> None:
        self.db = db
        self.paths = paths
        self._kdf_config_factory = kdf_config_factory
        self.attachments = AttachmentRepository(db)
        self.meta = MetaRepository(db)
        self.app_state = AppStateRepository(db)
        self.events = SecurityEventRepository(db)

    # ------------------------------------------------------------------ staging
    def _new_temp_dir(self, prefix: str) -> Path:
        ensure_private_dir(self.paths.data_dir)
        path = self.paths.data_dir / f".{prefix}-{uuid.uuid4().hex}"
        path.mkdir(mode=0o700, exist_ok=False)
        return path

    @contextlib.contextmanager
    def _temp_dir(self, prefix: str) -> Iterator[Path]:
        path = self._new_temp_dir(prefix)
        try:
            yield path
        finally:
            _remove_path(path)

    def _safe_event(self, event_type: str, metadata: dict[str, object] | None = None) -> None:
        try:
            self.events.append(event_type, metadata)
        except CipherNestError:
            _logger.warning("Could not record security event: %s", event_type)

    # ------------------------------------------------------------------ archive build
    def _build_archive(self, stage: Path, kind: BackupKind) -> Path:
        staged_db = stage / DB_FILENAME
        try:
            self.db.backup_to(staged_db)
        except DatabaseError as exc:
            raise BackupError("The vault database could not be snapshotted.") from exc
        db_size, db_sha = _sha256_file(staged_db)
        if not 1 <= db_size <= MAX_SQLITE_SNAPSHOT_BYTES:
            raise BackupError("The vault database snapshot is not a valid size.")
        files: list[dict[str, object]] = [{"path": DB_FILENAME, "size": db_size, "sha256": db_sha}]
        blobs = sorted(self.attachments.list_all(), key=lambda row: row.attachment_id)
        if len(blobs) + 1 > MAX_BACKUP_FILES:
            raise BackupError("The vault contains too many attachments for a backup archive.")
        staged_attachments = stage / ATTACHMENTS_DIRNAME
        for blob in blobs:
            expected_name = f"{blob.attachment_id}.cnatt"
            if blob.storage_name != expected_name:
                raise BackupError("An attachment reference is inconsistent; backup aborted.")
            source = self.paths.attachments_dir / blob.storage_name
            if source.is_symlink() or not source.is_file():
                raise BackupError("An attachment file is missing; backup aborted.")
            staged_attachments.mkdir(mode=0o700, exist_ok=True)
            destination = staged_attachments / blob.storage_name
            try:
                copy_encrypted_attachment(source, destination)
            except OSError as exc:
                raise BackupError("An attachment could not be copied into the backup.") from exc
            size = destination.stat().st_size
            if not ATTACHMENT_HEADER_SIZE + 16 <= size <= _MAX_ATTACHMENT_CIPHERTEXT:
                raise BackupError("An attachment file has an invalid size; backup aborted.")
            _size, digest = _sha256_file(destination)
            files.append(
                {
                    "path": f"{ATTACHMENTS_DIRNAME}/{blob.storage_name}",
                    "size": size,
                    "sha256": digest,
                }
            )
        manifest = {
            "format": "CipherNestBackup",
            "version": BACKUP_FORMAT_VERSION,
            "kind": kind,
            "created_at": now_iso(),
            "app_version": APP_VERSION,
            "vault_id": self.meta.get("vault_id"),
            "files": files,
        }
        manifest_bytes = json.dumps(
            manifest,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        if len(manifest_bytes) > MAX_BACKUP_MANIFEST_BYTES:
            raise BackupError("The backup manifest is too large.")
        manifest_path = stage / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        restrict_file(manifest_path)
        zip_path = stage / "archive.zip"
        try:
            with zipfile.ZipFile(
                zip_path,
                "w",
                compression=zipfile.ZIP_DEFLATED,
                allowZip64=True,
            ) as zf:
                zf.write(staged_db, DB_FILENAME)
                for entry in files[1:]:
                    path_text = str(entry["path"])
                    zf.write(stage / path_text, path_text)
                zf.write(manifest_path, "manifest.json")
        except (OSError, zipfile.BadZipFile, ValueError) as exc:
            raise BackupError("The backup archive could not be created.") from exc
        if zip_path.stat().st_size > MAX_BACKUP_ARCHIVE_BYTES:
            raise BackupError("The backup archive is too large.")
        restrict_file(zip_path)
        return zip_path

    # ------------------------------------------------------------------ manual backups
    def create_manual_backup(
        self,
        passphrase: str,
        destination: Path,
        *,
        confirm: str | None = None,
    ) -> Path:
        """Create a passphrase-protected ``.cnbak`` backup atomically."""
        ensure_backup_passphrase(passphrase, confirm=confirm)
        destination = Path(destination)
        if destination.suffix.lower() != BACKUP_SUFFIX:
            destination = destination.with_name(destination.name + BACKUP_SUFFIX)
        try:
            if not destination.parent.is_dir():
                raise BackupError("The backup folder does not exist.")
            if destination.exists() and destination.is_dir():
                raise BackupError("Choose a file name for the backup.")
        except OSError as exc:
            raise BackupError("The backup destination is not accessible.") from exc
        config = self._kdf_config_factory()
        with self._temp_dir("staging") as stage:
            zip_path = self._build_archive(stage, "manual")
            _encrypt_zip_to_cnbak(zip_path, destination, passphrase, config)
        self._safe_event("backup_created", {"kind": "manual"})
        _logger.info("Encrypted manual backup created.")
        return destination

    # ------------------------------------------------------------------ automatic snapshots
    def backup_directory(self, settings: VaultSettings) -> Path:
        """Return the validated backup directory for automatic snapshots."""
        if settings.backup_directory:
            directory = Path(settings.backup_directory)
            try:
                if not directory.is_dir():
                    raise BackupError("The backup folder does not exist.")
            except OSError as exc:
                raise BackupError("The backup folder is not accessible.") from exc
            return directory
        directory = self.paths.default_backups_dir
        try:
            if directory.is_symlink():
                raise BackupError("The backup folder is not safe to use.")
            ensure_private_dir(directory)
        except OSError as exc:
            raise BackupError("The backup folder could not be created.") from exc
        return directory

    def last_auto_backup_at(self) -> str | None:
        return self.app_state.get("last_auto_backup_at")

    @staticmethod
    def is_auto_backup_due(
        settings: VaultSettings,
        last_backup_iso: str | None,
        *,
        now: datetime | None = None,
    ) -> bool:
        if not settings.auto_backup_enabled:
            return False
        if not last_backup_iso:
            return True
        reference = now or utc_now()
        try:
            last = parse_iso(last_backup_iso)
        except ValueError:
            return True
        elapsed = (reference - last).total_seconds()
        return elapsed >= settings.auto_backup_interval_hours * 3600

    def _write_auto_snapshot(self, zip_path: Path, destination: Path) -> None:
        temp = destination.with_name(destination.name + ".part")
        out: BinaryIO | None = None
        try:
            out = temp.open("wb")
            restrict_file(temp)
            with zip_path.open("rb") as reader:
                while True:
                    block = reader.read(_READ_BLOCK)
                    if not block:
                        break
                    out.write(block)
            out.flush()
            os.fsync(out.fileno())
            out.close()
            out = None
            os.replace(temp, destination)
            restrict_file(destination)
        except OSError as exc:
            raise BackupError("The automatic snapshot could not be written.") from exc
        finally:
            if out is not None:
                with contextlib.suppress(OSError):
                    out.close()
            with contextlib.suppress(OSError):
                if temp.exists():
                    temp.unlink()

    def _rotate_auto_snapshots(self, directory: Path, keep: int) -> int:
        try:
            candidates = [
                entry
                for entry in directory.iterdir()
                if entry.is_file()
                and not entry.is_symlink()
                and _AUTO_NAME_RE.fullmatch(entry.name)
            ]
        except OSError:
            _logger.warning("Could not list automatic snapshots for rotation.")
            return 0
        candidates.sort(key=lambda entry: entry.name, reverse=True)
        removed = 0
        for old in candidates[max(1, keep) :]:
            try:
                old.unlink()
                removed += 1
            except OSError:
                _logger.warning("Could not remove an old automatic snapshot.")
        return removed

    def create_snapshot_now(self, settings: VaultSettings) -> Path:
        """Create an automatic snapshot immediately and apply rotation."""
        directory = self.backup_directory(settings)
        name = f"{AUTO_BACKUP_PREFIX}{utc_now().strftime('%Y%m%d-%H%M%S-%f')}{AUTO_BACKUP_SUFFIX}"
        destination = directory / name
        with self._temp_dir("staging") as stage:
            zip_path = self._build_archive(stage, "auto")
            self._write_auto_snapshot(zip_path, destination)
        with contextlib.suppress(CipherNestError, OSError):
            self.app_state.set("last_auto_backup_at", now_iso())
        removed = self._rotate_auto_snapshots(directory, settings.auto_backup_rotation)
        self._safe_event(
            "snapshot_created",
            {"rotation_removed": removed, "keep": settings.auto_backup_rotation},
        )
        _logger.info("Automatic snapshot created; rotation removed %d old snapshot(s).", removed)
        return destination

    def maybe_create_auto_snapshot(self, settings: VaultSettings) -> Path | None:
        """Create a snapshot only if enabled and the configured interval has elapsed."""
        if not self.is_auto_backup_due(settings, self.last_auto_backup_at()):
            return None
        return self.create_snapshot_now(settings)

    # ------------------------------------------------------------------ verify
    def inspect_backup(self, backup_path: Path, passphrase: str | None = None) -> BackupInfo:
        """Fully validate a backup file without touching the live vault."""
        path = Path(backup_path)
        kind = backup_kind_for_path(path)
        try:
            if not path.is_file():
                raise BackupError("The backup file was not found.")
            archive_bytes = path.stat().st_size
        except BackupError:
            raise
        except OSError as exc:
            raise BackupError("The backup file could not be read.") from exc
        with self._temp_dir("verify") as stage:
            if kind == "manual":
                zip_path = stage / "archive.zip"
                _decrypt_cnbak_to_zip(path, zip_path, passphrase)
                archive_bytes = zip_path.stat().st_size
            else:
                zip_path = path
            validated = validate_and_extract_archive(
                zip_path,
                stage / "extract",
                expected_kind=kind,
                archive_bytes=archive_bytes,
            )
        manifest = validated.manifest
        return BackupInfo(
            kind=manifest.kind,
            created_at=manifest.created_at,
            app_version=manifest.app_version,
            vault_id=manifest.vault_id,
            files_count=len(manifest.files),
            total_plaintext_bytes=manifest.total_size,
            archive_bytes=validated.archive_bytes,
            encrypted=manifest.kind == "manual",
        )

    # ------------------------------------------------------------------ restore
    @staticmethod
    def _write_journal(journal_path: Path, payload: dict[str, object]) -> None:
        temp = journal_path.with_name(journal_path.name + ".tmp")
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        handle: BinaryIO | None = None
        try:
            handle = temp.open("wb")
            restrict_file(temp)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            handle = None
            os.replace(temp, journal_path)
            restrict_file(journal_path)
        finally:
            if handle is not None:
                with contextlib.suppress(OSError):
                    handle.close()
            with contextlib.suppress(OSError):
                if temp.exists():
                    temp.unlink()

    @staticmethod
    def _move_file(source: Path, destination: Path) -> None:
        if source.exists() or source.is_symlink():
            os.replace(source, destination)

    @classmethod
    def _recover_from_journal(cls, data_dir: Path, journal: Path) -> bool:
        """Roll back an interrupted swap using journal + safety copy. Returns True if restored."""
        try:
            payload = json.loads(journal.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            with contextlib.suppress(OSError):
                journal.unlink()
            return False
        if not isinstance(payload, dict):
            with contextlib.suppress(OSError):
                journal.unlink()
            return False
        stage_name = payload.get("stage_dir")
        safety_name = payload.get("safety_dir")
        if not isinstance(stage_name, str) or not isinstance(safety_name, str):
            with contextlib.suppress(OSError):
                journal.unlink()
            return False
        if not _JOURNAL_DIR_RE["stage_dir"].fullmatch(stage_name) or not _JOURNAL_DIR_RE[
            "safety_dir"
        ].fullmatch(safety_name):
            with contextlib.suppress(OSError):
                journal.unlink()
            return False
        stage = data_dir / stage_name
        safety = data_dir / safety_name
        attachments_dir = data_dir / ATTACHMENTS_DIRNAME
        original_db = safety / DB_FILENAME
        restored_original = False
        if original_db.is_file():
            for name in (DB_FILENAME, f"{DB_FILENAME}-wal", f"{DB_FILENAME}-shm"):
                _remove_path(data_dir / name)
            _remove_path(attachments_dir)
            cls._move_file(original_db, data_dir / DB_FILENAME)
            for suffix in ("-wal", "-shm"):
                cls._move_file(
                    safety / f"{DB_FILENAME}{suffix}", data_dir / f"{DB_FILENAME}{suffix}"
                )
            if (safety / ATTACHMENTS_DIRNAME).exists():
                cls._move_file(safety / ATTACHMENTS_DIRNAME, attachments_dir)
            else:
                ensure_private_dir(attachments_dir)
            restored_original = True
        elif not (data_dir / DB_FILENAME).exists():
            staged_db = stage / "payload" / DB_FILENAME
            if staged_db.is_file():
                _remove_path(attachments_dir)
                cls._move_file(staged_db, data_dir / DB_FILENAME)
                staged_attachments = stage / "payload" / ATTACHMENTS_DIRNAME
                if staged_attachments.exists():
                    cls._move_file(staged_attachments, attachments_dir)
                else:
                    ensure_private_dir(attachments_dir)
        with contextlib.suppress(OSError):
            journal.unlink()
        _remove_path(stage)
        _remove_path(safety)
        return restored_original

    @classmethod
    def recover_interrupted_restore(cls, data_dir: Path) -> bool:
        """Roll back an interrupted restore at startup, before opening the database.

        Returns True if an interrupted restore journal was found and processed.
        """
        data_dir = Path(data_dir)
        journal = data_dir / ".restore-journal.json"
        if journal.exists():
            recovered = cls._recover_from_journal(data_dir, journal)
            _logger.warning("Recovered an interrupted vault restore at startup.")
            return recovered or True
        # Without a journal only CipherNest-owned temporary directories are removed.
        try:
            for entry in data_dir.iterdir():
                is_owned_temp = (
                    entry.is_dir()
                    and not entry.is_symlink()
                    and bool(_TEMP_DIR_RE.fullmatch(entry.name))
                )
                is_journal_temp = entry.is_file() and entry.name.endswith(
                    ".restore-journal.json.tmp"
                )
                if is_owned_temp or is_journal_temp:
                    _remove_path(entry)
        except OSError:
            pass
        return False

    def restore_backup(self, backup_path: Path, passphrase: str | None = None) -> RestoreResult:
        """Validate a backup and replace the live vault, rolling back on any failure.

        The caller must close/lock any UI session first. This method closes and reopens
        the shared ``Database``. On failure the original vault is restored and reopened.
        """
        path = Path(backup_path)
        kind = backup_kind_for_path(path)
        if kind == "manual" and not isinstance(passphrase, str):
            raise BackupAuthenticationError(_OPEN_ERROR)
        try:
            if not path.is_file():
                raise BackupError("The backup file was not found.")
        except OSError as exc:
            raise BackupError("The backup file could not be read.") from exc
        data_dir = self.paths.data_dir
        ensure_private_dir(data_dir)
        journal = self.paths.restore_journal_path
        stage = data_dir / f".restore-stage-{uuid.uuid4().hex}"
        safety = data_dir / f".restore-safety-{uuid.uuid4().hex}"
        # Any journal at this point is stale: the live DB is being replaced intentionally.
        if journal.exists():
            with contextlib.suppress(OSError):
                journal.unlink()
        self.db.close()
        result: RestoreResult | None = None
        failure: Exception | None = None
        try:
            stage.mkdir(mode=0o700, exist_ok=False)
            extract_dir = stage / "payload"
            if kind == "manual":
                decrypted_zip = stage / "archive.zip"
                _decrypt_cnbak_to_zip(path, decrypted_zip, passphrase)
                validated = validate_and_extract_archive(
                    decrypted_zip,
                    extract_dir,
                    expected_kind="manual",
                )
            else:
                validated = validate_and_extract_archive(
                    path,
                    extract_dir,
                    expected_kind="auto",
                )
            staged_db = extract_dir / DB_FILENAME
            staged_attachments = extract_dir / ATTACHMENTS_DIRNAME
            safety.mkdir(mode=0o700, exist_ok=False)
            self._write_journal(
                journal,
                {
                    "phase": "swap",
                    "stage_dir": stage.name,
                    "safety_dir": safety.name,
                    "created_at": now_iso(),
                },
            )
            # Move current vault aside.
            for name in (DB_FILENAME, f"{DB_FILENAME}-wal", f"{DB_FILENAME}-shm"):
                self._move_file(data_dir / name, safety / name)
            if self.paths.attachments_dir.exists() or self.paths.attachments_dir.is_symlink():
                os.replace(self.paths.attachments_dir, safety / ATTACHMENTS_DIRNAME)
            # Place the validated vault.
            os.replace(staged_db, self.paths.db_path)
            if staged_attachments.exists():
                os.replace(staged_attachments, self.paths.attachments_dir)
            else:
                ensure_private_dir(self.paths.attachments_dir)
            # Reopen (may apply migrations) while the journal is still present.
            self.db.open()
            with contextlib.suppress(OSError):
                journal.unlink()
            result = RestoreResult(
                kind=kind,
                vault_id=validated.vault_id,
                restored_files=len(validated.manifest.files),
                archive_bytes=validated.archive_bytes,
            )
        except Exception as exc:  # rollback any failure during validation/swap/reopen
            failure = exc
            with contextlib.suppress(Exception):
                self.db.close()
            try:
                if journal.exists():
                    self._recover_from_journal(data_dir, journal)
                elif self.paths.db_path.exists():
                    # Failure before the swap: original vault is still in place.
                    _remove_path(stage)
                    _remove_path(safety)
                if not self.db.is_open and self.paths.db_path.exists():
                    self.db.open()
            except Exception:  # pragma: no cover - double fault, logged safely
                _logger.exception("Rollback after failed restore could not reopen the vault.")
        # Cleanup happens after the outcome is settled.
        _remove_path(stage)
        _remove_path(safety)
        with contextlib.suppress(OSError):
            if journal.exists() and result is not None:
                journal.unlink()
        if failure is not None:
            if isinstance(failure, CipherNestError):
                raise failure
            _logger.error("Restore failed safely: %s", type(failure).__name__)
            raise BackupError(
                "The backup could not be restored. The existing vault was kept."
            ) from failure
        assert result is not None
        self._safe_event("backup_restored", {"kind": kind})
        _logger.info("Vault restored from a validated backup.")
        return result
