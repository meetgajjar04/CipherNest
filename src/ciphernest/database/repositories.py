"""Typed SQL repositories for encrypted vault storage and non-sensitive metadata."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from ciphernest.core.constants import MAX_SECURITY_EVENTS
from ciphernest.core.errors import DatabaseError
from ciphernest.database.database import Database
from ciphernest.utils.timeutil import now_iso


@dataclass(frozen=True)
class WrapperRow:
    wrapper_id: str
    purpose: str
    kdf_json: str
    salt: bytes
    nonce: bytes
    wrapped_key: bytes
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class VaultKeyRow:
    key_id: str
    wrapped_key: bytes
    nonce: bytes
    created_at: str


@dataclass(frozen=True)
class EncryptedRecordRow:
    id: str
    key_id: str
    format_version: int
    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class AttachmentBlobRow:
    attachment_id: str
    record_id: str
    key_id: str
    storage_name: str
    ciphertext_size: int
    created_at: str


@dataclass(frozen=True)
class EncryptedSettingsRow:
    format_version: int
    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class SecurityEventRow:
    id: int
    event_type: str
    created_at: str
    metadata: dict[str, Any]


class MetaRepository:
    """Opaque vault metadata key/value store."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, key: str) -> str | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT value FROM vault_meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else None

    def set(self, key: str, value: str) -> None:
        with self.db.reader() as conn:
            conn.execute(
                "INSERT INTO vault_meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def all(self) -> dict[str, str]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT key, value FROM vault_meta").fetchall()
        return {str(row["key"]): str(row["value"]) for row in rows}


class WrapperRepository:
    """Wrapped root-key records for password and recovery credentials."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _from_row(row: sqlite3.Row) -> WrapperRow:
        return WrapperRow(
            wrapper_id=str(row["wrapper_id"]),
            purpose=str(row["purpose"]),
            kdf_json=str(row["kdf_json"]),
            salt=bytes(row["salt"]),
            nonce=bytes(row["nonce"]),
            wrapped_key=bytes(row["wrapped_key"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def get(self, purpose: str) -> WrapperRow | None:
        with self.db.reader() as conn:
            row = conn.execute(
                "SELECT * FROM key_wrappers WHERE purpose = ?", (purpose,)
            ).fetchone()
        return self._from_row(row) if row else None

    def list_all(self) -> list[WrapperRow]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT * FROM key_wrappers ORDER BY purpose").fetchall()
        return [self._from_row(row) for row in rows]

    def upsert(self, row: WrapperRow) -> None:
        with self.db.reader() as conn:
            conn.execute(
                """
                INSERT INTO key_wrappers
                    (wrapper_id, purpose, kdf_json, salt, nonce, wrapped_key,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(wrapper_id) DO UPDATE SET
                    purpose = excluded.purpose,
                    kdf_json = excluded.kdf_json,
                    salt = excluded.salt,
                    nonce = excluded.nonce,
                    wrapped_key = excluded.wrapped_key,
                    updated_at = excluded.updated_at
                """,
                (
                    row.wrapper_id,
                    row.purpose,
                    row.kdf_json,
                    row.salt,
                    row.nonce,
                    row.wrapped_key,
                    row.created_at,
                    row.updated_at,
                ),
            )


class VaultKeyRepository:
    """Wrapped DEK key ring (active + retained rotation keys)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _from_row(row: sqlite3.Row) -> VaultKeyRow:
        return VaultKeyRow(
            key_id=str(row["key_id"]),
            wrapped_key=bytes(row["wrapped_key"]),
            nonce=bytes(row["nonce"]),
            created_at=str(row["created_at"]),
        )

    def get(self, key_id: str) -> VaultKeyRow | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM vault_keys WHERE key_id = ?", (key_id,)).fetchone()
        return self._from_row(row) if row else None

    def list_all(self) -> list[VaultKeyRow]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT * FROM vault_keys ORDER BY created_at, key_id").fetchall()
        return [self._from_row(row) for row in rows]

    def insert(self, row: VaultKeyRow) -> None:
        with self.db.reader() as conn:
            conn.execute(
                "INSERT INTO vault_keys (key_id, wrapped_key, nonce, created_at) "
                "VALUES (?, ?, ?, ?)",
                (row.key_id, row.wrapped_key, row.nonce, row.created_at),
            )

    def delete(self, key_id: str) -> None:
        with self.db.reader() as conn:
            conn.execute("DELETE FROM vault_keys WHERE key_id = ?", (key_id,))

    def reference_count(self, key_id: str) -> int:
        with self.db.reader() as conn:
            records = conn.execute(
                "SELECT COUNT(*) AS n FROM records WHERE key_id = ?", (key_id,)
            ).fetchone()
            attachments = conn.execute(
                "SELECT COUNT(*) AS n FROM attachment_blobs WHERE key_id = ?", (key_id,)
            ).fetchone()
        return int(records["n"]) + int(attachments["n"])


class RecordRepository:
    """Encrypted records table (ciphertext, nonce, key id, opaque row id only)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _from_row(row: sqlite3.Row) -> EncryptedRecordRow:
        return EncryptedRecordRow(
            id=str(row["id"]),
            key_id=str(row["key_id"]),
            format_version=int(row["format_version"]),
            nonce=bytes(row["nonce"]),
            ciphertext=bytes(row["ciphertext"]),
        )

    def get(self, record_id: str) -> EncryptedRecordRow | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM records WHERE id = ?", (record_id,)).fetchone()
        return self._from_row(row) if row else None

    def list_all(self) -> list[EncryptedRecordRow]:
        with self.db.reader() as conn:
            rows = conn.execute("SELECT * FROM records ORDER BY id").fetchall()
        return [self._from_row(row) for row in rows]

    def upsert(self, row: EncryptedRecordRow) -> None:
        with self.db.reader() as conn:
            conn.execute(
                """
                INSERT INTO records (id, key_id, format_version, nonce, ciphertext)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    key_id = excluded.key_id,
                    format_version = excluded.format_version,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext
                """,
                (row.id, row.key_id, row.format_version, row.nonce, row.ciphertext),
            )

    def delete(self, record_id: str) -> bool:
        with self.db.reader() as conn:
            cursor = conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
            return cursor.rowcount > 0

    def count(self) -> int:
        with self.db.reader() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM records").fetchone()
        return int(row["n"])


class AttachmentRepository:
    """Encrypted attachment blob metadata (files live under attachments/<uuid>.cnatt)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _from_row(row: sqlite3.Row) -> AttachmentBlobRow:
        return AttachmentBlobRow(
            attachment_id=str(row["attachment_id"]),
            record_id=str(row["record_id"]),
            key_id=str(row["key_id"]),
            storage_name=str(row["storage_name"]),
            ciphertext_size=int(row["ciphertext_size"]),
            created_at=str(row["created_at"]),
        )

    def get(self, attachment_id: str) -> AttachmentBlobRow | None:
        with self.db.reader() as conn:
            row = conn.execute(
                "SELECT * FROM attachment_blobs WHERE attachment_id = ?", (attachment_id,)
            ).fetchone()
        return self._from_row(row) if row else None

    def list_by_record(self, record_id: str) -> list[AttachmentBlobRow]:
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT * FROM attachment_blobs WHERE record_id = ? ORDER BY created_at",
                (record_id,),
            ).fetchall()
        return [self._from_row(row) for row in rows]

    def list_all(self) -> list[AttachmentBlobRow]:
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT * FROM attachment_blobs ORDER BY created_at, attachment_id"
            ).fetchall()
        return [self._from_row(row) for row in rows]

    def insert(self, row: AttachmentBlobRow) -> None:
        with self.db.reader() as conn:
            conn.execute(
                """
                INSERT INTO attachment_blobs
                    (attachment_id, record_id, key_id, storage_name, ciphertext_size, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    row.attachment_id,
                    row.record_id,
                    row.key_id,
                    row.storage_name,
                    row.ciphertext_size,
                    row.created_at,
                ),
            )

    def delete(self, attachment_id: str) -> bool:
        with self.db.reader() as conn:
            cursor = conn.execute(
                "DELETE FROM attachment_blobs WHERE attachment_id = ?", (attachment_id,)
            )
            return cursor.rowcount > 0

    def update_key(self, attachment_id: str, key_id: str, ciphertext_size: int) -> None:
        with self.db.reader() as conn:
            conn.execute(
                "UPDATE attachment_blobs SET key_id = ?, ciphertext_size = ? "
                "WHERE attachment_id = ?",
                (key_id, ciphertext_size, attachment_id),
            )


class SettingsRepository:
    """Single-row encrypted vault settings blob."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self) -> EncryptedSettingsRow | None:
        with self.db.reader() as conn:
            row = conn.execute("SELECT * FROM vault_settings WHERE id = 1").fetchone()
        if not row:
            return None
        return EncryptedSettingsRow(
            format_version=int(row["format_version"]),
            nonce=bytes(row["nonce"]),
            ciphertext=bytes(row["ciphertext"]),
        )

    def upsert(self, row: EncryptedSettingsRow) -> None:
        with self.db.reader() as conn:
            conn.execute(
                """
                INSERT INTO vault_settings (id, format_version, nonce, ciphertext)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    format_version = excluded.format_version,
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext
                """,
                (row.format_version, row.nonce, row.ciphertext),
            )


class _KeyValueRepository:
    """Shared key/value helpers for app_settings and app_state."""

    table = ""

    def __init__(self, db: Database) -> None:
        self.db = db

    def _queries(self) -> tuple[str, str, str, str]:
        if self.table == "app_settings":
            return (
                "SELECT value FROM app_settings WHERE key = ?",
                "INSERT INTO app_settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                "DELETE FROM app_settings WHERE key = ?",
                "SELECT key, value FROM app_settings",
            )
        if self.table == "app_state":
            return (
                "SELECT value FROM app_state WHERE key = ?",
                "INSERT INTO app_state (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                "DELETE FROM app_state WHERE key = ?",
                "SELECT key, value FROM app_state",
            )
        raise DatabaseError("Unknown preference table.")

    def get(self, key: str, default: str | None = None) -> str | None:
        select_one, _upsert, _delete, _select_all = self._queries()
        with self.db.reader() as conn:
            row = conn.execute(select_one, (key,)).fetchone()
        return str(row["value"]) if row else default

    def set(self, key: str, value: str) -> None:
        _select_one, upsert, _delete, _select_all = self._queries()
        with self.db.reader() as conn:
            conn.execute(upsert, (key, value))

    def delete(self, key: str) -> None:
        _select_one, _upsert, delete_one, _select_all = self._queries()
        with self.db.reader() as conn:
            conn.execute(delete_one, (key,))

    def all(self) -> dict[str, str]:
        _select_one, _upsert, _delete, select_all = self._queries()
        with self.db.reader() as conn:
            rows = conn.execute(select_all).fetchall()
        return {str(row["key"]): str(row["value"]) for row in rows}


class AppSettingsRepository(_KeyValueRepository):
    """Non-sensitive plaintext UI preferences (theme, tray, autostart)."""

    table = "app_settings"


class AppStateRepository(_KeyValueRepository):
    """Non-sensitive operational metadata (last auto-backup timestamp)."""

    table = "app_state"


class SecurityEventRepository:
    """Informational, non-secret local security events (never used for access decisions)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def append(
        self,
        event_type: str,
        metadata: dict[str, Any] | None = None,
        *,
        created_at: str | None = None,
    ) -> None:
        safe_metadata = json.dumps(metadata or {}, sort_keys=True, separators=(",", ":"))
        timestamp = created_at or now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO security_events (event_type, created_at, metadata_json) "
                "VALUES (?, ?, ?)",
                (event_type, timestamp, safe_metadata),
            )
            conn.execute(
                "DELETE FROM security_events WHERE id NOT IN "
                "(SELECT id FROM security_events ORDER BY id DESC LIMIT ?)",
                (MAX_SECURITY_EVENTS,),
            )

    def recent(self, limit: int = 20) -> list[SecurityEventRow]:
        limit = max(1, min(int(limit), MAX_SECURITY_EVENTS))
        with self.db.reader() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        events: list[SecurityEventRow] = []
        for row in rows:
            try:
                metadata = json.loads(str(row["metadata_json"]))
                if not isinstance(metadata, dict):
                    metadata = {}
            except (ValueError, TypeError):
                metadata = {}
            events.append(
                SecurityEventRow(
                    id=int(row["id"]),
                    event_type=str(row["event_type"]),
                    created_at=str(row["created_at"]),
                    metadata=metadata,
                )
            )
        return events

    def count(self) -> int:
        with self.db.reader() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM security_events").fetchone()
        return int(row["n"])
