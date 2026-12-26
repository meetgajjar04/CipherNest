"""Forward-only schema migrations.

Never edit a released migration; append a new version instead.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]


_INITIAL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE vault_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE key_wrappers (
        wrapper_id  TEXT PRIMARY KEY CHECK (wrapper_id IN ('password', 'recovery')),
        purpose     TEXT NOT NULL UNIQUE CHECK (purpose IN ('password', 'recovery')),
        kdf_json    TEXT NOT NULL,
        salt        BLOB NOT NULL CHECK (length(salt) = 16),
        nonce       BLOB NOT NULL CHECK (length(nonce) = 12),
        wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) = 48),
        created_at  TEXT NOT NULL,
        updated_at  TEXT NOT NULL,
        CHECK (wrapper_id = purpose)
    )
    """,
    """
    CREATE TABLE vault_keys (
        key_id      TEXT PRIMARY KEY,
        wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) = 48),
        nonce       BLOB NOT NULL CHECK (length(nonce) = 12),
        created_at  TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE records (
        id             TEXT PRIMARY KEY,
        key_id         TEXT NOT NULL REFERENCES vault_keys(key_id) ON DELETE RESTRICT,
        format_version INTEGER NOT NULL DEFAULT 1 CHECK (format_version = 1),
        nonce          BLOB NOT NULL CHECK (length(nonce) = 12),
        ciphertext     BLOB NOT NULL
    )
    """,
    "CREATE INDEX idx_records_key_id ON records(key_id)",
    """
    CREATE TABLE attachment_blobs (
        attachment_id   TEXT PRIMARY KEY,
        record_id       TEXT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
        key_id          TEXT NOT NULL REFERENCES vault_keys(key_id) ON DELETE RESTRICT,
        storage_name    TEXT NOT NULL UNIQUE,
        ciphertext_size INTEGER NOT NULL CHECK (ciphertext_size > 0),
        created_at      TEXT NOT NULL
    )
    """,
    "CREATE INDEX idx_attachment_blobs_record_id ON attachment_blobs(record_id)",
    "CREATE INDEX idx_attachment_blobs_key_id ON attachment_blobs(key_id)",
    """
    CREATE TABLE vault_settings (
        id             INTEGER PRIMARY KEY CHECK (id = 1),
        format_version INTEGER NOT NULL DEFAULT 1 CHECK (format_version = 1),
        nonce          BLOB NOT NULL CHECK (length(nonce) = 12),
        ciphertext     BLOB NOT NULL
    )
    """,
    """
    CREATE TABLE app_settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE app_state (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE security_events (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        event_type    TEXT NOT NULL,
        created_at    TEXT NOT NULL,
        metadata_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    "CREATE INDEX idx_security_events_created_at ON security_events(created_at)",
)

MIGRATIONS: tuple[Migration, ...] = (
    Migration(version=1, name="initial schema", statements=_INITIAL_STATEMENTS),
)

LATEST_SCHEMA_VERSION: int = MIGRATIONS[-1].version
