# CipherNest — Database Design

CipherNest uses a single local SQLite database, `vault.sqlite3`, in the private application data
directory. **SQLCipher is not used.** Application-level authenticated encryption already protects
every sensitive field and binds ciphertext to its row/context; SQLCipher would add native build and
packaging complexity and might create a false impression that page-level encryption alone is
sufficient. The database is treated as hostile-readable: only opaque identifiers, ciphertext, key
wrappers, non-secret preferences, and operational metadata live in plaintext columns.

## 1. Connection and PRAGMAs

Opened by `database/database.py` with `sqlite3.connect(path, isolation_level=None, check_same_thread=False)`,
guarded by an `RLock`, and configured with:

| PRAGMA | Value | Reason |
|--------|-------|--------|
| `journal_mode` | `WAL` | Crash-safe concurrent reads; only ciphertext in WAL |
| `synchronous` | `FULL` | Durability across power loss |
| `foreign_keys` | `ON` | Enforce key/record/attachment relationships |
| `secure_delete` | `ON` | Overwrite deleted cell content where SQLite can |
| `temp_store` | `MEMORY` | Avoid plaintext SQLite temp files (records are ciphertext anyway) |
| `busy_timeout` | `5000` | Wait briefly on locks |
| `trusted_schema` | `OFF` (when supported) | Reduce schema-abuse surface |
| `wal_autocheckpoint` | default (1000 pages) | Routine checkpoints |

`isolation_level=None` puts SQLite in autocommit mode; all multi-statement changes run inside
`Database.transaction()` which acquires the RLock and executes `BEGIN IMMEDIATE`/`COMMIT`/`ROLLBACK`.
Nested `transaction()` calls are rejected with `DatabaseError` (no savepoints). A best-effort
`PRAGMA wal_checkpoint(TRUNCATE)` runs on `Database.close()`; `Database.checkpoint(mode)` exposes the
same operation for maintenance. Truncating the WAL file reduces deleted-ciphertext remnants, and
`secure_delete=ON` reduces page remnants. Neither guarantees physical erasure on SSDs/COW filesystems
(documented limitation).

On open: ensure the parent directory exists privately, connect, configure PRAGMAs, run
`PRAGMA integrity_check` (any result other than a single `ok` row raises `DatabaseCorruptionError`
without modifying the file), then apply migrations. On close: checkpoint (`TRUNCATE` best effort)
and `close()`. Locking the vault does not close or checkpoint the database.

File permissions: DB/WAL/SHM are created in a `0700` directory; `chmod 0600` is applied where the OS
supports POSIX modes. Windows security relies on inherited user-profile ACLs.

## 2. Schema (migration 001, schema version 1)

The initial schema statements are defined in `database/migrations.py` as
`Migration(version=1, name="initial schema", statements=...)`. `schema_migrations` itself is not part
of that migration: `database.py::_apply_migrations` creates it with `CREATE TABLE IF NOT EXISTS`
before checking applied versions.

```sql
-- created by Database._apply_migrations(), not by a migration statement
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TEXT NOT NULL
);

CREATE TABLE vault_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- keys: format_version='1', vault_id=<uuid>, active_dek_id=<uuid>, created_at=<iso utc>

CREATE TABLE key_wrappers (
    wrapper_id   TEXT PRIMARY KEY CHECK (wrapper_id IN ('password','recovery')),
    purpose      TEXT NOT NULL UNIQUE CHECK (purpose IN ('password','recovery')),
    kdf_json     TEXT NOT NULL,
    salt         BLOB NOT NULL CHECK (length(salt) = 16),
    nonce        BLOB NOT NULL CHECK (length(nonce) = 12),
    wrapped_key  BLOB NOT NULL CHECK (length(wrapped_key) = 48),
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    CHECK (wrapper_id = purpose)
);

CREATE TABLE vault_keys (
    key_id      TEXT PRIMARY KEY,
    wrapped_key BLOB NOT NULL CHECK (length(wrapped_key) = 48),
    nonce       BLOB NOT NULL CHECK (length(nonce) = 12),
    created_at  TEXT NOT NULL
);

CREATE TABLE records (
    id             TEXT PRIMARY KEY,
    key_id         TEXT NOT NULL REFERENCES vault_keys(key_id) ON DELETE RESTRICT,
    format_version INTEGER NOT NULL DEFAULT 1 CHECK (format_version = 1),
    nonce          BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext     BLOB NOT NULL
);
CREATE INDEX idx_records_key_id ON records(key_id);

CREATE TABLE attachment_blobs (
    attachment_id  TEXT PRIMARY KEY,
    record_id      TEXT NOT NULL REFERENCES records(id) ON DELETE CASCADE,
    key_id         TEXT NOT NULL REFERENCES vault_keys(key_id) ON DELETE RESTRICT,
    storage_name   TEXT NOT NULL UNIQUE,
    ciphertext_size INTEGER NOT NULL CHECK (ciphertext_size > 0),
    created_at     TEXT NOT NULL
);
CREATE INDEX idx_attachment_blobs_record_id ON attachment_blobs(record_id);
CREATE INDEX idx_attachment_blobs_key_id ON attachment_blobs(key_id);

CREATE TABLE vault_settings (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    format_version INTEGER NOT NULL DEFAULT 1 CHECK (format_version = 1),
    nonce          BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext     BLOB NOT NULL
);

CREATE TABLE app_settings (            -- non-sensitive plaintext preferences
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- keys: theme ('dark'|'light'|'system'), minimize_to_tray, autostart_enabled

CREATE TABLE app_state (               -- non-sensitive operational metadata
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- keys: last_auto_backup_at

CREATE TABLE security_events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_security_events_created_at ON security_events(created_at);
```

`schema_migrations` records migration 1 (`initial schema`). `vault_meta.format_version`, `records.
format_version`, `vault_settings.format_version`, attachments (magic/version), and backup containers
have independent format versions; all are 1 in this release.

### Column exposure review

| Table | Plaintext metadata | Sensitive? |
|-------|--------------------|------------|
| `vault_meta` | format version, vault UUID, active DEK UUID, creation time | Low; opaque identifiers |
| `key_wrappers` | wrapper purpose, KDF parameters, salts, nonces, wrapped VEK ciphertext, timestamps | Intended offline-guess surface; no secret |
| `vault_keys` | DEK UUID, nonce, wrapped DEK ciphertext, creation time | Opaque |
| `records` | record UUID, DEK UUID, format version, nonce, ciphertext | Opaque identifiers + ciphertext size |
| `attachment_blobs` | attachment UUID, owning record UUID, DEK UUID, storage filename (UUID.cnatt), ciphertext size, time | Opaque identifiers + size |
| `vault_settings` | nonce, ciphertext | Encrypted |
| `app_settings`/`app_state` | theme/tray/autostart flags; last auto-backup timestamp | Non-sensitive |
| `security_events` | event type, timestamp, count/mode metadata | Low; may reveal usage pattern |
| `schema_migrations` | schema version/name/time | Low |

No title, username, URL, password, note, tag, favorite, TOTP secret, card/identity field, custom-field
label/value, attachment original filename/MIME, or backup passphrase appears in plaintext columns.

## 3. Migrations

- `database/migrations.py` only defines the ordered `MIGRATIONS` tuple of immutable `Migration`
  objects and `LATEST_SCHEMA_VERSION`.
- `database/database.py::_apply_migrations()` performs migration at open: it ensures
  `schema_migrations` exists, reads applied versions, and if the highest applied version is greater
  than `LATEST_SCHEMA_VERSION`, raises `DatabaseVersionError` without modifying the database.
- Pending migrations run in order inside one `BEGIN IMMEDIATE` transaction: execute each statement,
  insert the version/name/applied_at row into `schema_migrations`, and update `PRAGMA user_version`.
  The transaction commits once at the end; on any error it rolls back and the error is translated to
  a `DatabaseError` subclass.
- Migrations are forward-only. Future versions append new entries; they never edit old ones. Schema
  changes must not mutate encrypted payloads; payload evolution must extend `VaultRecord` compatibly
  (optional fields with defaults) or introduce a new record `format_version` (there is no separate
  per-record schema version field today).
- Migrations are code constants (no external SQL files that could be tampered with separately). Tests
  cover fresh databases and newer/unsupported schema versions.

## 4. Transaction Patterns

- `Database.transaction()` is a context manager: RLock → `BEGIN IMMEDIATE` → yield connection → commit;
  on exception rollback and re-raise. `transaction()` must not be nested; service methods compose
  repository calls inside one transaction where atomicity is required.
- **Setup**: validate inputs/crypto first; then one transaction inserts `vault_meta`, both wrappers,
  initial DEK row, and encrypted settings. Either everything exists or nothing does.
- **Record save**: `INSERT ... ON CONFLICT(id) DO UPDATE` of one encrypted row; in-memory cache updated
  only after commit.
- **Add attachment**: file encrypted to `.cnatt` atomically first → one transaction updates the record
  ciphertext (with descriptor) and inserts `attachment_blobs` → on failure delete new file. Delete
  attachment: one transaction updates record ciphertext and deletes attachment row; then delete file.
  Delete record: one transaction deletes record (cascade removes attachment rows); files deleted
  afterward. Orphan files without rows are inert and ignored; orphan rows without files surface as a
  clear attachment error.
- **Rotation**: new DEK insert + active ID update in a transaction; each record update and each
  attachment file replace + row update are individually transactional; cleanup of unreferenced DEKs is
  a final transaction. Interruption leaves a mix of old/new key IDs that are all decryptable.
- **Wrappers**: password change, recovery regeneration, recovery reset, and KDF upgrade each upsert
  one wrapper row inside a transaction (no compare-and-swap; the vault is single-process).

## 5. SQLite Snapshot for Backups

`BackupService` uses SQLite's online backup API (`sqlite3.Connection.backup`) to write a consistent
snapshot `vault.sqlite3` into a private staging directory, even while the DB is open in WAL mode. The
snapshot includes committed data only and is self-contained (no WAL dependency). Attachments are copied
from `attachments/` as encrypted `.cnatt` bytes. Staging contains only ciphertext/ZIP artifacts and is
removed in `finally`. Snapshot size is bounded for restore validation (manifest must match actual
sizes; DB must pass `PRAGMA integrity_check` and schema version check).

Restore locks the session first (the controller passes reason `restore`), validates the entire archive
in staging, then `BackupService.restore_backup` closes the DB connection, replaces files with rollback
safety, and reopens the DB (see BACKUP_AND_RECOVERY.md).

## 6. Crash Recovery

| Crash point | Result |
|-------------|--------|
| During any SQLite transaction | WAL rollback on next open; previous committed state intact |
| After attachment temp write, before DB update | `.tmp-*` or unreferenced `.cnatt` remains; ignored by app; can be cleaned safely |
| After DB update, before temp cleanup | File exists and is referenced; consistent |
| During attachment delete after DB commit | Orphan `.cnatt` without row; ignored; no plaintext |
| During rotation after new DEK activation | All records/attachments decrypt via old/new DEKs present in `vault_keys` |
| During manual backup write | `.part` file incomplete; final `.cnbak` path not replaced; old backup intact |
| During auto snapshot write | `.part`/staging removed or ignored; rotation only after success |
| During restore before replacement | Original DB/attachments untouched; staging removed |
| During restore after moving original aside | Safety copy retained; startup detects incomplete restore marker and rolls back (see backup docs) |
| During DB close/checkpoint | WAL recovery on next open; checkpoint is safe to repeat |

## 7. Concurrency

- All DB access within one process goes through `Database`'s RLock; no sqlite objects leak out.
- Worker threads (KDF/backup/restore/rotation) serialize DB calls with the UI through the same lock.
- A single-instance `QLockFile` prevents two CipherNest processes from using the same data directory.
- SQLite WAL + `busy_timeout` handles brief external readers (e.g., antivirus/backup tools); if the DB
  is locked longer, a safe `DatabaseBusyError` is raised rather than corrupting data.

## 8. Integrity and Corruption Handling

- Open-time `PRAGMA integrity_check`: any non-`ok` result raises `DatabaseCorruptionError`; the app
  shows recovery guidance and does not overwrite/reset the database.
- Per-record GCM authentication plus payload ID and schema validation detects tampering; affected
  records raise integrity errors when loading. A failure on one record does not silently drop it;
  listing behavior reports load failure so the user can restore from backup.
- Newer schema/format versions are refused with a message to upgrade the app, never downgraded.
- `security_events` are pruned to the newest 500 inside the same transaction as the insert.
