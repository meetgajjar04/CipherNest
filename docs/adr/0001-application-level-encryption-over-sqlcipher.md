# ADR 0001 — Application-level encryption on plain SQLite instead of SQLCipher

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [ENCRYPTION_DESIGN.md](../ENCRYPTION_DESIGN.md), [DATABASE_DESIGN.md](../DATABASE_DESIGN.md)

## Context

CipherNest must keep all user secrets encrypted at rest in a single-file, transactional local
store on Windows and Linux. Two broad options were considered:

1. **SQLCipher** (or another encrypted-SQLite build): page-level encryption with a single key
   derived from the master password.
2. **Plain SQLite with application-level field encryption**: the database stores ciphertext
   blobs and plaintext structural metadata; CipherNest encrypts payloads before they reach
   SQLite.

## Decision

Use a stock Python `sqlite3` connection and encrypt data at the application layer.

- Each record is serialized canonically and encrypted as one AES-256-GCM payload
  (`records.ciphertext` with a 12-byte `nonce`), bound to its record ID and key ID through AAD.
- Vault settings are encrypted as a separate settings payload bound to the vault ID.
- Attachment metadata is stored in the same encrypted record payload, with the attachment bytes
  in separate chunk-encrypted `.cnatt` files.
- SQLite stores only plaintext structural metadata: random record/attachment UUIDs, key IDs and
  active DEK epoch, format versions, per-record and per-attachment ciphertext sizes, attachment
  ownership and creation timestamps, key-wrapper KDF metadata/salts/update times, schema
  migrations, non-secret preferences/state (`app_settings`, `app_state`), and the informational
  security event log. Record types, titles, record timestamps, favorites, tags, and notes are
  inside the encrypted payload.
- Key material never passes to SQLite. The only KDF parameter stored in each wrapper is
  public configuration (`kdf_json`), bound into the wrapper AAD.

## Reasons

- **No native SQLite replacement.** A stock `sqlite3` module ships with every supported Python
  build; SQLCipher would require a custom-compiled native library on each platform and add
  packaging risk for Windows one-folder and Linux bundles.
- **Per-purpose key separation.** Each record and attachment is bound to a specific DEK epoch;
  page-level encryption gives one database key and less natural support for online key rotation
  and per-object AAD.
- **Testability and portability.** Encrypt/decrypt boundaries are plain Python functions that
  can be unit-tested and reviewed; backups simply snapshot the SQLite file plus `.cnatt` files.
- **Explicit metadata model.** The structural metadata we accept revealing is easy to document
  and audit (see [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md)).
- **Migration control.** Schema changes are applied by our own forward-only migration runner,
  independent of an encryption extension's schema handling.

## Consequences

- Requirement: **every** path that writes user content must go through a validated encrypted
  payload. Queries cannot filter by title/username/URL/tags/notes; search is performed in memory
  over decrypted cached records.
- Row counts, ciphertext sizes, random IDs, key epochs, and attachment ownership are visible in
  the database; record *types* and favorite/timestamp fields are inside ciphertext. The visible
  metadata is accepted and documented in [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md).
- `VACUUM`/WAL are unnecessary for secret leakage beyond ciphertext, but `secure_delete` and
  WAL still apply to structural/content-free data; plaintext never reaches SQLite.
- Tests must assert plaintext markers do not appear in stored payloads, attachment files, or
  backup archives (subject to the coverage gaps tracked in [PROJECT_STATUS.md](../PROJECT_STATUS.md)).

## Alternatives rejected

- **SQLCipher** — native dependency and packaging burden; less flexible per-object AAD and key
  rotation; still requires application-side key management.
- **Encrypting each column separately** — more metadata coupling, more nonces, and joins/search
  still impossible over ciphertext; one authenticated payload per record is simpler to reason
  about.
- **File-per-record or whole-database encryption** — whole-database encryption conflicts with
  online backup snapshots and atomic updates; per-record files lose transactional integrity.
