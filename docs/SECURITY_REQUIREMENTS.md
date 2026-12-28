# CipherNest — Security Requirements

This document translates the threat model into mandatory, testable engineering requirements. IDs are
referenced by code docstrings/tests and by the status matrix in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## 1. Cryptography (SEC-CR)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-CR-01 | Use only PyCA `cryptography` AES-256-GCM and HKDF-SHA256; no custom cipher constructions. | code review; `tests/unit/test_security_primitives.py` |
| SEC-CR-02 | Master password and recovery key are processed by Argon2id (v19, 32-byte output) with a 16-byte random salt; new wrappers use KDF config v1 (256 MiB, t=3, p=1). | KDF tests, config validation |
| SEC-CR-03 | KDF config is stored per wrapper, bound into wrapper AAD, validated before use. Legacy configs upgrade to current version after successful unlock using a fresh salt. | KDF upgrade tests |
| SEC-CR-04 | VEK is 32 random bytes; wrapped by each KEK with a fresh 12-byte GCM nonce and canonical-JSON AAD binding format, KDF config, vault ID, wrapper ID, and purpose. | `tests/unit/test_security_primitives.py`, `tests/integration/test_auth_and_controller.py` |
| SEC-CR-05 | Each DEK is 32 random bytes, wrapped by a VEK-derived key-wrapping key with fresh nonce and AAD binding vault ID/key ID/purpose. Multiple DEKs may exist during rotation. | key hierarchy tests |
| SEC-CR-06 | Data keys are separated by purpose using HKDF-SHA256 with the vault ID as salt: record key, settings key, attachment per-file keys, key-wrapping key. | crypto tests |
| SEC-CR-07 | Every record encryption uses a random 96-bit nonce; AAD includes format version, vault ID, record ID, and key ID. Decrypt verifies ID match, bounds, and payload schema. | `tests/unit/test_security_primitives.py`, `tests/integration/test_vault_operations.py` |
| SEC-CR-08 | No nonce reuse: nonces come from `secrets.token_bytes(12)` for GCM wrappers/records/settings; attachment chunks use `0x00000000 || be64(counter)` with a unique per-file key; backup chunks use `random 4-byte prefix || be64(counter)` with a fresh per-backup salt-derived key. | crypto tests, attachment tests |
| SEC-CR-09 | Recovery key = 32 random bytes, displayed as 13 groups of 4 Base32 characters (52 chars); normalization strips whitespace/hyphens and uppercases; invalid alphabet/length rejected. | recovery tests |
| SEC-CR-10 | All randomness uses `secrets` or `os.urandom`; no `random` module for keys, nonces, salts, recovery codes, passwords, passphrases, or IDs. | grep/Bandit, tests |
| SEC-CR-11 | Format versions are explicit: DB `format_version`, wrapper format, attachment magic/version, backup magic/version, settings format. Unknown/newer versions are rejected with generic errors. | version tests |
| SEC-CR-12 | Attachment encryption uses chunked AES-GCM with per-file HKDF key, header AAD in every chunk, chunk index and final flag; decrypt validates expected file size before releasing plaintext. | attachment tests |
| SEC-CR-13 | Backup encryption uses Argon2id over the backup passphrase with backup salt, chunked AES-GCM, header in AAD, nonce prefix + counter, final flag; verify checks size and every tag. | backup tests |
| SEC-CR-14 | No hardcoded keys, passwords, nonces, or IVs in source or tests used against real data. | review, detect-private-key |

## 2. Key Management and Lifecycle (SEC-KM)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-KM-01 | Master password, recovery key, and backup passphrase are never written to disk, logs, or crash output. | plaintext/leak tests |
| SEC-KM-02 | Initial setup writes metadata/wrappers only after user acknowledges the recovery key. | controller/setup tests |
| SEC-KM-03 | Changing master password requires current password, wraps the same VEK under a new Argon2id KEK with fresh salt/nonce; recovery wrapper remains valid; records are not rewritten. | auth tests |
| SEC-KM-04 | Regenerating recovery key requires current password, creates a new 256-bit key and wrapper; old recovery key fails immediately. | auth tests |
| SEC-KM-05 | Reset via recovery key requires valid recovery key and new strong password; wraps VEK under new password wrapper; old password stops working. | auth tests |
| SEC-KM-06 | Data-key rotation generates a new DEK, wraps it under the VEK, switches the active key, re-encrypts all records and all attachments (streaming, no plaintext temp file), then removes old keys only when unreferenced. Settings are keyed from the stable VEK and are not rewritten. Old DEKs stay decryptable until migration completes; interrupted rotations leave decryptable data. | `tests/integration/test_vault_operations.py` (rotation), GUI rotation tests |
| SEC-KM-07 | Locking overwrites mutable key buffers (`bytearray`), drops key manager/DEK cache, clears decrypted record and settings caches, and makes all further data operations raise `VaultLockedError`. | lock tests |
| SEC-KM-08 | Best-effort memory hygiene is documented; no claim of complete erasure in Python. | documentation review |
| SEC-KM-09 | OS keychain/device-bound unlock is not implemented in 1.0; no silent key storage in Credential Manager/Secret Service. | code review, docs |

## 3. Authentication and Session (SEC-AU)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-AU-01 | Master password length 12–1024, zxcvbn score ≥ 3 on setup/change/reset; not equal to recovery key; confirmation match in UI. | validation tests |
| SEC-AU-02 | Unlock failures return generic errors; distinguish only rate-limit wait time and generic invalid credentials/recovery key. | auth tests |
| SEC-AU-03 | Throttle: after 3 consecutive failures, subsequent attempts wait 1, 2, 4, 8, 16, 30, 30… seconds (in-memory, injectable clock). State clearly not offline protection. | throttle tests |
| SEC-AU-04 | Auto-lock timeout configurable 1–120 min (default 5); user activity resets idle timer; lock triggers clear secret state. | session tests, GUI tests |
| SEC-AU-05 | OS session lock/suspend events request immediate lock when hooks are available; failure to initialize hooks is logged (no secrets) and app continues. | platform tests/manual |
| SEC-AU-06 | Clipboard copies of secrets auto-clear after 15–300 s (default 30) only if clipboard still matches the copied value; lock clears immediately if still ours. | clipboard tests |
| SEC-AU-07 | Re-authentication (current master password) is required before change password, regenerate recovery, data-key rotation, and plaintext export. | service/GUI tests |
| SEC-AU-08 | Master password, recovery key, backup passphrase, and record secret fields use masked input; reveal is opt-in per field/section and cleared on lock or Escape. | GUI tests |

## 4. Data-at-Rest and Database (SEC-DB)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-DB-01 | SQLite DB/WAL/SHM, attachment files, `.cnbak` ciphertext, and `.cnauto` archives must not contain plaintext titles, usernames, passwords, notes, TOTP secrets, card/identity values, tags, or attachment bytes. | raw-bytes marker assertions in `tests/gui/test_settings_backup_ui.py`, `tests/integration/test_vault_operations.py`, `tests/gui/test_records_ui.py` |
| SEC-DB-02 | DB uses `foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`, `secure_delete=ON`, `temp_store=MEMORY`, `busy_timeout=5000`, `trusted_schema=OFF`. | PRAGMA tests |
| SEC-DB-03 | Writes affecting multiple rows/files use transactions; schema changes use forward-only migrations recorded in `schema_migrations`; newer schema versions are refused. | DB/migration tests |
| SEC-DB-04 | `records` table stores only id, key_id, format_version, nonce, ciphertext; sensitive metadata lives only in encrypted payload. | schema tests |
| SEC-DB-05 | `security_events` and logs contain no secrets, titles, usernames, URLs, notes, filenames, or passwords; events pruned to ≤500. | log tests |
| SEC-DB-06 | Default data directory is user-private (0700 best effort; 0600 files); data is never world-readable where POSIX modes apply. | permissions tests |
| SEC-DB-07 | `PRAGMA integrity_check` runs at every open; any result other than a single `ok` row gives a safe error (`DatabaseCorruptionError`) without modifying or resetting the vault. | DB tests |

## 5. Input, Attachment, Backup, and Import Safety (SEC-IN)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-IN-01 | Record payloads are bounded (≤8 MiB decrypted canonical JSON, `MAX_RECORD_JSON_BYTES`, plus per-field limits) and strictly validated; ID inside payload must match row ID. | record tests |
| SEC-IN-02 | Attachment storage path = `<attachments_dir>/<uuid>.cnatt`; names come only from generated UUIDs; writes use temp + fsync + `os.replace`; limits 250 MiB. | attachment tests |
| SEC-IN-03 | Export filenames are reduced to a safe basename, reserved/invalid characters replaced, length bounded; export writes only to a user-chosen destination with hidden `.part` temp + replace and cleanup. | attachment/export tests |
| SEC-IN-04 | Backup `.cnauto`/`.cnbak` ZIP handling reads members by allowlist; rejects `..`, absolute paths, backslashes, duplicate names, unexpected members, oversized entries, excessive counts; never calls `extractall`. | `tests/integration/test_backup_restore.py` |
| SEC-IN-05 | Restore verifies archive/manifest/hashes/SQLite integrity/schema version before replacing data; failure preserves existing data. Rollback protects replacement failures. | backup tests |
| SEC-IN-06 | CSV import bounded to 5 MiB / 5,000 data rows, max field size, allowlisted headers; malformed rows skipped and counted; errors never echo secret values. | `tests/unit/test_models_and_export.py`, `tests/integration/test_vault_operations.py` |
| SEC-IN-07 | Plaintext CSV/JSON exports require re-auth and explicit warning; CSV cells starting with `=`, `+`, `-`, `@`, tab, or CR are prefixed with `'`; exports are written atomically with restrictive permissions where supported. | export tests |
| SEC-IN-08 | QR input ≤5 MiB, allowlisted raster formats only (PNG/JPEG/BMP/WEBP sniffed from content), pixel/side caps, only `otpauth://totp/` accepted, secret validated Base32, parameters bounded. | `tests/unit/test_totp.py` |

## 6. Privacy and Network (SEC-PR)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-PR-01 | No network activity during startup, setup, unlock, vault CRUD, generator, TOTP, attachments, backups, import/export. | code review, breach tests |
| SEC-PR-02 | Breach check disabled by default; requires explicit setting + explicit run; sends only SHA-1 5-char uppercase hex prefix over HTTPS GET with `Add-Padding: true`; no password/full hash/username. | breach tests |
| SEC-PR-03 | Breach check failures are non-fatal and messages do not contain secrets; no automatic retries/background calls. | breach tests |
| SEC-PR-04 | No telemetry, analytics, update pings, accounts, or cloud endpoints. | code review |
| SEC-PR-05 | Logs are local, rotating, and sanitized; no plaintext exports or logs are uploaded. | logging review |

## 7. Desktop and Platform (SEC-PL)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-PL-01 | No admin/root required for normal use or per-user install. | packaging review |
| SEC-PL-02 | Windows notifications hook unregisters on shutdown; failures are graceful. Linux D-Bus hooks are optional and guarded. | manual/platform tests |
| SEC-PL-03 | Autostart uses quoted executable path + `--minimized`; Windows writes only `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`; Linux writes only `~/.config/autostart/ciphernest.desktop`; failures reported safely. | autostart tests/mocks |
| SEC-PL-04 | Single-instance lock uses data-dir lock file; stale locks are handled by Qt `QLockFile`. | manual |
| SEC-PL-05 | Tray close-to-tray only when enabled; Quit always locks and closes DB. | GUI tests/manual |

## 8. Quality, Testing, and Release Gates (SEC-QA)

| ID | Requirement | Verification |
|----|-------------|--------------|
| SEC-QA-01 | Unit tests cover KDF/AEAD/keys/recovery/generator/strength/TOTP/models/audit/breach/clipboard/session; integration tests cover auth, records, attachments, rotation, settings, backups, restore, and import/export. | coverage report |
| SEC-QA-02 | Hypothesis property-based tests cover crypto/encoding invariants (AEAD round-trip/tamper/wrong key/wrong AAD, canonical JSON, HKDF domain separation, key-wrapper context binding, recovery-key encoding, TOTP window/determinism, generator constraints) in `tests/security/test_crypto_properties.py`, alongside deterministic examples and RFC vectors. | `tests/security/` |
| SEC-QA-03 | Security regression checks live in `tests/security/` as well as across unit, integration, and GUI modules: end-to-end plaintext scans of data files/logs/backups, socket-level offline-default audit, tamper/truncation/swap, path traversal, malicious archives/CSV/QR, locked access, clipboard/session timing, and network isolation (breach only). | `tests/security`, `tests/unit`, `tests/integration`, `tests/gui` |
| SEC-QA-04 | GUI tests cover first-run setup, unlock, lock, add/edit/delete, search, generator, settings, backup/restore. | `tests/gui` |
| SEC-QA-05 | Ruff, mypy, Bandit, pip-audit, pre-commit configured; CI runs tests and builds. | `.github/workflows` |
| SEC-QA-06 | Release docs accurately state verified status and limitations; no unimplemented feature claimed. | review of PROJECT_STATUS |
