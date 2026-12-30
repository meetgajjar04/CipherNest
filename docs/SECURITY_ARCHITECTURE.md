# CipherNest — Security Architecture

This document describes how the security requirements are realized in code. Cryptographic details are
in [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md); flows are in
[AUTHENTICATION_FLOW.md](AUTHENTICATION_FLOW.md); database specifics are in
[DATABASE_DESIGN.md](DATABASE_DESIGN.md).

## 1. Defense-in-Depth Layers

1. **User-controlled secrets** — strong master-password policy; high-entropy recovery key.
2. **Key derivation** — Argon2id with benchmarked, versioned parameters and per-wrapper random salts.
3. **Key separation** — password and recovery wrappers unwrap a root VEK; DEKs wrap data; HKDF derives
   purpose-specific keys; no key is reused across purposes.
4. **Authenticated encryption** — AES-256-GCM with unique nonces and AAD binding context for every
   record, attachment chunk, settings blob, and backup chunk.
5. **Minimal metadata** — SQLite exposes opaque IDs, key IDs, nonces, ciphertext sizes, and non-secret
   prefs only.
6. **State discipline** — decrypted records/settings exist only in an unlocked `UnlockedSession`;
   locking overwrites mutable key buffers and drops caches.
7. **Input validation** — bounded, strict parsing for decrypted payloads, imports, QR, attachments,
   backups; allowlists and path sanitization at filesystem boundaries.
8. **Platform hygiene** — private application data directory, restricted temp files, guarded clipboard,
   no admin privileges, no auto-updates, no network by default.
9. **Verification** — unit, integration, and GUI tests scan raw storage and logs for plaintext and
   exercise the attack scenarios that are testable locally (tamper, truncation, swap, path traversal,
   malicious archives/CSV/QR, network isolation).
10. **Honest documentation** — explicit limitations for compromised endpoints.

## 2. Component Security Responsibilities

| Component | Responsibility | Must never |
|-----------|----------------|------------|
| `security/kdf.py` | Argon2id derivation, `KdfConfig` validation, `current_kdf_config()` production parameters | accept unknown algorithms/versions; silently weaken newly created wrappers |
| `security/aead.py` | AES-256-GCM encrypt/decrypt, HKDF-SHA256 subkey helper, canonical JSON/AAD helper | return unauthenticated plaintext; callers reuse a nonce for a key |
| `security/recovery.py` | Generate/normalize/validate 32-byte Base32 recovery keys | log or store the raw key |
| `security/keys.py` | `KeyManager`: load VEK/DEKs, wrap/unwrap, derive purpose keys, register wrapped DEKs during rotation, lock/zeroize | expose VEK outside the security layer unnecessarily; keep keys after lock |
| `services/auth.py` | Setup, unlock, change password, regenerate recovery, reset via recovery, verify password, throttle, KDF upgrade | store passwords/KEKs; distinguish wrong password from tamper beyond a generic error |
| `database/*` | Schema/migrations, encrypted-only persistence, PRAGMAs, transactions | store plaintext metadata in vault tables |
| `services/vault.py` | Unlocked record cache, CRUD/search, attachment orchestration, rotation orchestration | operate when locked; log payloads; follow paths from payloads |
| `services/attachments.py` (`AttachmentStore`) | Chunked attachment file format, stream encrypt/decrypt/re-encrypt, safe paths | use original filenames as storage paths; overwrite on failed decrypt |
| `services/backup.py` | `.cnbak` container, `.cnauto` snapshots, rotation, validation, restore with rollback, interrupted-restore recovery | call `extractall`; trust archive names/sizes; restore unverified data |
| `services/settings.py` | Encrypted `VaultSettings`, plain UI preferences (`AppPreferences`) | place security-relevant preferences in unauthenticated storage |
| `services/security_audit.py` | Local weak/reused/old/duplicate analysis, score, recommendations | persist derived password hashes or plaintext reports |
| `services/breach.py` | `BreachChecker`: optional k-anonymity HIBP query | run automatically; send suffix/full hash/password; send without opt-in |
| `services/import_export.py` | Bounded CSV import, re-auth plaintext export, formula escaping | auto-export; echo secret rows in errors |
| `services/clipboard.py` | Guarded clipboard copies with timeout and conditional clear | clear unrelated clipboard contents |
| `services/session.py` | Idle-timeout tracking (pure logic) | rely on throttling as offline protection |
| `platform/*` | Paths, permissions, OS session hooks, autostart, single-instance lock | require admin; scatter OS checks through business logic |
| `ui/*` | Masked fields, explicit reveal/copy, warnings, background KDFs via `TaskRunner`, clearing state on lock | log/display secrets unnecessarily; block UI on KDF; keep old decrypted widgets after lock |

## 3. Key Hierarchy and State

```
Unlock (password or recovery)
   └─▶ KEK (ephemeral, not retained after wrapper operation/upgrade)
          └─ unwraps VEK (32 B, root)
                 ├─ HKDF-salt=vault_id, info="key-wrap"  ─▶ wraps/unwraps DEKs in vault_keys
                 ├─ HKDF-salt=vault_id, info="settings"  ─▶ encrypts VaultSettings
                 └─ DEK (active, 32 B)
                        ├─ HKDF(vault_id, "records") ─▶ AES-GCM record payloads
                        └─ per-attachment salt/info ─▶ AES-GCM attachment chunks
```

`UnlockedSession` (created by `ApplicationController`) owns:

- `KeyManager` (VEK, active DEK, cache of DEKs for rotation/interrupted rotation);
- `VaultService` with the decrypted record cache and attachment orchestration;
- `SettingsService` with decrypted `VaultSettings`.

On lock, `UnlockedShell.clear_sensitive_state()` first clears the UI lists/detail/search/TOTP state and
stops its timers; `controller.lock(reason)` then runs a due auto snapshot, calls `session.close()`
(`VaultService.clear()`, `SettingsService.clear()`, `KeyManager.lock()` overwriting mutable `bytearray`
key material and dropping DEK/VEK references), clears the clipboard only if it still holds the copied
secret, records `vault_locked`, and sets `ApplicationController.session` to `None`. Service operations
after `lock()` raise `VaultLockedError` because `controller.require_session()` no longer yields a
session (and `KeyManager` rejects use after locking).

## 4. Process and Threading Model

- Single desktop process, single data directory guarded by `QLockFile`.
- Qt GUI runs on the main thread. Argon2-heavy and long-running operations (setup, unlock, password
  change, recovery reset/regenerate, data-key rotation, backup/verify/restore, snapshot, export) are
  submitted through `TaskRunner` (`ui/worker.py`), which runs one background callable at a time on a
  single-thread `QThreadPool` and delivers success/error callbacks on the UI thread via queued signals.
  Busy controls are disabled while the task runs. Tests pass `synchronous=True` so tasks execute inline.
- `Database` uses one `sqlite3.Connection` with `check_same_thread=False` guarded by an `RLock`, so
  background service calls and UI-thread writes are serialized. Write transactions use
  `BEGIN IMMEDIATE`.
- Worker closures call controller/service methods on the unlocked session; secrets required for KDF
  and decrypted records needed for explicit export exist in the worker only for that operation and
  are not written to disk other than the user-selected export destination.

## 5. Storage Hardening

| Item | Control |
|------|---------|
| Data dir | `platformdirs.user_data_dir("CipherNest", appauthor=False)`; created `0700` best effort; override `CIPHERNEST_DATA_DIR` for tests/portable use |
| DB file | `vault.sqlite3`; `chmod 0600`; WAL/SHM created in same private dir; PRAGMAs in `DATABASE_DESIGN.md` |
| Attachments | `attachments/<uuid>.cnatt`; temp files `.tmp-<uuid>`; atomic replace; `0600` |
| Backups | Default `<data_dir>/backups`; `.cnbak`/`.cnauto`; temp sibling `.part`; `0600` |
| Restore/backup staging | Under `<data_dir>`: `.staging-<hex>/`, `.verify-<hex>/`, `.restore-stage-<hex>/`, `.restore-safety-<hex>/`; removed in `finally`; hold ciphertext artifacts, a decrypted `.cnbak` ZIP that still contains only encrypted vault data, and validated DB snapshot/attachment staging |
| Logs | `<data_dir>/logs/ciphernest.log`, rotating 1 MiB × 3, no secrets, INFO level |
| Non-sensitive prefs | `app_settings` / `app_state` (theme, tray, autostart flags, last backup timestamp) |
| Sensitive prefs | encrypted `vault_settings` blob (AES-GCM keyed from VEK) |
| Clipboard | OS clipboard only; cleared on timeout/lock when still ours; not persisted by the app |

Windows: POSIX mode bits do not fully control ACLs; files inherit the user profile ACL, which is the
correct per-user boundary. Linux/macOS: `chmod` enforced in `platform/permissions.py`.

## 6. Input and Output Boundaries

- **Records**: decrypt only if ciphertext size ≤ `MAX_RECORD_JSON_BYTES + 16` (8 MiB + 16), nonce is
  12 bytes, GCM tag validates, decrypted JSON is ≤ 8 MiB, ID in payload equals row ID, and the
  Pydantic model validates. Search operates only on already-decrypted in-memory records.
- **Attachments**: imported file identity is generated (`uuid4`); original name is stored only as
  display metadata inside the encrypted record after sanitization; export names are sanitized.
  Decrypt writes chunks to a hidden `.<name>.part-<hex>` sibling of the destination and atomically
  replaces it only after the final tag validates. Partial output is deleted on error.
- **Backups**: `.cnbak` header fields are bounded before KDF/allocation; chunk counts from sizes are
  sanity-limited; wrong passphrase and tamper both produce a generic `BackupError`/
  `BackupAuthenticationError`. `.cnauto`/ZIP members are allowed by exact name (`manifest.json`,
  `vault.sqlite3`, `attachments/<uuid>.cnatt`), streamed to staging with byte limits, and checked
  against SHA-256 manifest, SQLite integrity, schema version, and vault ID consistency.
- **Imports/QR**: CSV size/rows/field bounds, strict header mapping, per-row Pydantic validation and
  skip-with-count. QR image size/format/pixel bounds, zxing decode, URI scheme/type/path validation,
  TOTP parameter bounds.
- **Logs/errors**: application code logs event types and non-secret counts. Exceptions exposed to the
  UI come from a small set of safe error classes/messages; `ui/worker.py::error_message()` returns
  the fixed message of a `CipherNestError` and otherwise logs only the exception type name and shows a
  generic message. Two rare recovery paths (`services/backup.py` rollback failure, `services/controller.py` lock
  failure) use `_logger.exception` (stack trace, no payload arguments).

## 7. Optional Network Path (Breach Check)

- Setting `breach_check_enabled` defaults to `False`; it lives inside the encrypted `VaultSettings`.
- `services/breach.py` is the only module that performs HTTP (`urllib.request`). `ApplicationController`
  constructs a `BreachChecker` at startup, but it makes no request until the user has enabled the
  setting and explicitly clicks **Check for breaches** (which runs through `TaskRunner`). There is no
  background thread, timer, or startup call.
- Request: `GET https://api.pwnedpasswords.com/range/<first-5-hex-of-SHA1>` with
  `Add-Padding: true`, `User-Agent: CipherNest/1.0.1`, timeout 10 s, response bounded to 5 MiB.
- The remaining 35 hex characters never leave the machine; the password itself never leaves the
  machine; results are matched in memory and not persisted.
- TLS certificate validation uses the system trust store via `urllib.request` defaults. A network
  attacker learns the 5-char prefix, which corresponds to many passwords; the service learns the
  client IP (privacy caveat disclosed in UI). No proxy bypass or custom CA handling is provided.

## 8. OS Session Lock, Suspend, and Autostart

- `platform/session_monitor.py` exposes `SessionMonitor.start(window_handle)`/`stop()` and a single Qt
  signal `os_event(str)` emitting `"session_lock"` or `"suspend"`. `start()` never raises; failures
  leave the monitor inactive.
  - **Windows**: registers `WTSRegisterSessionNotification(hwnd, 0)` and installs a
    `QAbstractNativeEventFilter`; `WM_WTSSESSION_CHANGE` with `WTS_SESSION_LOCK` (7) emits
    `"session_lock"`; `WM_POWERBROADCAST` with `PBT_APMSUSPEND` (4) emits `"suspend"`. Unregisters and
    removes the filter on stop.
  - **Linux**: uses `QtDBus` if available. Connects to `org.freedesktop.ScreenSaver` /
    `/org/freedesktop/ScreenSaver` `ActiveChanged(bool)` and to `org.freedesktop.login1`
    `/org/freedesktop/login1` `org.freedesktop.login1.Manager.PrepareForSleep(bool)` on the session
    bus. Absence of these services is non-fatal; inactivity auto-lock remains.
- `UnlockedShell` creates the monitor, starts it on first show, and routes an event through
  `request_lock(reason)` to `ApplicationWindow.lock(reason)` only when the corresponding encrypted
  setting is enabled (`lock_on_session_lock` / `lock_on_suspend`, both default true). Manual and
  idle lock use the same `ApplicationWindow.lock()` path.
- Autostart: Windows `winreg` HKCU `Software\Microsoft\Windows\CurrentVersion\Run` value `CipherNest`;
  Linux XDG desktop entry in `$XDG_CONFIG_HOME/autostart/ciphernest.desktop` (default
  `~/.config/autostart/`). Commands quote the executable (frozen exe) or `pythonw.exe -m ciphernest.main`
  and pass `--minimized`. Toggling is reversible and never elevates.

## 9. Evaluation: OS Keychain / Device-Bound Convenience Unlock

Options considered:

1. **Store master password or VEK directly in Credential Manager / Secret Service** — rejected for
   1.0. Any process running as the same user (including malware) can typically request the secret,
   silently converting the vault's security from "something you know + Argon2id" to "same-user OS
   access". It would weaken the recovery/threat model and contradict offline-theft resistance if the
   keyring is copied or unlocked.
2. **Optional opt-in quick unlock with explicit risk disclosure** — plausible for a later release, but
   requires careful re-authentication, platform-specific data protection (e.g., Windows DPAPI with
   additional entropy, user-presence gating), review, and tests. Deferred to 2.0 (see ROADMAP).
3. **1.0 behavior** — no OS keychain integration. Users enter the master password or recovery key;
   Argon2id runs each time. This keeps the security model simple and honest.

Linux Secret Service availability also varies significantly across desktop environments and headless
setups, increasing support cost. The optional keyring dependency is not shipped.

## 10. Supply Chain, Updates, and Release Integrity

- No auto-update. The app never downloads or executes code at runtime.
- Runtime dependencies are bounded in `pyproject.toml`; `.venv` stores exact installed versions.
- CI and local gates: Ruff, mypy, Bandit, pip-audit, pytest (incl. security), packaging builds.
- Release artifacts are generated locally/CI; code signing and reproducible builds are roadmap items.
  Until then, users should verify SHA-256 checksums published with a release.
- Third-party assets: EFF large wordlist (CC BY 3.0 US, attribution bundled); Qt/PySide6, OpenSSL via
  cryptography, Argon2 reference implementation via argon2-cffi, zxing-cpp (QR decode), qrcode (QR
  render), zxcvbn. QR images are decoded with Qt `QImageReader`/`QImage` and fed to zxing-cpp; Pillow
  is not a dependency.

## 11. Error Handling and Security Events

Safe exception hierarchy (all inherit `CipherNestError`): `ValidationError`, `RecoveryKeyFormatError`,
`AuthenticationError`, `ThrottleError`, `VaultLockedError`, `IntegrityError`, `NotFoundError`,
`FormatError`, `DatabaseError` (`DatabaseCorruptionError`, `DatabaseVersionError`,
`DatabaseBusyError`), `AttachmentError` (`AttachmentTooLargeError`), `BackupError`
(`BackupAuthenticationError`), `ImportExportError`, `NetworkCheckError`, `PlatformError`.
`error_message()` in `ui/worker.py` shows the message of a `CipherNestError` (all fixed safe
messages) and logs only the exception type for anything else, returning
"Something went wrong. Please try again." `controller.lock()` never raises.

`security_events` records informational events only (never used for access decisions):

| Event | Metadata |
|-------|----------|
| `vault_created`, `password_changed`, `recovery_regenerated`, `recovery_reset` | `{}` |
| `unlock_success` | `{"method": "password" \| "recovery"}` |
| `unlock_failure` | `{"method": ...}` plus `"context": "reauth"` or `"reset"` for those paths |
| `vault_locked` | `{"reason": "<short label>"}` — the app uses `manual`, `idle`, `session_lock`, `suspend`, `exit`, `restore`, `recovery_reset` |
| `data_key_rotated` | `{"records", "attachments", "keys_removed"}` |
| `settings_updated` | `{"keys": [changed field names]}` |
| `backup_created` | `{"kind": "manual"}` |
| `snapshot_created` | `{"rotation_removed", "keep"}` |
| `backup_restored` | `{"kind": "manual" \| "auto"}` |
| `record_created`, `record_updated` | `{"type": record type}` |
| `record_deleted` | `{"attachments": count}` |
| `attachment_added` | `{"count": attachments on the record}` |
| `attachment_exported`, `attachment_deleted` | `{}` |
| `csv_imported` | `{"imported", "skipped"}` |
| `export_created` | `{"format": "csv" \| "json"}` |
| `breach_check_completed` | `{"checked", "breached"}` |

Metadata is limited to counts, modes, field names, and record types; no titles, usernames, paths,
or secrets. The table keeps the newest 500 rows (`MAX_SECURITY_EVENTS`). It is stored in plaintext,
is not authenticated, and is not a tamper-evident forensic log.
