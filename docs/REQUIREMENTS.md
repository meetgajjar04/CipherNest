# CipherNest — Requirements Specification

Status: baseline for release 1.0.0. Every requirement is traced to implementation modules and tests in
[IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) and verified in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## 1. Functional Requirements

### 1.1 Authentication and session

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-AUTH-01 | First-run setup creates a new vault only after the user has seen and acknowledged the recovery key; no vault header is written before final confirmation. | Must |
| FR-AUTH-02 | Master password policy: 12–1024 characters, zxcvbn score ≥ 3, confirmation match. | Must |
| FR-AUTH-03 | Unlock with master password via Argon2id + AES-GCM unwrap; wrong password gives a generic error and never reveals cryptographic detail. | Must |
| FR-AUTH-04 | Unlock with a 256-bit Base32 recovery key; recovery input ignores spaces/hyphens and case. | Must |
| FR-AUTH-05 | Failed attempts are throttled in memory (incremental delay after repeated failures). UI states clearly that this is not offline-brute-force protection. | Must |
| FR-AUTH-06 | Manual lock clears session keys, decrypted records, search state, and any clipboard value copied by the app (if unchanged). | Must |
| FR-AUTH-07 | Auto-lock after configurable inactivity (1–120 minutes, default 5). | Must |
| FR-AUTH-08 | Lock on OS session lock and suspend when the platform integration is available (Windows WTS/power notifications; Linux ScreenSaver/logind D-Bus signals). | Must (best effort on Linux) |
| FR-AUTH-09 | Change master password after re-entering the current password; rewraps the root key with a fresh salt; does not re-encrypt records or invalidate the recovery key. | Must |
| FR-AUTH-10 | Regenerate recovery key after password confirmation; old recovery key stops working immediately. | Must |
| FR-AUTH-11 | Reset master password using recovery key plus a new strong password; requires no old password. | Must |
| FR-AUTH-12 | Rotate the active data-encryption key (DEK), re-encrypting all records and attachments; crash-safe via retained old DEKs until migration completes. Encrypted settings are keyed from the stable VEK and are not rewritten. | Must |
| FR-AUTH-13 | Vault data is bound to a random vault identifier; restore on another computer works with the master password or recovery key. | Must |

### 1.2 Vault records

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-VAULT-01 | Create, view, edit, delete records of types: login, secure note, payment card, identity, TOTP, custom. | Must |
| FR-VAULT-02 | Login fields: title, username, password, URL, notes, optional embedded TOTP configuration, tags, favorite flag, custom fields. | Must |
| FR-VAULT-03 | Secure note fields: title, body, tags, favorite, custom fields. | Must |
| FR-VAULT-04 | Card fields: title, cardholder, number, expiry, CVV, notes, tags, favorite. | Must |
| FR-VAULT-05 | Identity fields: title, full name, email, phone, address, date of birth, ID number, notes, tags, favorite. | Must |
| FR-VAULT-06 | TOTP entry: issuer, account, Base32 secret, algorithm, digits, period. | Must |
| FR-VAULT-07 | Custom records use title, notes, and arbitrary labeled custom fields. | Must |
| FR-VAULT-08 | Passwords and concealed fields are hidden by default; reveal is an explicit per-field action; copying uses the guarded clipboard. | Must |
| FR-VAULT-09 | Search across decrypted titles, usernames, URLs, tags, notes, and field values in memory only. | Must |
| FR-VAULT-10 | Filter by section (All Items, Favorites, Logins, Secure Notes), type chips (cards, identities, custom, TOTP), and attachments view. | Must |
| FR-VAULT-11 | Detect duplicate logins by normalized URL host + username (case-insensitive). | Must |
| FR-VAULT-12 | Favorite toggle, tag editing (max 20 tags, 32 chars each), custom fields (max 30 per record), timestamps created/updated/password_changed. | Must |
| FR-VAULT-13 | Delete requires confirmation; deleting a record removes its attachment rows and encrypted attachment files. | Must |
| FR-VAULT-14 | Limits: title 1–200 chars, field values 65,536 chars, note body 1,000,000 chars, tags/fields as above; reject NUL/control injection in structural fields. | Must |

### 1.3 Password generator and strength

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-GEN-01 | Random passwords 8–128 chars from upper/lower/digits/symbols; each selected class represented when length permits. | Must |
| FR-GEN-02 | Excludable characters and optional extra custom characters; error if no usable pool or length < required classes. | Must |
| FR-GEN-03 | Passphrase generation from the bundled EFF large wordlist (7,776 words), 3–10 words, configurable separator, capitalization and number inclusion. | Must |
| FR-GEN-04 | Uses `secrets` only; rejects all generation if requested constraints cannot be met. | Must |
| FR-GEN-05 | Strength feedback via zxcvbn (and a policy estimate for generated values in the generator page). | Must |

### 1.4 Security Center

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-SEC-01 | Detect weak login passwords (zxcvbn score ≤ 2). | Must |
| FR-SEC-02 | Detect reused passwords across login records. | Must |
| FR-SEC-03 | Detect old passwords (> 180 days since `password_changed_at`). | Must |
| FR-SEC-04 | Detect duplicate credentials (same normalized host + username). | Must |
| FR-SEC-05 | Compute a 0–100 security score and itemized recommendations. | Must |
| FR-SEC-06 | Optional breach check via HIBP k-anonymity (SHA-1 5-char prefix only), disabled by default; enabling requires explicit user action; errors never reveal secrets. | Should |

### 1.5 Authenticator

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-TOTP-01 | Generate RFC 6238 TOTP codes (SHA-1/SHA-256/SHA-512, 6–8 digits, period 15–120 s, default 30/6) with countdown. | Must |
| FR-TOTP-02 | Manual secret entry validated as Base32; QR image import (PNG/JPEG/BMP/WebP sniffed from content, max 5 MiB, pixel/side caps) decoded with Qt `QImageReader`/`QImage` and zxing-cpp; accept only `otpauth://totp/` URIs. | Must |
| FR-TOTP-03 | Aggregate TOTP codes from TOTP records and login records with embedded TOTP; copy uses guarded clipboard. | Must |
| FR-TOTP-04 | TOTP secrets are stored only inside encrypted record payloads. | Must |
| FR-TOTP-05 | Show an SVG-rendered QR code in TOTP entry details. | Should |

### 1.6 Attachments

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-ATT-01 | Add files up to 250 MiB; stored encrypted as `.cnatt` under `<data_dir>/attachments/` with a random attachment UUID; original filename never used as a path. | Must |
| FR-ATT-02 | Chunked AES-256-GCM (1 MiB chunks), per-file HKDF key, unique nonces, header + index + final-flag AAD, truncation/extension/reorder detection. | Must |
| FR-ATT-03 | Export/decrypt on demand to a user-selected destination via a sibling temporary file and atomic replace; cleanup on failure. | Must |
| FR-ATT-04 | Deleting an attachment or record removes its encrypted file; untracked orphan files are ignored (no automatic orphan cleanup is implemented in 1.0). | Must |
| FR-ATT-05 | Sanitize suggested export filenames and prevent path traversal in stored/imported names and backup archives. | Must |

### 1.7 Backup and restore

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-BAK-01 | Manual encrypted backup `.cnbak`: consistent SQLite snapshot + encrypted attachments + manifest, archived as ZIP, then encrypted with an independent backup passphrase (Argon2id + chunked AES-256-GCM). | Must |
| FR-BAK-02 | Backup passphrase policy: 12+ chars and zxcvbn score ≥ 3; never stored. | Must |
| FR-BAK-03 | Verify backup authenticates every chunk and validates archive manifest, member allowlist, hashes, SQLite integrity, and schema compatibility. | Must |
| FR-BAK-04 | Restore validates before replacing current data, keeps a safety snapshot of current data, and rolls back on failure. Works when vault is locked or forgotten-password recovery is needed. | Must |
| FR-BAK-05 | Automatic local snapshots `.cnauto` (ZIP of encrypted DB snapshot + encrypted attachments + hashed manifest), created when due from the unlocked shell's periodic check and before a lock (best effort), or on demand via Snapshot now; rotated to newest N (1–50, default 7). | Must |
| FR-BAK-06 | Automatic snapshots contain no extra passphrase; they are only as strong as the vault encryption and rely on encrypted record integrity. Manual `.cnbak` adds independent encryption. | Must |
| FR-BAK-07 | Plaintext export (CSV logins / JSON all records) requires re-authentication, explicit warning, and user-selected destination; excluded from automatic features. | Must |
| FR-BAK-08 | CSV import: max 5 MiB / 5,000 rows, header allowlist, per-field limits, invalid rows skipped and reported without echoing secrets. | Must |

### 1.8 Settings and desktop integration

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-SET-01 | Theme: dark, light, system (default dark); applied instantly and persisted as a non-sensitive preference. | Must |
| FR-SET-02 | Encrypted vault settings: auto-lock minutes, clipboard timeout (15–300 s, default 30), lock on session lock/suspend, auto-backup toggle/interval/rotation/destination, breach check opt-in. | Must |
| FR-SET-03 | Plain preferences: minimize-to-tray, start-on-login (Windows HKCU Run; Linux XDG autostart `.desktop`). | Must |
| FR-SET-04 | System tray icon with Open, Lock, Quit; closing to tray only when enabled. | Must |
| FR-SET-05 | About panel shows version, stack, and security limitations notice. | Must |
| FR-SET-06 | Single running instance per data directory (lock file). | Should |

## 2. Non-Functional Requirements

| ID | Requirement |
|----|-------------|
| NFR-01 | Python 3.12+; fully type-annotated public functions; modular architecture with no giant modules. |
| NFR-02 | Runs offline after installation. No package downloads, telemetry, update checks, or cloud calls at runtime. |
| NFR-03 | Windows 10/11 x64 and Ubuntu/Linux x86_64 (PySide6/XDG); no admin rights required for use. |
| NFR-04 | Unlock latency target 0.5–1.5 s on typical desktop hardware using current KDF (benchmarked ~0.70 s on the build machine). UI runs KDF in a worker thread. |
| NFR-05 | Vault with 5,000 records: in-memory search and listing are designed to remain responsive (target < 250 ms typical; not benchmarked in the test suite); startup opens the DB and awaits unlock without decrypting records. |
| NFR-06 | Deterministic, versioned database migrations; forward-only; reject databases from newer schema versions. |
| NFR-07 | Crash safety: SQLite WAL + FULL synchronous; atomic temp-file replacement for attachments/backups; transactional metadata updates; startup integrity check. |
| NFR-08 | No hardcoded keys/passwords, no `random` for security values, no secrets in logs/errors, no plaintext temp files in app storage. Explicit plaintext export/attachment decrypt streams to a hidden sibling `.part` file of the user-selected destination and is atomically replaced or deleted. |
| NFR-09 | Accessible keyboard navigation, visible focus states, logical tab order, accessible names on custom controls, text contrast AA, scalable layouts (100–200% DPI). |
| NFR-10 | Code quality gates: Ruff, mypy, Bandit, pip-audit, pytest (unit, integration, GUI, and security/property suites), branch coverage with an enforced minimum threshold, and CI definitions. |

## 3. Security Requirements

| ID | Requirement |
|----|-------------|
| SEC-01 | AES-256-GCM only for authenticated encryption; 96-bit nonces; no nonce reuse per key. |
| SEC-02 | Argon2id with versioned, benchmarked parameters; never silently reduced; upgrades on unlock/change with fresh salt. |
| SEC-03 | Random 256-bit root VEK and random 256-bit DEKs via `secrets.token_bytes`; keys never derived from passwords directly for data encryption. |
| SEC-04 | Recovery key: 256 bits from `secrets`, Base32 grouped; stored only as an Argon2id-derived wrapped-key record. |
| SEC-05 | AAD binds format version, purpose, vault ID, wrapper ID; record ID; attachment header/chunk index/final flag; backup header/chunk index/final flag. |
| SEC-06 | Decrypted payloads validated with Pydantic, ID match checked, bounded sizes before parsing. |
| SEC-07 | Wrong credentials and integrity failures yield generic messages to the UI; detailed causes logged only as non-secret error types. |
| SEC-08 | Clipboard secret copy auto-clears after timeout only if the clipboard still equals the copied value; lock clears it immediately. |
| SEC-09 | Locked state rejects record/attachment/settings operations (`VaultLockedError`); keys best-effort zeroized on lock. |
| SEC-10 | Backup/attachment archive handling uses allowlists and never `extractall`; path traversal rejected. |
| SEC-11 | CSV imports bounded and validated; exports require re-auth; breach check opt-in and k-anonymous. |
| SEC-12 | Tests include an end-to-end plaintext scan over data files, SQLite/WAL sidecars, logs, attachments, and backups (manual and automatic), plus attachment/backup marker assertions, generic credential-error checks, tamper rejection checks, and a socket-level offline-by-default audit. |

## 4. Platform Compatibility Requirements

| Area | Windows 10/11 | Linux (Ubuntu primary) |
|------|---------------|------------------------|
| Data dir | `%LOCALAPPDATA%\CipherNest` | `~/.local/share/CipherNest` (XDG); both overridable via `CIPHERNEST_DATA_DIR` |
| Packaging | PyInstaller onedir bundle + Inno Setup per-user installer + portable zip (built/smoke-tested on the Windows dev host and by GitHub release run `52333749432`; downloaded release assets hash-verified and smoke-tested) + `.ico` | PyInstaller onedir + AppImage build + `.desktop` + PNG icons (built by GitHub release run `52333749432` on Ubuntu 22.04 with headless `--version` smoke test and published with checksums; real Linux desktop runtime unverified); Flatpak manifest/script provided but unbuilt |
| Session lock | WTS session notifications (`WM_WTSSESSION_CHANGE`) | `org.freedesktop.ScreenSaver.ActiveChanged` via QtDBus (best effort) |
| Suspend | `WM_POWERBROADCAST` / `PBT_APMSUSPEND` | logind `PrepareForSleep(true)` via QtDBus (best effort) |
| Autostart | HKCU Run registry value | `~/.config/autostart/ciphernest.desktop` |
| File permissions | User-profile ACLs; `chmod` is best effort | `0700` dirs / `0600` files enforced via `os.chmod` |
| Tray | `QSystemTrayIcon` | `QSystemTrayIcon` where a StatusNotifier/AppIndicator host exists |

## 5. Performance Requirements

- KDF current parameters: 256 MiB, t=3, p=1 Argon2id; measured ~0.70 s (mean of two runs) on the build
  machine (Python 3.12.4, Windows 11). Acceptable target: ≤ 1.5 s on typical x86_64 desktops.
- Argon2id runs off the UI thread via `TaskRunner` for setup, unlock, password change, recovery
  reset/regenerate, data-key rotation, backup/verify/restore, snapshot, and export.
- Record CRUD is in-memory + one small SQLite transaction; listing decrypts records once at unlock.
- Attachment and backup encryption stream in 1 MiB chunks to bound memory.
- Auto backups are created at most once per configured interval and on due lock; backup set is rotated.

## 6. Accessibility Requirements

- All controls reachable by Tab; custom switches/nav buttons expose accessible names and keyboard
  activation (Space/Enter/arrow navigation in lists).
- Focus indicators via QSS border/outline; text contrast ≥ 4.5:1 for body text in both themes.
- Fonts scale; layouts use stretch factors and scroll areas, avoiding fixed pixel heights for text.
- Password reveal buttons have accessible names ("Reveal password" / "Hide password").
- Color is never the only indicator for strength, state, or errors (labels and text accompany color).
- Motion: no essential information conveyed only by animation; timers show numeric seconds.

## 7. Offline Operation Requirements

- `services/breach.py` is the only module that performs network I/O; it is imported by the controller at
  startup but makes no request until breach checking is enabled and the user explicitly runs it.
- All assets (icons, wordlist, styles) are bundled locally.
- No external fonts, CDNs, or URLs are fetched at runtime.
- Breach check disabled in settings by default and never runs automatically; any failure is non-fatal.

## 8. Privacy Requirements

- No telemetry, analytics, crash reporting, or account system.
- No logging of vault payloads, secrets, backup passphrases, recovery keys, or plaintext exports.
- Security events store only event type, UTC time, and non-sensitive metadata (e.g., record type, count).
- Minimal database metadata: random UUIDs, key IDs, nonces, ciphertext, sizes, timestamps.
- User controls backup location; data is never uploaded or shared.
- Attachments, plaintext exports, and backups are written only to user-selected or configured local paths.

## 9. Feature Inventory and Dependencies

| Feature | Release | Depends on |
|---------|---------|------------|
| Project scaffold, logging, paths, secure permissions | MVP | — |
| KDF, AEAD, key hierarchy, key manager, recovery codec | MVP | — |
| SQLite schema/migrations/repositories | MVP | — |
| Vault setup, unlock, lock, change password, recovery | MVP / 1.0 | Crypto, DB |
| Encrypted record CRUD, search, favorites, tags, custom fields | MVP | Auth, DB |
| Generator + strength meter | MVP | Crypto RNG, zxcvbn, wordlist |
| Dark/light UI shell, pages/dialogs/themes | MVP / 1.0 | All services |
| Security Center (weak/reused/old/duplicate/score) | 1.0 | Vault, zxcvbn |
| TOTP + QR scan/display, Authenticator screen | 1.0 | Vault, zxingcpp, qrcode |
| Attachments (chunked encryption, import/export/delete) | 1.0 | Vault, crypto |
| Manual encrypted backups and automatic snapshots/restore | 1.0 | DB, crypto, attachments |
| CSV import, plaintext CSV/JSON export | 1.0 | Vault, auth re-check |
| Settings encryption, tray, autostart, OS lock hooks, clipboard/session timers | 1.0 | Platform layer, UI |
| Optional HIBP k-anonymity breach check | 1.0 | Settings, network opt-in |
| DEK rotation | 1.0 | Key manager, vault, attachments |
| Tests, CI, packaging, docs | 1.0 | All |
| OS-keychain quick unlock | 2.0 (planned) | Platform keyring, threat review |
| Browser extension / autofill | 2.0 (planned) | Native messaging, protocol design |
| Multiple vaults, encrypted local sync | 2.0 (planned) | Key architecture extension |
| Passkeys/FIDO2, hardware-key unlock, mobile companion | Future | Major design work |

## 10. High-Risk Components

1. Key hierarchy, recovery wrapper, and data-key rotation (any mistake can lose data or weaken security).
2. Attachment/backup container parsing (malformed or malicious files; path traversal; truncation).
3. Master password/recovery handling in UI and logs (leakage risk).
4. SQLite transaction and crash consistency during rotation/restore.
5. OS integration hooks and autostart command construction.
6. Dependencies with native code (cryptography, argon2-cffi, PySide6/Qt image codecs, zxing-cpp).
7. Plaintext export and optional breach-check network path.

## 11. Requirements That Cannot Be Guaranteed

- Security of secrets while the vault is unlocked on a compromised OS (keyloggers, memory scrapers,
  screen capture, malicious same-user processes, debuggers, compromised Qt/Python runtime).
- Protection against administrator/root attackers who can read memory, replace binaries, or install
  kernel malware.
- Complete memory erasure in Python (immutable strings, garbage collector, copies in Qt); zeroization
  is best-effort only.
- Secure deletion on copy-on-write filesystems/SSDs (wear leveling, snapshots, backups).
- Security of a weak master password after database theft (Argon2id raises cost; it does not make weak
  passwords strong). The UI enforces a minimum strength, but offline guessing remains possible.
- Availability if the user loses both the master password and recovery key, or if all backups and the
  database are destroyed.
- Integrity against a same-user attacker while unlocked (they can modify in-memory state).
- Breach check availability/accuracy (external HIBP service, only optional).
- Unmodified, fully functional Linux desktop-lock hooks across every distribution/compositor.

These limitations are explained in [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).
