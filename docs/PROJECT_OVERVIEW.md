# CipherNest — Project Overview

## 1. Vision

CipherNest is a local-first, offline-capable desktop password manager for Windows and Linux. It gives
individuals a private, auditable vault for passwords, passkeys-adjacent secrets (TOTP), secure notes,
payment and identity details, and encrypted attachments — without accounts, subscriptions, telemetry,
or cloud storage.

The product is built around one promise:

> If an attacker steals the encrypted vault database, an encrypted backup, or an attachment file, they
> cannot obtain the protected secrets without successfully defeating the cryptographic protection.

CipherNest does **not** claim to protect secrets from malware or an administrator that controls the
operating system while the vault is unlocked. Those limits are stated plainly in
[SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md).

## 2. Problem Statement

Cloud password managers require trust in a remote service and often in a browser extension. Simple
local scripts and spreadsheets store plaintext or use weak, ad-hoc encryption. Users who want strong
local encryption usually have to assemble key derivation, authenticated encryption, backups, and key
rotation themselves — and those are easy to get wrong.

CipherNest closes that gap with a packaged desktop application that:

- encrypts every sensitive vault field before it reaches SQLite;
- uses vetted libraries (Argon2id, AES-256-GCM, HKDF-SHA256) rather than custom cryptography;
- provides recovery and rotation without creating a backdoor;
- runs fully offline with network use disabled by default;
- ships with automated cryptographic, database, security, and GUI tests;
- is installable as a normal desktop application on Windows and Linux.

## 3. Objectives

| ID | Objective | Measure |
|----|-----------|---------|
| O1 | Confidentiality at rest | No plaintext credential, note body, TOTP secret, or attachment content is written to app storage, logs, or error messages; plaintext files are created only at explicit user-selected export/attachment destinations. |
| O2 | Strong offline resistance | Master passwords and recovery keys pass through Argon2id with benchmarked parameters before any key is released. |
| O3 | Integrity and anti-swap | Every record and attachment chunk is authenticated with AES-256-GCM and bound to its identifier/order using AAD. |
| O4 | Recoverable without a backdoor | A 256-bit recovery key wraps the same vault root key under a second Argon2id wrapper; losing both factors is unrecoverable by design. |
| O5 | Safe evolution | Versioned cryptographic formats, encrypted settings, schema migrations, KDF upgrades at unlock, and data-key rotation. |
| O6 | Usable security | Clear UI, password hiding by default, explicit reveal/copy, auto-lock, clipboard clearing, accessible keyboard navigation. |
| O7 | Offline by default | No network calls except an explicitly enabled, opt-in breach check that uses k-anonymity. |
| O8 | Verifiable delivery | Automated unit, integration, GUI, and dedicated security/property tests (including plaintext scans and offline enforcement); linting, type checking, bandit, dependency audit, and packaging scripts. |

## 4. Target Users

- Privacy-conscious individuals who want a local vault without a cloud account.
- Users on Windows 10/11 or Ubuntu/Linux desktops who prefer an installed native application.
- Security practitioners who value open formats, documented decisions, and testable cryptography.
- Developers and reviewers who want a small, auditable Python/Qt codebase.

## 5. Scope

### In scope for 1.0

- First-run vault creation, unlock, lock, auto-lock, OS session-lock/suspend locking where available.
- Master-password change, recovery-key generation/regeneration, recovery reset, data-key rotation.
- Encrypted vault records: logins, secure notes, payment cards, identities, TOTP entries, custom records.
- Favorites, tags, search, duplicate detection, custom fields, timestamps, delete with confirmation.
- Password/passphrase generator with strength feedback.
- Security Center: weak, reused, old, duplicate detection, score, recommendations, optional HIBP
  k-anonymity breach check (disabled by default).
- RFC 6238 TOTP with QR-image import and optional QR display.
- Chunked, authenticated encrypted attachments with safe import/export.
- Local encrypted manual backups (`.cnbak`) and automatic local snapshots (`.cnauto`) with rotation.
- CSV import and explicit plaintext CSV/JSON export behind re-authentication and warnings.
- Themes (dark, light, system), tray support, optional autostart, configurable timeouts and backup settings.
- Windows installer build (PyInstaller + Inno Setup); Linux AppImage/flatpak packaging files and scripts.
- Documentation, tests, CI, security policy, and architecture decision records.

### Explicitly out of scope for 1.0

- Cloud sync, multi-user sharing, browser extensions, mobile apps, passkey/FIDO2 storage.
- Device-bound/OS-keychain quick unlock (evaluated and deferred; see
  [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md)).
- Protection against a compromised OS, keyloggers, screen capture, or administrator malware.
- Hardware-backed key storage where the OS provides none.
- Plausible deniability or hidden volumes.
- Automatic breach monitoring.

## 6. Technology Stack

| Layer | Choice | Why |
|-------|--------|-----|
| Runtime | Python 3.12+ | Mature cryptography ecosystem, fast development, cross-platform. |
| Desktop UI | PySide6 (Qt 6, Essentials) + QSS | Native desktop widgets, offline, accessible, LGPL-friendly Qt bindings. |
| Models | Pydantic v2 | Strict parsing/validation of decrypted payloads, settings, TOTP configs. |
| Database | SQLite 3 (stdlib `sqlite3`) | Zero-server, transactional, ubiquitous; database file contains only ciphertext and minimal metadata. |
| Key derivation | `argon2-cffi` (Argon2id) | Memory-hard, side-channel resistant, maintained bindings. |
| AEAD / KDF | `cryptography` (AES-256-GCM, HKDF-SHA256) | Audited primitives, no hand-rolled cryptography. |
| Randomness | `secrets`, `os.urandom` | Cryptographically secure randomness only. |
| Strength | `zxcvbn` | Well-known heuristic feedback; never used as key derivation. |
| TOTP | Own RFC 6238 implementation over `hmac`/`hashlib` | Tiny, standard algorithm; validated against RFC test vectors. |
| QR | `zxing-cpp` (QR decode); Qt `QImageReader`/`QImage` (image decode); `qrcode` (SVG render) | Offline QR handling; no Pillow dependency. |
| Paths | `platformdirs` | Correct Windows/XDG data locations. |
| Tests | pytest, pytest-qt, pytest-cov, pytest-timeout, Hypothesis | Unit, integration, GUI, security/property, and coverage reporting (including `tests/security/` property and byte-level leak/offline suites). |
| Quality | Ruff, mypy, Bandit, pip-audit, pre-commit | Style, typing, static security, dependency checks. |
| Packaging | PyInstaller, Inno Setup (Windows), AppImage/Flatpak (Linux) | Installed desktop delivery without requiring Python. |

No alternative stack was selected; see [adr/](adr/) for the decision records.

## 7. Security Model at a Glance

```
Master password ──Argon2id(salt_p, KDF_p)──▶ KEK_p ──AES-256-GCM──▶ wraps VEK
Recovery key    ──Argon2id(salt_r, KDF_r)──▶ KEK_r ──AES-256-GCM──▶ wraps VEK
                                                                    │
                                                       VEK (random 256-bit root)
                                                                    │ HKDF-SHA256
                                                                    ▼
                                                              key-wrapping key
                                                                    │ AES-256-GCM
                                                                    ▼
                                               DEK(s) (random 256-bit data keys)
                                                                    │ HKDF-SHA256 purpose keys
                                      ┌─────────────────────────────┼─────────────────────────────┐
                                      ▼                             ▼                             ▼
                              record AES-256-GCM            attachment AES-256-GCM       settings AES-256-GCM
```

- SQLite stores **no plaintext secrets**; records are JSON payloads encrypted with AES-256-GCM.
- Each record has a unique random 96-bit nonce, and AAD binds vault ID, record ID, and format.
- Attachments use per-file keys, a fixed header, 1 MiB chunks, nonce = 4 zero bytes + chunk counter,
  and AAD binding header, chunk index, and final-chunk flag; truncation or reordering fails.
- The recovery key is not a backdoor: it is a second independent high-entropy secret that unwraps
  the same root key. The recovery key is never stored; only its wrapped-key record is.
- KDF parameters are versioned in each wrapper; successful unlock upgrades legacy wrappers to the
  current KDF configuration with a fresh salt.
- Data keys can be rotated without changing the master password or recovery key.

Full detail: [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md) and
[SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md).

## 8. Privacy Principles

1. **No telemetry, analytics, ads, or accounts.** The application has no server component.
2. **Offline by default.** Normal operation never opens a network socket. The only optional network
   feature is the breach check, which is disabled until the user explicitly enables it and runs it;
   it sends only the first five hexadecimal characters of a SHA-1 hash (HIBP k-anonymity) and never a
   password, username, or full hash.
3. **Data minimization.** The database exposes only opaque UUIDs, key IDs, nonces, ciphertext sizes,
   timestamps for backups/events, and non-sensitive UI preferences. Titles, usernames, URLs, tags,
   notes, TOTP secrets, and favorites live inside encrypted payloads.
4. **Local control.** Vault data remains in the OS user data directory (or a user-selected data/backup
   directory). Uninstallers keep vault data by default; the Windows uninstaller offers an explicit,
   unchecked-by-default option (with a warning) to delete all CipherNest data, and silent uninstall
   removes data only with `/DELETEALLDATA`.

## 9. Project Structure

```
Password Manager/
├── src/ciphernest/       # application package (core, security, database, services, platform, ui)
├── tests/                # unit, integration, security, gui
├── docs/                 # design, security, operations, ADRs, status, screenshots
├── assets/               # branding and packaging icons
├── packaging/            # Windows Inno Setup and Linux AppImage/Flatpak files
├── scripts/              # build, asset generation, screenshot capture, verification
├── .github/workflows/    # CI and packaging
├── CipherNest.spec       # PyInstaller specification
├── pyproject.toml        # packaging, dependencies, tool configuration
├── run_ciphernest.py     # source-checkout launcher
└── .venv/                # project-local virtual environment (not committed)
```

## 10. Delivery Status

The authoritative, evidence-based status is maintained in
[PROJECT_STATUS.md](PROJECT_STATUS.md). Documentation distinguishes designed behavior from verified,
tested behavior. As of the 1.0.x releases, all features listed as in scope above are implemented and
covered by the automated suite; no independent third-party security audit has been performed yet.
