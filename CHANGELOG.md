# Changelog

All notable changes to CipherNest are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [1.0.0] — 2026-12-26

First release. Local-first, offline-by-default desktop password manager for Windows and Linux.

### Added

- **Vault and authentication**
  - First-run setup with recovery-key acknowledgement before any vault data is written; master
    password policy (12–1024 characters, zxcvbn score ≥ 3, confirmation).
  - Unlock with master password or 32-byte Base32 recovery key; password reset using the recovery key.
  - Change master password, regenerate recovery key, and rotate the active data encryption key
    (re-encrypting records and attachments) from Settings → Security.
  - In-memory failed-attempt throttling with incremental delays and explicit non-offline wording.
  - Manual lock, idle auto-lock, clipboard auto-clear, and best-effort OS session-lock/suspend hooks
    (Windows `WTSRegisterSessionNotification` + power broadcast; Linux D-Bus `ScreenSaver` and
    `logind` `PrepareForSleep`).
- **Cryptography and storage**
  - Argon2id v1 KDF (256 MiB, t=3, p=1) with automatic wrapper upgrade to the current KDF config on
    successful unlock.
  - Random VEK wrapped by the master password and recovery key; random DEKs wrapped by the VEK; HKDF
    subkeys for records, attachments, and encrypted settings; AES-256-GCM with contextual AAD.
  - Application-level encrypted SQLite vault (`vault.sqlite3`) with WAL, `synchronous=FULL`,
    `secure_delete`, forward-only migrations, and startup integrity check.
  - Encrypted vault settings (auto-lock, clipboard timeout, lock-on-session-lock/suspend, automatic
    snapshot options, opt-in breach check) plus plaintext non-sensitive preferences.
- **Records and organization**
  - Logins, secure notes, payment cards, identities, authenticator (TOTP) entries, and custom items
    with tags, favorites, notes, custom fields, attachments metadata, timestamps, in-memory search,
    and scope/type filters.
  - Encrypted attachments streamed to chunked AES-256-GCM `.cnatt` files (up to 250 MiB) with
    explicit decrypt/export to a chosen destination and confirmation on delete.
- **Generator and strength**
  - Random password generator (8–128 characters, character classes, ambiguous-character exclusion,
    custom characters), EFF-large-wordlist passphrases (3–10 words, separators, capitalization,
    number), entropy estimate, and zxcvbn strength feedback.
- **Authenticator**
  - RFC 6238 TOTP (SHA-1/SHA-256/SHA-512, 6–8 digits, 15–120 s period), aggregated Authenticator
    page with countdown and guarded copy, local QR display, and QR image import (`otpauth://totp/`
    only) decoded with Qt `QImageReader`/`QImage` and zxing-cpp.
- **Security Center**
  - Local audit for weak, reused, old (> 180 days), and duplicate credentials with a 0–100 score and
    prioritized recommendations.
  - Optional Have I Been Pwned k-anonymity breach check (5-character SHA-1 prefix only, over HTTPS),
    disabled by default and run only on explicit user action.
- **Backup, restore, import, and export**
  - Manual portable encrypted backups (`.cnbak`): Argon2id + chunked AES-256-GCM over a validated ZIP
    of a SQLite snapshot, encrypted attachments, and a SHA-256 manifest.
  - Automatic local snapshots (`.cnauto`) with interval/rotation settings and "Create snapshot now".
  - Restore with full validation in staging, safety copy, journaled swap, and rollback/crash recovery.
  - CSV login import (bounded, validated, skipped-row count reported) and explicit, re-authenticated,
    warned plaintext CSV/JSON exports.
- **Desktop experience**
  - PySide6 UI with dark, light, and system themes; Overview dashboard; responsive background
    `TaskRunner`; system tray; autostart registration (Windows HKCU Run; Linux XDG autostart);
    single-instance lock per data directory; accessible names/tooltips and keyboard shortcuts.
  - Documentation set: requirements, architecture, encryption/authentication/database/backup designs,
    threat model, security requirements and limitations, UI/UX specification, testing strategy,
    development guide, build guides, implementation plan, project status, ADRs, security policy,
    contributing guide.
  - Packaging definitions: PyInstaller one-folder bundles for Windows and Linux, Inno Setup per-user
    installer script, Linux AppImage build script and desktop metadata, Flatpak manifest, GitHub
    Actions CI and release workflows. Deterministic asset generator and screenshot capture script.

### Verification notes for this release

- Automated tests: **320 passed in 908.35 s (15:08)** across 15 modules (unit 160, integration 88,
  GUI 72 collected cases) with **83% total branch coverage** in the recorded coverage run; see
  [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) for details and uncovered areas.
- Quality gates run locally: Ruff check and format check (81 files), mypy (60 source files),
  Bandit (exit 0; informational `# nosec` comment warnings only), `pip-audit` (plain and
  `--skip-editable`: no known vulnerabilities), and `pre-commit validate-config` (exit 0).
- Windows PyInstaller bundle was rebuilt cleanly with PyInstaller 6.22.3 (exit 0; 335 files,
  132,050,829 bytes) and smoke-tested on the Windows 11 development machine: `CipherNest.exe
  --version` exited 0 with `CipherNest 1.0.0`; the GUI launched against an isolated
  `CIPHERNEST_DATA_DIR`, showed a responding "CipherNest" window, initialized the data directory,
  and exited 0 when closed. The Inno Setup compiler was not installed there, so the installer
  script was not compiled locally.
- Linux PyInstaller/AppImage/tarball definitions are wired into the GitHub release workflow for a
  Linux runner; the Flatpak manifest/script is not wired into CI. **None of the Linux artifacts
  were built or smoke-tested** on the Windows development machine or anywhere in this delivery.

### Known limitations and not included in 1.0.0

- CipherNest protects data at rest. It does **not** protect an unlocked vault on a compromised
  operating system, and Python cannot guarantee complete memory zeroization; see
  [docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md).
- No OS keychain/device-bound quick unlock, browser extension/autofill, multiple vaults, sync,
  passkeys/FIDO2, hardware-key unlock, mobile companion, or cloud service.
- No Hypothesis property-based/fuzz test suite (Hypothesis is an unused dev dependency), no
  exhaustive plaintext scan of every WAL/log path, and no dedicated log-file or file-permission test
  module. Security regression tests are distributed across unit, integration, and GUI tests.
- No code signing, reproducible builds, independent security audit, or auto-update.
- `CIPHERNEST_DATA_DIR` (environment variable) is the supported way to point the app at a different
  data directory; there is no `--data-dir` CLI flag.
