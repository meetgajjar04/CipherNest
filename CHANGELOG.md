# Changelog

All notable changes to CipherNest are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [1.0.0] — 2026-12-28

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

- Automated tests and coverage: see [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) §2 for the
  recorded full-run counts, per-module breakdown, branch coverage, and remaining uncovered areas.
  The suite now includes `tests/security/` Hypothesis property tests for crypto/encoding/TOTP/
  generator invariants, an end-to-end plaintext scan of data files/logs/backups, and a socket-level
  offline-by-default audit. `pyproject.toml` enforces a minimum branch coverage of 80%.
- Quality and static validation run locally: Ruff check and format check, mypy (60 source files),
  Bandit (exit 0; informational `# nosec` comment warnings only), `pip-audit --skip-editable` (no
  known vulnerabilities), `pre-commit validate-config` and `pre-commit run --all-files` (all
  hooks passed), `actionlint` on both workflows, `shellcheck -x -S warning` on the Linux build
  scripts and `AppRun`, and PyYAML workflow parsing.
- Windows artifacts built locally on the Windows 11 development machine: PyInstaller bundle
  (258 files, 129,613,294 bytes after excluding dev/test-only packages), Inno Setup 6.7.4 per-user
  installer (`CipherNest-1.0.0-Setup.exe`, 37,376,537 bytes), and portable zip
  (`CipherNest-1.0.0-windows-x64-portable.zip`, 53,198,671 bytes); `dist/SHA256SUMS-windows-x64.txt`
  records their hashes. Frozen and installed GUI/`--version` smoke tests, silent install, and
  silent uninstall passed; details are in [docs/WINDOWS_BUILD.md](docs/WINDOWS_BUILD.md).
- Linux PyInstaller/AppImage/tarball definitions are wired into the GitHub release workflow for a
  Linux runner; the Flatpak manifest/script is not wired into CI. **None of the Linux artifacts
  were built or smoke-tested** on the Windows development machine or anywhere in this delivery.
- GitHub Actions workflows were linted locally but have not run on GitHub (no remote configured);
  Windows artifacts are unsigned (expect SmartScreen warnings), and no independent security audit
  or reproducible-build attestation exists. Project metadata therefore declares
  `Development Status :: 4 - Beta` rather than Production/Stable until Linux artifacts are built
  and verified on Linux, hosted CI runs green, artifacts are signed, and an independent review is
  completed.

### Known limitations and not included in 1.0.0

- CipherNest protects data at rest. It does **not** protect an unlocked vault on a compromised
  operating system, and Python cannot guarantee complete memory zeroization; see
  [docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md).
- No OS keychain/device-bound quick unlock, browser extension/autofill, multiple vaults, sync,
  passkeys/FIDO2, hardware-key unlock, mobile companion, or cloud service.
- No real-OS automation for tray menus, login-time autostart, or OS session-lock/suspend delivery
  (unit tests use fakes for platform adapters and GUI tests simulate hook events), no real Windows
  ACL enforcement beyond best-effort `os.chmod`, no contrast/DPI accessibility audit, and no
  5,000-record performance benchmark.
- No code signing, reproducible builds, independent security audit, or auto-update.
- `CIPHERNEST_DATA_DIR` (environment variable) is the supported way to point the app at a different
  data directory; there is no `--data-dir` CLI flag.
