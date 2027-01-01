# Changelog

All notable changes to CipherNest are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic versioning.

## [Unreleased]

### Added

- Direct repository download folders: `downloads/windows/` holds a fresh locally rebuilt unsigned
  1.0.1 installer (including the opt-in uninstaller data-removal option), portable zip, checksum
  file, and usage/verification README (built from `main`; product code same as tag `v1.0.1`, hashes
  differ from the CI release assets); `downloads/linux/` holds the CI-built 1.0.1 AppImage, tarball,
  checksum file, and usage/verification README. GitHub Releases remains the canonical tagged release.
- Windows uninstaller data-removal option: interactive uninstall shows a warning dialog with an
  **unchecked-by-default** "Delete all CipherNest files and database" option covering
  `vault.sqlite3`, attachments, automatic backups, logs, lock/journal files, and settings. Data is
  deleted only when the user explicitly selects that option; leaving it unchecked preserves the
  vault (the previous behavior). Silent uninstall keeps data unless `/DELETEALLDATA` is passed.
  The uninstaller also removes the `CipherNest` HKCU Run autostart entry. Backups or exports saved
  outside the data folder are not deleted. `downloads/windows/CipherNest-1.0.1-Setup.exe` was rebuilt
  locally on 2027-01-01 (37,376,923 bytes, SHA-256
  `dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88`, unsigned) and smoke-tested;
  the checksum file and `downloads/windows/README.md` were updated, while GitHub Release v1.0.1
  assets remain the earlier workflow-built binaries whose uninstaller preserves data (see
  [docs/WINDOWS_BUILD.md](docs/WINDOWS_BUILD.md)).

## [1.0.1] — 2026-12-30

UI layout and native-control rendering fixes reported after the 1.0.0 beta.

### Fixed

- **Authentication card background:** `QStackedWidget` no longer paints the window background over
  the `#AuthCard` surface; inner stacks are transparent, so auth pages and generator option stacks
  sit on their card surfaces.
- **Pill radii:** replaced `border-radius: 999px` with fixed pill radii (12–14 px chips, 18 px
  toasts) so filter chips, step chips, theme buttons, and toasts render with rounded corners in Qt.
- **Native control indicators:** added `QCheckBox::indicator` styling and packaged SVG checkmarks,
  plus `QComboBox::down-arrow` and `QSpinBox` up/down arrow glyphs, so checkboxes and numeric
  selectors are visible in both dark and light themes.
- **Page margins:** Overview, All Items, Generator, Authenticator, Security Center, and Settings
  now keep consistent outer margins clear of the sidebar and window edge; long authenticator
  headers and settings tabs no longer touch the edges.
- **Item rows and badges:** the record detail type badge is a compact left-aligned pill instead of
  a full-width bar, and long item titles, subtitles, and tags ellipsize with `…` while preserving
  the full text in tooltips.
- **Toast timer lifetime:** toast auto-dismiss timers are owned by the toast manager, so closing a
  window with visible toasts no longer fires against deleted widgets.

### Changed

- Packaged six deterministic SVG widget glyphs under `src/ciphernest/assets/widgets/` (checkbox
  checkmarks and combo/spin chevrons in dark and light variants); `pyproject.toml` package data
  includes `assets/widgets/*.svg`.
- GUI test fixture now flushes deferred deletes between tests, preventing stale hidden windows
  from slowing later theme restyles; added regression tests for theme stylesheets, page margins,
  chip geometry, auth-card compositing, badge layout, label elision, and toast timers.
- Regenerated `docs/screenshots/` from the fixed 1.0.1 build.

### Verification notes for this release

- Full local suite: `432 passed`, branch coverage `86.70%` (gate 80%); Ruff, mypy, Bandit,
  `git diff --check`, docs link/reference checks, and pre-commit hooks run locally before tagging.
- Windows and Linux release artifacts for `v1.0.1` are produced by the tag-triggered GitHub Actions
  release workflow; see [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) for the recorded run,
  asset hashes, and smoke-test results. Builds remain unsigned and the Linux desktop runtime
  remains unverified; the known limitations of 1.0.0 still apply.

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
- GitHub-hosted workflows ran on the public repository
  `https://github.com/meetgajjar04/CipherNest` (created 2026-12-28):
  - CI run `52328743461` on `main` (`403814c`) passed all jobs: Quality (ubuntu-latest), Quality
    (windows-latest), Dependency audit, and Windows bundle smoke build (Ruff, format check, mypy,
    Bandit, full pytest with the 80% branch-coverage gate, `pip-audit`, PyInstaller bundle +
    `--version`).
  - Release run `52333749432` on tag `v1.0.0` (`38e4348`) passed both the `Windows installer` and
    `Linux bundle and AppImage` jobs and published the public release at
    `https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.0` (title "CipherNest 1.0.0
    (Beta)") with six assets: Windows setup 35,946,570 bytes (`e69b96b9…c6082`), Windows portable
    zip 53,866,568 bytes (`260a969d…8978f`), Linux AppImage 80,992,760 bytes
    (`ea436131…5d8533`), Linux tarball 87,859,682 bytes (`9f855396…a77411f`), and Windows/Linux
    `SHA256SUMS-*.txt` files. Downloaded release assets were hash-verified; the Windows portable and
    installer artifacts passed `--version`, GUI launch/close, and silent install/uninstall smoke
    tests on Windows 11. The installer reports `NotSigned`.
  - Earlier CI runs caught cross-platform issues that were fixed before release: the Linux CI
    `ctypes.wintypes` test import and `ctypes.windll` mypy lookup (`c0abc16`, `f7e90e5`), and
    cross-machine raster PNG/ICO differences from `generate_assets.py` (CI now verifies
    byte-deterministic SVG/text outputs only, `403814c`). The first release attempt (`52333026032`)
    failed in the Linux job because `build_appimage.sh` rejected a PATH-resolved `PYTHON=python`;
    fixed in `38e4348` (use `command -v`/`-x`), the partial release/tag were deleted, and the tag
    was recreated on the fixed commit.
- Linux PyInstaller bundle, AppImage, and tarball are built and headless `--version`-smoke-tested
  by the release workflow on `ubuntu-22.04`; real Linux desktop integration (GUI, tray, D-Bus
  session hooks, XDG autostart, scaling, file modes) was not manually verified. The Flatpak
  manifest/script is not wired into CI and remains unbuilt/unverified in 1.0.0.
- Windows and Linux release artifacts are unsigned (expect SmartScreen warnings), and no
  independent security audit or reproducible-build attestation exists. Project metadata therefore
  declares `Development Status :: 4 - Beta` rather than Production/Stable until Linux builds are
  manually verified on Linux desktops, Flatpak is built/validated, artifacts are code-signed, a
  clean-VM check is done, and an independent review is completed.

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
