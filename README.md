# CipherNest

[![CI](https://github.com/meetgajjar04/CipherNest/actions/workflows/ci.yml/badge.svg)](https://github.com/meetgajjar04/CipherNest/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Your secrets, encrypted on your device.**

CipherNest is a local-first, offline-by-default desktop password manager for Windows and
Linux, built with Python 3.12 and PySide6. It keeps logins, secure notes, payment cards,
identities, TOTP authenticators, custom records, and encrypted file attachments inside a
single encrypted SQLite vault. There are no accounts, no telemetry, and no cloud service.

> **Status: 1.0.1 public beta, unsigned builds.** Release `v1.0.1` is published on the
> [Releases page](https://github.com/meetgajjar04/CipherNest/releases/latest) with the Windows x64
> installer, portable zip, experimental Linux AppImage/tarball, and SHA-256 checksums. It is a UI
> layout fix release over 1.0.0 (page margins, rounded chips, visible checkbox and arrow
> indicators, compact type badges, ellipsized item rows, and auth-card stack transparency); see
> [CHANGELOG.md](CHANGELOG.md). GitHub Actions CI and the tag-triggered release workflow build and
> publish both platforms; the CI run ID, asset hashes, and smoke-test results for this release are
> recorded in [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md). Linux artifacts pass the CI build
> and a headless frozen `--version` smoke test only; real Linux desktop integration remains
> unverified. No code-signing certificate is used yet, so Windows SmartScreen / "Unknown Publisher"
> warnings are expected. Read [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) for the
> evidence-backed state of every feature, platform, and packaging target.
>
> Project metadata uses `Development Status :: 4 - Beta` until release artifacts are code-signed,
> Linux builds have been manually smoke-tested on Linux desktops, and an independent security review
> has been completed.

## Download and use (Windows)

Get the latest files from [GitHub Releases](https://github.com/meetgajjar04/CipherNest/releases/latest):

| File | What it is |
|------|------------|
| `CipherNest-1.0.1-Setup.exe` | Per-user installer for Windows 10/11 x64 (no administrator rights needed) |
| `CipherNest-1.0.1-windows-x64-portable.zip` | Portable bundle: extract any folder and run `CipherNest.exe` |
| `SHA256SUMS-*.txt` | SHA-256 checksums for both downloads (exact filename per release) |

Verify the files before running them (each hash must match the matching line in the checksum file):

```powershell
Get-FileHash -Algorithm SHA256 .\CipherNest-1.0.1-Setup.exe
Get-FileHash -Algorithm SHA256 .\CipherNest-1.0.1-windows-x64-portable.zip
Get-Content .\SHA256SUMS-windows-x64.txt
```

**Direct repository copies:** a fresh local unsigned 1.0.1 build of the Windows installer, portable
zip, and checksum file is checked into [`downloads/windows/`](downloads/windows/README.md) (same
product code as `v1.0.1`; its hashes differ from the CI-built release attachments), and the
experimental Linux AppImage, tarball, and checksum file are in
[`downloads/linux/`](downloads/linux/README.md). GitHub Releases remains the canonical source for
the tagged release. Always verify the SHA-256 hash, whichever location you download from.

> **Unsigned beta — use with care.** Only run a download whose SHA-256 matches the checksum file
> attached to the same GitHub release. Keep encrypted backups and test a restore before relying on
> CipherNest as your only copy of important credentials. CipherNest protects vault data at rest; it
> cannot protect an unlocked vault from malware or keyloggers on a compromised computer.

First run:

1. Launch CipherNest and create a master password (12+ characters). Save the recovery key shown
   during setup somewhere offline — it is the only way to reset a forgotten master password.
2. Use **New item** to add a login or other record, and the **Generator** and **Authenticator**
   pages for strong passwords and TOTP codes.
3. In **Settings → Backup & Restore**, create a manual `.cnbak` backup with its own passphrase and
   enable automatic snapshots. Confirm that you can restore a backup.
4. Use **Lock** when you leave, or let idle auto-lock protect the vault. Never keep the only copy of
   a password in one place.

The default data directory is `%LOCALAPPDATA%\CipherNest`. Set `CIPHERNEST_DATA_DIR` to use a
different folder (for example on a portable drive). On Windows, the uninstaller keeps your vault data
by default; it shows a warning dialog with an unchecked-by-default **Delete all CipherNest files and
database** option, and deletes data only if you explicitly select it. Silent uninstall
(`/VERYSILENT`) keeps data unless `/DELETEALLDATA` is also passed. Backups or exports saved outside
the data folder are not deleted by the uninstaller. Linux users can run from source or try the
experimental AppImage/tarball attached to the release or copied into
[`downloads/linux/`](downloads/linux/README.md); see [docs/LINUX_BUILD.md](docs/LINUX_BUILD.md)
for build steps, checksum verification, and the unverified Linux desktop behaviors.

## Highlights

- **Encrypted vault at rest** — SQLite with application-level AES-256-GCM encryption for
  every record field, TOTP secret, attachment descriptor, and security setting. Descriptors,
  timestamps, tags, favorites, and custom fields are all inside encrypted payloads.
- **Argon2id key derivation** — 256 MiB / 3 iterations / parallelism 1 by default, with
  automatic upgrade of older wrapper parameters on successful unlock.
- **Clear key hierarchy** — master password and a one-time recovery key wrap a random vault
  encryption key (VEK); the VEK wraps random data encryption keys (DEKs); DEKs derive record,
  attachment, and settings keys via HKDF-SHA256. Rotating the data key re-encrypts records
  and attachments without changing the password or recovery key.
- **Encrypted attachments** — streaming chunked AES-256-GCM `.cnatt` files up to 250 MiB,
  never written to disk in plaintext by CipherNest.
- **Encrypted backups** — passphrase-protected `.cnbak` archives with independent Argon2id
  derivation and chunked AES-256-GCM; automatic `.cnauto` snapshots with rotation; fully
  validated restore with rollback and crash recovery.
- **Security Center** — local audit for weak, reused, old, and duplicate passwords; an
  explicit, opt-in Have I Been Pwned k-anonymity check that is off by default and sends
  only a 5-character SHA-1 prefix when the user runs it.
- **Everyday features** — secure generator with bundled EFF wordlist, passphrases, TOTP with
  QR display and QR-image import, CSV import, warned plaintext CSV/JSON exports requiring
  re-authentication, clipboard auto-clear, idle auto-lock, lock on OS session lock/suspend, tray,
  autostart, dark/light themes, and per-vault encrypted security settings.

## Security model in brief

CipherNest protects vault data **at rest** — when the application is closed or locked, and
wherever backups, attachments, or exports are stored. It uses well-reviewed primitives
(Argon2id, AES-256-GCM, HKDF-SHA256, OS `secrets`) and authenticated encryption bound to
context (AAD), so ciphertext cannot be swapped between records, attachments, or vaults.

CipherNest **cannot** protect an unlocked vault from malware, a keylogger, or another process
running as the same user, and Python cannot guarantee zeroization of all in-memory copies of
secrets. Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[docs/SECURITY_LIMITATIONS.md](docs/SECURITY_LIMITATIONS.md) before relying on it.

## Screenshots

All screenshots are captured from the running application against a throwaway demo vault with
fabricated data (see `scripts/capture_screenshots.py`).

| | |
|:---:|:---:|
| ![Welcome](docs/screenshots/01-welcome.png) Welcome | ![Create master password](docs/screenshots/02-create-vault.png) Setup: master password |
| ![Recovery key](docs/screenshots/03-recovery-key.png) Setup: recovery key | ![Overview](docs/screenshots/04-overview.png) Overview |
| ![Item details](docs/screenshots/05-item-details.png) All Items / detail | ![Item editor](docs/screenshots/06-item-editor.png) Record editor |
| ![Generator](docs/screenshots/07-generator.png) Generator | ![Authenticator](docs/screenshots/08-authenticator.png) Authenticator |
| ![Security Center](docs/screenshots/09-security-center.png) Security Center | ![Settings — General](docs/screenshots/10-settings-general.png) Settings: General |
| ![Settings — Security](docs/screenshots/11-settings-security.png) Settings: Security | ![Settings — Backup](docs/screenshots/12-settings-backup.png) Settings: Backup & Restore |
| ![Unlock](docs/screenshots/13-unlock.png) Unlock | |

The full screenshot-to-screen mapping and UI controls are documented in
[docs/UI_UX_SPECIFICATION.md](docs/UI_UX_SPECIFICATION.md).

## Getting started (development)

Requirements: Python 3.12+, Git. Windows 11 or a modern Linux desktop.

```powershell
# from the project root
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m ciphernest.main
```

On Linux/macOS the equivalent is `source .venv/bin/activate` and `python -m ciphernest.main`
(or the installed `ciphernest` command). `run_ciphernest.py` also launches from the source
tree.

## Testing and quality gates

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src\ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src
.\.venv\Scripts\pip-audit.exe
```

GUI tests run headless with `QT_QPA_PLATFORM=offscreen` (configured in `tests/conftest.py`).

## Building installers

- Windows: [docs/WINDOWS_BUILD.md](docs/WINDOWS_BUILD.md) (PyInstaller + Inno Setup)
- Linux: [docs/LINUX_BUILD.md](docs/LINUX_BUILD.md) (PyInstaller, AppImage, Flatpak)
- CI: `.github/workflows/ci.yml` (lint, types, Bandit, audit, tests on Windows and Linux, Windows
  bundle smoke build) and `.github/workflows/release.yml` (tag-triggered Windows installer and
  portable zip, Linux bundle and AppImage)

## Documentation

- [Project overview](docs/PROJECT_OVERVIEW.md) · [Requirements](docs/REQUIREMENTS.md) ·
  [Roadmap](docs/ROADMAP.md) · [Implementation plan & traceability](docs/IMPLEMENTATION_PLAN.md) ·
  [Project status](docs/PROJECT_STATUS.md)
- [Architecture](docs/ARCHITECTURE.md) · [Encryption design](docs/ENCRYPTION_DESIGN.md) ·
  [Authentication flow](docs/AUTHENTICATION_FLOW.md) · [Database design](docs/DATABASE_DESIGN.md)
- [Threat model](docs/THREAT_MODEL.md) · [Security requirements](docs/SECURITY_REQUIREMENTS.md) ·
  [Security architecture](docs/SECURITY_ARCHITECTURE.md) ·
  [Security limitations](docs/SECURITY_LIMITATIONS.md)
- [Backup and recovery](docs/BACKUP_AND_RECOVERY.md) · [UI/UX specification](docs/UI_UX_SPECIFICATION.md) ·
  [Testing strategy](docs/TESTING_STRATEGY.md) · [Development guide](docs/DEVELOPMENT_GUIDE.md) ·
  [Windows build guide](docs/WINDOWS_BUILD.md) · [Linux build guide](docs/LINUX_BUILD.md) ·
  [Architecture decision records](docs/adr/)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

MIT — see [LICENSE](LICENSE). The bundled EFF large wordlist is licensed CC BY 3.0 US; see
`src/ciphernest/assets/EFF_LARGE_WORDLIST_LICENSE.txt`.
