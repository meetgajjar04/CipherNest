# CipherNest — Windows Build Guide

CipherNest ships on Windows as a PyInstaller one-folder bundle wrapped by an Inno Setup per-user
installer. This guide covers building, verifying, and packaging those artifacts.

## Current verification status

The latest published builds are **1.0.1** (tag `v1.0.1`, commit `184a739`, 2026-12-30), produced
by the GitHub Actions `Release` workflow in run `52768941334` and verified on a Windows 11 host
after downloading them from `https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1`:

- `CipherNest-1.0.1-Setup.exe` — 35,946,664 bytes, SHA-256
  `7cc879e45ae0c48291b8da62b293a36098f116a2e031d87b9f781a2866e05e9b` (`NotSigned`).
- `CipherNest-1.0.1-windows-x64-portable.zip` — 53,869,257 bytes, SHA-256
  `6e585536c96104a0cc3d41f83c541918036ad066e491df4eb81031d52058811d`.
- SHA256SUMS-windows-x64.txt — 203 bytes, SHA-256
  `fcf10e9cd606b3d674072f10da81f8293af563a935474019844b53ddb012e906`.
- Downloaded hashes matched the checksum file and GitHub digests. Portable zip extraction (333
  files/directories) + `--version` (`CipherNest 1.0.1`, exit 0) + GUI launch/close (exit 0, no
  leftover process) passed. Silent per-user install exited 0 (306 files, 136,362,603 bytes; HKCU
  uninstall entry `DisplayVersion=1.0.1`); installed `--version` printed `CipherNest 1.0.1` (exit
  0); installed GUI launch/close exited 0; silent uninstall exited 0 and removed the install
  directory and uninstall entry while leaving isolated vault data intact.
- **No code signing is applied** to 1.0.1 (or 1.0.0) artifacts; expect SmartScreen/Unknown
  Publisher warnings. The 1.0.1 patch changed only UI layout/control rendering, theme styles, and
  related tests; packaging scripts only bumped the version.
- Separately, a locally rebuilt unsigned 1.0.1 installer was committed under `downloads/windows/`
  (37,376,923 bytes, SHA-256
  `dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88`, `NotSigned`) with the opt-in
  uninstaller data-removal option described in §10; its hashes differ from the release assets above.

Earlier 1.0.0 evidence (tag `v1.0.0`, commit `38e4348`, 2026-12-28): the local development machine
built a PyInstaller bundle (`dist\CipherNest\CipherNest.exe`, 258 files / 129,613,294 bytes),
Inno Setup 6.7.4 compiled `CipherNest-1.0.0-Setup.exe` locally (37,376,537 bytes), and the portable
zip was 53,198,671 bytes; those local builds passed `--version`, GUI launch/close, silent per-user
install, and silent uninstall. GitHub Actions release run `52333749432` then rebuilt and published
`CipherNest-1.0.0-Setup.exe` (35,946,570 bytes, SHA-256
`e69b96b9867a1f8a183ca3d0468693e9edfdc8aa7b7e0752887159e5ba4c6082`, `NotSigned`) and
`CipherNest-1.0.0-windows-x64-portable.zip` (53,866,568 bytes, SHA-256
`260a969df45e47098f8084ffe04efa499dbefac9bd4f6f9effe3d60fd908978f`), which were downloaded,
hash-verified, and smoke-tested the same way. Local development build hashes differ from the
workflow-built release assets because they come from separate builds.

## 1. Prerequisites

- Windows 10/11 x64, Python 3.12+ (64-bit), Git.
- Project-local virtual environment (the repository expects `.venv`).
- Inno Setup 6 (only for building the installer) — provide `ISCC.exe`, typically at
  `%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe` (per-user install), `%ProgramFiles(x86)%\Inno
  Setup 6\ISCC.exe`, or `%ProgramFiles%\Inno Setup 6\ISCC.exe`.

## 2. Set up the project

From the project root (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[build]"
```

`.[build]` includes the runtime dependencies and PyInstaller. Use `.[dev]` if you also want the test
and lint tools.

## 3. Verify generated assets

```powershell
.\.venv\Scripts\python.exe scripts\generate_assets.py
git diff --exit-code -- assets/icons assets/branding/ciphernest-icon.svg assets/branding/ciphernest-logo.svg src/ciphernest/assets
```

On the same machine all generated files are hash-identical before/after. Across machines the
SVG/text outputs are byte-deterministic, while rasterized PNG/ICO previews can differ slightly
because of Qt antialiasing and font fallback (observed on the GitHub Windows runner for the
16/256/512 px icons and logo lockups). CI and the release workflow therefore verify only the
SVG/text outputs with the scoped command above. Do not hand-edit generated icons/branding.
The Windows build uses `assets\branding\ciphernest.ico` (icon) and
`packaging\windows\version_info.txt` (Windows file version metadata).

## 4. Build the PyInstaller bundle

```powershell
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\windows\CipherNest.spec
```

The spec (`packaging/windows/CipherNest.spec`) builds a windowed (`console=False`) one-folder bundle
named `CipherNest`:

- Entry script: `run_ciphernest.py`
- Bundled data: `src/ciphernest/assets` → `ciphernest/assets` (wordlist, license, icons, branding SVG)
- Hidden imports: all `zxcvbn` submodules (zxcvbn loads dictionary resources dynamically)
- Excludes: `tkinter`, `unittest`, `pydoc`, `pydoc_data`, plus dev/test-only packages that
  PyInstaller otherwise discovers through pydantic's optional plugin imports (`mypy`,
  `mypy_extensions`, `librt`, `tomli`, `pydantic.mypy`, `pydantic.v1`, `hypothesis` and its pytest
  plugins, `pytest`, `_pytest`, `pluggy`, `iniconfig`, `sortedcontainers`). Excluding them reduced
  the bundle from 335 files / 132,050,829 bytes to 258 files / 129,613,294 bytes; the frozen
  `--version` and GUI smoke tests pass with the trimmed bundle.
- Output: `dist\CipherNest\CipherNest.exe` plus `_internal\` (Python runtime, Qt/PySide6, OpenSSL,
  argon2-cffi, zxing-cpp, qrcode, zxcvbn data, and application package data)

Equivalent CI command (`.github/workflows/ci.yml`, `package-windows` job):

```powershell
pyinstaller --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\windows\CipherNest.spec
```

## 5. Smoke test

```powershell
# Version check (headless-safe; exits 0)
$p = Start-Process -FilePath "dist\CipherNest\CipherNest.exe" -ArgumentList "--version" -PassThru -Wait
$p.ExitCode
dist\CipherNest\CipherNest.exe --version   # prints: CipherNest 1.0.1

# Launch the GUI against a throwaway data directory, create/lock a vault manually, then close.
$env:CIPHERNEST_DATA_DIR = "$env:TEMP\ciphernest-smoke"
dist\CipherNest\CipherNest.exe
```

Notes:

- `--version` prints and exits before Qt starts, so it works without a display.
- There is no `--data-dir` flag. Use the `CIPHERNEST_DATA_DIR` environment variable for an isolated
  vault directory; the default is `%LOCALAPPDATA%\CipherNest`.
- `--minimized` starts hidden in the tray only when a vault already exists and the tray is
  available; with no vault the window is shown.
- Delete the throwaway `%TEMP%\ciphernest-smoke` directory when done. Never point smoke tests at a
  real vault directory you care about.

## 6. Build the installer (Inno Setup 6)

With the PyInstaller bundle present in `dist\CipherNest\`:

```powershell
$iscc = @(
  "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $iscc) { throw "ISCC.exe not found; install Inno Setup 6" }
& $iscc "packaging\windows\installer.iss"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with $LASTEXITCODE" }
```

Output: `dist\installer\CipherNest-1.0.1-Setup.exe` (35,946,664 bytes for the published 1.0.1
release build; the 1.0.0 local development build was 37,376,537 bytes). After the uninstaller
data-removal option was added, a local unsigned rebuild on 2027-01-01 was 37,376,923 bytes, SHA-256
`dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88` (see §10); this build is
committed as `downloads/windows/CipherNest-1.0.1-Setup.exe`.

Installer properties (`packaging/windows/installer.iss`):

- Per-user install (`PrivilegesRequired=lowest`), default directory `{autopf}\CipherNest`
  (user program files for a non-admin install).
- x64 compatible only (`ArchitecturesAllowed=x64compatible`, `ArchitecturesInstallIn64BitMode`).
- Includes the MIT `LICENSE`, optional desktop shortcut task (unchecked by default), Start-menu
  entry, and a post-install "Launch CipherNest" option.
- LZMA2/ultra64 solid compression; modern wizard style; `MinVersion=10.0`; `CloseApplications=yes`
  (Inno Setup Restart Manager closes running copies when installing/upgrading).
- There is **no `AppMutex`**. CipherNest's single-instance guard is a per-data-directory `QLockFile`
  (`ciphernest.lock`), so a global mutex would wrongly block users who run isolated data
  directories side by side. Restart Manager handles closing the installed copy when the same
  installation is upgraded.
- The uninstaller now offers an **opt-in full data removal** (interactive warning dialog with an
  unchecked-by-default "Delete all CipherNest files and database" checkbox, showing the data folder
  path and warning that deletion is permanent). Leaving it unchecked uninstalls only the program and
  preserves `%LOCALAPPDATA%\CipherNest` (or `CIPHERNEST_DATA_DIR`), as before. Silent uninstall keeps
  data unless `/DELETEALLDATA` is passed; in every mode the `CipherNest` HKCU Run autostart value is
  removed. Details and the local smoke-test results are in §10 below.

If Inno Setup is not installed, install it with `choco install innosetup -y` (as `release.yml`
does) or download it from jrsoftware.org. Only the Inno Setup installer is needed for `ISCC.exe`.

Recorded smoke test (isolated temp directory, per-user silent mode):

```powershell
Start-Process -FilePath "dist\installer\CipherNest-1.0.1-Setup.exe" -Wait -PassThru -ArgumentList @(
  "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CURRENTUSER", "/NOICONS", "/DIR=$installDir"
)   # 1.0.1 downloaded asset: exit 0; 306 installed files totalling 136,362,603 bytes; uninstall registry key created
```

- Installed `CipherNest.exe --version` → exit 0, `CipherNest 1.0.1`.
- Installed GUI launched with an isolated `CIPHERNEST_DATA_DIR`, showed window title `CipherNest`,
  initialized `attachments/`, `backups/`, `logs/`, `vault.sqlite3`, `logs\ciphernest.log`, and
  exited 0 on `CloseMainWindow()`.
- Silent uninstall (`unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`) → exit 0; install
  directory and uninstall registry key removed; isolated user data preserved; no leftover
  `CipherNest` process. The temp smoke directory was deleted afterward.
- The earlier 1.0.0 local build smoke test was the same flow: exit 0, 260 installed files totalling
  134,098,565 bytes, Start-menu shortcut removed on uninstall.

## 7. Portable zip

```powershell
Compress-Archive -Path "dist\CipherNest\*" -DestinationPath "dist\CipherNest-1.0.1-windows-x64-portable.zip"
```

The latest published archive is `CipherNest-1.0.1-windows-x64-portable.zip` (53,869,257 bytes).
The portable zip contains the same one-folder bundle; users extract it and run `CipherNest.exe`.
The downloaded 1.0.1 zip extracted to 333 files/directories; `CipherNest.exe --version` printed
`CipherNest 1.0.1` (exit 0), and the GUI launched against an isolated data directory with window
title `CipherNest` and exited 0 on close, leaving no process behind. The earlier local 1.0.0
development zip was 53,198,671 bytes (262 entries).

Local 1.0.0 development-build checksums (`dist\SHA256SUMS-windows-x64.txt`):

```text
7c41b487717f391a3941066f20391e96d91b9845381e93130c548239cd1cf6c0  CipherNest-1.0.0-Setup.exe
c4d01c8bc624b01d089e91f83ad6976223cc3e44718d9da579614d6c1b0578b4  CipherNest-1.0.0-windows-x64-portable.zip
eb55cfeb41e5e191dda108f30cc520be2f5b8e72e114bcc021ab74bebd4e5b50  CipherNest.exe
```

These hashes identify the local unsigned development build. The GitHub release workflow rebuilt
these artifacts independently in run `52333749432` and wrote its own checksum file for the
published 1.0.0 release (different hashes; see "Current verification status" and §8). The 1.0.1
release assets and hashes are listed in "Current verification status" and in
[PROJECT_STATUS.md](PROJECT_STATUS.md) §4.6.

## 8. Release automation

`.github/workflows/release.yml` (triggered by a `v*` tag or manual dispatch) runs on
`windows-latest`:

1. Install `.[build]`, regenerate assets, and verify deterministic SVG/text assets are unchanged.
2. Build the PyInstaller bundle.
3. Smoke-test `dist\CipherNest\CipherNest.exe --version` (fails unless exit code is 0 and stdout is
   `CipherNest <version>`).
4. Locate `ISCC.exe` in Program Files (x86), Program Files, or the per-user Programs directory,
   installing Inno Setup with Chocolatey only if it is missing, then compile `installer.iss`.
5. Create the portable zip.
6. Write `dist\SHA256SUMS-windows-x64.txt` and upload `CipherNest-windows` artifacts; for tag
   pushes, attach the installer, portable zip, and checksum file to the GitHub release.

CI (`ci.yml`, `package-windows`) always builds the bundle and uploads `dist/CipherNest/` as
`CipherNest-windows-bundle` so packaging regressions are caught without producing an installer.
Observed results: CI runs `52328743461` (commit `403814c`) and `52333685835` (commit `38e4348`)
passed the `Quality`, `Dependency audit`, and `Windows bundle smoke build` jobs; release run
`52333749432` passed both the `Windows installer` and `Linux bundle and AppImage` jobs and attached
the six 1.0.0 assets. CI run `52768935642` (commit `184a739`) and release run `52768941334` (tag
`v1.0.1`) repeated the same success for 1.0.1. See [PROJECT_STATUS.md](PROJECT_STATUS.md) §4.6 for
run IDs, timestamps, asset hashes, and download verification.

## 9. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `ISCC.exe was not found` | Install Inno Setup 6 or pass the full path to `ISCC.exe` |
| Bundle starts with a missing-module error | Rebuild with `--clean`; check the spec's `hiddenimports` (zxcvbn) and `datas` include `src/ciphernest/assets` |
| `--version` works but Qt fails at launch | Ensure `_internal` stayed next to `CipherNest.exe`; run from an extracted zip/folder, not from inside the archive |
| SmartScreen warning | Expected for unsigned 1.0.x builds; verify hashes from the release |
| Antivirus flags a one-file/one-folder PyInstaller build | A known PyInstaller false-positive class; build on CI or sign the binaries for distribution |

## 10. Uninstall and data removal

The uninstaller (`packaging/windows/installer.iss` `[Code]` section) always removes the installed
program files, shortcuts, uninstall registry entry, and the `CipherNest` value under
`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (autostart). Data removal is opt-in:

- **Interactive uninstall:** during uninstaller initialization, a custom "Uninstall CipherNest" dialog
  shows a warning and an **unchecked-by-default** checkbox, `Delete all CipherNest files and database
  (vault, attachments, backups, logs)`, plus the resolved data-folder path. Clicking `Continue` with
  the box unchecked preserves the data. Closing the dialog or choosing `Cancel` aborts the uninstall.
  Only when the user ticks the box, clicks `Continue`, and then confirms the standard Inno
  "CipherNest Uninstall" prompt does CipherNest delete the data folder.
- **Silent uninstall:** `unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART` keeps data (no
  prompt). Add `/DELETEALLDATA` to opt in to deleting the data folder, for example
  `unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DELETEALLDATA`.
- **Data directory:** `%LOCALAPPDATA%\CipherNest` by default, or `CIPHERNEST_DATA_DIR` when set in
  the uninstaller's environment. It contains `vault.sqlite3` (plus SQLite `-wal`/`-shm`/`-journal`
  sidecars), `attachments/`, `backups/`, `logs/`, `ciphernest.lock`, `.restore-journal.json`, and
  temporary `.staging-*`, `.verify-*`, `.restore-stage-*`, `.restore-safety-*` work folders.
- **Safety guards:** the default data folder is deleted recursively. A `CIPHERNEST_DATA_DIR` override
  is accepted only on a local absolute drive path (not a drive root or known user/system folder) and
  must contain CipherNest data markers. A dedicated override folder is deleted recursively; in a
  shared folder only CipherNest's known files/subfolders are removed and unrelated files are left
  untouched. If deletion is disabled or fails, interactive mode shows an error with the folder path
  so it can be removed manually.
- Backups (`.cnbak`/`.cnauto`) or exports saved outside the data folder are not tracked by the
  uninstaller and are never deleted. Deleting the vault cannot be undone without a separate backup
  and the password or recovery key.

Local verification on 2027-01-01 (Windows 11 Pro x64, local unsigned rebuild
`dist\installer\CipherNest-1.0.1-Setup.exe`, committed as
`downloads/windows/CipherNest-1.0.1-Setup.exe`, 37,376,923 bytes, SHA-256
`dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88`, Inno Setup 6.7.4 compile exit 0;
the earlier workflow-built GitHub Release v1.0.1 installer predates this option and preserves data
on uninstall):

- Silent uninstall without `/DELETEALLDATA` (isolated `CIPHERNEST_DATA_DIR` containing an app-created
  vault layout): exit 0, install directory and uninstall registry key removed, data folder and
  `vault.sqlite3` preserved.
- Silent uninstall with `/DELETEALLDATA` on a dedicated data folder (including dummy
  `ciphernest.lock` and a `.staging-<hex>` work folder): exit 0, data folder removed completely.
- Silent uninstall with `/DELETEALLDATA` on a shared folder containing "keep.txt" and
  "other-folder\keep2.txt": exit 0; CipherNest entries (`vault.sqlite3`, `attachments`, `backups`,
  `logs`, `ciphernest.lock`) removed; "keep.txt" and "other-folder\keep2.txt" preserved.
- Default-folder test (the real `%LOCALAPPDATA%\CipherNest` was temporarily moved aside and restored
  in a `finally` block): with a fake default data folder and dummy HKCU Run `CipherNest` value,
  silent uninstall with `/DELETEALLDATA` removed the default data folder, the autostart value, the
  install folder, and the uninstall registry key; the backup was restored afterward.
- Interactive UI test via Win32 window automation: the "Uninstall CipherNest" dialog appeared with
  the warning text, data-folder path, and checkbox state 0 (unchecked). Clicking `Continue` with it
  unchecked and then `Yes` on the standard "CipherNest Uninstall" confirmation removed the program
  and kept the data folder and vault. Repeating after clicking the checkbox (state 1) removed the
  program and the data folder. Dialog screenshots were rendered with `PrintWindow` and inspected; no
  `CipherNest` or uninstaller processes remained afterward.
- Cancel test: clicking `Cancel` on the "Uninstall CipherNest" dialog aborted the uninstall
  (uninstaller exit code 1); the install directory, uninstall registry key, data folder, and
  `vault.sqlite3` were all preserved.
- Unverified `CIPHERNEST_DATA_DIR` folder (containing only an unrelated "personal.txt", no CipherNest
  markers): the dialog showed the checkbox disabled and relabelled `... (unavailable for this data
  folder)` with the explanation that automatic deletion is disabled. After `Continue` and `Yes`, the
  program was uninstalled and "personal.txt" was preserved. Silent uninstall with `/DELETEALLDATA`
  against the same kind of folder also uninstalled cleanly and preserved it.
- Locked-file failure test: with `vault.sqlite3` held open exclusively by the test process,
  interactive uninstall with the box checked showed an `Uninstall` message box
  `CipherNest could not delete all data from: <path> ...`; after dismissing it, the uninstall
  completed while the data folder and locked vault remained until the test released the lock and
  removed the folder.
- The dialog was sized to give the wrapped data-folder path up to three lines at 100% scaling; the
  final screenshot showed no clipped text.
- The rebuilt installer is unsigned; see the Authenticode note in [PROJECT_STATUS.md](PROJECT_STATUS.md).
