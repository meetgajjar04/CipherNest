# CipherNest — Windows Build Guide

CipherNest ships on Windows as a PyInstaller one-folder bundle wrapped by an Inno Setup per-user
installer. This guide covers building, verifying, and packaging those artifacts.

## Current verification status

On the Windows 11 development machine used for 1.0.0:

- The **PyInstaller bundle was built** with PyInstaller 6.22.3 (`dist\CipherNest\CipherNest.exe`,
  about 335 files / ~132 MB uncompressed) and smoke-tested (`--version` printed `CipherNest 1.0.0`,
  and the GUI launched against an isolated data directory).
- **Inno Setup 6 was not installed**, so `packaging\windows\installer.iss` was **not compiled**
  locally. Compiling it is a separate step below (or happens in the `release.yml` workflow's Windows
  job when run on GitHub Actions).
- No code signing is applied to 1.0.0 artifacts; expect SmartScreen/Unknown Publisher warnings.

## 1. Prerequisites

- Windows 10/11 x64, Python 3.12+ (64-bit), Git.
- Project-local virtual environment (the repository expects `.venv`).
- Inno Setup 6 (only for building the installer) — provide `ISCC.exe`, typically at
  `%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe`.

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
git diff --exit-code -- assets src/ciphernest/assets packaging/linux/icons
```

The generator is deterministic; the diff must be empty. Do not hand-edit generated icons/branding.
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
- Excludes: `tkinter`, `unittest`, `pydoc_data`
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
dist\CipherNest\CipherNest.exe --version   # prints: CipherNest 1.0.0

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
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" "packaging\windows\installer.iss"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with $LASTEXITCODE" }
```

Output: `dist\installer\CipherNest-1.0.0-Setup.exe`.

Installer properties (`packaging/windows/installer.iss`):

- Per-user install (`PrivilegesRequired=lowest`), default directory `{autopf}\CipherNest`
  (user program files for a non-admin install).
- x64 compatible only (`ArchitecturesAllowed=x64compatible`, `ArchitecturesInstallIn64BitMode`).
- Includes the MIT `LICENSE`, optional desktop shortcut task (unchecked by default), Start-menu
  entry, and a post-install "Launch CipherNest" option.
- LZMA2/ultra64 solid compression; modern wizard style; `MinVersion=10.0`; `AppMutex` set for
  single-instance detection; closes the app when installing/upgrading.
- The uninstaller deliberately **leaves vault data in `%LOCALAPPDATA%\CipherNest`**. Tell users to
  remove that folder only if they intend to delete the encrypted vault (and have backups/keys).

If Inno Setup is not installed, install it with `choco install innosetup -y` (as `release.yml`
does) or download it from jrsoftware.org. Only the Inno Setup installer is needed for `ISCC.exe`.

## 7. Portable zip

```powershell
Compress-Archive -Path "dist\CipherNest\*" -DestinationPath "dist\CipherNest-1.0.0-windows-x64-portable.zip"
```

The portable zip contains the same one-folder bundle; users extract it and run `CipherNest.exe`.

## 8. Release automation

`.github/workflows/release.yml` (triggered by a `v*` tag or manual dispatch) runs on
`windows-latest`:

1. Install `.[build]`, verify generated assets are unchanged.
2. Build the PyInstaller bundle.
3. Smoke-test `dist\CipherNest\CipherNest.exe --version` (fails if exit code ≠ 0).
4. Install Inno Setup if `ISCC.exe` is missing, compile `installer.iss`.
5. Create the portable zip.
6. Upload `CipherNest-windows` artifacts and, for tag pushes, attach
   `CipherNest-*-Setup.exe` and `CipherNest-*-windows-x64-portable.zip` to the GitHub release.

CI (`ci.yml`, `package-windows`) always builds the bundle and uploads `dist/CipherNest/` as
`CipherNest-windows-bundle` so packaging regressions are caught without producing an installer.

## 9. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `ISCC.exe was not found` | Install Inno Setup 6 or pass the full path to `ISCC.exe` |
| Bundle starts with a missing-module error | Rebuild with `--clean`; check the spec's `hiddenimports` (zxcvbn) and `datas` include `src/ciphernest/assets` |
| `--version` works but Qt fails at launch | Ensure `_internal` stayed next to `CipherNest.exe`; run from an extracted zip/folder, not from inside the archive |
| SmartScreen warning | Expected for unsigned 1.0.0 builds; verify hashes from the release |
| Antivirus flags a one-file/one-folder PyInstaller build | A known PyInstaller false-positive class; build on CI or sign the binaries for distribution |

## 10. Uninstall and data removal

Uninstalling removes the installed program files and shortcuts but not `%LOCALAPPDATA%\CipherNest`
(vault database, attachments, snapshots, logs, lock file). Removing that folder deletes the local
vault; without a backup or the password/recovery key it cannot be restored.
