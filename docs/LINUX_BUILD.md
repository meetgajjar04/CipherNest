# CipherNest — Linux Build Guide

CipherNest targets modern x86_64 Linux desktops (Ubuntu is the primary environment). Packaging is
provided as a PyInstaller one-folder bundle, an AppImage build script, desktop metadata, and a
Flatpak manifest with a build wrapper. The GitHub release workflow runs these builds on
`ubuntu-22.04`.

## Current verification status

Read this before relying on the scripts:

- The latest Linux packaging files were built on GitHub's `ubuntu-22.04` runner by the tag-triggered
  `Release` workflow, run `52768941334` on 2026-12-30 (tag `v1.0.1`, commit `184a739`). The
  `Linux bundle and AppImage` job succeeded (14:21:52–14:23:51 UTC), ran the frozen bundle's
  `--version` check headlessly (expected `CipherNest 1.0.1`), and attached these assets to the
  public release at `https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1`:

  | Asset | Size (bytes) | SHA-256 |
  |-------|-------------:|---------|
  | `CipherNest-1.0.1-x86_64.AppImage` | 80,996,856 | `c96abdd485a470ad9b0239f3cc56ff32db2a1c49e737bcd37fb51c5b285a2613` |
  | `CipherNest-1.0.1-linux-x86_64.tar.gz` | 87,859,852 | `7a5d2e570e04e2ddb5b543e4c51daeb0f822db9bed7b885e0efa9be7bb39761b` |
  | SHA256SUMS-linux-x86_64.txt | 202 | (checksums for both files above) |

  The downloaded assets were hashed on the Windows host and matched this checksum file and the
  GitHub asset digests. They were **not executed on Linux outside the CI smoke test**.
- The first Linux release was built the same way in run `52333749432` on 2026-12-28 (tag `v1.0.0`,
  commit `38e4348`): AppImage `CipherNest-1.0.0-x86_64.AppImage` (80,992,760 bytes, SHA-256
  `ea436131dea55f78c5981b20142a8df2fc6e65bb42b08ff6eb5b7865015d8533`) and tarball
  `CipherNest-1.0.0-linux-x86_64.tar.gz` (87,859,682 bytes, SHA-256
  `9f855396cc3237502e56509a1d557be5196f2779b5dc7430d8003f06aa77411f`).
- **Not verified on a Linux desktop:** the Windows 11 development machine could not launch the
  Linux GUI. AppImage FUSE/extraction startup, tray host integration, lock-on-session hooks, XDG
  autostart, file-mode enforcement, and display scaling remain unverified at runtime. The Ubuntu
  quality CI job runs the automated test suite on `ubuntu-latest` (green in CI runs
  `52328743461`, `52333685835`, and `52768935642`), and adapter logic is unit-tested with fakes,
  but that is not a substitute for a real desktop run.
- The Flatpak manifest/build script has not been executed even in CI; treat Flatpak as
  provided-but-unverified in 1.0.x and validate it on your target distribution.
- Lock-on-session-lock/suspend hooks rely on D-Bus services (`org.freedesktop.ScreenSaver`,
  `org.freedesktop.login1`) that may be absent or behave differently across desktops/compositors;
  they are best-effort. Inactivity auto-lock and manual lock always work. Tray support requires a
  StatusNotifier/AppIndicator host.
- No code signing or reproducible builds are provided.
- Locally on Windows, the Linux build scripts and `AppRun` pass `shellcheck -x -S warning` and
  `bash -n`, both workflows pass `actionlint`, and the workflow YAML parses. The first release
  attempt (run `52333026032`) failed because `build_appimage.sh` rejected a PATH-resolved
  `PYTHON=python`; commit `38e4348` fixed the check to use `command -v` (or `-x` for a path), and
  the rerun `52333749432` succeeded.

If you build or run on Linux, verify the produced AppImage/tarball/Flatpak on your target
distribution and report results.

## 1. Prerequisites

- Python 3.12+, Git, a C toolchain only if a wheel is unavailable for your platform.
- For GUI tests and launching the app, install Qt runtime libraries (matching CI):

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libegl1 libgl1 libxkbcommon0 libxkbcommon-x11-0 libxcb-cursor0 \
  libxcb-xinerama0 libdbus-1-3 libfontconfig1 libglib2.0-0 fonts-dejavu-core
```

- For AppImage: `appimagetool` (download from the AppImage/appimagetool releases and make it
  executable), `file`, and FUSE 2 (`libfuse2`) or run appimagetool with
  `APPIMAGETOOL_FLAGS="--appimage-extract-and-run"`.
- For Flatpak: `flatpak`, `flatpak-builder`, the `org.freedesktop.Sdk//24.08` runtime/SDK, and
  `flatpak-pip-generator` (from flatpak-builder-tools).

## 2. Set up the project

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[build]"
```

Use `".[dev]"` instead if you also want tests/lint/mypy/bandit.

Run from source to check the environment:

```bash
python -m ciphernest.main --version     # CipherNest 1.0.1
python -m ciphernest.main               # GUI; default data dir ~/.local/share/CipherNest
# Isolated data directory:
CIPHERNEST_DATA_DIR=/tmp/ciphernest-dev python -m ciphernest.main
```

There is no `--data-dir` CLI flag; use `CIPHERNEST_DATA_DIR`.

## 3. Build the PyInstaller bundle

Either run the PyInstaller command directly:

```bash
.venv/bin/python -m PyInstaller --noconfirm --clean \
  --distpath dist/linux --workpath build/linux \
  packaging/linux/CipherNest.spec
```

or let `packaging/linux/build_appimage.sh` do it as part of the AppImage build. The Linux spec
produces a windowed (`console=False`) one-folder bundle named `ciphernest`:

- `dist/linux/ciphernest/ciphernest` (executable)
- `dist/linux/ciphernest/_internal/` (Python runtime, PySide6/Qt, crypto libraries, zxcvbn data,
  application assets including `ciphernest/assets`)

Smoke check:

```bash
dist/linux/ciphernest/ciphernest --version
CIPHERNEST_DATA_DIR=/tmp/ciphernest-smoke dist/linux/ciphernest/ciphernest
```

On a headless machine, Qt needs a display/offscreen platform plugin:
`QT_QPA_PLATFORM=offscreen dist/linux/ciphernest/ciphernest --version` is not required for
`--version` (Qt is imported only after the version check), but GUI launch needs X11/Wayland or a
virtual display.

## 4. Build the AppImage

```bash
APPIMAGETOOL=/path/to/appimagetool bash packaging/linux/build_appimage.sh
```

Environment variables understood by the script:

| Variable | Default | Purpose |
|----------|---------|---------|
| `PYTHON` | `<repo>/.venv/bin/python` | Python interpreter with PyInstaller and project deps |
| `VERSION` | `1.0.1` | Version string in output filename |
| `ARCH` | `x86_64` | Arch passed to `appimagetool` / output filename |
| `APPIMAGETOOL` | `appimagetool` on `PATH` | Path to appimagetool |
| `APPIMAGETOOL_FLAGS` | empty | Extra flags, e.g. `--appimage-extract-and-run` when FUSE is unavailable |
| `SKIP_GENERATE_ASSETS` | `0` | Set to `1` to skip `scripts/generate_assets.py` |

What the script does:

1. Runs `scripts/generate_assets.py` unless skipped.
2. Builds the PyInstaller bundle into `dist/linux/ciphernest`.
3. Assembles `build/AppDir`: bundle under `usr/bin/`, `AppRun`, top-level `.desktop`, application
   `.desktop` under `usr/share/applications`, AppStream metainfo, hicolor icons (both `ciphernest`
   and `org.ciphernest.CipherNest` names), top-level `ciphernest.png` and `.DirIcon`.
4. Runs `appimagetool --no-appstream` to produce `dist/CipherNest-1.0.1-x86_64.AppImage`.

The AppImage entry point is `packaging/linux/AppRun`:

```sh
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="$HERE/usr/bin:$PATH"
exec "$HERE/usr/bin/ciphernest" "$@"
```

Manual smoke check:

```bash
chmod +x dist/CipherNest-1.0.1-x86_64.AppImage
dist/CipherNest-1.0.1-x86_64.AppImage --version
CIPHERNEST_DATA_DIR=/tmp/ciphernest-appimage-smoke dist/CipherNest-1.0.1-x86_64.AppImage
```

## 5. Portable tarball

```bash
tar -C dist/linux -czf dist/CipherNest-1.0.1-linux-x86_64.tar.gz ciphernest
```

Extract and run `ciphernest/ciphernest`. This is the artifact the Linux release job uploads next to
the AppImage.

## 6. Flatpak (provided, unverified in 1.0.x)

Manifest: `packaging/linux/flatpak/org.ciphernest.CipherNest.yml`
Runtime: `org.freedesktop.Platform//24.08` / `org.freedesktop.Sdk//24.08`
App ID / command: `org.ciphernest.CipherNest` / `ciphernest`

```bash
bash packaging/linux/build_flatpak.sh
```

`build_flatpak.sh`:

1. Requires `flatpak` and `flatpak-builder`.
2. If `packaging/linux/flatpak/python3-requirements.json` is missing, invokes
   `flatpak-pip-generator --requirements-file requirements.txt --output python3-requirements`
   from the manifest directory (the generated JSON is not committed).
3. Runs `flatpak-builder --force-clean --repo=build/flatpak/repo build/flatpak/files
   packaging/linux/flatpak/org.ciphernest.CipherNest.yml`.
4. Exports `dist/CipherNest-1.0.1-x86_64.flatpak`.

Manifest notes: the application module installs the project with
`pip3 install --no-deps --no-build-isolation --prefix=${FLATPAK_DEST} .` from `pyproject.toml`,
installs the desktop file, metainfo, and hicolor icons, and uses the fixed source paths
(`../../../src`, `../../../pyproject.toml`, `../../../README.md`, `../../../LICENSE`,
`../../../packaging/linux` skipping the `flatpak` subfolder) relative to the manifest location.
`finish-args` allow X11/Wayland, IPC, and DRI without broad filesystem or network permissions;
the optional breach check works through the sandboxed network only if the Flatpak is granted
network access. Because this path has not been exercised, expect to iterate on
flatpak-builder-flatpak-pip-generator details for your environment, and record any fixes.

## 7. Desktop integration and runtime paths

- Install file: `packaging/linux/ciphernest.desktop` (bundle/launcher) and the renamed
  `org.ciphernest.CipherNest.desktop` (installed by AppImage/Flatpak), plus
  `org.ciphernest.CipherNest.metainfo.xml`.
- Data directory: `~/.local/share/CipherNest` (`platformdirs.user_data_dir("CipherNest",
  appauthor=False)`), overridable with `CIPHERNEST_DATA_DIR`. Contains `vault.sqlite3`,
  `attachments/`, `backups/`, `logs/ciphernest.log`, and `ciphernest.lock`.
- Autostart: writes/removes `$XDG_CONFIG_HOME/autostart/ciphernest.desktop` (falling back to
  `~/.config/autostart`), launching the frozen executable with `--minimized` or
  `pythonw`/python `-m ciphernest.main --minimized` from a source run.
- File permissions: private directories use mode `0700` and sensitive files `0600` via
  `platform/permissions.py`; umask and filesystem ACLs still apply.
- Session/suspend hooks: Linux uses QtDBus signals for `org.freedesktop.ScreenSaver`
  (`ActiveChanged`) and `org.freedesktop.login1` (`PrepareForSleep`); failures are non-fatal and the
  app falls back to idle auto-lock/manual lock.

## 8. Release automation

`.github/workflows/release.yml` job `linux` (`ubuntu-22.04`) installs the Qt runtime libraries,
`.[build]`, and `appimagetool`, runs `PYTHON=python VERSION=$APP_VERSION bash
packaging/linux/build_appimage.sh` (the script resolves `python` via `command -v`), packages the
tarball, checks that `dist/linux/ciphernest/ciphernest` is executable, the AppImage exists, and
the frozen executable's `--version` output is `CipherNest <version>`, writes
the Linux `SHA256SUMS-*.txt` file, uploads `CipherNest-linux` artifacts, and on `v*` tags attaches the
AppImage, tarball, and checksums to the GitHub release. Observed: job `Linux bundle and AppImage`
succeeded in run `52333749432` and published the three assets listed above. `ci.yml` does not build
Linux packages; it runs lint/type/security/unit/GUI tests on `ubuntu-latest` and a dependency
audit.

## 9. Troubleshooting

| Symptom | Fix |
|---------|-----|
| Qt platform plugin fails on Linux | Install the runtime libraries in section 1; on a server use `xvfb-run` or `QT_QPA_PLATFORM=offscreen` for non-GUI checks |
| `appimagetool` fails with FUSE errors | Set `APPIMAGETOOL_FLAGS="--appimage-extract-and-run"` or install `libfuse2` |
| AppImage does not start | Run it from a terminal to see the error; ensure it is executable and its filesystem is not mounted `noexec` |
| Flatpak build fails on missing `python3-requirements.json` | Install `flatpak-pip-generator` or generate the JSON from `requirements.txt` as described above |
| Flatpak has no network for breach check | Add/enable network permission in your local sandbox/override if you want the opt-in check |
| Tray icon missing | Use a desktop with a StatusNotifier/AppIndicator host; the app otherwise runs without a tray |
| OS lock/suspend did not lock the vault | The desktop may not expose the expected D-Bus services; idle auto-lock and `Ctrl+L` remain available |
