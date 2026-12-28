#!/usr/bin/env bash
# Build a self-contained CipherNest AppImage on Linux x86_64.
#
# Requirements: Python 3.12 + project dev extras in .venv (PyInstaller), appimagetool on PATH
# (or APPIMAGETOOL=/path/to/appimagetool). If FUSE is unavailable, set
# APPIMAGETOOL_FLAGS="--appimage-extract-and-run".
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
VERSION="${VERSION:-1.0.0}"
ARCH="${ARCH:-x86_64}"
export ARCH
APPIMAGETOOL="${APPIMAGETOOL:-appimagetool}"
APPIMAGETOOL_FLAGS="${APPIMAGETOOL_FLAGS:-}"

if ! command -v "$PYTHON" >/dev/null 2>&1 && [ ! -x "$PYTHON" ]; then
  echo "Python interpreter not found at $PYTHON (set PYTHON=/path/to/python)." >&2
  exit 1
fi
if ! command -v "$APPIMAGETOOL" >/dev/null 2>&1 && [ ! -x "$APPIMAGETOOL" ]; then
  echo "appimagetool not found. Download it from https://github.com/AppImage/appimagetool/releases or set APPIMAGETOOL." >&2
  exit 1
fi

if [ "${SKIP_GENERATE_ASSETS:-0}" != "1" ]; then
  "$PYTHON" scripts/generate_assets.py
fi

DIST="$ROOT/dist/linux"
WORK="$ROOT/build/linux"
APPDIR="$ROOT/build/AppDir"

"$PYTHON" -m PyInstaller --noconfirm --clean \
  --distpath "$DIST" --workpath "$WORK" \
  "$ROOT/packaging/linux/CipherNest.spec"

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/metainfo" "$APPDIR/usr/share/icons/hicolor"

cp -a "$DIST/ciphernest/." "$APPDIR/usr/bin/"
cp "$ROOT/packaging/linux/AppRun" "$APPDIR/AppRun"
chmod +x "$APPDIR/AppRun"
cp "$ROOT/packaging/linux/ciphernest.desktop" "$APPDIR/ciphernest.desktop"
cp "$ROOT/packaging/linux/org.ciphernest.CipherNest.desktop" \
  "$APPDIR/usr/share/applications/org.ciphernest.CipherNest.desktop"
cp "$ROOT/packaging/linux/org.ciphernest.CipherNest.metainfo.xml" \
  "$APPDIR/usr/share/metainfo/org.ciphernest.CipherNest.metainfo.xml"
cp -r "$ROOT/packaging/linux/icons/hicolor/." "$APPDIR/usr/share/icons/hicolor/"
for size in 16 24 32 48 64 128 256 512; do
  src="$APPDIR/usr/share/icons/hicolor/${size}x${size}/apps/ciphernest.png"
  if [ -f "$src" ]; then
    cp "$src" "$APPDIR/usr/share/icons/hicolor/${size}x${size}/apps/org.ciphernest.CipherNest.png"
  fi
done
cp "$ROOT/packaging/linux/icons/hicolor/256x256/apps/ciphernest.png" "$APPDIR/ciphernest.png"
cp "$ROOT/packaging/linux/icons/hicolor/256x256/apps/ciphernest.png" "$APPDIR/.DirIcon"

mkdir -p "$ROOT/dist"
# shellcheck disable=SC2086
"$APPIMAGETOOL" $APPIMAGETOOL_FLAGS --no-appstream "$APPDIR" \
  "$ROOT/dist/CipherNest-${VERSION}-${ARCH}.AppImage"
echo "Built $ROOT/dist/CipherNest-${VERSION}-${ARCH}.AppImage"
