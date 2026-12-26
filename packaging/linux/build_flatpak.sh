#!/usr/bin/env bash
# Build a CipherNest Flatpak bundle on Linux x86_64.
#
# Requirements: flatpak, flatpak-builder, flatpak-pip-generator (from
# https://github.com/flatpak/flatpak-builder-tools), and the org.freedesktop.Sdk//24.08
# runtime/SDK installed. Run from anywhere inside the repository checkout.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
MANIFEST_DIR="$ROOT/packaging/linux/flatpak"
MANIFEST="$MANIFEST_DIR/org.ciphernest.CipherNest.yml"
REQUIREMENTS="$MANIFEST_DIR/requirements.txt"
DEPS_JSON="$MANIFEST_DIR/python3-requirements.json"
VERSION="${VERSION:-1.0.0}"
ARCH="${ARCH:-x86_64}"
PIP_GENERATOR="${FLATPAK_PIP_GENERATOR:-flatpak-pip-generator}"

for tool in flatpak flatpak-builder; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is required to build the Flatpak." >&2
    exit 1
  fi
done

if [ ! -f "$DEPS_JSON" ]; then
  if ! command -v "$PIP_GENERATOR" >/dev/null 2>&1; then
    echo "$PIP_GENERATOR is required once to generate python3-requirements.json." >&2
    exit 1
  fi
  (cd "$MANIFEST_DIR" && "$PIP_GENERATOR" --requirements-file requirements.txt \
    --output python3-requirements)
fi

BUILD_DIR="$ROOT/build/flatpak"
REPO_DIR="$BUILD_DIR/repo"
mkdir -p "$BUILD_DIR" "$ROOT/dist"
flatpak-builder --force-clean --repo="$REPO_DIR" "$BUILD_DIR/files" "$MANIFEST"
flatpak build-bundle "$REPO_DIR" "$ROOT/dist/CipherNest-${VERSION}-${ARCH}.flatpak" \
  org.ciphernest.CipherNest
echo "Built $ROOT/dist/CipherNest-${VERSION}-${ARCH}.flatpak"
