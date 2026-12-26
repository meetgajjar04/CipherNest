# ADR 0006 — Qt image reader + zxing-cpp for local QR decoding; no Pillow

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [REQUIREMENTS.md](../REQUIREMENTS.md), [UI_UX_SPECIFICATION.md](../UI_UX_SPECIFICATION.md)

## Context

The Authenticator editor supports importing a TOTP secret by selecting a local QR-code image
(containing an `otpauth://totp/...` URI) and Security Center/QR display shows an SVG QR code for
each TOTP entry. The UI is PySide6, which already ships Qt image-handling plugins. An earlier
plan referenced Pillow for decoding QR images; during implementation the QR pipeline was built
directly on Qt image loading plus `zxing-cpp`.

## Decision

- **Decode (import):** read image bytes with Qt (`QImageReader`/`QImage` through
  `QBuffer`/`QIODevice`) and decode QR content with `zxing-cpp`. Supported inputs are bounded by
  file size and only `otpauth://totp/` URIs are accepted and validated.
- **Generate (display):** `qrcode` (`SvgPathImage`) renders an SVG string which the UI displays
  via `QSvgRenderer`; no rasterization library is required.
- **No Pillow dependency.** Runtime dependencies are PySide6, argon2-cffi, cryptography,
  pydantic, platformdirs, zxing-cpp, qrcode, zxcvbn.
- Package metadata, Flatpak requirements, documentation, and the Settings → About stack list
  reflect Qt's image reader + zxing-cpp rather than Pillow.

## Reasons

- Qt is already required and bundles image format plugins, so importing Pillow for decode adds a
  native dependency and installer size for no gain.
- zxing-cpp provides robust QR decoding including common formats; `qrcode` gives deterministic
  SVG output that Qt renders crisply at any scale.
- Smaller dependency surface reduces packaging friction for the Windows one-folder bundle and
  Linux bundles.

## Consequences

- QR image format support follows what the bundled Qt image plugins can load.
- `zxingcpp` must be bundled in PyInstaller builds (standard import; spec collects its data).
- Tests cover QR decoding/encoding paths (`TestQr`, `test_editor_dialog_creates_login_with_totp_...`)
  using generated images; QR import relies on local files only.

## Alternatives rejected

- **Pillow + pyzbar/zbar** — extra native dependencies and Qt/Pillow duplication; zbar packaging
  is problematic on Windows.
- **Qt Multimedia/third-party QR classes** — not part of PySide6 Essentials.
- **Manual QR pixel decoding in Python** — slow, error-prone, and unnecessary.
