"""Generate CipherNest brand assets and vector icon files from one source of truth.

Run from the repository root::

    python scripts/generate_assets.py

The script only rewrites files whose bytes changed. SVG/text outputs are byte-deterministic
across machines; rasterized PNG/ICO previews can vary slightly across machines, CPUs, or font
installations because of Qt's antialiasing and font fallback. CI therefore verifies only the
SVG/text assets. It needs the project's virtual environment (PySide6 for SVG rendering;
everything else is standard library, including the PNG-compressed Windows ICO container).
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt":
    _windows_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    if _windows_fonts.is_dir():
        os.environ.setdefault("QT_QPA_FONTDIR", str(_windows_fonts))

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontMetricsF, QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

from ciphernest.ui import icons

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ASSETS = ROOT / "src" / "ciphernest" / "assets"
REPO_ICONS = ROOT / "assets" / "icons"
BRANDING = ROOT / "assets" / "branding"
LINUX_ICONS = ROOT / "packaging" / "linux" / "icons" / "hicolor"

TEAL = "#2DD4BF"
ICON_SIZES = (16, 24, 32, 48, 64, 128, 256, 512)

#: The "nest and keyhole" mark, scaled from the 64-unit application glyph to a 256 tile.
MARK_TRANSFORM = "translate(28 28) scale(3.125)"

_ICON_SVG = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#123A3F"/>
      <stop offset="0.55" stop-color="#0B2229"/>
      <stop offset="1" stop-color="#08141B"/>
    </linearGradient>
    <linearGradient id="mark" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#99F6E4"/>
      <stop offset="0.5" stop-color="#2DD4BF"/>
      <stop offset="1" stop-color="#0D9488"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="244" height="244" rx="56" fill="url(#bg)"/>
  <rect x="9" y="9" width="238" height="238" rx="53" fill="none" stroke="#1F4A52"
        stroke-width="6"/>
  <g transform="{MARK_TRANSFORM}" fill="none" stroke="url(#mark)" stroke-width="3.4"
     stroke-linecap="round">
    <path d="M32 7a25 25 0 1 1 -21.6 12.5"/>
    <path d="M32 15a17 17 0 1 1 -13.5 7.3"/>
    <path d="M32 23a9 9 0 1 1 -6.1 2.4"/>
  </g>
  <g transform="{MARK_TRANSFORM}">
    <circle cx="32" cy="30.5" r="4.4" fill="url(#mark)"/>
    <path d="M32 32.5V41" stroke="url(#mark)" stroke-width="4.2" stroke-linecap="round"/>
  </g>
</svg>
"""

_LOGO_SVG = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 160">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#123A3F"/>
      <stop offset="0.55" stop-color="#0B2229"/>
      <stop offset="1" stop-color="#08141B"/>
    </linearGradient>
    <linearGradient id="mark" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#99F6E4"/>
      <stop offset="0.5" stop-color="#2DD4BF"/>
      <stop offset="1" stop-color="#0D9488"/>
    </linearGradient>
  </defs>
  <g transform="translate(8 16)">
    <rect x="0" y="0" width="128" height="128" rx="29" fill="url(#bg)"/>
    <rect x="1.5" y="1.5" width="125" height="125" rx="27.5" fill="none"
          stroke="#1F4A52" stroke-width="3"/>
    <g transform="translate(14 14) scale(1.5625)">
      <g fill="none" stroke="url(#mark)" stroke-width="3.4" stroke-linecap="round">
        <path d="M32 7a25 25 0 1 1 -21.6 12.5"/>
        <path d="M32 15a17 17 0 1 1 -13.5 7.3"/>
        <path d="M32 23a9 9 0 1 1 -6.1 2.4"/>
      </g>
      <circle cx="32" cy="30.5" r="4.4" fill="url(#mark)"/>
      <path d="M32 32.5V41" stroke="url(#mark)" stroke-width="4.2" stroke-linecap="round"/>
    </g>
  </g>
  <text x="160" y="84" font-family="Segoe UI, Inter, Ubuntu, DejaVu Sans, sans-serif"
        font-size="62" font-weight="700" letter-spacing="-1.5">
    <tspan fill="#F1F5F9">Cipher</tspan><tspan fill="{TEAL}">Nest</tspan>
  </text>
  <text x="163" y="122" font-family="Segoe UI, Inter, Ubuntu, DejaVu Sans, sans-serif"
        font-size="21" font-weight="500" letter-spacing="3.2" fill="#7DD3CB">
    LOCAL-FIRST PASSWORD MANAGER
  </text>
</svg>
"""


def _write_if_changed(path: Path, data: bytes) -> bool:
    if path.is_file() and path.read_bytes() == data:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return True


def _render_png(svg: bytes, width: int, height: int) -> bytes:
    """Rasterize an SVG document to PNG bytes at the requested pixel size."""
    image = QImage(width, height, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    try:
        renderer = QSvgRenderer(QByteArray(svg))
        renderer.render(painter, QRectF(0, 0, width, height))
    finally:
        painter.end()
    from PySide6.QtCore import QBuffer, QIODevice

    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def _render_logo_png(icon_svg: bytes, width: int) -> bytes:
    """Draw the horizontal logo lockup with QPainter (reliable text shaping on every OS)."""
    height = round(width * 160 / 720)
    image = QImage(width, height, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
    try:
        painter.scale(width / 720, height / 160)
        QSvgRenderer(QByteArray(icon_svg)).render(painter, QRectF(8, 16, 128, 128))

        title = QFont("Segoe UI")
        title.setPixelSize(60)
        title.setWeight(QFont.Weight.Bold)
        painter.setFont(title)
        metrics = QFontMetricsF(title)
        baseline = 84.0
        painter.setPen(QColor("#F1F5F9"))
        painter.drawText(160.0, baseline, "Cipher")
        prefix = metrics.horizontalAdvance("Cipher")
        painter.setPen(QColor(TEAL))
        painter.drawText(160.0 + prefix, baseline, "Nest")

        tagline = QFont("Segoe UI")
        tagline.setPixelSize(20)
        tagline.setWeight(QFont.Weight.DemiBold)
        tagline.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 3.0)
        painter.setFont(tagline)
        painter.setPen(QColor("#7DD3CB"))
        painter.drawText(163.0, 122.0, "LOCAL-FIRST PASSWORD MANAGER")
    finally:
        painter.end()
    from PySide6.QtCore import QBuffer, QIODevice

    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def _single_icon_svg(name: str) -> bytes:
    body = icons._PATHS.get(name, icons._PATHS["info"]).replace("{color}", TEAL)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
        f'stroke="{TEAL}" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round">{body}</svg>\n'
    ).encode()


def _ico_container(pngs: dict[int, bytes], sizes: tuple[int, ...]) -> bytes:
    """Pack PNG blobs into a Windows ICO container (PNG-compressed entries, Vista+)."""
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries: list[bytes] = []
    blobs: list[bytes] = []
    for size in sizes:
        data = pngs[size]
        dimension = 0 if size >= 256 else size  # 0 encodes 256 px in an ICO directory entry.
        entries.append(
            struct.pack("<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(data), offset)
        )
        offset += len(data)
        blobs.append(data)
    return header + b"".join(entries) + b"".join(blobs)


def _write_icons() -> None:
    for name in sorted(icons._PATHS):
        svg = _single_icon_svg(name)
        _write_if_changed(REPO_ICONS / f"{name}.svg", svg)
        _write_if_changed(PACKAGE_ASSETS / "icons" / f"{name}.svg", svg)


def _write_branding() -> None:
    icon_svg = _ICON_SVG.encode("utf-8")
    logo_svg = _LOGO_SVG.encode("utf-8")
    _write_if_changed(BRANDING / "ciphernest-icon.svg", icon_svg)
    _write_if_changed(BRANDING / "ciphernest-logo.svg", logo_svg)
    _write_if_changed(PACKAGE_ASSETS / "branding" / "ciphernest-icon.svg", icon_svg)

    rendered: dict[int, bytes] = {}
    for size in ICON_SIZES:
        png = _render_png(icon_svg, size, size)
        rendered[size] = png
        _write_if_changed(BRANDING / f"ciphernest-{size}.png", png)
        _write_if_changed(LINUX_ICONS / f"{size}x{size}" / "apps" / "ciphernest.png", png)

    # Windows multi-resolution icon (16..256 px), PNG-compressed entries inside an ICO container.
    ico = _ico_container(rendered, (16, 24, 32, 48, 64, 128, 256))
    _write_if_changed(BRANDING / "ciphernest.ico", ico)

    # Wide logo lockups used by the README and release pages.
    _write_if_changed(BRANDING / "ciphernest-logo.png", _render_logo_png(icon_svg, 1440))
    _write_if_changed(BRANDING / "ciphernest-banner.png", _render_logo_png(icon_svg, 720))


def main() -> int:
    app = QGuiApplication.instance() or QGuiApplication([])
    _ = app
    _write_icons()
    _write_branding()
    print("Generated icons, branding PNG/SVG/ICO files, and Linux hicolor icons.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
