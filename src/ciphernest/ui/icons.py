"""Vector icon set and brand mark for CipherNest (rendered from inline SVG)."""

from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

#: Simple 24x24 line icons. ``{color}`` is substituted at render time.
_PATHS: dict[str, str] = {
    "overview": (
        '<rect x="3" y="3" width="7" height="7" rx="2"/>'
        '<rect x="14" y="3" width="7" height="7" rx="2"/>'
        '<rect x="3" y="14" width="7" height="7" rx="2"/>'
        '<rect x="14" y="14" width="7" height="7" rx="2"/>'
    ),
    "items": ('<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>'),
    "star": (
        '<path d="M12 3.2l2.7 5.6 6.1.8-4.5 4.3 1.1 6.1L12 17.1l-5.4 2.9 1.1-6.1L3.2 9.6l6.1-.8z"/>'
    ),
    "star-filled": (
        '<path fill="{color}" d="M12 3.2l2.7 5.6 6.1.8-4.5 4.3 1.1 6.1L12 17.1l-5.4 2.9 1.1-6.1L3.2 9.6l6.1-.8z"/>'
    ),
    "login": (
        '<circle cx="8" cy="15" r="4"/><path d="M10.9 12.1L20 3M15.5 7.5l3 3M18 5l2.5 2.5"/>'
    ),
    "note": ('<path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4M9 12h7M9 16h5"/>'),
    "card": (
        '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6.5 15h4"/>'
    ),
    "identity": (
        '<circle cx="12" cy="8" r="3.6"/><path d="M4.5 20.5c1-4 3.8-6 7.5-6s6.5 2 7.5 6"/>'
    ),
    "totp": ('<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.2 2"/>'),
    "custom": (
        '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/>'
        '<circle cx="16" cy="7" r="2"/>'
        '<circle cx="8" cy="17" r="2"/>'
    ),
    "shield": ('<path d="M12 3l7.5 3v5.7c0 4.7-3.1 7.9-7.5 9.3-4.4-1.4-7.5-4.6-7.5-9.3V6z"/>'),
    "shield-check": (
        '<path d="M12 3l7.5 3v5.7c0 4.7-3.1 7.9-7.5 9.3-4.4-1.4-7.5-4.6-7.5-9.3V6z"/>'
        '<path d="M8.6 12l2.4 2.4 4.4-4.6"/>'
    ),
    "lock": (
        '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/>'
        '<path d="M8 10.5V7.5a4 4 0 018 0v3"/>'
        '<path d="M12 14.5v2.5"/>'
    ),
    "unlock": (
        '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/>'
        '<path d="M8 10.5V7.5a4 4 0 017.4-2.1"/>'
        '<path d="M12 14.5v2.5"/>'
    ),
    "key": (
        '<circle cx="7.5" cy="15.5" r="4"/><path d="M10.4 12.6L20 3M15.5 7.5l3 3M18 5l2.5 2.5"/>'
    ),
    "wand": (
        '<path d="M4 20L15 9M13 7l4 4"/>'
        '<path d="M17.5 3.5v3M16 5h3M20 10.5v2M19 11.5h2M8 3.5v2M7 4.5h2"/>'
    ),
    "sliders": (
        '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/>'
        '<circle cx="15" cy="6" r="2"/>'
        '<circle cx="9" cy="12" r="2"/>'
        '<circle cx="17" cy="18" r="2"/>'
    ),
    "eye": (
        '<path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12s-3.5 6.5-9.5 6.5S2.5 12 2.5 12z"/>'
        '<circle cx="12" cy="12" r="2.8"/>'
    ),
    "eye-off": (
        '<path d="M4 4l16 16"/>'
        '<path d="M9.9 5.8A9.6 9.6 0 0112 5.5c6 0 9.5 6.5 9.5 6.5a16 16 0 01-3 3.8"/>'
        '<path d="M6.3 7.7A16 16 0 002.5 12s3.5 6.5 9.5 6.5a9.4 9.4 0 003.6-.7"/>'
        '<path d="M9.9 9.9a3 3 0 004.2 4.2"/>'
    ),
    "copy": (
        '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/>'
        '<path d="M15.5 8.5V6a1.5 1.5 0 00-1.5-1.5H6A1.5 1.5 0 004.5 6v8A1.5 1.5 0 006 15.5h2.5"/>'
    ),
    "check": '<path d="M4.5 12.5l4.8 4.8L19.5 6.8"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "trash": ('<path d="M4 7h16M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13"/><path d="M10 11v5M14 11v5"/>'),
    "edit": ('<path d="M4 20l1-4.5L16.5 4l3.5 3.5L8.5 19z"/><path d="M14 6.5l3.5 3.5"/>'),
    "search": ('<circle cx="10.8" cy="10.8" r="6.3"/><path d="M15.5 15.5L20.5 20.5"/>'),
    "x": '<path d="M6 6l12 12M18 6L6 18"/>',
    "warning": ('<path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 9.5v4.5M12 17.2h.01"/>'),
    "info": ('<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.6h.01"/>'),
    "download": '<path d="M12 3.5v11M7.5 10.5l4.5 4.5 4.5-4.5M4.5 20h15"/>',
    "upload": '<path d="M12 15V4M7.5 8.5L12 4l4.5 4.5M4.5 20h15"/>',
    "external": '<path d="M13 4h7v7M20 4l-9 9M18 13.5V19a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h5.5"/>',
    "paperclip": (
        '<path d="M20 11.5l-8.2 8.2a5.2 5.2 0 01-7.4-7.4l8.5-8.5a3.5 3.5 0 015 5l-8.5 8.5a1.8 1.8 0 01-2.5-2.5l7.6-7.6"/>'
    ),
    "qr": (
        '<rect x="3.5" y="3.5" width="6" height="6" rx="1"/>'
        '<rect x="14.5" y="3.5" width="6" height="6" rx="1"/>'
        '<rect x="3.5" y="14.5" width="6" height="6" rx="1"/>'
        '<path d="M14.5 14.5h2.5v2.5h-2.5zM20.5 14.5v.01M14.5 20.5h6M20.5 17.5h.01M17.5 20.5v.01"/>'
    ),
    "refresh": (
        '<path d="M20 11a8 8 0 00-14.3-4.2L4 8.5M4 4v4.5h4.5"/>'
        '<path d="M4 13a8 8 0 0014.3 4.2L20 15.5M20 20v-4.5h-4.5"/>'
    ),
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "folder": '<path d="M3.5 6.5A1.5 1.5 0 015 5h4.5l2 2.5H19a1.5 1.5 0 011.5 1.5v8.5A1.5 1.5 0 0119 19H5a1.5 1.5 0 01-1.5-1.5z"/>',
    "globe": (
        '<circle cx="12" cy="12" r="8.5"/>'
        '<path d="M3.5 12h17M12 3.5c2.5 2.4 3.8 5.3 3.8 8.5s-1.3 6.1-3.8 8.5c-2.5-2.4-3.8-5.3-3.8-8.5S9.5 5.9 12 3.5z"/>'
    ),
    "user": '<circle cx="12" cy="8" r="3.6"/><path d="M4.5 20.5c1-4 3.8-6 7.5-6s6.5 2 7.5 6"/>',
    "mail": '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3.5 7l8.5 6 8.5-6"/>',
    "phone": '<path d="M6.5 3.5h3l1.5 4L9 9.5a12 12 0 005.5 5.5l2-2 4 1.5v3a2 2 0 01-2.2 2A16.5 16.5 0 014.5 5.7a2 2 0 012-2.2z"/>',
    "home": '<path d="M4 11l8-7 8 7M6 9.5V20h12V9.5"/><path d="M10 20v-5h4v5"/>',
    "calendar": '<rect x="3.5" y="5" width="17" height="15.5" rx="2"/><path d="M3.5 9.5h17M8 3v4M16 3v4"/>',
    "id": (
        '<rect x="3" y="5" width="18" height="14" rx="2"/>'
        '<circle cx="8.5" cy="11" r="2"/><path d="M5.5 16c.5-1.5 1.6-2.2 3-2.2s2.5.7 3 2.2M14 10h4M14 14h3"/>'
    ),
    "folder-open": '<path d="M3.5 7A1.5 1.5 0 015 5.5h4l2 2.5h8a1.5 1.5 0 011.5 1.5v1H6.4L4 17.5V7z"/><path d="M4.2 17.5L6.6 10.5h15L19.2 17.5z"/>',
    "more": '<circle cx="5" cy="12" r="1.3" fill="{color}"/><circle cx="12" cy="12" r="1.3" fill="{color}"/><circle cx="19" cy="12" r="1.3" fill="{color}"/>',
    "alert-circle": '<circle cx="12" cy="12" r="9"/><path d="M12 7.5V13M12 16.5h.01"/>',
    "check-circle": '<circle cx="12" cy="12" r="9"/><path d="M8 12.3l2.8 2.8L16.2 9.5"/>',
    "log-out": '<path d="M9.5 4.5H6A1.5 1.5 0 004.5 6v12A1.5 1.5 0 006 19.5h3.5M15 8l4 4-4 4M19 12H9.5"/>',
    "arrow-right": '<path d="M4.5 12h15M13.5 6l6 6-6 6"/>',
    "arrow-left": '<path d="M19.5 12h-15M10.5 6l-6 6 6 6"/>',
    "chevron-down": '<path d="M6 9.5l6 6 6-6"/>',
    "chevron-right": '<path d="M9.5 6l6 6-6 6"/>',
    "save": (
        '<path d="M5 4h11l3 3v12a1 1 0 01-1 1H6a1 1 0 01-1-1V5a1 1 0 011-1z"/>'
        '<path d="M8 4v5h7V4M8 20v-6h8v6"/>'
    ),
    "scan": (
        '<path d="M4 8.5V5.5A1.5 1.5 0 015.5 4h3M15.5 4h3A1.5 1.5 0 0120 5.5v3M20 15.5v3a1.5 1.5 0 01-1.5 1.5h-3M8.5 20h-3A1.5 1.5 0 014 18.5v-3"/>'
        '<path d="M4 12h16"/>'
    ),
}

_BRAND_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<g fill="none" stroke="{color}" stroke-width="3.4" stroke-linecap="round">'
    '<path d="M32 7a25 25 0 1 1 -21.6 12.5"/>'
    '<path d="M32 15a17 17 0 1 1 -13.5 7.3"/>'
    '<path d="M32 23a9 9 0 1 1 -6.1 2.4"/>'
    "</g>"
    '<circle cx="32" cy="30.5" r="4.4" fill="{color}"/>'
    '<path d="M32 32.5V41" stroke="{color}" stroke-width="4.2" stroke-linecap="round"/>'
    "</svg>"
)


def _svg_document(name: str, color: str) -> bytes:
    body = _PATHS.get(name, _PATHS["info"]).replace("{color}", color)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
        f'stroke="{color}" stroke-width="1.8" stroke-linecap="round" '
        f'stroke-linejoin="round">{body}</svg>'
    ).encode()


@lru_cache(maxsize=512)
def pixmap(name: str, color: str, size: int = 20) -> QPixmap:
    """Render a named icon into a transparent pixmap of ``size`` logical pixels."""
    scale = 2
    result = QPixmap(size * scale, size * scale)
    result.setDevicePixelRatio(scale)
    result.fill(Qt.GlobalColor.transparent)
    painter = QPainter(result)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    try:
        renderer = QSvgRenderer(QByteArray(_svg_document(name, color)))
        renderer.render(painter, QRectF(0, 0, size, size))
    finally:
        painter.end()
    return result


def icon(name: str, color: str, size: int = 20) -> QIcon:
    """Return a QIcon for the named line icon in the given color."""
    return QIcon(pixmap(name, color, size))


@lru_cache(maxsize=32)
def brand_pixmap(size: int = 64, color: str = "#2DD4BF") -> QPixmap:
    """Render the CipherNest 'nest and keyhole' brand mark."""
    scale = 2
    result = QPixmap(size * scale, size * scale)
    result.setDevicePixelRatio(scale)
    result.fill(Qt.GlobalColor.transparent)
    painter = QPainter(result)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    try:
        svg = _BRAND_SVG.format(color=color).encode("utf-8")
        renderer = QSvgRenderer(QByteArray(svg))
        renderer.render(painter, QRectF(0, 0, size, size))
    finally:
        painter.end()
    return result


def brand_icon(size: int = 64, color: str = "#2DD4BF") -> QIcon:
    return QIcon(brand_pixmap(size, color))


def tint(hex_color: str, alpha: float) -> str:
    """Return ``rgba(...)`` text for a ``#RRGGBB`` color with the given opacity."""
    color = QColor(hex_color)
    return f"rgba({color.red()}, {color.green()}, {color.blue()}, {alpha:.3f})"
