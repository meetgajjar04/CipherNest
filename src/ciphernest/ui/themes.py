"""Design tokens, palette, fonts, and the application Qt stylesheet (QSS)."""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Final

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication, QWidget

_WIDGET_ASSETS = Path(__file__).resolve().parent.parent / "assets" / "widgets"


def _widget_asset_url(name: str) -> str:
    """Return an absolute, QSS-safe URL for a packaged widget glyph."""
    return (_WIDGET_ASSETS / name).as_posix()


DARK: Final[dict[str, str]] = {
    "window": "#070D18",
    "content": "#0B1322",
    "surface": "#101B2F",
    "elevated": "#152238",
    "sidebar_a": "#081321",
    "sidebar_b": "#0B1B2B",
    "border": "#20314B",
    "border_strong": "#2C4161",
    "text": "#EAF1FB",
    "text_secondary": "#B7C4D9",
    "text_muted": "#8193AD",
    "accent": "#2DD4BF",
    "accent_hover": "#5EEAD4",
    "accent_pressed": "#14B8A6",
    "on_accent": "#052E2B",
    "accent_soft": "#0E2F33",
    "accent_soft_border": "#1B4A4C",
    "success": "#34D399",
    "success_soft": "#0D2B25",
    "warning": "#FBBF24",
    "warning_soft": "#2E2611",
    "danger": "#F87171",
    "danger_soft": "#311A20",
    "input": "#0B1628",
    "input_border": "#243553",
    "selection": "#134E4A",
    "hover": "#16263F",
    "scroll": "#22344F",
    "scroll_hover": "#33496B",
    "track": "#0E1A2D",
    "is_dark": "1",
}

LIGHT: Final[dict[str, str]] = {
    "window": "#F3F6FA",
    "content": "#F7F9FC",
    "surface": "#FFFFFF",
    "elevated": "#FFFFFF",
    "sidebar_a": "#0B2427",
    "sidebar_b": "#0E3034",
    "border": "#DCE4EE",
    "border_strong": "#C4D0E0",
    "text": "#0F1B2D",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "accent": "#0F766E",
    "accent_hover": "#115E59",
    "accent_pressed": "#0D5F59",
    "on_accent": "#FFFFFF",
    "accent_soft": "#E6F4F2",
    "accent_soft_border": "#B8E1DC",
    "success": "#047857",
    "success_soft": "#E3F5EE",
    "warning": "#B45309",
    "warning_soft": "#FDF3E2",
    "danger": "#DC2626",
    "danger_soft": "#FDECEC",
    "input": "#FFFFFF",
    "input_border": "#CBD6E4",
    "selection": "#CCFBF1",
    "hover": "#EEF3F9",
    "scroll": "#C7D3E2",
    "scroll_hover": "#A9B9CE",
    "track": "#E8EEF6",
    "is_dark": "0",
}

SIDEBAR_TEXT: Final[dict[str, str]] = {
    "sidebar_text": "#DCE7F5",
    "sidebar_muted": "#93A8BD",
    "sidebar_hover": "rgba(255, 255, 255, 0.07)",
    "sidebar_active": "rgba(45, 212, 191, 0.18)",
    "sidebar_active_text": "#8DF2E4",
}

_UI_FONTS = ("Segoe UI Variable Text", "Segoe UI", "Inter", "Ubuntu", "Noto Sans", "DejaVu Sans")
_MONO_FONTS = ("Cascadia Mono", "Consolas", "JetBrains Mono", "DejaVu Sans Mono", "Courier New")

_ACTIVE: dict[str, str] = dict(DARK)


def tokens_for(mode: str) -> dict[str, str]:
    """Return the full token table for ``dark`` or ``light``."""
    base = LIGHT if mode == "light" else DARK
    merged = dict(base)
    merged.update(SIDEBAR_TEXT)
    return merged


def current_tokens() -> dict[str, str]:
    return dict(_ACTIVE)


def pick_font(candidates: tuple[str, ...], *, fallback_point: float = 10.0) -> QFont:
    available = set(QFontDatabase.families())
    for family in candidates:
        if family in available:
            font = QFont(family)
            font.setPointSizeF(fallback_point)
            return font
    font = QFont()
    font.setPointSizeF(fallback_point)
    return font


def ui_font(point_size: float | None = None) -> QFont:
    return pick_font(_UI_FONTS, fallback_point=point_size or 10.0)


def mono_font(point_size: float = 10.0) -> QFont:
    return pick_font(_MONO_FONTS, fallback_point=point_size)


def build_stylesheet(t: dict[str, str]) -> str:
    """Build the application QSS from a token table."""
    variant = "dark" if t.get("is_dark", "1") == "1" else "light"
    check_icon = _widget_asset_url(f"checkbox-check-{variant}.svg")
    chevron_down = _widget_asset_url(f"chevron-down-{variant}.svg")
    chevron_up = _widget_asset_url(f"chevron-up-{variant}.svg")
    return f"""
* {{
    outline: none;
}}
QWidget {{
    color: {t["text"]};
    font-size: 13px;
}}
QMainWindow, QDialog, #AppRoot {{
    background: {t["window"]};
}}
QStackedWidget {{
    background: transparent;
}}
QToolTip {{
    background: {t["elevated"]};
    color: {t["text"]};
    border: 1px solid {t["border_strong"]};
    border-radius: 6px;
    padding: 5px 8px;
}}

/* ---------- Auth screens ---------- */
#AuthRoot {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 {t["window"]}, stop:0.55 {t["content"]}, stop:1 {t["sidebar_b"]});
}}
#BrandPanel {{
    background: transparent;
}}
#AuthCard {{
    background: {t["surface"]};
    border: 1px solid {t["border"]};
    border-radius: 18px;
}}
#BrandName {{
    font-size: 30px;
    font-weight: 700;
    color: {t["text"]};
}}
#BrandTagline {{
    font-size: 15px;
    color: {t["text_secondary"]};
}}
#BrandStatement {{
    font-size: 13px;
    color: {t["text_secondary"]};
}}
#StepChip {{
    color: {t["text_muted"]};
    font-size: 12px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 12px;
    background: transparent;
}}
#StepChip[active="true"] {{
    color: {t["accent"]};
    background: {t["accent_soft"]};
}}

/* ---------- Labels ---------- */
QLabel[role="pageTitle"] {{
    font-size: 25px;
    font-weight: 700;
    color: {t["text"]};
}}
QLabel[role="pageSubtitle"] {{
    font-size: 13px;
    color: {t["text_muted"]};
}}
QLabel[role="cardTitle"] {{
    font-size: 15px;
    font-weight: 600;
    color: {t["text"]};
}}
QLabel[role="sectionTitle"] {{
    font-size: 12px;
    font-weight: 700;
    color: {t["text_muted"]};
    letter-spacing: 0.6px;
}}
QLabel[role="body"] {{
    font-size: 13px;
    color: {t["text_secondary"]};
}}
QLabel[role="muted"] {{
    font-size: 12px;
    color: {t["text_muted"]};
}}
QLabel[role="caption"] {{
    font-size: 11px;
    color: {t["text_muted"]};
}}
QLabel[role="fieldLabel"] {{
    font-size: 12px;
    font-weight: 600;
    color: {t["text_secondary"]};
}}
QLabel[role="value"] {{
    font-size: 14px;
    color: {t["text"]};
}}
QLabel[role="mono"] {{
    font-size: 13px;
    color: {t["text"]};
}}
QLabel[role="error"] {{
    color: {t["danger"]};
    font-size: 12px;
}}
QLabel[role="warning"] {{
    color: {t["warning"]};
    font-size: 12px;
}}
QLabel[role="success"] {{
    color: {t["success"]};
    font-size: 12px;
}}
QLabel[role="accent"] {{
    color: {t["accent"]};
    font-weight: 600;
}}
QLabel[role="statValue"] {{
    font-size: 28px;
    font-weight: 700;
    color: {t["text"]};
}}
QLabel[role="dialogTitle"] {{
    font-size: 18px;
    font-weight: 700;
    color: {t["text"]};
}}
QLabel[role="recoveryKey"] {{
    font-size: 15px;
    font-weight: 600;
    color: {t["accent"]};
    background: {t["accent_soft"]};
    border: 1px solid {t["accent_soft_border"]};
    border-radius: 10px;
    padding: 16px;
}}
QLabel[role="code"] {{
    font-size: 26px;
    font-weight: 700;
    color: {t["text"]};
    letter-spacing: 2px;
}}

/* ---------- Cards & panels ---------- */
QFrame#Card {{
    background: {t["surface"]};
    border: 1px solid {t["border"]};
    border-radius: 16px;
}}
QFrame#SubCard {{
    background: {t["content"]};
    border: 1px solid {t["border"]};
    border-radius: 12px;
}}
QFrame#Sidebar {{
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
        stop:0 {t["sidebar_a"]}, stop:1 {t["sidebar_b"]});
    border: none;
    border-right: 1px solid {t["border"]};
}}
QFrame#TopBar {{
    background: transparent;
    border: none;
}}
QFrame#Divider {{
    background: {t["border"]};
    max-height: 1px;
    min-height: 1px;
    border: none;
}}
QFrame#VerticalDivider {{
    background: {t["border"]};
    max-width: 1px;
    min-width: 1px;
    border: none;
}}
QFrame#InfoBanner {{
    background: {t["accent_soft"]};
    border: 1px solid {t["accent_soft_border"]};
    border-radius: 12px;
}}
QFrame#WarningBanner {{
    background: {t["warning_soft"]};
    border: 1px solid {t["warning"]};
    border-radius: 12px;
}}
QFrame#DangerBanner {{
    background: {t["danger_soft"]};
    border: 1px solid {t["danger"]};
    border-radius: 12px;
}}
QFrame#SuccessBanner {{
    background: {t["success_soft"]};
    border: 1px solid {t["success"]};
    border-radius: 12px;
}}
QFrame#Chip {{
    background: {t["elevated"]};
    border: 1px solid {t["border"]};
    border-radius: 14px;
}}
QFrame#Chip[selected="true"] {{
    background: {t["accent_soft"]};
    border: 1px solid {t["accent"]};
}}
QFrame#Toast {{
    background: {t["elevated"]};
    border: 1px solid {t["border_strong"]};
    border-radius: 18px;
}}
QFrame#ItemRow {{
    background: transparent;
    border: 1px solid transparent;
    border-radius: 12px;
}}
QFrame#ItemRow:hover {{
    background: {t["hover"]};
}}
QFrame#ItemRow[selected="true"] {{
    background: {t["accent_soft"]};
    border: 1px solid {t["accent_soft_border"]};
}}
QFrame#ListRow {{
    background: {t["content"]};
    border: 1px solid {t["border"]};
    border-radius: 12px;
}}
QFrame#SidebarCard {{
    background: {t["sidebar_hover"]};
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
}}

/* ---------- Buttons ---------- */
QPushButton {{
    background: {t["elevated"]};
    color: {t["text"]};
    border: 1px solid {t["border"]};
    border-radius: 10px;
    padding: 8px 14px;
    font-weight: 600;
    min-height: 18px;
}}
QPushButton:hover {{
    background: {t["hover"]};
    border-color: {t["border_strong"]};
}}
QPushButton:pressed {{
    background: {t["border"]};
}}
QPushButton:disabled {{
    color: {t["text_muted"]};
    background: {t["surface"]};
    border-color: {t["border"]};
}}
QPushButton:focus {{
    border: 2px solid {t["accent"]};
}}
QPushButton[variant="primary"] {{
    background: {t["accent"]};
    color: {t["on_accent"]};
    border: 1px solid {t["accent"]};
}}
QPushButton[variant="primary"]:hover {{
    background: {t["accent_hover"]};
    border-color: {t["accent_hover"]};
}}
QPushButton[variant="primary"]:pressed {{
    background: {t["accent_pressed"]};
}}
QPushButton[variant="primary"]:disabled {{
    background: {t["border"]};
    color: {t["text_muted"]};
    border-color: {t["border"]};
}}
QPushButton[variant="danger"] {{
    background: {t["danger_soft"]};
    color: {t["danger"]};
    border: 1px solid {t["danger"]};
}}
QPushButton[variant="danger"]:hover {{
    background: {t["danger"]};
    color: #FFFFFF;
}}
QPushButton[variant="danger"]:disabled {{
    background: {t["surface"]};
    color: {t["text_muted"]};
    border-color: {t["border"]};
}}
QPushButton[variant="ghost"] {{
    background: transparent;
    border: 1px solid transparent;
    color: {t["text_secondary"]};
}}
QPushButton[variant="ghost"]:hover {{
    background: {t["hover"]};
    color: {t["text"]};
}}
QPushButton[variant="soft"] {{
    background: {t["accent_soft"]};
    color: {t["accent"]};
    border: 1px solid {t["accent_soft_border"]};
}}
QPushButton[variant="soft"]:hover {{
    border-color: {t["accent"]};
}}
QPushButton[variant="link"] {{
    background: transparent;
    border: none;
    color: {t["accent"]};
    padding: 4px 2px;
    font-weight: 600;
    text-align: left;
}}
QPushButton[variant="link"]:hover {{
    color: {t["accent_hover"]};
    text-decoration: underline;
}}
QPushButton[variant="icon"] {{
    background: transparent;
    border: 1px solid transparent;
    border-radius: 10px;
    padding: 6px;
    min-width: 28px;
    max-width: 34px;
    min-height: 28px;
    max-height: 34px;
}}
QPushButton[variant="icon"]:hover {{
    background: {t["hover"]};
    border-color: {t["border"]};
}}
QPushButton[variant="chip"] {{
    background: transparent;
    color: {t["text_secondary"]};
    border: 1px solid {t["border"]};
    border-radius: 14px;
    padding: 5px 12px;
    font-size: 12px;
    font-weight: 600;
    min-height: 16px;
}}
QPushButton[variant="chip"]:hover {{
    background: {t["hover"]};
}}
QPushButton[variant="chip"]:checked {{
    background: {t["accent_soft"]};
    color: {t["accent"]};
    border-color: {t["accent"]};
}}
QPushButton[variant="segment"] {{
    background: transparent;
    border: 1px solid transparent;
    border-radius: 9px;
    padding: 8px 18px;
    color: {t["text_secondary"]};
}}
QPushButton[variant="segment"]:checked {{
    background: {t["surface"]};
    color: {t["text"]};
    border-color: {t["border"]};
}}
QPushButton[variant="segmented"] {{
    background: {t["elevated"]};
}}
QPushButton[variant="tab"] {{
    background: transparent;
    border: none;
    border-radius: 9px;
    padding: 9px 14px;
    color: {t["text_muted"]};
    text-align: left;
}}
QPushButton[variant="tab"]:hover {{
    background: {t["hover"]};
    color: {t["text"]};
}}
QPushButton[variant="tab"]:checked {{
    background: {t["accent_soft"]};
    color: {t["accent"]};
}}
QPushButton[nav="true"] {{
    background: transparent;
    border: none;
    border-radius: 10px;
    color: {t["sidebar_text"]};
    text-align: left;
    padding: 10px 14px;
    font-weight: 500;
}}
QPushButton[nav="true"]:hover {{
    background: {t["sidebar_hover"]};
    color: #FFFFFF;
}}
QPushButton[nav="true"][active="true"] {{
    background: {t["sidebar_active"]};
    color: {t["sidebar_active_text"]};
    font-weight: 700;
}}
QPushButton#LockButton {{
    background: {t["sidebar_hover"]};
    color: {t["sidebar_text"]};
    border: 1px solid rgba(255, 255, 255, 0.10);
}}
QPushButton#LockButton:hover {{
    background: {t["sidebar_active"]};
    color: {t["sidebar_active_text"]};
    border-color: {t["sidebar_active_text"]};
}}

/* ---------- Inputs ---------- */
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox {{
    background: {t["input"]};
    color: {t["text"]};
    border: 1px solid {t["input_border"]};
    border-radius: 10px;
    padding: 8px 10px;
    selection-background-color: {t["selection"]};
    selection-color: {t["text"]};
}}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {{
    border: 2px solid {t["accent"]};
    padding: 7px 9px;
}}
QLineEdit:disabled, QPlainTextEdit:disabled, QSpinBox:disabled, QComboBox:disabled {{
    color: {t["text_muted"]};
    background: {t["surface"]};
}}
QLineEdit[error="true"], QPlainTextEdit[error="true"] {{
    border: 1px solid {t["danger"]};
}}
QLineEdit {{
    min-height: 20px;
}}
QPlainTextEdit, QTextEdit {{
    padding: 8px;
}}
QComboBox {{
    padding-right: 28px;
}}
QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: top right;
    border: none;
    background: transparent;
    width: 28px;
}}
QComboBox::down-arrow {{
    image: url({chevron_down});
    width: 12px;
    height: 12px;
}}
QComboBox QAbstractItemView {{
    background: {t["surface"]};
    color: {t["text"]};
    border: 1px solid {t["border_strong"]};
    border-radius: 8px;
    selection-background-color: {t["accent_soft"]};
    selection-color: {t["accent"]};
    outline: none;
    padding: 4px;
}}
QSpinBox {{
    padding-right: 26px;
}}
QSpinBox::up-button {{
    subcontrol-origin: border;
    subcontrol-position: top right;
    width: 20px;
    margin: 3px 3px 0 0;
    border: none;
    background: transparent;
}}
QSpinBox::down-button {{
    subcontrol-origin: border;
    subcontrol-position: bottom right;
    width: 20px;
    margin: 0 3px 3px 0;
    border: none;
    background: transparent;
}}
QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
    background: {t["hover"]};
    border-radius: 4px;
}}
QSpinBox::up-arrow {{
    image: url({chevron_up});
    width: 9px;
    height: 9px;
}}
QSpinBox::down-arrow {{
    image: url({chevron_down});
    width: 9px;
    height: 9px;
}}
QCheckBox {{
    color: {t["text_secondary"]};
    spacing: 8px;
    font-size: 13px;
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    border: 1px solid {t["border_strong"]};
    border-radius: 4px;
    background: {t["input"]};
}}
QCheckBox::indicator:hover {{
    border-color: {t["accent"]};
}}
QCheckBox::indicator:checked {{
    background: {t["accent"]};
    border-color: {t["accent"]};
    image: url({check_icon});
}}
QCheckBox::indicator:checked:hover {{
    background: {t["accent_hover"]};
    border-color: {t["accent_hover"]};
}}
QCheckBox::indicator:disabled {{
    background: {t["surface"]};
    border-color: {t["border"]};
}}
QCheckBox::indicator:checked:disabled {{
    background: {t["border"]};
    border-color: {t["border"]};
}}
QCheckBox:disabled {{
    color: {t["text_muted"]};
}}
QRadioButton {{
    color: {t["text_secondary"]};
    spacing: 8px;
}}
QPushButton#RevealButton {{
    background: transparent;
    border: none;
    padding: 4px;
    min-width: 24px;
    max-width: 28px;
    min-height: 24px;
    max-height: 28px;
    border-radius: 8px;
}}
QPushButton#RevealButton:hover {{
    background: {t["hover"]};
}}

/* ---------- Scroll areas ---------- */
QScrollArea {{
    background: transparent;
    border: none;
}}
QScrollArea > QWidget > QWidget {{
    background: transparent;
}}
QAbstractScrollArea::corner {{
    background: transparent;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: {t["scroll"]};
    border-radius: 4px;
    min-height: 28px;
}}
QScrollBar::handle:vertical:hover {{
    background: {t["scroll_hover"]};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: transparent;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: {t["scroll"]};
    border-radius: 4px;
    min-width: 28px;
}}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0;
}}

/* ---------- Progress ---------- */
QProgressBar {{
    background: {t["track"]};
    border: none;
    border-radius: 4px;
    max-height: 8px;
    min-height: 8px;
    text-align: center;
}}
QProgressBar::chunk {{
    background: {t["accent"]};
    border-radius: 4px;
}}

/* ---------- Menus ---------- */
QMenu {{
    background: {t["surface"]};
    color: {t["text"]};
    border: 1px solid {t["border_strong"]};
    border-radius: 10px;
    padding: 6px;
}}
QMenu::item {{
    padding: 7px 18px;
    border-radius: 6px;
}}
QMenu::item:selected {{
    background: {t["accent_soft"]};
    color: {t["accent"]};
}}
QSplitter::handle {{
    background: transparent;
    width: 10px;
}}
"""


def apply_palette(app: QApplication, t: dict[str, str]) -> None:
    palette = QPalette()
    window = QColor(t["window"])
    text = QColor(t["text"])
    muted = QColor(t["text_muted"])
    palette.setColor(QPalette.ColorRole.Window, QColor(t["window"]))
    palette.setColor(QPalette.ColorRole.WindowText, text)
    palette.setColor(QPalette.ColorRole.Base, QColor(t["input"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(t["surface"]))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(t["elevated"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, text)
    palette.setColor(QPalette.ColorRole.Text, text)
    palette.setColor(QPalette.ColorRole.PlaceholderText, muted)
    palette.setColor(QPalette.ColorRole.Button, QColor(t["elevated"]))
    palette.setColor(QPalette.ColorRole.ButtonText, text)
    palette.setColor(QPalette.ColorRole.BrightText, QColor(t["danger"]))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(t["accent"]))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(t["on_accent"]))
    palette.setColor(QPalette.ColorRole.Link, QColor(t["accent"]))
    for role in (
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.Text,
        QPalette.ColorRole.ButtonText,
    ):
        palette.setColor(QPalette.ColorGroup.Disabled, role, muted)
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Base, window)
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Button, window)
    app.setPalette(palette)


def resolve_mode(app: QApplication | None, preference: str) -> str:
    """Resolve ``dark``/``light``/``system`` to the concrete theme name."""
    if preference in ("dark", "light"):
        return preference
    if app is not None:
        try:
            hints = app.styleHints()
            scheme = hints.colorScheme()
            from PySide6.QtCore import Qt

            if scheme == Qt.ColorScheme.Light:
                return "light"
        except (AttributeError, RuntimeError):
            pass
    return "dark"


def apply_theme(app: QApplication, preference: str) -> str:
    """Apply the chosen theme to the whole application; returns the concrete mode."""
    global _ACTIVE
    mode = resolve_mode(app, preference)
    t = tokens_for(mode)
    _ACTIVE = dict(t)
    with contextlib.suppress(RuntimeError):
        app.setStyle("Fusion")
    apply_palette(app, t)
    font = ui_font()
    app.setFont(font)
    app.setStyleSheet(build_stylesheet(t))
    return mode


def repolish(widget: QWidget) -> None:
    """Re-evaluate dynamic-property selectors for a widget and its children."""
    style = widget.style()
    if style is None:
        return
    style.unpolish(widget)
    style.polish(widget)
    widget.update()
