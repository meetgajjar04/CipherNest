"""Reusable CipherNest widgets: cards, banners, fields, meters, toggles, toasts."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QEvent, QObject, QRectF, QSize, Qt, QTimer
from PySide6.QtGui import QColor, QFont, QPainter, QPaintEvent, QPen, QResizeEvent
from PySide6.QtWidgets import (
    QAbstractButton,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ciphernest.security.strength import StrengthResult
from ciphernest.ui import icons
from ciphernest.ui.themes import current_tokens, mono_font, repolish


# --------------------------------------------------------------------------- factories
def make_label(
    text: str = "",
    role: str = "body",
    *,
    wrap: bool = False,
    selectable: bool = False,
    mono: bool = False,
    parent: QWidget | None = None,
) -> QLabel:
    label = QLabel(text, parent)
    label.setProperty("role", role)
    label.setTextFormat(Qt.TextFormat.PlainText)
    if wrap:
        label.setWordWrap(True)
    if selectable:
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if mono:
        label.setFont(mono_font())
    return label


class ElidedLabel(QLabel):
    """Single-line label that ellipsizes overflow instead of clipping it."""

    def __init__(
        self,
        text: str = "",
        role: str = "body",
        *,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._full_text = text
        self.setProperty("role", role)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self._apply_elide()

    def full_text(self) -> str:
        return self._full_text

    def setText(self, text: str) -> None:
        self._full_text = text
        self._apply_elide()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._apply_elide()

    def _apply_elide(self) -> None:
        width = max(0, self.width() - 1)
        elided = self.fontMetrics().elidedText(self._full_text, Qt.TextElideMode.ElideRight, width)
        if elided != super().text():
            super().setText(elided)


def set_role(label: QLabel, role: str) -> None:
    label.setProperty("role", role)
    repolish(label)


def make_button(
    text: str,
    *,
    variant: str = "",
    icon_name: str | None = None,
    tooltip: str | None = None,
    on_click: Callable[[], Any] | None = None,
    parent: QWidget | None = None,
) -> QPushButton:
    button = QPushButton(text, parent)
    if variant:
        button.setProperty("variant", variant)
    if icon_name:
        color = current_tokens()["on_accent"] if variant == "primary" else current_tokens()["text"]
        button.setIcon(icons.icon(icon_name, color, 16))
        button.setIconSize(QSize(16, 16))
    if tooltip:
        button.setToolTip(tooltip)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    if on_click is not None:
        button.clicked.connect(lambda _checked=False: on_click())
    return button


class IconButton(QPushButton):
    """Square, icon-only button with an accessible name and tooltip."""

    def __init__(
        self,
        icon_name: str,
        tooltip: str,
        *,
        color: str | None = None,
        size: int = 18,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setProperty("variant", "icon")
        self._icon_size = size
        self.setIconSize(QSize(size, size))
        self.set_tooltip_and_icon(icon_name, tooltip, color)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_tooltip_and_icon(self, icon_name: str, tooltip: str, color: str | None = None) -> None:
        tint = color or current_tokens()["text_secondary"]
        self.setIcon(icons.icon(icon_name, tint, self._icon_size))
        self.setToolTip(tooltip)
        self.setAccessibleName(tooltip)

    def update_icon(
        self, icon_name: str, tooltip: str | None = None, color: str | None = None
    ) -> None:
        self.set_tooltip_and_icon(icon_name, tooltip or self.toolTip(), color)

    def lock(self) -> None:
        self.setEnabled(False)


def labeled(text: str, widget: QWidget, *, hint: str | None = None) -> QWidget:
    """Stack a small field label above a widget, optionally with helper text."""
    box = QWidget()
    row = QVBoxLayout(box)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(5)
    label = make_label(text, "fieldLabel")
    row.addWidget(label)
    row.addWidget(widget)
    if hint:
        row.addWidget(make_label(hint, "muted", wrap=True))
    return box


def clear_layout(layout: QLayout | None) -> None:
    """Remove and delete every widget/layout item under a Qt layout."""
    if layout is None:
        return
    while layout.count():
        item = layout.takeAt(0)
        if item is None:
            break
        widget = item.widget()
        child = item.layout()
        if widget is not None:
            widget.setParent(None)
            widget.deleteLater()
        elif child is not None:
            clear_layout(child)


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("Divider")
    line.setFixedHeight(1)
    return line


def vspacer() -> QWidget:
    spacer = QWidget()
    spacer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
    return spacer


def card_layout(widget: QWidget) -> QVBoxLayout | None:
    layout = widget.layout()
    assert layout is None or isinstance(layout, QVBoxLayout)
    return layout


# --------------------------------------------------------------------------- containers
class Card(QFrame):
    """Rounded surface panel with a vertical layout."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        sub: bool = False,
        margins: tuple[int, int, int, int] = (20, 18, 20, 18),
        spacing: int = 12,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("SubCard" if sub else "Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(*margins)
        self.body.setSpacing(spacing)


class Banner(QFrame):
    """Inline informational banner with an icon."""

    def __init__(self, text: str = "", kind: str = "info", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._kind = kind
        self.setObjectName(
            {
                "info": "InfoBanner",
                "warning": "WarningBanner",
                "danger": "DangerBanner",
                "success": "SuccessBanner",
            }.get(kind, "InfoBanner")
        )
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 11, 14, 11)
        row.setSpacing(10)
        self._icon = QLabel()
        self._icon.setFixedSize(20, 20)
        self._icon.setAlignment(Qt.AlignmentFlag.AlignTop)
        row.addWidget(self._icon)
        self._label = make_label(text, "body", wrap=True)
        self._label.setStyleSheet("background: transparent;")
        row.addWidget(self._label, 1)
        self._render()

    def _render(self) -> None:
        t = current_tokens()
        spec = {
            "info": ("info", t["accent"]),
            "warning": ("warning", t["warning"]),
            "danger": ("alert-circle", t["danger"]),
            "success": ("check-circle", t["success"]),
        }
        name, color = spec.get(self._kind, spec["info"])
        self._icon.setPixmap(icons.pixmap(name, color, 18))
        color = t["danger"] if self._kind == "danger" else t["text"]
        self._label.setStyleSheet(f"background: transparent; color: {color};")

    def set_text(self, text: str, kind: str | None = None) -> None:
        if kind is not None and kind != self._kind:
            self._kind = kind
            self.setObjectName(
                {
                    "info": "InfoBanner",
                    "warning": "WarningBanner",
                    "danger": "DangerBanner",
                    "success": "SuccessBanner",
                }.get(kind, "InfoBanner")
            )
            repolish(self)
            self._render()
        self._label.setText(text)
        self.setVisible(bool(text))


class EmptyState(QWidget):
    """Centered empty-state panel with optional primary action."""

    def __init__(
        self,
        icon_name: str,
        title: str,
        body: str = "",
        *,
        action_text: str | None = None,
        on_action: Callable[[], Any] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.addStretch(1)
        t = current_tokens()
        holder = QFrame()
        holder.setFixedSize(64, 64)
        holder.setStyleSheet(
            f"background: {t['accent_soft']}; border: 1px solid {t['accent_soft_border']}; "
            "border-radius: 20px;"
        )
        holder_layout = QVBoxLayout(holder)
        holder_layout.setContentsMargins(0, 0, 0, 0)
        glyph = QLabel()
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        glyph.setPixmap(icons.pixmap(icon_name, t["accent"], 28))
        holder_layout.addWidget(glyph)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(holder)
        row.addStretch(1)
        outer.addLayout(row)
        outer.addSpacing(12)
        self.title_label = make_label(title, "cardTitle")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title_label.setWordWrap(True)
        outer.addWidget(self.title_label)
        self.body_label = make_label(body, "muted", wrap=True)
        self.body_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        outer.addWidget(self.body_label)
        if action_text and on_action is not None:
            outer.addSpacing(6)
            button_row = QHBoxLayout()
            button_row.addStretch(1)
            self.action_button = make_button(action_text, variant="primary", on_click=on_action)
            button_row.addWidget(self.action_button)
            button_row.addStretch(1)
            outer.addLayout(button_row)
        outer.addStretch(1)

    def set_text(self, title: str, body: str = "") -> None:
        self.title_label.setText(title)
        self.body_label.setText(body)
        self.body_label.setVisible(bool(body))


# --------------------------------------------------------------------------- inputs
class PasswordField(QLineEdit):
    """Masked line edit with an explicit reveal toggle."""

    def __init__(self, placeholder: str = "", *, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setEchoMode(QLineEdit.EchoMode.Password)
        self.setPlaceholderText(placeholder)
        self._action = self.addAction(
            icons.icon("eye", current_tokens()["text_muted"], 18),
            QLineEdit.ActionPosition.TrailingPosition,
        )
        self._action.setToolTip("Show characters")
        self._action.triggered.connect(self.toggle_reveal)
        self._visible = False

    @property
    def revealed(self) -> bool:
        return self._visible

    def set_revealed(self, visible: bool) -> None:
        self._visible = visible
        self.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
        color = current_tokens()["accent"] if visible else current_tokens()["text_muted"]
        self._action.setIcon(icons.icon("eye-off" if visible else "eye", color, 18))
        self._action.setToolTip("Hide characters" if visible else "Show characters")

    def toggle_reveal(self) -> None:
        self.set_revealed(not self._visible)

    def hide_value(self) -> None:
        self.set_revealed(False)

    def clear_secret(self) -> None:
        self.clear()
        self.set_revealed(False)


def make_search_field(placeholder: str = "Search itemsâ€¦  (Ctrl+K)") -> QLineEdit:
    field = QLineEdit()
    field.setObjectName("SearchField")
    field.setPlaceholderText(placeholder)
    field.setClearButtonEnabled(True)
    field.addAction(
        icons.icon("search", current_tokens()["text_muted"], 18),
        QLineEdit.ActionPosition.LeadingPosition,
    )
    field.setMinimumWidth(260)
    field.setMaximumWidth(420)
    return field


def make_spin(minimum: int, maximum: int, value: int, *, suffix: str = "") -> QSpinBox:
    spin = QSpinBox()
    spin.setRange(minimum, maximum)
    spin.setValue(value)
    if suffix:
        spin.setSuffix(suffix)
    spin.setMinimumWidth(110)
    return spin


def make_combo(items: list[tuple[str, Any]], *, current: Any = None) -> QComboBox:
    combo = QComboBox()
    for label, value in items:
        combo.addItem(label, value)
    if current is not None:
        index = combo.findData(current)
        if index >= 0:
            combo.setCurrentIndex(index)
    return combo


class ToggleSwitch(QAbstractButton):
    """Keyboard-operable painted on/off switch."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setFixedSize(46, 26)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.toggled.connect(lambda _checked: self.update())

    def sizeHint(self) -> QSize:
        return QSize(46, 26)

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = current_tokens()
        checked = self.isChecked()
        track = QRectF(1, 1, self.width() - 2, self.height() - 2)
        painter.setPen(QPen(QColor(t["accent"] if checked else t["border_strong"]), 1.4))
        painter.setBrush(QColor(t["accent"] if checked else t["track"]))
        painter.drawRoundedRect(track, track.height() / 2, track.height() / 2)
        knob = self.height() - 8
        x = self.width() - knob - 4 if checked else 4.0
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(t["on_accent"] if checked else t["text_secondary"]))
        painter.drawEllipse(QRectF(x, 4, knob, knob))
        if self.hasFocus():
            painter.setPen(QPen(QColor(t["accent"]), 2))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawRoundedRect(
                track.adjusted(-0.5, -0.5, 0.5, 0.5), track.height() / 2, track.height() / 2
            )
        painter.end()


class StrengthMeter(QWidget):
    """Four-segment zxcvbn strength bar with a text equivalent."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score: int | None = None
        self._label = "Enter a password"
        self.setMinimumHeight(24)
        self.setMinimumWidth(220)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setAccessibleName("Password strength")

    @property
    def label_text(self) -> str:
        return self._label

    def set_strength(self, result: StrengthResult | None) -> None:
        if result is None:
            self._score = None
            self._label = "Enter a password"
        else:
            self._score = result.score
            self._label = result.label
        if result is not None and result.warning:
            self.setAccessibleDescription(result.warning)
        self.setAccessibleName(f"Password strength: {self._label}")
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = current_tokens()
        gap = 6.0
        label_width = 118.0
        bar_area = max(40.0, self.width() - label_width - 12)
        bar_width = (bar_area - gap * 3) / 4
        filled = 0 if self._score is None else self._score + 1
        color = t["text_muted"]
        if self._score is not None:
            color = [t["danger"], t["danger"], t["warning"], t["success"], t["success"]][
                self._score
            ]
        for index in range(4):
            rect = QRectF(0, (self.height() - 6) / 2, bar_width, 6)
            rect.moveLeft(index * (bar_width + gap))
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(color if index < filled else t["track"]))
            painter.drawRoundedRect(rect, 3, 3)
        painter.setPen(QColor(color if self._score is not None else t["text_muted"]))
        font = QFont(self.font())
        font.setPointSizeF(9.0)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.drawText(
            QRectF(self.width() - label_width, 0, label_width, self.height()),
            int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
            self._label,
        )
        painter.end()


class ScoreRing(QWidget):
    """Painted circular score gauge (0â€“100) with rating text inside."""

    def __init__(self, size: int = 150, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score = 100
        self._rating = "Excellent"
        self._size = size
        self.setFixedSize(size, size)
        self.setAccessibleName("Security score 100 out of 100, Excellent")

    def set_score(self, score: int, rating: str) -> None:
        self._score = max(0, min(100, int(score)))
        self._rating = rating
        self.setAccessibleName(f"Security score {self._score} out of 100, {rating}")
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        t = current_tokens()
        thickness = 11.0
        rect = QRectF(
            thickness / 2 + 2,
            thickness / 2 + 2,
            self.width() - thickness - 4,
            self.height() - thickness - 4,
        )
        painter.setPen(
            QPen(QColor(t["track"]), thickness, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        )
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawArc(rect, 0, 360 * 16)
        if self._score >= 75:
            color = t["success"]
        elif self._score >= 50:
            color = t["warning"]
        else:
            color = t["danger"]
        painter.setPen(
            QPen(QColor(color), thickness, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        )
        span = int(-round(360 * 16 * (self._score / 100.0)))
        if self._score > 0:
            painter.drawArc(rect, 90 * 16, span)
        number_font = QFont(self.font())
        number_font.setPointSizeF(self._size * 0.20)
        number_font.setWeight(QFont.Weight.Bold)
        painter.setFont(number_font)
        painter.setPen(QColor(t["text"]))
        painter.drawText(
            QRectF(0, self._size * 0.16, self._size, self._size * 0.42),
            int(Qt.AlignmentFlag.AlignCenter),
            str(self._score),
        )
        caption_font = QFont(self.font())
        caption_font.setPointSizeF(8.0)
        painter.setFont(caption_font)
        painter.setPen(QColor(t["text_muted"]))
        painter.drawText(
            QRectF(0, self._size * 0.56, self._size, 16),
            int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop),
            "out of 100",
        )
        rating_font = QFont(self.font())
        rating_font.setPointSizeF(9.0)
        rating_font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(rating_font)
        painter.setPen(QColor(color))
        painter.drawText(
            QRectF(0, self._size * 0.68, self._size, 20),
            int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop),
            self._rating,
        )
        painter.end()


# --------------------------------------------------------------------------- dialogs base
class AppDialog(QDialog):
    """Consistent modal dialog frame: title, content column, action row."""

    def __init__(self, parent: QWidget | None, title: str, *, width: int = 500) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(width)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(14)
        self.title_label = make_label(title, "dialogTitle")
        outer.addWidget(self.title_label)
        self.content = QVBoxLayout()
        self.content.setSpacing(12)
        outer.addLayout(self.content)
        self.footer = QHBoxLayout()
        self.footer.setSpacing(10)
        self.footer.addStretch(1)
        outer.addLayout(self.footer)


# --------------------------------------------------------------------------- toasts
class Toast(QFrame):
    def __init__(self, message: str, kind: str, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("Toast")
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 9, 16, 9)
        row.setSpacing(8)
        t = current_tokens()
        spec = {
            "info": ("check-circle", t["accent"]),
            "success": ("check-circle", t["success"]),
            "warning": ("warning", t["warning"]),
            "danger": ("alert-circle", t["danger"]),
        }
        name, color = spec.get(kind, spec["info"])
        glyph = QLabel()
        glyph.setPixmap(icons.pixmap(name, color, 16))
        row.addWidget(glyph)
        label = make_label(message, "body")
        label.setStyleSheet(f"background: transparent; color: {t['text']};")
        row.addWidget(label)
        self.setStyleSheet(
            f"QFrame#Toast {{ background: {t['elevated']}; border: 1px solid {t['border_strong']}; "
            "border-radius: 18px; }"
        )


class ToastManager(QObject):
    """Bottom-right, non-secret toast notifications parented to a host widget."""

    def __init__(self, host: QWidget) -> None:
        super().__init__(host)
        self._host = host
        self._toasts: list[Toast] = []
        host.installEventFilter(self)

    def show(self, message: str, kind: str = "info", *, msec: int = 3200) -> None:
        if not message:
            return
        toast = Toast(message, kind, self._host)
        toast.adjustSize()
        toast.show()
        toast.raise_()
        self._toasts.append(toast)
        self._reposition()
        # Own the timer so it is destroyed with the host window; a bare
        # QTimer.singleShot lambda would later fire against a deleted toast.
        timer = QTimer(self)
        timer.setSingleShot(True)
        timer.timeout.connect(lambda t=toast, tm=timer: self._dismiss(t, tm))
        timer.start(msec)

    def _dismiss(self, toast: Toast, timer: QTimer | None = None) -> None:
        if timer is not None:
            timer.stop()
            timer.deleteLater()
        if toast in self._toasts:
            self._toasts.remove(toast)
        with contextlib.suppress(RuntimeError):
            toast.hide()
            toast.deleteLater()
        self._reposition()

    def _reposition(self) -> None:
        toasts = [toast for toast in self._toasts if toast.isVisible()]
        bottom = self._host.height() - 22
        for toast in reversed(toasts):
            width = min(toast.sizeHint().width(), max(200, self._host.width() - 48))
            toast.setFixedWidth(width)
            toast.adjustSize()
            x = max(12, self._host.width() - toast.width() - 24)
            bottom -= toast.height()
            toast.move(x, max(12, bottom))
            bottom -= 8

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if watched is self._host and event.type() in (QEvent.Type.Resize, QEvent.Type.Show):
            self._reposition()
        return super().eventFilter(watched, event)
