"""Qt clipboard adapter for ``ClipboardManager`` (UI process only)."""

from __future__ import annotations

from PySide6.QtGui import QGuiApplication


class QtClipboardBackend:
    """Thin protocol adapter over the application clipboard."""

    def set_text(self, text: str) -> None:
        clipboard = QGuiApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)

    def text(self) -> str:
        clipboard = QGuiApplication.clipboard()
        return clipboard.text() if clipboard is not None else ""

    def clear(self) -> None:
        clipboard = QGuiApplication.clipboard()
        if clipboard is not None:
            clipboard.clear()
