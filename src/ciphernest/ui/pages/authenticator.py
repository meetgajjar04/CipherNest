"""Authenticator page: live TOTP codes for every record that carries a TOTP config."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.errors import CipherNestError
from ciphernest.security.totp import generate_totp
from ciphernest.services.controller import ApplicationController
from ciphernest.services.vault import TotpEntry
from ciphernest.ui.components import (
    Card,
    EmptyState,
    clear_layout,
    make_button,
    make_label,
)
from ciphernest.ui.format import RECORD_TYPE_LABELS
from ciphernest.ui.pages.editor import RecordEditorDialog
from ciphernest.ui.pages.items import format_totp_code
from ciphernest.ui.themes import mono_font
from ciphernest.ui.worker import error_message


class AuthenticatorPage(QWidget):
    """Grid of authenticator cards refreshed every 250 ms."""

    def __init__(
        self,
        controller: ApplicationController,
        *,
        copy_secret: Callable[[str, str], None],
        toast: Callable[..., None],
        on_changed: Callable[[], None],
        open_item: Callable[[str], None],
    ) -> None:
        super().__init__()
        self.controller = controller
        self.copy_secret = copy_secret
        self.toast = toast
        self.on_changed = on_changed
        self.open_item = open_item
        self._cards: list[dict[str, Any]] = []
        self._build_ui()
        self._timer = QTimer(self)
        self._timer.setInterval(250)
        self._timer.timeout.connect(self._tick)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 8, 28, 18)
        root.setSpacing(12)
        head = QHBoxLayout()
        head.setSpacing(12)
        info = QVBoxLayout()
        info.setSpacing(2)
        info.addWidget(
            make_label(
                "Time-based one-time codes generated offline on this device. "
                "Codes refresh every period.",
                "body",
                wrap=True,
            )
        )
        head.addLayout(info, 1)
        self.add_button = make_button(
            "Add TOTP", variant="primary", icon_name="plus", on_click=self._add_totp
        )
        head.addWidget(self.add_button, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(head)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.host = QWidget()
        self.grid = QGridLayout(self.host)
        self.grid.setContentsMargins(0, 0, 8, 0)
        self.grid.setHorizontalSpacing(16)
        self.grid.setVerticalSpacing(16)
        self.grid.setColumnStretch(0, 1)
        self.grid.setColumnStretch(1, 1)
        scroll.setWidget(self.host)
        root.addWidget(scroll, 1)

    # ------------------------------------------------------------------ lifecycle
    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        self._timer.start()

    def hideEvent(self, event: Any) -> None:
        self._timer.stop()
        super().hideEvent(event)

    def leave(self) -> None:
        self._timer.stop()

    def clear_sensitive_state(self) -> None:
        """Remove every displayed code on vault lock."""
        self._timer.stop()
        self._cards.clear()
        clear_layout(self.grid)
        self.grid.addWidget(
            EmptyState("lock", "Vault locked", "Unlock to see authenticator codes."), 0, 0, 1, 2
        )

    def current_codes(self) -> dict[str, str]:
        """Return record_id -> displayed grouped code (test helper)."""
        return {str(card["entry"].record_id): str(card["code"].text()) for card in self._cards}

    # ------------------------------------------------------------------ data
    def _add_totp(self) -> None:
        def submit(record: Any) -> Any:
            created = self.controller.require_session().vault.create_record(record)
            self.toast("Authenticator added.", "success")
            self.on_changed()
            self.refresh()
            return created

        dialog = RecordEditorDialog(self, on_submit=submit, default_type="totp")
        dialog.exec()

    def refresh(self) -> None:
        """Reload TOTP entries from the unlocked vault and rebuild cards."""
        try:
            entries: list[TotpEntry] = self.controller.require_session().vault.totp_entries()
        except Exception as exc:
            self._cards.clear()
            clear_layout(self.grid)
            self.grid.addWidget(
                EmptyState("alert-circle", "Authenticator unavailable", error_message(exc)),
                0,
                0,
                1,
                2,
            )
            return
        clear_layout(self.grid)
        self._cards.clear()
        if not entries:
            self.grid.addWidget(
                EmptyState(
                    "totp",
                    "No authenticator codes yet",
                    "Add a TOTP entry here, or enable the authenticator option on any login. "
                    "CipherNest reads QR images and generates codes entirely offline.",
                    action_text="Add TOTP",
                    on_action=self._add_totp,
                ),
                0,
                0,
                1,
                2,
            )
            return
        for index, entry in enumerate(entries):
            card = self._build_card(entry)
            self.grid.addWidget(card, index // 2, index % 2)
            self._cards.append({"entry": entry, "card": card, **self._widgets})
        self.grid.setRowStretch(len(entries) // 2 + 1, 1)
        self._tick()

    def _build_card(self, entry: TotpEntry) -> Card:
        config = entry.config
        card = Card(margins=(18, 16, 18, 16), spacing=8)
        heading = config.issuer or entry.title
        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        title = make_label(heading, "cardTitle")
        title.setToolTip(heading)
        title_row.addWidget(title, 1)
        badge = make_label("TOTP", "accent")
        title_row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        card.body.addLayout(title_row)
        sub_parts = []
        if config.account:
            sub_parts.append(config.account)
        if entry.title and entry.title != heading:
            sub_parts.append(entry.title)
        if not sub_parts:
            sub_parts.append(RECORD_TYPE_LABELS.get("totp", "Authenticator"))
        card.body.addWidget(make_label(" · ".join(sub_parts), "muted"))
        code_row = QHBoxLayout()
        code_row.setSpacing(12)
        code_label = make_label("——— ———", "code")
        code_label.setFont(mono_font(26.0))
        code_row.addWidget(code_label)
        code_row.addStretch(1)
        copy_button = make_button(
            "Copy",
            variant="soft",
            icon_name="copy",
            on_click=lambda: self._copy_card(code_label),
        )
        code_row.addWidget(copy_button, 0, Qt.AlignmentFlag.AlignVCenter)
        card.body.addLayout(code_row)
        progress = QProgressBar()
        progress.setRange(0, 1000)
        progress.setTextVisible(False)
        progress.setFixedHeight(8)
        card.body.addWidget(progress)
        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        remaining = make_label("", "muted")
        bottom.addWidget(remaining)
        bottom.addStretch(1)
        open_button = make_button(
            "Open item",
            variant="link",
            on_click=lambda: self.open_item(entry.record_id),
        )
        bottom.addWidget(open_button)
        card.body.addLayout(bottom)
        self._widgets = {
            "code": code_label,
            "progress": progress,
            "remaining": remaining,
        }
        return card

    def _copy_card(self, code_label: QLabel) -> None:
        code = code_label.text().replace(" ", "")
        if not code or "—" in code or code == "Unavailable":
            self.toast("No code is available right now.", "warning")
            return
        self.copy_secret(code, "Authenticator code")

    # ------------------------------------------------------------------ ticking
    def _tick(self) -> None:
        for card in self._cards:
            entry: TotpEntry = card["entry"]
            code_label: QLabel = card["code"]
            progress: QProgressBar = card["progress"]
            remaining: QLabel = card["remaining"]
            try:
                result = generate_totp(entry.config)
            except (ValueError, CipherNestError):
                code_label.setText("Unavailable")
                progress.setValue(0)
                remaining.setText("Check this item's authenticator secret.")
                continue
            code_label.setText(format_totp_code(result.code))
            progress.setValue(int(result.progress * 1000))
            remaining.setText(
                f"{int(result.remaining_seconds + 0.999)} s · {entry.config.digits} digits · "
                f"{entry.config.period} s period"
            )
