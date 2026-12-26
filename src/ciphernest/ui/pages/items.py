"""Items browser: list/search/filter on the left, decrypted detail on the right."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from PySide6.QtCore import QByteArray, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFont, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.errors import CipherNestError
from ciphernest.models.totp import TotpConfig
from ciphernest.models.vault import VaultRecord
from ciphernest.security.totp import generate_totp, render_otpauth_svg
from ciphernest.services.controller import ApplicationController
from ciphernest.services.vault import AttachmentListItem
from ciphernest.ui import icons
from ciphernest.ui.components import (
    Card,
    EmptyState,
    IconButton,
    clear_layout,
    make_button,
    make_label,
)
from ciphernest.ui.dialogs import ConfirmDialog
from ciphernest.ui.format import (
    RECORD_TYPE_ICONS,
    RECORD_TYPE_LABELS,
    format_bytes,
    format_local,
)
from ciphernest.ui.pages.editor import RecordEditorDialog
from ciphernest.ui.themes import current_tokens, repolish
from ciphernest.ui.worker import TaskRunner, error_message

SCOPES: dict[str, tuple[str, bool]] = {
    "all": ("All Items", True),
    "favorites": ("Favorites", True),
    "logins": ("Logins", False),
    "notes": ("Secure Notes", False),
    "attachments": ("Attachments", False),
}

TYPE_FILTERS: tuple[tuple[str, str], ...] = (
    ("all", "All"),
    ("login", "Logins"),
    ("card", "Cards"),
    ("identity", "Identities"),
    ("note", "Notes"),
    ("totp", "Auth"),
    ("custom", "Custom"),
)


def format_totp_code(code: str) -> str:
    """Group a TOTP code for readability: ``123 456`` or ``1234 5678``."""
    if len(code) <= 4:
        return code
    split = (len(code) + 1) // 2
    return f"{code[:split]} {code[split:]}"


def _host_for(url: str) -> str:
    raw = url.strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return ""
    host = parts.hostname or ""
    return host.removeprefix("www.")


def _http_url(url: str) -> str | None:
    raw = url.strip()
    if not raw:
        return None
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parts = urlsplit(candidate)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    return candidate


def _record_subtitle(record: VaultRecord) -> str:
    if record.type == "login":
        host = _host_for(record.url)
        if record.username and host:
            return f"{record.username} · {host}"
        return record.username or host or "Login"
    if record.type == "note":
        return "Secure note"
    if record.type == "card":
        return record.cardholder or "Payment card"
    if record.type == "identity":
        return record.full_name or record.email or "Identity"
    if record.type == "totp" and record.totp is not None:
        label = " · ".join(part for part in (record.totp.issuer, record.totp.account) if part)
        return label or "Authenticator"
    return "Custom item"


def _masked(value: str, revealed: bool) -> str:
    if not value:
        return "—"
    return value if revealed else "•" * 12


class ItemRow(QFrame):
    """Clickable list row with type icon, title, non-secret subtitle, and favorite star."""

    clicked = Signal()

    def __init__(
        self,
        *,
        icon_name: str,
        title: str,
        subtitle: str,
        favorite: bool = False,
        tags: list[str] | None = None,
        extra: str = "",
    ) -> None:
        super().__init__()
        self.setObjectName("ItemRow")
        self.setProperty("selected", "false")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setToolTip(title)
        t = current_tokens()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)
        holder = QFrame()
        holder.setFixedSize(38, 38)
        holder.setStyleSheet(
            f"background: {t['accent_soft']}; border: 1px solid {t['accent_soft_border']}; "
            "border-radius: 11px;"
        )
        holder_layout = QVBoxLayout(holder)
        holder_layout.setContentsMargins(0, 0, 0, 0)
        glyph = QLabel()
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        glyph.setPixmap(icons.pixmap(icon_name, t["accent"], 18))
        holder_layout.addWidget(glyph)
        layout.addWidget(holder, 0, Qt.AlignmentFlag.AlignTop)
        text_col = QVBoxLayout()
        text_col.setContentsMargins(0, 0, 0, 0)
        text_col.setSpacing(1)
        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(6)
        title_label = make_label(title, "value")
        title_font = QFont(title_label.font())
        title_font.setWeight(QFont.Weight.DemiBold)
        title_label.setFont(title_font)
        title_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        title_row.addWidget(title_label, 1)
        if favorite:
            star = QLabel()
            star.setPixmap(icons.pixmap("star-filled", t["warning"], 14))
            star.setToolTip("Favorite")
            title_row.addWidget(star)
        text_col.addLayout(title_row)
        sub = make_label(extra or subtitle, "muted")
        sub.setToolTip(extra or subtitle)
        sub.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        text_col.addWidget(sub)
        if tags:
            tag_text = "  ".join(f"#{tag}" for tag in tags[:4])
            tag_label = make_label(tag_text, "caption")
            tag_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            text_col.addWidget(tag_label)
        layout.addLayout(text_col, 1)

    def set_selected(self, selected: bool) -> None:
        self.setProperty("selected", "true" if selected else "false")
        repolish(self)

    def mousePressEvent(self, event: Any) -> None:
        if event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)

    def keyPressEvent(self, event: Any) -> None:
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.clicked.emit()
            return
        super().keyPressEvent(event)


class ItemsPage(QWidget):
    """Shared item browser used for All Items, Favorites, Logins, Notes, and Attachments."""

    def __init__(
        self,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        copy_secret: Callable[[str, str], None],
        copy_plain: Callable[[str], None],
        toast: Callable[..., None],
        on_changed: Callable[[], None],
        open_record: Callable[[str], None],
        open_generator: Callable[[], None] | None = None,
    ) -> None:
        super().__init__()
        self.controller = controller
        self.runner = runner
        self.copy_secret = copy_secret
        self.copy_plain = copy_plain
        self.toast = toast
        self.on_changed = on_changed
        self.open_record = open_record
        self.open_generator = open_generator

        self.scope = "all"
        self.query = ""
        self.type_filter = "all"
        self.selected_id: str | None = None
        self.selected_attachment: tuple[str, str] | None = None
        self._revealed: set[str] = set()
        self._row_widgets: dict[str, ItemRow] = {}
        self._chip_buttons: dict[str, QPushButton] = {}
        self._detail_totp: list[tuple[QLabel, QProgressBar, QLabel, TotpConfig]] = []
        self._totp_copy_buttons: list[tuple[QPushButton, QLabel]] = []
        self._current_records: list[VaultRecord] = []
        self._current_attachments: list[AttachmentListItem] = []
        self._build_ui()
        self._totp_timer = QTimer(self)
        self._totp_timer.setInterval(1000)
        self._totp_timer.timeout.connect(self._update_detail_totp)

    # ------------------------------------------------------------------ construction
    def _build_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(18)

        left = QWidget()
        left.setMinimumWidth(340)
        left.setMaximumWidth(410)
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(10)
        head = QHBoxLayout()
        self.list_title = make_label("All Items", "cardTitle")
        self.count_label = make_label("", "muted")
        head.addWidget(self.list_title)
        head.addWidget(self.count_label)
        head.addStretch(1)
        self.new_button = make_button(
            "New item", variant="primary", icon_name="plus", on_click=self._new_item
        )
        head.addWidget(self.new_button)
        left_layout.addLayout(head)

        self.chips_widget = QWidget()
        chips_grid = QGridLayout(self.chips_widget)
        chips_grid.setContentsMargins(0, 0, 0, 0)
        chips_grid.setSpacing(6)
        self._chip_group = QButtonGroup(self)
        self._chip_group.setExclusive(True)
        for index, (key, label) in enumerate(TYPE_FILTERS):
            button = QPushButton(label)
            button.setProperty("variant", "chip")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setChecked(key == "all")
            button.clicked.connect(lambda _checked=False, k=key: self._set_type_filter(k))
            chips_grid.addWidget(button, index // 4, index % 4)
            self._chip_group.addButton(button)
            self._chip_buttons[key] = button
        left_layout.addWidget(self.chips_widget)

        self.summary_label = make_label("", "muted")
        self.summary_label.setVisible(False)
        left_layout.addWidget(self.summary_label)

        self.list_scroll = QScrollArea()
        self.list_scroll.setWidgetResizable(True)
        self.list_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.list_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list_host = QWidget()
        self.list_layout = QVBoxLayout(self.list_host)
        self.list_layout.setContentsMargins(0, 0, 4, 0)
        self.list_layout.setSpacing(4)
        self.list_scroll.setWidget(self.list_host)
        left_layout.addWidget(self.list_scroll, 1)
        root.addWidget(left, 0)

        self.detail_card = Card(margins=(0, 0, 0, 0))
        detail_outer = QVBoxLayout()
        detail_outer.setContentsMargins(0, 0, 0, 0)
        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.detail_host = QWidget()
        self.detail_layout = QVBoxLayout(self.detail_host)
        self.detail_layout.setContentsMargins(26, 24, 26, 24)
        self.detail_layout.setSpacing(12)
        self.detail_scroll.setWidget(self.detail_host)
        detail_outer.addWidget(self.detail_scroll)
        self.detail_card.body.addLayout(detail_outer)
        root.addWidget(self.detail_card, 1)

    # ------------------------------------------------------------------ public API
    def set_scope(self, scope: str, *, keep_query: bool = False) -> None:
        """Switch browser scope (all, favorites, logins, notes, attachments)."""
        if scope not in SCOPES:
            scope = "all"
        self.scope = scope
        self.type_filter = "all"
        for key, button in self._chip_buttons.items():
            button.setChecked(key == "all")
        if not keep_query:
            self.query = ""
        self.selected_id = None
        self.selected_attachment = None
        self._revealed.clear()
        self.refresh()

    def set_query(self, text: str) -> None:
        """Apply the global search query to the current item scope."""
        self.query = text.strip()
        self.selected_attachment = None
        self.refresh()

    def select_record(self, record_id: str) -> None:
        """Select a record by id (used by navigation and tests)."""
        self.selected_id = record_id
        self.selected_attachment = None
        self._revealed.clear()
        self.refresh()

    def leave(self) -> None:
        """Called when navigating away: hide revealed secrets and stop timers."""
        self._revealed.clear()
        self._totp_timer.stop()

    def clear_sensitive_state(self) -> None:
        """Called on vault lock: drop selection, revealed values, and detail widgets."""
        self.selected_id = None
        self.selected_attachment = None
        self._revealed.clear()
        self._totp_timer.stop()
        self._detail_totp.clear()
        clear_layout(self.detail_layout)
        clear_layout(self.list_layout)
        self._row_widgets.clear()
        self._current_records.clear()
        self._current_attachments.clear()

    def new_item(self) -> None:
        """Open the new-item editor (used by shell shortcuts and other pages)."""
        self._new_item()

    def current_records(self) -> list[VaultRecord]:
        return list(self._current_records)

    def current_attachments(self) -> list[AttachmentListItem]:
        return list(self._current_attachments)

    def record_ids_in_list(self) -> list[str]:
        return list(self._row_widgets)

    def reveal_state(self) -> set[str]:
        return set(self._revealed)

    # ------------------------------------------------------------------ data helpers
    def _vault(self) -> Any:
        return self.controller.require_session().vault

    def _set_type_filter(self, key: str) -> None:
        self.type_filter = key
        for name, button in self._chip_buttons.items():
            button.setChecked(name == key)
        self.refresh()

    @staticmethod
    def _attachment_matches(item: AttachmentListItem, query: str) -> bool:
        if not query:
            return True
        haystack = " ".join(
            [
                item.filename,
                item.record_title,
                item.record_type,
                RECORD_TYPE_LABELS.get(item.record_type, ""),
            ]
        ).casefold()
        return all(token in haystack for token in query.casefold().split() if token)

    def _load_data(self) -> None:
        vault = self._vault()
        self._current_records = []
        self._current_attachments = []
        if self.scope == "attachments":
            self._current_attachments = [
                item
                for item in vault.attachment_items()
                if self._attachment_matches(item, self.query)
            ]
            return
        api_scope = {"all": "all", "favorites": "favorites", "logins": "logins", "notes": "notes"}[
            self.scope
        ]
        records = vault.filter_records(self.query, api_scope)
        if self.scope in ("all", "favorites") and self.type_filter != "all":
            wanted = self.type_filter
            if wanted == "totp":
                records = [r for r in records if r.type == "totp" or r.totp is not None]
            else:
                records = [r for r in records if r.type == wanted]
        self._current_records = records

    # ------------------------------------------------------------------ refresh
    def refresh(self, *, select_id: str | None = None) -> None:
        if select_id is not None:
            self.selected_id = select_id
            self.selected_attachment = None
            self._revealed.clear()
        self._load_data()
        title, show_chips = SCOPES[self.scope]
        self.list_title.setText(title)
        self.chips_widget.setVisible(show_chips)
        self._totp_timer.stop()
        self._detail_totp.clear()
        clear_layout(self.list_layout)
        clear_layout(self.detail_layout)
        self._totp_copy_buttons.clear()
        self._row_widgets.clear()

        if self.scope == "attachments":
            self._render_attachment_list()
        else:
            self._render_record_list()
        self._render_detail()

    def _render_record_list(self) -> None:
        records = self._current_records
        self.count_label.setText(f"· {len(records)}")
        if not records:
            self.selected_id = None
            self._add_list_empty_state()
            return
        if self.selected_id not in {record.id for record in records}:
            self.selected_id = None
        for record in records:
            row = ItemRow(
                icon_name=RECORD_TYPE_ICONS.get(record.type, "custom"),
                title=record.title,
                subtitle=_record_subtitle(record),
                favorite=record.favorite,
                tags=record.tags,
            )
            row.clicked.connect(lambda rid=record.id: self._select_record(rid))
            row.set_selected(record.id == self.selected_id)
            self.list_layout.addWidget(row)
            self._row_widgets[record.id] = row
        self.list_layout.addStretch(1)
        self._update_summary(len(records))

    def _render_attachment_list(self) -> None:
        items = self._current_attachments
        self.count_label.setText(f"· {len(items)}")
        if not items:
            self.summary_label.setVisible(False)
            if self.query:
                empty = EmptyState(
                    "search",
                    "No attachments match your search",
                    "Try a different filename or item name.",
                )
            else:
                empty = EmptyState(
                    "paperclip",
                    "No attachments yet",
                    "Open an item and use Add file to attach an encrypted document or image.",
                )
            self.list_layout.addWidget(empty, 1)
            return
        keys = {(item.record_id, item.attachment_id) for item in items}
        if self.selected_attachment not in keys:
            self.selected_attachment = None
        for item in items:
            row = ItemRow(
                icon_name="paperclip",
                title=item.filename,
                subtitle=f"{item.record_title} · {format_bytes(item.size)}",
                extra=f"{item.record_title} · {format_bytes(item.size)}",
            )
            key = (item.record_id, item.attachment_id)
            row.clicked.connect(lambda k=key: self._select_attachment(k))
            row.set_selected(key == self.selected_attachment)
            self.list_layout.addWidget(row)
            self._row_widgets[f"{item.record_id}:{item.attachment_id}"] = row
        self.list_layout.addStretch(1)
        self._update_summary(len(items))

    def _update_summary(self, count: int) -> None:
        if self.query:
            self.summary_label.setText(f"{count} matching item(s) for your search")
            self.summary_label.setVisible(True)
        else:
            self.summary_label.setVisible(False)

    def _add_list_empty_state(self) -> None:
        if self.query:
            empty = EmptyState(
                "search",
                "No items match your search",
                "Try fewer words or a different filter.",
            )
        elif self.scope == "favorites":
            empty = EmptyState(
                "star",
                "No favorites yet",
                "Open any item and mark it as a favorite to find it here quickly.",
            )
        elif self.scope == "logins":
            empty = EmptyState(
                "login",
                "No logins yet",
                "Add a login to store a username, password, website, "
                "and optional authenticator code.",
                action_text="New item",
                on_action=self._new_item,
            )
        elif self.scope == "notes":
            empty = EmptyState(
                "note",
                "No secure notes yet",
                "Use secure notes for recovery codes, Wi-Fi details, or anything else private.",
                action_text="New item",
                on_action=self._new_item,
            )
        else:
            empty = EmptyState(
                "lock",
                "Your vault is empty",
                "Add your first login, secure note, card, or identity to get started.",
                action_text="Add your first item",
                on_action=self._new_item,
            )
        self.list_layout.addWidget(empty, 1)

    # ------------------------------------------------------------------ selection
    def _select_record(self, record_id: str) -> None:
        if self.selected_id == record_id and self.selected_attachment is None:
            return
        self.selected_id = record_id
        self.selected_attachment = None
        self._revealed.clear()
        self.refresh()

    def _select_attachment(self, key: tuple[str, str]) -> None:
        self.selected_attachment = key
        self.selected_id = None
        self._revealed.clear()
        self.refresh()

    def _render_detail(self) -> None:
        self._totp_timer.stop()
        self._detail_totp.clear()
        self._totp_copy_buttons.clear()
        clear_layout(self.detail_layout)
        if self.scope == "attachments":
            item = next(
                (
                    a
                    for a in self._current_attachments
                    if (a.record_id, a.attachment_id) == self.selected_attachment
                ),
                None,
            )
            if item is None:
                self.detail_layout.addWidget(
                    EmptyState(
                        "paperclip",
                        "Select an attachment",
                        "Choose an attachment on the left to export it or open its parent item.",
                    ),
                    1,
                )
            else:
                self._build_attachment_detail(item)
            return
        record = next(
            (r for r in self._current_records if r.id == self.selected_id),
            None,
        )
        if record is None and self.selected_id:
            record = self._vault().get_record(self.selected_id)
        if record is None:
            self.detail_layout.addWidget(
                EmptyState(
                    "lock",
                    "Select an item or add a new one",
                    "Your decrypted items appear here only while the vault is unlocked.",
                ),
                1,
            )
            return
        self._build_record_detail(record)

    # ------------------------------------------------------------------ detail builders
    def _build_attachment_detail(self, item: AttachmentListItem) -> None:
        header = QHBoxLayout()
        header.setSpacing(8)
        title = make_label(item.filename, "pageTitle", wrap=True)
        header.addWidget(title, 1)
        self.detail_layout.addLayout(header)
        badge = make_label("ENCRYPTED ATTACHMENT", "accent")
        self.detail_layout.addWidget(badge)
        self.detail_layout.addWidget(
            make_label(f"Belongs to: {item.record_title}", "body", selectable=True)
        )
        self.detail_layout.addWidget(
            make_label(
                f"Type: {RECORD_TYPE_LABELS.get(item.record_type, item.record_type)}", "body"
            )
        )
        self.detail_layout.addWidget(make_label(f"Size: {format_bytes(item.size)}", "body"))
        self.detail_layout.addWidget(make_label(f"Added: {format_local(item.added_at)}", "body"))
        self.detail_layout.addSpacing(8)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(
            make_button(
                "Open parent item",
                variant="soft",
                icon_name="external",
                on_click=lambda: self.open_record(item.record_id),
            )
        )
        actions.addWidget(
            make_button(
                "Export…",
                variant="primary",
                icon_name="download",
                on_click=lambda: self._export_attachment(
                    item.record_id, item.attachment_id, item.filename
                ),
            )
        )
        actions.addWidget(
            make_button(
                "Delete",
                variant="danger",
                icon_name="trash",
                on_click=lambda: self._delete_attachment(
                    item.record_id, item.attachment_id, item.filename
                ),
            )
        )
        actions.addStretch(1)
        self.detail_layout.addLayout(actions)
        note = make_label(
            "Attachments are stored encrypted on this device. Exporting writes a plaintext copy "
            "to the destination you choose.",
            "muted",
            wrap=True,
        )
        self.detail_layout.addSpacing(8)
        self.detail_layout.addWidget(note)
        self.detail_layout.addStretch(1)

    def _type_badge(self, label: str) -> QLabel:
        badge = make_label(label.upper(), "accent")
        badge.setStyleSheet(
            f"color: {current_tokens()['accent']}; background: {current_tokens()['accent_soft']}; "
            "border: 1px solid "
            f"{current_tokens()['accent_soft_border']}; border-radius: 8px; padding: 3px 8px; "
            "font-size: 10px; font-weight: 700;"
        )
        return badge

    def _record_header(self, record: VaultRecord) -> None:
        t = current_tokens()
        self.detail_layout.addWidget(
            self._type_badge(RECORD_TYPE_LABELS.get(record.type, record.type))
        )
        row = QHBoxLayout()
        row.setSpacing(6)
        title = make_label(record.title, "pageTitle", wrap=True, selectable=True)
        row.addWidget(title, 1)
        star = IconButton(
            "star-filled" if record.favorite else "star",
            "Remove from favorites" if record.favorite else "Add to favorites",
            color=t["warning"] if record.favorite else t["text_muted"],
            size=19,
        )
        star.clicked.connect(
            lambda _checked=False: self._toggle_favorite(record.id, not record.favorite)
        )
        row.addWidget(star, 0, Qt.AlignmentFlag.AlignTop)
        edit = IconButton("edit", "Edit item", size=17)
        edit.clicked.connect(lambda _checked=False: self._edit_record(record))
        row.addWidget(edit, 0, Qt.AlignmentFlag.AlignTop)
        delete = IconButton("trash", "Delete item", color=t["danger"], size=17)
        delete.clicked.connect(lambda _checked=False: self._delete_record(record))
        row.addWidget(delete, 0, Qt.AlignmentFlag.AlignTop)
        self.detail_layout.addLayout(row)

    def _build_record_detail(self, record: VaultRecord) -> None:
        self._record_header(record)
        if record.type == "login":
            self._build_login_detail(record)
        elif record.type == "note":
            self._build_note_detail(record)
        elif record.type == "card":
            self._build_card_detail(record)
        elif record.type == "identity":
            self._build_identity_detail(record)
        elif record.type == "totp":
            self._build_totp_detail(record)
        else:
            self._build_custom_detail(record)
        self._append_tags(record)
        self._append_custom_fields(record)
        self._append_notes(record)
        self._append_attachments(record)
        self._append_timestamps(record)
        self.detail_layout.addStretch(1)

    def _build_login_detail(self, record: VaultRecord) -> None:
        if record.username:
            self._field_row("Username", record.username, copy=self.copy_plain)
        if record.password:
            self._secret_row("password", "Password", record.password)
        if record.url:
            self._url_row(record.url)
        if record.totp is not None:
            self._totp_panel(record.totp)
        if not any((record.username, record.password, record.url, record.totp)):
            self.detail_layout.addWidget(
                make_label("No login fields have been filled in yet.", "muted")
            )

    def _build_note_detail(self, record: VaultRecord) -> None:
        self.detail_layout.addWidget(make_label("Note", "sectionTitle"))
        body = record.body or "This secure note is empty."
        frame = QFrame()
        frame.setObjectName("SubCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.addWidget(make_label(body, "value", wrap=True, selectable=True))
        self.detail_layout.addWidget(frame)
        if record.body:
            copy_row = QHBoxLayout()
            copy_row.addStretch(1)
            copy_row.addWidget(
                make_button(
                    "Copy note",
                    variant="ghost",
                    icon_name="copy",
                    on_click=lambda: self.copy_plain(record.body),
                )
            )
            self.detail_layout.addLayout(copy_row)

    def _build_card_detail(self, record: VaultRecord) -> None:
        if record.cardholder:
            self._field_row("Cardholder", record.cardholder, copy=self.copy_plain)
        if record.card_number:
            self._secret_row("card_number", "Card number", record.card_number)
        if record.card_expiry:
            self._field_row("Expiry", record.card_expiry, copy=self.copy_plain)
        if record.card_cvv:
            self._secret_row("card_cvv", "CVV", record.card_cvv)
        if not any((record.cardholder, record.card_number, record.card_expiry, record.card_cvv)):
            self.detail_layout.addWidget(
                make_label("No card fields have been filled in yet.", "muted")
            )

    def _build_identity_detail(self, record: VaultRecord) -> None:
        pairs = [
            ("Full name", record.full_name),
            ("Email", record.email),
            ("Phone", record.phone),
            ("Address", record.address),
            ("Date of birth", record.date_of_birth),
        ]
        for label, value in pairs:
            if value:
                self._field_row(label, value, copy=self.copy_plain)
        if record.id_number:
            self._secret_row("id_number", "ID number", record.id_number)
        if not any(value for _, value in pairs) and not record.id_number:
            self.detail_layout.addWidget(
                make_label("No identity fields have been filled in yet.", "muted")
            )

    def _build_totp_detail(self, record: VaultRecord) -> None:
        config = record.totp
        if config is None:
            self.detail_layout.addWidget(
                make_label("This authenticator item has no TOTP configuration.", "warning")
            )
            return
        if config.issuer:
            self._field_row("Issuer", config.issuer, copy=self.copy_plain)
        if config.account:
            self._field_row("Account", config.account, copy=self.copy_plain)
        self._secret_row("totp_secret", "Secret key", config.secret)
        self._field_row(
            "Parameters",
            f"{config.algorithm} · {config.digits} digits · {config.period} s period",
        )
        self._totp_panel(config, with_qr=True)

    def _build_custom_detail(self, record: VaultRecord) -> None:
        if not record.notes and not record.custom_fields and not record.attachments:
            self.detail_layout.addWidget(
                make_label(
                    "This custom item is empty. Edit it to add notes or custom fields.",
                    "muted",
                    wrap=True,
                )
            )

    def _field_row(
        self,
        label: str,
        value: str,
        *,
        copy: Callable[[str], None] | None = None,
    ) -> None:
        frame = QFrame()
        frame.setObjectName("SubCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 8, 10, 9)
        layout.setSpacing(3)
        top = QHBoxLayout()
        top.setSpacing(6)
        top.addWidget(make_label(label, "fieldLabel"))
        top.addStretch(1)
        if copy is not None and value:
            button = IconButton("copy", f"Copy {label}", size=15)
            button.clicked.connect(lambda _checked=False, v=value: copy(v))
            top.addWidget(button)
        layout.addLayout(top)
        layout.addWidget(make_label(value or "—", "value", wrap=True, selectable=True))
        self.detail_layout.addWidget(frame)

    def _secret_row(self, key: str, label: str, value: str) -> None:
        revealed = key in self._revealed
        frame = QFrame()
        frame.setObjectName("SubCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 8, 10, 9)
        layout.setSpacing(3)
        top = QHBoxLayout()
        top.setSpacing(4)
        top.addWidget(make_label(label, "fieldLabel"))
        top.addStretch(1)
        reveal = IconButton(
            "eye-off" if revealed else "eye",
            f"Hide {label}" if revealed else f"Reveal {label}",
            color=current_tokens()["accent"] if revealed else None,
            size=16,
        )
        reveal.clicked.connect(lambda _checked=False, k=key: self._toggle_reveal(k))
        top.addWidget(reveal)
        if value:
            copy = IconButton("copy", f"Copy {label}", size=16)
            copy.clicked.connect(
                lambda _checked=False, v=value, name=label: self.copy_secret(v, name)
            )
            top.addWidget(copy)
        layout.addLayout(top)
        display = _masked(value, revealed)
        value_label = make_label(display, "value", wrap=True, selectable=revealed)
        if key in ("password", "totp_secret"):
            value_label.setFont(self._mono(11.0))
        value_label.setProperty("secretKey", key)
        layout.addWidget(value_label)
        self.detail_layout.addWidget(frame)

    def _url_row(self, url: str) -> None:
        frame = QFrame()
        frame.setObjectName("SubCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 8, 10, 9)
        layout.setSpacing(3)
        top = QHBoxLayout()
        top.setSpacing(6)
        top.addWidget(make_label("Website", "fieldLabel"))
        top.addStretch(1)
        copy = IconButton("copy", "Copy website URL", size=15)
        copy.clicked.connect(lambda _checked=False, value=url: self.copy_plain(value))
        top.addWidget(copy)
        target = _http_url(url)
        open_button = IconButton("external", "Open website in browser", size=15)
        open_button.setEnabled(target is not None)
        if target is None:
            open_button.setToolTip("Only http:// and https:// links can be opened.")
        else:
            open_button.clicked.connect(
                lambda _checked=False, link=target: QDesktopServices.openUrl(QUrl(link))
            )
        top.addWidget(open_button)
        layout.addLayout(top)
        layout.addWidget(make_label(url, "value", wrap=True, selectable=True))
        self.detail_layout.addWidget(frame)

    @staticmethod
    def _mono(size: float) -> QFont:
        from ciphernest.ui.themes import mono_font

        return mono_font(size)

    # ------------------------------------------------------------------ TOTP detail
    def _totp_panel(self, config: TotpConfig, *, with_qr: bool = False) -> None:
        frame = QFrame()
        frame.setObjectName("SubCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)
        top = QHBoxLayout()
        identity = " · ".join(part for part in (config.issuer, config.account) if part)
        top.addWidget(make_label(identity or "Authenticator code", "fieldLabel"))
        top.addStretch(1)
        layout.addLayout(top)
        if with_qr:
            try:
                qr = QLabel()
                qr.setPixmap(self._qr_pixmap(config, 150))
                qr.setFixedSize(166, 166)
                qr.setAlignment(Qt.AlignmentFlag.AlignCenter)
                qr.setStyleSheet("background: #FFFFFF; border-radius: 12px; padding: 8px;")
                layout.addWidget(qr, 0, Qt.AlignmentFlag.AlignLeft)
            except Exception:
                layout.addWidget(make_label("QR image could not be rendered.", "muted"))
        code_row = QHBoxLayout()
        code_row.setSpacing(12)
        code_label = make_label("——— ———", "code")
        code_label.setFont(self._mono(24.0))
        code_row.addWidget(code_label)
        copy = make_button("Copy code", variant="soft", icon_name="copy")
        copy.setEnabled(False)
        copy.clicked.connect(
            lambda _checked=False, label=code_label: self._totp_copy_clicked(label)
        )
        self._totp_copy_buttons.append((copy, code_label))
        code_row.addWidget(copy)
        code_row.addStretch(1)
        layout.addLayout(code_row)
        progress = QProgressBar()
        progress.setRange(0, 1000)
        progress.setTextVisible(False)
        progress.setFixedHeight(8)
        layout.addWidget(progress)
        remaining = make_label("", "muted")
        layout.addWidget(remaining)
        self.detail_layout.addWidget(frame)
        self._detail_totp.append((code_label, progress, remaining, config))
        if not self._totp_timer.isActive():
            self._totp_timer.start()
        self._update_detail_totp()

    def _totp_copy_clicked(self, code_label: QLabel) -> None:
        code = code_label.text().replace(" ", "")
        if code and "—" not in code:
            self.copy_secret(code, "Authenticator code")

    def _update_detail_totp(self) -> None:
        for code_label, progress, remaining, config in self._detail_totp:
            try:
                totp = generate_totp(config)
            except (ValueError, CipherNestError):
                code_label.setText("Unavailable")
                remaining.setText("Check the secret key in Edit item.")
                progress.setValue(0)
                continue
            code_label.setText(format_totp_code(totp.code))
            progress.setValue(int(totp.progress * 1000))
            remaining.setText(f"{int(totp.remaining_seconds + 0.999)} s remaining")
        for button, _code_label in self._totp_copy_buttons:
            button.setEnabled(True)

    @staticmethod
    def _qr_pixmap(config: TotpConfig, size: int) -> QPixmap:
        svg = render_otpauth_svg(config)
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        try:
            renderer = QSvgRenderer(QByteArray(svg))
            renderer.render(painter)
        finally:
            painter.end()
        return pixmap

    # ------------------------------------------------------------------ common sections
    def _append_tags(self, record: VaultRecord) -> None:
        if not record.tags:
            return
        inline = "   ".join(f"#{tag}" for tag in record.tags)
        self.detail_layout.addWidget(make_label("Tags", "sectionTitle"))
        self.detail_layout.addWidget(make_label(inline, "body", wrap=True, selectable=True))

    def _append_custom_fields(self, record: VaultRecord) -> None:
        if not record.custom_fields:
            return
        self.detail_layout.addWidget(make_label("Custom fields", "sectionTitle"))
        for index, field in enumerate(record.custom_fields):
            if field.concealed:
                self._secret_row(f"custom:{index}", field.label, field.value)
            else:
                self._field_row(field.label, field.value, copy=self.copy_plain)

    def _append_notes(self, record: VaultRecord) -> None:
        if record.type == "note" or not record.notes:
            return
        self.detail_layout.addWidget(make_label("Notes", "sectionTitle"))
        frame = QFrame()
        frame.setObjectName("SubCard")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(6)
        layout.addWidget(make_label(record.notes, "value", wrap=True, selectable=True))
        copy_row = QHBoxLayout()
        copy_row.addStretch(1)
        copy_row.addWidget(
            make_button(
                "Copy",
                variant="ghost",
                icon_name="copy",
                on_click=lambda: self.copy_plain(record.notes),
            )
        )
        layout.addLayout(copy_row)
        self.detail_layout.addWidget(frame)

    def _append_attachments(self, record: VaultRecord) -> None:
        if self.scope in ("attachments",):
            return
        self.detail_layout.addWidget(make_label("Attachments", "sectionTitle"))
        header = QHBoxLayout()
        header.setSpacing(8)
        count = len(record.attachments)
        header.addWidget(
            make_label(
                f"{count} encrypted file{'s' if count != 1 else ''}" if count else "No attachments",
                "muted",
            )
        )
        header.addStretch(1)
        add = make_button(
            "Add file",
            variant="soft",
            icon_name="paperclip",
            on_click=lambda: self._add_attachment(record.id),
        )
        header.addWidget(add)
        self.detail_layout.addLayout(header)
        for descriptor in record.attachments:
            frame = QFrame()
            frame.setObjectName("SubCard")
            layout = QHBoxLayout(frame)
            layout.setContentsMargins(10, 8, 8, 8)
            layout.setSpacing(8)
            glyph = QLabel()
            glyph.setPixmap(icons.pixmap("paperclip", current_tokens()["accent"], 16))
            glyph.setFixedSize(20, 20)
            layout.addWidget(glyph)
            text_col = QVBoxLayout()
            text_col.setContentsMargins(0, 0, 0, 0)
            text_col.setSpacing(0)
            name = make_label(descriptor.filename, "value")
            name.setToolTip(descriptor.filename)
            text_col.addWidget(name)
            text_col.addWidget(make_label(format_bytes(descriptor.size), "caption"))
            layout.addLayout(text_col, 1)
            export = IconButton("download", f"Export {descriptor.filename}", size=16)
            export.clicked.connect(
                lambda _checked=False, aid=descriptor.id, name=descriptor.filename: (
                    self._export_attachment(record.id, aid, name)
                )
            )
            layout.addWidget(export)
            remove = IconButton(
                "trash", f"Delete {descriptor.filename}", color=current_tokens()["danger"], size=16
            )
            remove.clicked.connect(
                lambda _checked=False, aid=descriptor.id, name=descriptor.filename: (
                    self._delete_attachment(record.id, aid, name)
                )
            )
            layout.addWidget(remove)
            self.detail_layout.addWidget(frame)

    def _append_timestamps(self, record: VaultRecord) -> None:
        self.detail_layout.addSpacing(4)
        created = format_local(record.created_at)
        updated = format_local(record.updated_at)
        text = f"Created {created}   ·   Updated {updated}"
        self.detail_layout.addWidget(make_label(text, "caption", wrap=True))

    # ------------------------------------------------------------------ actions
    def _toggle_reveal(self, key: str) -> None:
        if key in self._revealed:
            self._revealed.discard(key)
        else:
            self._revealed.add(key)
        scroll = self.detail_scroll.verticalScrollBar().value()
        self.refresh()
        QTimer.singleShot(0, lambda: self.detail_scroll.verticalScrollBar().setValue(scroll))

    def hide_reveals(self) -> None:
        """Re-hide every revealed secret in the detail view (Esc or navigation)."""
        if not self._revealed:
            return
        self._revealed.clear()
        if self.current_selected_record() is not None:
            scroll = self.detail_scroll.verticalScrollBar().value()
            self._render_detail()
            QTimer.singleShot(0, lambda: self.detail_scroll.verticalScrollBar().setValue(scroll))

    def current_selected_record(self) -> VaultRecord | None:
        if self.selected_id is None:
            return None
        return next((r for r in self._current_records if r.id == self.selected_id), None)

    def _toggle_favorite(self, record_id: str, favorite: bool) -> None:
        try:
            self._vault().set_favorite(record_id, favorite)
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self.toast("Added to favorites." if favorite else "Removed from favorites.", "success")
        self.on_changed()
        self.refresh(select_id=record_id)

    def _new_item(self) -> None:
        dialog = RecordEditorDialog(self, on_submit=self._create_record)
        dialog.exec()

    def _create_record(self, record: VaultRecord) -> VaultRecord:
        created = self._vault().create_record(record)
        self.toast("Item encrypted and saved.", "success")
        self.on_changed()
        self.selected_id = created.id
        self.selected_attachment = None
        self._revealed.clear()
        self.refresh(select_id=created.id)
        self.open_record(created.id)
        return created

    def _edit_record(self, record: VaultRecord) -> None:
        def submit(updated: VaultRecord) -> VaultRecord:
            saved = self._vault().update_record(updated)
            self.toast("Changes encrypted and saved.", "success")
            self.on_changed()
            self.selected_id = saved.id
            self._revealed.clear()
            self.refresh(select_id=saved.id)
            return saved

        dialog = RecordEditorDialog(self, on_submit=submit, record=record)
        dialog.exec()

    def _delete_record(self, record: VaultRecord) -> None:
        attachment_note = (
            f" Its {len(record.attachments)} encrypted attachment(s) will also be deleted."
            if record.attachments
            else ""
        )
        confirmed = ConfirmDialog.ask(
            self,
            "Delete item?",
            f"“{record.title}” will be permanently removed from your vault.{attachment_note} "
            "This cannot be undone.",
            confirm_text="Delete item",
        )
        if not confirmed:
            return
        try:
            self._vault().delete_record(record.id)
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self.selected_id = None
        self.selected_attachment = None
        self._revealed.clear()
        self.toast("Item deleted.", "success")
        self.on_changed()
        self.refresh()

    def _add_attachment(self, record_id: str) -> None:
        chosen, _selected = QFileDialog.getOpenFileName(self, "Choose a file to encrypt", "")
        if not chosen:
            return
        source = Path(chosen)
        vault = self._vault()

        def added(_result: Any) -> None:
            self.toast("Attachment encrypted and added.", "success")
            self.on_changed()
            self.refresh(select_id=record_id)

        def failed(exc: BaseException) -> None:
            self.toast(error_message(exc), "danger")

        if not self.runner.submit(
            lambda: vault.add_attachment(record_id, source), on_success=added, on_error=failed
        ):
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    def _export_attachment(self, record_id: str, attachment_id: str, filename: str) -> None:
        chosen, _selected = QFileDialog.getSaveFileName(
            self,
            "Export decrypted attachment",
            str(Path.home() / filename),
        )
        if not chosen:
            return
        destination = Path(chosen)
        vault = self._vault()

        def exported(_result: Any) -> None:
            self.toast("Attachment exported. The copy is not encrypted.", "success")
            self.on_changed()

        def failed(exc: BaseException) -> None:
            self.toast(error_message(exc), "danger")

        if not self.runner.submit(
            lambda: vault.export_attachment(record_id, attachment_id, destination),
            on_success=exported,
            on_error=failed,
        ):
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    def _delete_attachment(self, record_id: str, attachment_id: str, filename: str) -> None:
        confirmed = ConfirmDialog.ask(
            self,
            "Delete attachment?",
            f"“{filename}” will be permanently removed from this item. This cannot be undone.",
            confirm_text="Delete attachment",
        )
        if not confirmed:
            return
        try:
            self._vault().delete_attachment(record_id, attachment_id)
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self.toast("Attachment deleted.", "success")
        self.on_changed()
        if self.scope == "attachments":
            self.selected_attachment = None
            self.refresh()
        else:
            self.refresh(select_id=record_id)
