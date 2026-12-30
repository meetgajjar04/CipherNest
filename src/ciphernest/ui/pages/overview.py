"""Overview dashboard: security score, vault stats, attention list, and recent items."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ciphernest.services.controller import ApplicationController
from ciphernest.services.security_audit import SecuritySummary
from ciphernest.ui.components import (
    Card,
    EmptyState,
    ScoreRing,
    clear_layout,
    make_button,
    make_label,
)
from ciphernest.ui.format import RECORD_TYPE_ICONS
from ciphernest.ui.pages.items import ItemRow, _record_subtitle
from ciphernest.ui.themes import current_tokens


class OverviewPage(QWidget):
    """At-a-glance vault dashboard shown after unlock."""

    def __init__(
        self,
        controller: ApplicationController,
        *,
        on_new: Callable[[], None],
        on_generator: Callable[[], None],
        on_security: Callable[[], None],
        on_backup: Callable[[], None],
        on_open_record: Callable[[str], None],
    ) -> None:
        super().__init__()
        self.controller = controller
        self.on_new = on_new
        self.on_generator = on_generator
        self.on_security = on_security
        self.on_backup = on_backup
        self.on_open_record = on_open_record
        self.on_view_all: Callable[[], None] | None = None
        self._stats: dict[str, QLabel] = {}
        self._attention: dict[str, QLabel] = {}
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        host = QWidget()
        self.layout_main = QVBoxLayout(host)
        self.layout_main.setContentsMargins(28, 10, 18, 24)
        self.layout_main.setSpacing(16)
        scroll.setWidget(host)
        root.addWidget(scroll)

        # Hero row: score card + 2x2 stats
        hero = QHBoxLayout()
        hero.setSpacing(16)
        hero.addWidget(self._build_score_card(), 5)
        stats_grid = QGridLayout()
        stats_grid.setHorizontalSpacing(14)
        stats_grid.setVerticalSpacing(14)
        self._stats["total"] = self._add_stat(stats_grid, 0, 0, "Total items", "lock")
        self._stats["logins"] = self._add_stat(stats_grid, 0, 1, "Logins", "login")
        self._stats["favorites"] = self._add_stat(stats_grid, 1, 0, "Favorites", "star")
        self._stats["attachments"] = self._add_stat(stats_grid, 1, 1, "Attachments", "paperclip")
        hero.addLayout(stats_grid, 6)
        self.layout_main.addLayout(hero)

        # Quick actions
        actions = QHBoxLayout()
        actions.setSpacing(10)
        actions.addWidget(
            make_button("New item", variant="primary", icon_name="plus", on_click=self.on_new)
        )
        actions.addWidget(
            make_button("Generator", variant="soft", icon_name="wand", on_click=self.on_generator)
        )
        actions.addWidget(
            make_button(
                "Security Center",
                variant="ghost",
                icon_name="shield-check",
                on_click=self.on_security,
            )
        )
        actions.addWidget(
            make_button(
                "Back up now", variant="ghost", icon_name="download", on_click=self.on_backup
            )
        )
        actions.addStretch(1)
        self.layout_main.addLayout(actions)

        # Lower row: attention + recent
        lower = QHBoxLayout()
        lower.setSpacing(16)
        lower.addWidget(self._build_attention_card(), 4)
        self.recent_card = Card()
        recent_head = QHBoxLayout()
        recent_head.addWidget(make_label("Recently updated", "cardTitle"))
        recent_head.addStretch(1)
        view_all = make_button("View all", variant="link", on_click=self._view_all)
        recent_head.addWidget(view_all)
        self.recent_card.body.addLayout(recent_head)
        self.recent_container = QVBoxLayout()
        self.recent_container.setSpacing(4)
        self.recent_card.body.addLayout(self.recent_container)
        self.recent_card.body.addStretch(1)
        lower.addWidget(self.recent_card, 5)
        self.layout_main.addLayout(lower)
        self.layout_main.addStretch(1)

    def _add_stat(
        self, grid: QGridLayout, row: int, col: int, title: str, icon_name: str
    ) -> QLabel:
        card = Card(margins=(16, 12, 16, 12), spacing=4)
        top = QHBoxLayout()
        top.setSpacing(8)
        glyph = QLabel()
        glyph.setPixmap(self._icon(icon_name, current_tokens()["accent"]))
        glyph.setFixedSize(18, 18)
        top.addWidget(glyph)
        top.addWidget(make_label(title, "muted"))
        top.addStretch(1)
        card.body.addLayout(top)
        value = make_label("0", "statValue")
        card.body.addWidget(value)
        grid.addWidget(card, row, col)
        return value

    @staticmethod
    def _icon(name: str, color: str) -> Any:
        from ciphernest.ui import icons

        return icons.pixmap(name, color, 16)

    def _build_score_card(self) -> Card:
        card = Card(margins=(20, 18, 20, 18), spacing=10)
        row = QHBoxLayout()
        row.setSpacing(18)
        self.score_ring = ScoreRing(142)
        row.addWidget(self.score_ring)
        col = QVBoxLayout()
        col.setSpacing(6)
        col.addWidget(make_label("SECURITY SCORE", "sectionTitle"))
        self.score_rating = make_label("Excellent", "cardTitle")
        col.addWidget(self.score_rating)
        self.score_detail = make_label("", "body", wrap=True)
        col.addWidget(self.score_detail)
        col.addStretch(1)
        col.addWidget(
            make_button(
                "Review security",
                variant="link",
                on_click=self.on_security,
            ),
            0,
            Qt.AlignmentFlag.AlignLeft,
        )
        row.addLayout(col, 1)
        card.body.addLayout(row)
        return card

    def _build_attention_card(self) -> Card:
        card = Card(margins=(20, 18, 20, 18), spacing=10)
        card.body.addWidget(make_label("Needs attention", "cardTitle"))
        self.attention_summary = make_label("", "muted", wrap=True)
        card.body.addWidget(self.attention_summary)
        rows = (
            ("weak", "Weak passwords", "shield"),
            ("reused", "Reused passwords", "copy"),
            ("old", "Passwords older than 180 days", "clock"),
            ("duplicate", "Duplicate logins", "items"),
        )
        for kind, label, icon_name in rows:
            frame = QFrame()
            frame.setObjectName("SubCard")
            row = QHBoxLayout(frame)
            row.setContentsMargins(12, 9, 12, 9)
            row.setSpacing(8)
            glyph = QLabel()
            glyph.setPixmap(self._icon(icon_name, current_tokens()["text_muted"]))
            glyph.setFixedSize(18, 18)
            row.addWidget(glyph)
            row.addWidget(make_label(label, "body"))
            row.addStretch(1)
            count = make_label("0", "value")
            count.setStyleSheet("font-weight: 700;")
            row.addWidget(count)
            self._attention[kind] = count
            card.body.addWidget(frame)
        card.body.addStretch(1)
        self.attention_button = make_button(
            "Review in Security Center",
            variant="soft",
            icon_name="shield-check",
            on_click=self.on_security,
        )
        card.body.addWidget(self.attention_button)
        return card

    def _view_all(self) -> None:
        # The shell hooks this to the All Items page.
        if self.on_view_all is not None:
            self.on_view_all()

    # ------------------------------------------------------------------ refresh
    def refresh(self) -> None:
        """Recompute stats, security summary, attention counts, and recent items."""
        try:
            vault = self.controller.require_session().vault
            counts = vault.count_by_type()
            summary: SecuritySummary = self.controller.security_summary()
            recent = vault.all_records()[:5]
        except Exception:
            return
        self._stats["total"].setText(str(counts.get("all", 0)))
        self._stats["logins"].setText(str(counts.get("login", 0)))
        self._stats["favorites"].setText(str(counts.get("favorites", 0)))
        self._stats["attachments"].setText(str(counts.get("attachments", 0)))
        self.score_ring.set_score(summary.score, summary.rating)
        self.score_rating.setText(summary.rating)
        if summary.recommendations:
            top = summary.recommendations[0]
            self.score_detail.setText(f"{top.title}. {top.detail}")
        elif summary.total_logins == 0:
            self.score_detail.setText(
                "Add a login to begin local security checks. Analysis stays on this device."
            )
        else:
            self.score_detail.setText("No weak, reused, old, or duplicate passwords were found.")
        kinds = ("weak", "reused", "old", "duplicate")
        total_issues = 0
        for kind in kinds:
            count = summary.count(kind)
            total_issues += count
            label = self._attention[kind]
            label.setText(str(count))
            t = current_tokens()
            label.setStyleSheet(
                f"font-weight: 700; color: {t['danger'] if count else t['success']};"
            )
        if total_issues:
            self.attention_summary.setText(
                f"{total_issues} finding{'s' if total_issues != 1 else ''} across your logins. "
                "Review them in Security Center."
            )
            self.attention_button.setText("Review in Security Center")
        else:
            self.attention_summary.setText("No password issues found.")
            self.attention_button.setText("Open Security Center")
        self._rebuild_recent(recent)

    def _rebuild_recent(self, recent: list[Any]) -> None:
        clear_layout(self.recent_container)
        if not recent:
            self.recent_container.addWidget(
                EmptyState(
                    "lock",
                    "Nothing here yet",
                    "Add your first login, secure note, or card to see it here.",
                    action_text="Add your first item",
                    on_action=self.on_new,
                )
            )
            return

        def open_later(record_id: str) -> None:
            self.on_open_record(record_id)

        for record in recent:
            row = ItemRow(
                icon_name=RECORD_TYPE_ICONS.get(record.type, "custom"),
                title=record.title,
                subtitle=_record_subtitle(record),
                favorite=record.favorite,
            )
            row.clicked.connect(lambda rid=record.id: open_later(rid))
            self.recent_container.addWidget(row)
