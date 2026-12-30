"""Security Center: local posture audit, prioritized fixes, and opt-in breach check."""

from __future__ import annotations

from collections.abc import Callable
from functools import partial

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ciphernest.services.breach import BreachReport
from ciphernest.services.controller import ApplicationController
from ciphernest.services.security_audit import SecuritySummary
from ciphernest.ui.components import (
    Banner,
    Card,
    EmptyState,
    ScoreRing,
    clear_layout,
    make_button,
    make_label,
)
from ciphernest.ui.dialogs import ConfirmDialog
from ciphernest.ui.format import format_local
from ciphernest.ui.themes import current_tokens
from ciphernest.ui.worker import TaskRunner, error_message
from ciphernest.utils.timeutil import utc_now

_ISSUE_KINDS: tuple[tuple[str, str], ...] = (
    ("all", "All"),
    ("weak", "Weak"),
    ("reused", "Reused"),
    ("old", "Old"),
    ("duplicate", "Duplicates"),
)
_KIND_LABELS = {
    "weak": "Weak password",
    "reused": "Reused password",
    "old": "Old password",
    "duplicate": "Possibly duplicate",
}


class SecurityPage(QWidget):
    """Local-only audit results plus an explicitly triggered HIBP k-anonymity check."""

    def __init__(
        self,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        toast: Callable[..., None],
        open_item: Callable[[str], None],
        on_settings_changed: Callable[[], None],
    ) -> None:
        super().__init__()
        self.controller = controller
        self.runner = runner
        self.toast = toast
        self.open_item = open_item
        self.on_settings_changed = on_settings_changed
        self.summary: SecuritySummary | None = None
        self.issue_filter = "all"
        self._count_labels: dict[str, QLabel] = {}
        self._issue_buttons: dict[str, QPushButton] = {}
        self._breach_report: BreachReport | None = None
        self._breach_error: str | None = None
        self._breach_busy = False
        self._build_ui()
        self.refresh()

    # ------------------------------------------------------------------ construction
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        host = QWidget()
        self.main_layout = QVBoxLayout(host)
        self.main_layout.setContentsMargins(28, 10, 18, 24)
        self.main_layout.setSpacing(16)
        scroll.setWidget(host)
        root.addWidget(scroll)

        top = QHBoxLayout()
        top.setSpacing(10)
        top.addWidget(
            make_label(
                "Checks run entirely on this device against your decrypted logins. Nothing is "
                "uploaded and no results are saved to disk.",
                "body",
                wrap=True,
            ),
            1,
        )
        top.addWidget(
            make_button("Recheck", variant="soft", icon_name="refresh", on_click=self.refresh),
            0,
            Qt.AlignmentFlag.AlignTop,
        )
        self.main_layout.addLayout(top)
        self.last_checked_label = make_label("", "caption")
        self.main_layout.addWidget(self.last_checked_label)

        self.main_layout.addWidget(self._build_score_card())

        columns = QHBoxLayout()
        columns.setSpacing(16)
        columns.addWidget(self._build_recommendations_card(), 4)
        columns.addWidget(self._build_issues_card(), 6)
        self.main_layout.addLayout(columns)

        self.breach_card = Card(margins=(20, 18, 20, 18), spacing=10)
        self.breach_card.body.addWidget(make_label("Data breach check", "cardTitle"))
        self.breach_layout = QVBoxLayout()
        self.breach_layout.setSpacing(10)
        self.breach_card.body.addLayout(self.breach_layout)
        self.main_layout.addWidget(self.breach_card)
        self.main_layout.addStretch(1)

    def _build_score_card(self) -> Card:
        card = Card(margins=(20, 18, 20, 18), spacing=10)
        row = QHBoxLayout()
        row.setSpacing(20)
        self.score_ring = ScoreRing(150)
        row.addWidget(self.score_ring)
        col = QVBoxLayout()
        col.setSpacing(6)
        col.addWidget(make_label("SECURITY SCORE", "sectionTitle"))
        self.rating_label = make_label("", "pageTitle")
        col.addWidget(self.rating_label)
        self.score_summary = make_label("", "body", wrap=True)
        col.addWidget(self.score_summary)
        counts = QHBoxLayout()
        counts.setSpacing(8)
        for kind, title in (
            ("weak", "Weak"),
            ("reused", "Reused"),
            ("old", "Old >180d"),
            ("duplicate", "Duplicates"),
        ):
            frame = QFrame()
            frame.setObjectName("SubCard")
            frame_layout = QVBoxLayout(frame)
            frame_layout.setContentsMargins(12, 7, 12, 7)
            frame_layout.setSpacing(0)
            value = make_label("0", "value")
            value.setStyleSheet("font-weight: 700;")
            frame_layout.addWidget(value)
            frame_layout.addWidget(make_label(title, "caption"))
            self._count_labels[kind] = value
            counts.addWidget(frame, 1)
        col.addSpacing(4)
        col.addLayout(counts)
        row.addLayout(col, 1)
        card.body.addLayout(row)
        return card

    def _build_recommendations_card(self) -> Card:
        self.recommendations_card = Card(margins=(20, 18, 20, 18), spacing=10)
        self.recommendations_card.body.addWidget(make_label("Recommendations", "cardTitle"))
        self.recommendations_card.body.addWidget(
            make_label("Ordered by impact on your security score.", "muted", wrap=True)
        )
        self.recommendations_layout = QVBoxLayout()
        self.recommendations_layout.setSpacing(8)
        self.recommendations_card.body.addLayout(self.recommendations_layout)
        self.recommendations_card.body.addStretch(1)
        return self.recommendations_card

    def _build_issues_card(self) -> Card:
        self.issues_card = Card(margins=(20, 18, 20, 18), spacing=10)
        header = QHBoxLayout()
        header.addWidget(make_label("Issues", "cardTitle"))
        header.addStretch(1)
        self.issue_count_label = make_label("", "muted")
        header.addWidget(self.issue_count_label)
        self.issues_card.body.addLayout(header)
        self.issue_chips = QWidget()
        chips = QHBoxLayout(self.issue_chips)
        chips.setContentsMargins(0, 0, 0, 0)
        chips.setSpacing(6)
        self._issue_group = QButtonGroup(self)
        self._issue_group.setExclusive(True)
        for kind, label in _ISSUE_KINDS:
            button = QPushButton(label)
            button.setProperty("variant", "chip")
            button.setCheckable(True)
            button.setChecked(kind == "all")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, k=kind: self._set_issue_filter(k))
            self._issue_group.addButton(button)
            chips.addWidget(button)
            self._issue_buttons[kind] = button
        chips.addStretch(1)
        self.issues_card.body.addWidget(self.issue_chips)
        self.issues_layout = QVBoxLayout()
        self.issues_layout.setSpacing(8)
        self.issues_card.body.addLayout(self.issues_layout)
        self.issues_card.body.addStretch(1)
        return self.issues_card

    # ------------------------------------------------------------------ actions
    def _set_issue_filter(self, kind: str) -> None:
        self.issue_filter = kind
        for name, button in self._issue_buttons.items():
            button.setChecked(name == kind)
        self._rebuild_issues()

    def _review_kind(self, kind: str) -> None:
        self._set_issue_filter(kind)

    def leave(self) -> None:
        """Stop holding breach findings when navigating away."""
        self._breach_report = None
        self._breach_error = None

    def clear_sensitive_state(self) -> None:
        """Drop audit and breach findings on lock."""
        self.summary = None
        self._breach_report = None
        self._breach_error = None
        self._breach_busy = False
        clear_layout(self.recommendations_layout)
        clear_layout(self.issues_layout)
        clear_layout(self.breach_layout)

    # ------------------------------------------------------------------ refresh
    def refresh(self) -> None:
        """Re-run local audit and update every section (keeps an in-memory breach report)."""
        try:
            summary = self.controller.security_summary()
        except Exception as exc:
            self.score_summary.setText(error_message(exc))
            return
        self.summary = summary
        self.last_checked_label.setText(f"Last checked locally: {format_local(utc_now())}")
        self.score_ring.set_score(summary.score, summary.rating)
        self.rating_label.setText(summary.rating)
        for kind, label in self._count_labels.items():
            count = summary.count(kind)
            label.setText(str(count))
            t = current_tokens()
            label.setStyleSheet(
                f"font-weight: 700; color: {t['danger'] if count else t['success']};"
            )
        if summary.total_logins == 0:
            self.score_summary.setText(
                "No logins to analyze yet. Add a login to start checking password hygiene locally."
            )
        elif summary.issues:
            affected = len(summary.affected_record_ids())
            self.score_summary.setText(
                f"{len(summary.issues)} finding(s) across {affected} of {summary.total_logins} "
                "login(s). Fix the highest-priority items first."
            )
        else:
            self.score_summary.setText(
                f"No weak, reused, old, or duplicate passwords found across "
                f"{summary.total_logins} login(s)."
            )
        self._rebuild_recommendations()
        self._rebuild_issues()
        self._render_breach()

    def _rebuild_recommendations(self) -> None:
        clear_layout(self.recommendations_layout)
        summary = self.summary
        if summary is None:
            return
        if not summary.recommendations:
            empty = QFrame()
            empty.setObjectName("SuccessBanner")
            layout = QHBoxLayout(empty)
            layout.setContentsMargins(12, 10, 12, 10)
            layout.addWidget(
                make_label(
                    "No recommendations right now. Keep using unique, long passwords and enable "
                    "an authenticator code on important accounts.",
                    "body",
                    wrap=True,
                ),
                1,
            )
            self.recommendations_layout.addWidget(empty)
            return
        for rec in summary.recommendations:
            frame = QFrame()
            frame.setObjectName("SubCard")
            row = QHBoxLayout(frame)
            row.setContentsMargins(12, 10, 12, 10)
            row.setSpacing(10)
            badge = make_label(str(rec.priority), "accent")
            badge.setFixedSize(26, 26)
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            t = current_tokens()
            badge.setStyleSheet(
                f"color: {t['accent']}; background: {t['accent_soft']}; "
                "border-radius: 13px; font-weight: 700;"
            )
            row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
            col = QVBoxLayout()
            col.setSpacing(2)
            col.addWidget(make_label(rec.title, "value"))
            col.addWidget(make_label(rec.detail, "muted", wrap=True))
            col.addWidget(
                make_button(
                    f"Review {rec.count} item{'s' if rec.count != 1 else ''}",
                    variant="link",
                    on_click=partial(self._review_kind, rec.kind),
                )
            )
            row.addLayout(col, 1)
            self.recommendations_layout.addWidget(frame)

    def _rebuild_issues(self) -> None:
        clear_layout(self.issues_layout)
        summary = self.summary
        if summary is None:
            return
        for kind, button in self._issue_buttons.items():
            if kind == "all":
                button.setText(f"All ({len(summary.issues)})")
            else:
                button.setText(f"{dict(_ISSUE_KINDS)[kind]} ({summary.count(kind)})")
        issues = [
            issue
            for issue in summary.issues
            if self.issue_filter == "all" or issue.kind == self.issue_filter
        ]
        self.issue_count_label.setText(
            f"{len(issues)} shown" if summary.issues else "Nothing to review"
        )
        if not summary.issues:
            self.issues_layout.addWidget(
                EmptyState(
                    "shield-check",
                    "No issues found" if summary.total_logins else "No logins to check yet",
                    "Weak, reused, old, and duplicate passwords will appear here."
                    if summary.total_logins
                    else "Add a login and recheck to see password hygiene findings here.",
                )
            )
            return
        if not issues:
            self.issues_layout.addWidget(
                make_label("No issues in this category.", "muted", wrap=True)
            )
            return
        for issue in issues:
            frame = QFrame()
            frame.setObjectName("SubCard")
            layout = QVBoxLayout(frame)
            layout.setContentsMargins(12, 9, 12, 9)
            layout.setSpacing(4)
            top = QHBoxLayout()
            top.setSpacing(8)
            badge = make_label(_KIND_LABELS.get(issue.kind, issue.label), "warning")
            t = current_tokens()
            badge.setStyleSheet(
                f"color: {t['warning']}; background: {t['warning_soft']}; "
                "border-radius: 7px; padding: 2px 7px; font-size: 11px; font-weight: 600;"
            )
            top.addWidget(badge)
            title = make_label(issue.title, "value")
            top.addWidget(title, 1)
            review = make_button(
                "Review item",
                variant="link",
                on_click=partial(self.open_item, issue.record_id),
            )
            top.addWidget(review)
            layout.addLayout(top)
            layout.addWidget(make_label(issue.detail, "muted", wrap=True))
            self.issues_layout.addWidget(frame)

    # ------------------------------------------------------------------ breach check
    def _breach_enabled(self) -> bool:
        try:
            return bool(self.controller.require_session().settings.breach_check_enabled)
        except Exception:
            return False

    def _render_breach(self) -> None:
        clear_layout(self.breach_layout)
        if self._breach_enabled():
            self._render_breach_enabled()
        else:
            self._render_breach_disabled()

    def _render_breach_disabled(self) -> None:
        self.breach_layout.addWidget(
            make_label(
                "Breach checking is off. CipherNest never contacts the network unless you enable "
                "this.",
                "body",
                wrap=True,
            )
        )
        self.breach_layout.addWidget(
            make_label(
                "When enabled and run, CipherNest uses the Have I Been Pwned k-anonymity "
                "Range API: only the first five characters of each password's SHA-1 hash leave "
                "your device. "
                "Passwords and full hashes are never sent. The check is explicit — nothing runs "
                "automatically.",
                "muted",
                wrap=True,
            )
        )
        button = make_button(
            "Enable breach check",
            variant="soft",
            icon_name="globe",
            on_click=self._enable_breach_check,
        )
        self.breach_layout.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)

    def _render_breach_enabled(self) -> None:
        self.breach_layout.addWidget(
            make_label(
                "Breach checking is on. CipherNest contacts Have I Been Pwned only when you "
                "press the button below. Only 5-character SHA-1 hash prefixes are sent.",
                "body",
                wrap=True,
            )
        )
        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        button = make_button(
            "Checking…" if self._breach_busy else "Check for breaches",
            variant="primary",
            icon_name="shield",
            on_click=self._start_breach_check,
        )
        button.setObjectName("BreachCheckButton")
        button.setEnabled(not self._breach_busy)
        action_row.addWidget(button)
        turn_off = make_button("Turn off", variant="link", on_click=self._disable_breach_check)
        turn_off.setEnabled(not self._breach_busy)
        action_row.addWidget(turn_off)
        action_row.addStretch(1)
        self.breach_layout.addLayout(action_row)
        if self._breach_busy:
            self.breach_layout.addWidget(
                make_label("Checking passwords privately…", "muted", wrap=True)
            )
            return
        if self._breach_error:
            self.breach_layout.addWidget(
                Banner(
                    f"{self._breach_error} No passwords or full hashes were sent.",
                    "warning",
                )
            )
            return
        report = self._breach_report
        if report is None:
            self.breach_layout.addWidget(
                make_label(
                    "Results stay in memory only and are cleared when you recheck, leave this "
                    "page, or lock the vault.",
                    "muted",
                    wrap=True,
                )
            )
            return
        if not report.findings:
            self.breach_layout.addWidget(
                Banner(
                    f"No matches found. {report.checked} password(s) checked across "
                    f"{report.prefixes_queried} anonymized prefix request(s).",
                    "success",
                )
            )
            return
        self.breach_layout.addWidget(
            Banner(
                f"{len(report.findings)} password(s) appear in known data breaches. A match does "
                "not mean your account was hacked, but change that password and never reuse it.",
                "warning",
            )
        )
        for finding in report.findings:
            frame = QFrame()
            frame.setObjectName("SubCard")
            row = QHBoxLayout(frame)
            row.setContentsMargins(12, 8, 12, 8)
            row.setSpacing(8)
            col = QVBoxLayout()
            col.setSpacing(1)
            col.addWidget(make_label(finding.title, "value"))
            col.addWidget(
                make_label(
                    f"Seen {finding.count:,} "
                    f"time{'s' if finding.count != 1 else ''} in known breaches.",
                    "muted",
                )
            )
            row.addLayout(col, 1)
            row.addWidget(
                make_button(
                    "Review item",
                    variant="link",
                    on_click=partial(self.open_item, finding.record_id),
                )
            )
            self.breach_layout.addWidget(frame)
        self.breach_layout.addWidget(
            make_label(
                f"Checked {report.checked} password(s) using {report.prefixes_queried} "
                "k-anonymity request(s). Results are kept in memory only.",
                "caption",
                wrap=True,
            )
        )

    def _enable_breach_check(self) -> None:
        confirmed = ConfirmDialog.ask(
            self,
            "Enable breach checking?",
            "When enabled, CipherNest may contact Have I Been Pwned (api.pwnedpasswords.com) over "
            "HTTPS — but only when you explicitly click “Check for breaches”. Only the first five "
            "characters of each password's SHA-1 hash are sent; passwords and full hashes never "
            "leave this device. You can turn this off again at any time. Enable it?",
            confirm_text="Enable breach check",
            cancel_text="Keep off",
            danger=False,
        )
        if not confirmed:
            return
        try:
            self.controller.update_settings(breach_check_enabled=True)
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self._breach_report = None
        self._breach_error = None
        self.on_settings_changed()
        self.toast("Breach checking enabled. Nothing runs until you ask.", "success")
        self._render_breach()

    def _disable_breach_check(self) -> None:
        try:
            self.controller.update_settings(breach_check_enabled=False)
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self._breach_report = None
        self._breach_error = None
        self.on_settings_changed()
        self.toast("Breach checking turned off.", "success")
        self._render_breach()

    def _start_breach_check(self) -> None:
        if self._breach_busy:
            return
        self._breach_busy = True
        self._breach_report = None
        self._breach_error = None
        self._render_breach()

        def succeeded(report: BreachReport) -> None:
            self._breach_report = report

        def failed(exc: BaseException) -> None:
            self._breach_error = error_message(exc)

        def done() -> None:
            self._breach_busy = False
            self._render_breach()
            if self._breach_report is not None and not self._breach_report.findings:
                self.toast("Breach check complete — no matches found.", "success")
            elif self._breach_report is not None:
                self.toast("Breach check complete. Review the affected passwords.", "warning")

        if not self.runner.submit(
            self.controller.run_breach_check,
            on_success=succeeded,
            on_error=failed,
            on_done=done,
        ):
            self._breach_busy = False
            self._render_breach()
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )
