"""GUI tests for the generator, authenticator, overview, and Security Center pages."""

from __future__ import annotations

import datetime
import re
import uuid
from typing import Any

import pytest
from PySide6.QtWidgets import QPushButton

from ciphernest.core.errors import NetworkCheckError, ValidationError
from ciphernest.models.vault import VaultRecord
from ciphernest.services.breach import BreachFinding, BreachReport
from ciphernest.ui import icons
from ciphernest.ui.pages import security as security_module
from ciphernest.ui.pages.editor import RecordEditorDialog
from ciphernest.ui.pages.items import ItemRow

pytestmark = pytest.mark.gui

TOTP_SECRET = "JBSWY3DPEHPK3PXP"
STRONG_SHARED = "k9#Qv2!Lm8@Zx4$Tp7&Rw3"


def _record(record_type: str = "login", title: str = "Example", **overrides: object) -> VaultRecord:
    now = datetime.datetime.now(datetime.UTC)
    data: dict[str, object] = {
        "id": str(uuid.uuid4()),
        "type": record_type,
        "title": title,
        "created_at": now,
        "updated_at": now,
    }
    data.update(overrides)
    return VaultRecord(**data)  # type: ignore[arg-type]


def _vault(window: Any) -> Any:
    return window.controller.require_session().vault


def _buttons(parent: Any) -> list[QPushButton]:
    return list(parent.findChildren(QPushButton))


def _button(parent: Any, text: str) -> QPushButton:
    matches = [button for button in _buttons(parent) if button.text() == text]
    assert len(matches) == 1, f"expected exactly one button {text!r}, got {len(matches)}"
    return matches[0]


# --------------------------------------------------------------------------- generator
def test_generator_defaults_copy_and_regenerate(
    unlocked_window: Any, clipboard_backend: Any, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    shell.nav_button("generator").click()
    page = shell.generator

    assert page.mode == "password"
    assert page.stack.currentIndex() == 0
    assert len(page.current_value) == 20
    assert page.current_entropy > 0
    assert page.output_label.text() == page.current_value
    assert "bits of entropy from the generator" in page.entropy_label.text()
    assert page.error_label.isHidden()
    assert page.copy_button.isEnabled()

    page.copy_button.click()
    qapp.processEvents()
    assert clipboard_backend.value == page.current_value
    assert page.current_value not in window.windowTitle()
    assert page.current_value not in shell.title_label.text()

    first = page.current_value
    page._regenerate()
    assert page.current_value != first
    assert len(page.current_value) == 20
    assert page.current_value == page.output_label.text()


def test_generator_password_options_and_invalid_combination(unlocked_window: Any) -> None:
    page = unlocked_window.shell.generator
    page.password_spin.setValue(32)
    assert len(page.current_value) == 32

    page.opt_ambiguous.setChecked(True)
    assert not set(page.current_value) & set("0O1lI|")
    page.password_spin.setValue(48)
    assert not set(page.current_value) & set("0O1lI|")

    for box in (page.opt_upper, page.opt_lower, page.opt_digits, page.opt_symbols):
        box.setChecked(False)
    assert page.current_value == ""
    assert page.output_label.text() == "—"
    assert page.copy_button.isEnabled() is False
    assert not page.error_label.isHidden()
    assert page.error_label.text()

    page.custom_chars.setText("abc123")
    assert len(page.current_value) == 48
    assert set(page.current_value) <= set("abc123")
    assert page.copy_button.isEnabled()
    assert page.error_label.isHidden()

    # Symbols-only passwords still work when the other classes are off.
    page.custom_chars.setText("")
    page.opt_symbols.setChecked(True)
    assert set(page.current_value) <= set("!@#$%^&*()-_=+[]{};:,.?/")


def test_generator_passphrase_mode_separators_and_word_counts(unlocked_window: Any) -> None:
    page = unlocked_window.shell.generator
    page.passphrase_mode_button.click()
    assert page.mode == "passphrase"
    assert page.stack.currentIndex() == 1

    values = page.current_value.split("-")
    # Hyphenated EFF words add dash-delimited parts when "-" is the separator.
    assert 5 <= len(values) <= 10
    assert any(char.isdigit() for char in page.current_value)  # include-number default
    assert "5 words" in page.entropy_label.text()
    assert "bits of entropy" in page.entropy_label.text()

    page.words_spin.setValue(8)
    assert 8 <= len(page.current_value.split("-")) <= 16
    assert "8 words" in page.entropy_label.text()

    index = page.separator_combo.findData("custom")
    assert index >= 0
    page.separator_combo.setCurrentIndex(index)
    assert page.custom_separator.isHidden() is False
    page.custom_separator.setText("@@")
    assert len(page.current_value.split("@@")) == 8

    index = page.separator_combo.findData(" ")
    page.separator_combo.setCurrentIndex(index)
    assert page.custom_separator.isHidden()
    assert len(page.current_value.split(" ")) == 8

    page.opt_capitalize.setChecked(False)
    page.opt_number.setChecked(False)
    assert not any(char.isdigit() for char in page.current_value)
    assert all(word[:1].islower() for word in page.current_value.split(" "))

    page.password_mode_button.click()
    assert page.mode == "password"
    assert page.stack.currentIndex() == 0
    assert len(page.current_value) == 20


def test_generator_passphrase_without_selectable_chars_is_rejected(unlocked_window: Any) -> None:
    page = unlocked_window.shell.generator
    page.set_mode("passphrase")
    page.set_mode("bogus")  # ignored
    assert page.mode == "passphrase"
    page.custom_separator.setText("")
    index = page.separator_combo.findData("custom")
    page.separator_combo.setCurrentIndex(index)
    assert page.current_value == ""
    assert page.copy_button.isEnabled() is False
    assert not page.error_label.isHidden()


# --------------------------------------------------------------------------- authenticator
def test_authenticator_empty_state_then_add_totp_and_copy(
    unlocked_window: Any,
    monkeypatch: pytest.MonkeyPatch,
    clipboard_backend: Any,
    qapp: Any,
) -> None:
    window = unlocked_window
    shell = window.shell
    shell.nav_button("authenticator").click()
    page = shell.authenticator
    assert page.current_codes() == {}
    assert len(_buttons(page.host)) == 1  # the empty-state "Add TOTP" button

    def fake_exec(self: RecordEditorDialog) -> int:
        assert self.type_combo.currentData() == "totp"
        self.title_edit.setText("Work VPN")
        self.totp["issuer"].setText("Example Corp")
        self.totp["account"].setText("alex@example.com")
        self.totp["secret"].setText(TOTP_SECRET)
        self._submit()
        return self.result()

    monkeypatch.setattr(RecordEditorDialog, "exec", fake_exec)
    page.add_button.click()
    qapp.processEvents()

    entries = _vault(window).totp_entries()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.title == "Work VPN"
    assert entry.config.issuer == "Example Corp"

    codes = page.current_codes()
    assert set(codes) == {entry.record_id}
    code = codes[entry.record_id]
    assert re.fullmatch(r"\d{3} \d{3}", code)

    card = page._cards[0]
    from PySide6.QtWidgets import QLabel

    card_texts = [label.text() for label in card["card"].findChildren(QLabel)]
    assert "Example Corp" in card_texts
    assert any("alex@example.com" in text for text in card_texts)
    _button(card["card"], "Copy").click()
    qapp.processEvents()
    assert clipboard_backend.value == code.replace(" ", "")
    assert len(clipboard_backend.value) == 6
    assert clipboard_backend.value not in window.windowTitle()

    _button(card["card"], "Open item").click()
    qapp.processEvents()
    assert shell.current_key == "all"
    assert shell.items_all.selected_id == entry.record_id


def test_authenticator_includes_login_totp_and_clears_on_lock(
    unlocked_window: Any, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(
        _record(
            "login",
            "GitHub",
            username="octocat",
            password="pw-123456",
            totp={
                "secret": TOTP_SECRET,
                "issuer": "GitHub",
                "account": "octocat",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
            },
        )
    )
    shell.nav_button("authenticator").click()
    page = shell.authenticator
    assert set(page.current_codes()) == {record.id}
    code = page.current_codes()[record.id]
    assert re.fullmatch(r"\d{3} \d{3}", code)

    # Ticking recomputes the code from the stored TOTP config.
    page._tick()
    assert re.fullmatch(r"\d{3} \d{3}", page.current_codes()[record.id])

    page.clear_sensitive_state()
    assert page.current_codes() == {}
    # Locking through the window disposes the whole page; the shell is gone.
    window.lock("manual")
    qapp.processEvents()
    assert window.current_view() == "auth"
    assert window.shell is None


# --------------------------------------------------------------------------- overview
def test_overview_empty_state_and_live_statistics(unlocked_window: Any, qapp: Any) -> None:
    window = unlocked_window
    shell = window.shell
    shell.nav_button("overview").click()
    overview = shell.overview
    assert overview._stats["total"].text() == "0"
    assert overview._stats["logins"].text() == "0"
    assert overview._stats["favorites"].text() == "0"
    assert overview._stats["attachments"].text() == "0"
    assert overview.attention_summary.text() == "No password issues found."
    assert "Add a login to begin local security checks" in overview.score_detail.text()
    assert all(label.text() == "0" for label in overview._attention.values())
    assert overview.recent_card.findChildren(ItemRow) == []

    vault = _vault(window)
    login = vault.create_record(_record("login", "Old forum", password="123456", favorite=True))
    vault.create_record(_record("note", "Recovery notes", body="kept offline"))
    vault.add_attachment(login.id, _tmp_attachment(window))

    shell.nav_button("overview").click()
    qapp.processEvents()
    assert overview._stats["total"].text() == "2"
    assert overview._stats["logins"].text() == "1"
    assert overview._stats["favorites"].text() == "1"
    assert overview._stats["attachments"].text() == "1"
    assert int(overview._attention["weak"].text()) >= 1
    assert "finding" in overview.attention_summary.text()
    assert overview.attention_button.text() == "Review in Security Center"
    rows = overview.recent_card.findChildren(ItemRow)
    assert len(rows) == 2

    overview.attention_button.click()
    qapp.processEvents()
    assert shell.current_key == "security"
    assert shell.security.summary is not None
    assert shell.security.summary.count("weak") >= 1

    shell.nav_button("overview").click()
    qapp.processEvents()
    overview.recent_card.findChildren(ItemRow)[0].clicked.emit()
    qapp.processEvents()
    assert shell.current_key == "all"
    assert shell.items_all.selected_id is not None

    # "View all" from the overview navigates to All Items.
    shell.nav_button("overview").click()
    overview._view_all()
    assert shell.current_key == "all"


def _tmp_attachment(window: Any) -> Any:
    path = window.controller.paths.data_dir.parent / "overview-attachment.txt"
    path.write_bytes(b"attachment payload for the overview stats")
    return path


# --------------------------------------------------------------------------- security center
def _seed_risky_logins(window: Any) -> dict[str, VaultRecord]:
    vault = _vault(window)
    old = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=400)
    weak_login = vault.create_record(_record("login", "Old forum", username="", password="123456"))
    shared_a = vault.create_record(
        _record(
            "login",
            "Mail primary",
            username="alex@example.com",
            password=STRONG_SHARED,
            url="https://mail.example.com",
            password_changed_at=old,
        )
    )
    shared_b = vault.create_record(
        _record(
            "login",
            "Mail duplicate",
            username="alex@example.com",
            password=STRONG_SHARED,
            url="https://mail.example.com",
        )
    )
    return {"weak": weak_login, "shared_a": shared_a, "shared_b": shared_b}


def test_security_center_local_audit_counts_filters_and_review(
    unlocked_window: Any, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    records = _seed_risky_logins(window)
    shell.nav_button("security").click()
    page = shell.security
    summary = page.summary
    assert summary is not None
    assert summary.total_logins == 3
    assert summary.count("weak") == 1
    assert summary.count("reused") == 2
    assert summary.count("old") == 1
    assert summary.count("duplicate") == 2
    assert summary.score < 100
    assert page._count_labels["weak"].text() == "1"
    assert page._count_labels["reused"].text() == "2"
    assert page._count_labels["old"].text() == "1"
    assert page._count_labels["duplicate"].text() == "2"
    assert page.rating_label.text() == summary.rating
    assert "6 finding(s) across 3 of 3 login(s)" in page.score_summary.text()
    assert page.recommendations_layout.count() == len(summary.recommendations) == 4

    # "All" filter lists every issue, with one "Review item" button per issue.
    assert page.issues_layout.count() == 6
    assert page.issue_count_label.text() == "6 shown"

    page._issue_buttons["weak"].click()
    qapp.processEvents()
    assert page.issue_filter == "weak"
    assert page.issues_layout.count() == 1
    assert page.issue_count_label.text() == "1 shown"
    assert page._issue_buttons["weak"].isChecked()

    _button(page.issues_card, "Review item").click()
    qapp.processEvents()
    assert shell.current_key == "all"
    assert shell.items_all.selected_id == records["weak"].id

    # Return and filter by duplicates.
    shell.nav_button("security").click()
    page._issue_buttons["duplicate"].click()
    assert page.issue_filter == "duplicate"
    assert page.issues_layout.count() == 2
    page._issue_buttons["old"].click()
    assert page.issues_layout.count() == 1
    page._issue_buttons["all"].click()
    assert page.issues_layout.count() == 6


def test_security_center_breach_check_disabled_by_default(
    unlocked_window: Any,
) -> None:
    window = unlocked_window
    shell = window.shell
    _seed_risky_logins(window)
    shell.nav_button("security").click()
    page = shell.security

    settings = window.controller.require_session().settings
    assert settings.breach_check_enabled is False
    assert page._breach_report is None
    assert len(_buttons(page.breach_card)) >= 1
    assert _button(page.breach_card, "Enable breach check") is not None
    with pytest.raises(ValidationError, match="Breach checking is off"):
        window.controller.run_breach_check()


class FakeBreachChecker:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[list[VaultRecord]] = []

    def check_records(self, records: Any) -> BreachReport:
        items = list(records)
        self.calls.append(items)
        if self.fail:
            raise NetworkCheckError("Breach check service could not be reached.")
        findings = (
            (BreachFinding(record_id=items[0].id, title=items[0].title, count=42),) if items else ()
        )
        return BreachReport(checked=len(items), findings=findings, prefixes_queried=len(items))


def _window_with_checker(
    controller_factory: Any,
    window_factory: Any,
    recovery_key: str,
    checker: Any,
) -> Any:
    controller = controller_factory(breach_checker=checker)
    controller.start()
    controller.setup_vault("V3lt!Metro#Sunbeam91", "V3lt!Metro#Sunbeam91", recovery_key)
    return window_factory(controller)


def test_security_center_breach_check_requires_opt_in_and_renders_findings(
    controller_factory: Any,
    window_factory: Any,
    recovery_key: str,
    monkeypatch: pytest.MonkeyPatch,
    qapp: Any,
) -> None:
    checker = FakeBreachChecker()
    window = _window_with_checker(controller_factory, window_factory, recovery_key, checker)
    shell = window.shell
    _seed_risky_logins(window)
    shell.nav_button("security").click()
    page = shell.security

    # Declining the confirmation keeps the feature off and makes no request.
    monkeypatch.setattr(security_module.ConfirmDialog, "ask", classmethod(lambda *a, **k: False))
    _button(page.breach_card, "Enable breach check").click()
    assert window.controller.require_session().settings.breach_check_enabled is False
    assert checker.calls == []

    # Confirming stores the opt-in but still does not run anything until asked.
    monkeypatch.setattr(security_module.ConfirmDialog, "ask", classmethod(lambda *a, **k: True))
    _button(page.breach_card, "Enable breach check").click()
    qapp.processEvents()
    assert window.controller.require_session().settings.breach_check_enabled is True
    assert checker.calls == []
    check_button = page.breach_card.findChild(QPushButton, "BreachCheckButton")
    assert check_button is not None
    assert check_button.text() == "Check for breaches"

    check_button.click()
    qapp.processEvents()
    assert len(checker.calls) == 1
    assert len(checker.calls[0]) == 3  # only logins are checked
    assert all(record.type == "login" for record in checker.calls[0])
    report = page._breach_report
    assert report is not None
    assert report.checked == 3
    assert report.breached_count == 1
    assert page._breach_busy is False
    assert page.breach_card.findChild(QPushButton, "BreachCheckButton") is not None
    assert _button(page.breach_card, "Turn off") is not None

    # Findings are memory-only: leaving the page drops them, and re-entering is clean.
    page.leave()
    page.refresh()
    assert page._breach_report is None

    _button(page.breach_card, "Turn off").click()
    qapp.processEvents()
    assert window.controller.require_session().settings.breach_check_enabled is False
    assert _button(page.breach_card, "Enable breach check") is not None


def test_security_center_breach_check_network_error_is_shown_safely(
    controller_factory: Any,
    window_factory: Any,
    recovery_key: str,
    monkeypatch: pytest.MonkeyPatch,
    qapp: Any,
) -> None:
    checker = FakeBreachChecker(fail=True)
    window = _window_with_checker(controller_factory, window_factory, recovery_key, checker)
    shell = window.shell
    _seed_risky_logins(window)
    window.controller.update_settings(breach_check_enabled=True)
    shell.nav_button("security").click()
    page = shell.security

    check_button = page.breach_card.findChild(QPushButton, "BreachCheckButton")
    assert check_button is not None
    check_button.click()
    qapp.processEvents()
    assert page._breach_report is None
    assert page._breach_error == "Breach check service could not be reached."
    assert page._breach_busy is False
    assert len(checker.calls) == 1


def test_security_center_handles_encryption_failure_gracefully(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Sanity: icons used by the page are real assets, so no missing-icon crash.
    assert icons.pixmap("shield-check", "#ffffff", 16) is not None
    page = unlocked_window.shell.security
    page.refresh()
    assert page.summary is not None

    def broken() -> Any:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(unlocked_window.controller, "security_summary", broken)
    page.refresh()
    assert "Something went wrong" in page.score_summary.text()
