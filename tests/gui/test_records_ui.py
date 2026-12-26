"""GUI tests for the record editor dialog and the items browser page."""

from __future__ import annotations

import datetime
import uuid
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QDialog

from ciphernest.core.errors import NotFoundError
from ciphernest.models.vault import VaultRecord
from ciphernest.ui.pages import items as items_module
from ciphernest.ui.pages.editor import RecordEditorDialog

pytestmark = pytest.mark.gui

TOTP_SECRET = "JBSWY3DPEHPK3PXP"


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


# --------------------------------------------------------------------------- editor dialog
def test_editor_dialog_rejects_blank_title_inline(unlocked_window: Any) -> None:
    submitted: list[VaultRecord] = []
    dialog = RecordEditorDialog(None, on_submit=submitted.append)
    dialog.save_button.click()
    assert submitted == []
    assert not dialog.error_label.isHidden()
    assert dialog.error_label.text()
    assert dialog.result() != QDialog.DialogCode.Accepted


def test_editor_dialog_creates_login_with_totp_tags_and_custom_fields(
    unlocked_window: Any,
) -> None:
    submitted: list[VaultRecord] = []
    dialog = RecordEditorDialog(None, on_submit=submitted.append)
    dialog.title_edit.setText("GitHub")
    dialog.login["username"].setText("octocat")
    dialog.login["password"].setText("S3cret-Login-Pass!")
    dialog.login["url"].setText("https://github.com")
    dialog.tags_edit.setText(" work,  dev ,")
    dialog.favorite_check.setChecked(True)
    dialog.notes_edit.setPlainText("Recovery codes are stored offline.")
    dialog.totp_enabled.setChecked(True)
    dialog.login["totp"]["issuer"].setText("GitHub")
    dialog.login["totp"]["account"].setText("octocat")
    dialog.login["totp"]["secret"].setText(TOTP_SECRET)
    dialog._add_custom_row("Recovery email", "backup@example.com", True)
    dialog._add_custom_row("", "", False)  # blank rows are ignored on save

    dialog.save_button.click()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert len(submitted) == 1
    record = submitted[0]
    assert dialog.saved_record is not None
    assert dialog.saved_record.id == record.id
    assert record.type == "login"
    assert record.title == "GitHub"
    assert record.username == "octocat"
    assert record.password == "S3cret-Login-Pass!"
    assert record.url == "https://github.com"
    assert record.tags == ["work", "dev"]
    assert record.favorite is True
    assert record.notes == "Recovery codes are stored offline."
    assert record.totp is not None
    assert record.totp.issuer == "GitHub"
    assert record.totp.account == "octocat"
    assert record.totp.secret == TOTP_SECRET
    assert [(f.label, f.value, f.concealed) for f in record.custom_fields] == [
        ("Recovery email", "backup@example.com", True)
    ]


def test_editor_dialog_requires_label_on_non_blank_custom_field(unlocked_window: Any) -> None:
    submitted: list[VaultRecord] = []
    dialog = RecordEditorDialog(None, on_submit=submitted.append)
    dialog.title_edit.setText("Something")
    dialog._add_custom_row("", "orphan value", False)
    dialog.save_button.click()
    assert submitted == []
    assert dialog.error_label.text() == "Add a label for each custom field."


def test_editor_dialog_type_switching_shows_matching_section(unlocked_window: Any) -> None:
    dialog = RecordEditorDialog(None, on_submit=lambda _r: None)
    assert not dialog.sections["login"].isHidden()
    assert dialog.sections["note"].isHidden()

    index = dialog.type_combo.findData("note")
    dialog.type_combo.setCurrentIndex(index)
    assert dialog.sections["note"].isHidden() is False
    assert dialog.sections["login"].isHidden()
    assert dialog.notes_box.isHidden()

    # Saving a secure note stores the body and leaves notes empty.
    submitted: list[VaultRecord] = []
    dialog.on_submit = submitted.append
    dialog.title_edit.setText("Safe combination")
    dialog.note_body.setPlainText("Left drawer, second shelf")
    dialog.save_button.click()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert submitted[0].type == "note"
    assert submitted[0].body == "Left drawer, second shelf"
    assert submitted[0].notes == ""


@pytest.mark.parametrize(
    ("record", "preset"),
    [
        (
            _record(
                "card",
                "Travel card",
                cardholder="Alex Example",
                card_number="4111111111111111",
                card_expiry="04/29",
                card_cvv="123",
                tags=["finance"],
            ),
            lambda d: d.card["cardholder"].setText("Alex Example"),
        ),
        (
            _record(
                "identity",
                "Passport",
                full_name="Alex Example",
                email="alex@example.com",
                phone="+1 555 0100",
                address="1 Example Street",
                date_of_birth="1990-01-02",
                id_number="X1234567",
            ),
            lambda d: d.identity["full_name"].setText("Alex Example"),
        ),
        (
            _record("totp", "Work VPN", totp={"secret": TOTP_SECRET, "issuer": "Work"}),
            lambda d: d.totp["issuer"].setText("Work"),
        ),
    ],
)
def test_editor_dialog_populates_existing_records_for_editing(
    unlocked_window: Any, record: VaultRecord, preset: Any
) -> None:
    dialog = RecordEditorDialog(None, on_submit=lambda _r: None, record=record)
    assert dialog.type_combo.isEnabled() is False
    assert dialog.title_edit.text() == record.title
    assert dialog.original is not None and dialog.original.id == record.id
    preset(dialog)  # sanity check the widgets exist and accept edits
    submitted: list[VaultRecord] = []
    dialog.on_submit = submitted.append
    dialog.title_edit.setText(record.title + " edited")
    dialog.save_button.click()
    assert dialog.result() == QDialog.DialogCode.Accepted
    saved = submitted[0]
    assert saved.id == record.id
    assert saved.created_at == record.created_at
    assert saved.title == record.title + " edited"


def test_editor_dialog_totp_default_type_preset(unlocked_window: Any) -> None:
    dialog = RecordEditorDialog(None, on_submit=lambda _r: None, default_type="totp")
    assert dialog.type_combo.currentData() == "totp"
    assert dialog.sections["totp"].isHidden() is False
    assert dialog.sections["login"].isHidden()


def test_editor_dialog_surfaces_save_failure_without_closing(unlocked_window: Any) -> None:
    def boom(_record: VaultRecord) -> None:
        raise NotFoundError("The requested item was not found.")

    dialog = RecordEditorDialog(None, on_submit=boom)
    dialog.title_edit.setText("Broken save")
    dialog.save_button.click()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert dialog.error_label.text() == "The requested item was not found."
    assert dialog.saved_record is None


# --------------------------------------------------------------------------- items page flows
def test_items_page_creates_record_through_editor_dialog(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    shell.nav_button("all").click()
    page = shell.items_all
    assert page.current_records() == []

    def fake_exec(self: RecordEditorDialog) -> int:
        self.title_edit.setText("Proton Mail")
        self.login["username"].setText("me@proton.me")
        self.login["password"].setText("Mail-Pass-123!")
        self.login["url"].setText("https://mail.proton.me")
        self._submit()
        return self.result()

    monkeypatch.setattr(RecordEditorDialog, "exec", fake_exec)
    page.new_button.click()
    qapp.processEvents()

    records = page.current_records()
    assert len(records) == 1
    record = records[0]
    assert record.title == "Proton Mail"
    assert record.username == "me@proton.me"
    assert record.password == "Mail-Pass-123!"
    assert page.selected_id == record.id
    assert page.current_selected_record() is not None
    assert page.current_selected_record().id == record.id
    # The created item is encrypted at rest and retrievable from the vault.
    assert _vault(window).get_record(record.id).title == "Proton Mail"
    assert "Mail-Pass-123!" not in window.windowTitle()
    assert shell.generator is not None  # shell intact after dialog flow


def test_items_page_edits_record_through_editor_dialog(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(
        _record("login", "Old title", username="me", password="Old-Pass-1!r")
    )
    shell.nav_button("all").click()
    page = shell.items_all
    page.select_record(record.id)

    seen_originals: list[str] = []

    def fake_exec(self: RecordEditorDialog) -> int:
        assert self.original is not None
        seen_originals.append(self.original.id)
        assert self.login["password"].text() == "Old-Pass-1!r"
        self.title_edit.setText("New title")
        self.login["password"].setText("New-Pass-2!r")
        self._submit()
        return self.result()

    monkeypatch.setattr(RecordEditorDialog, "exec", fake_exec)
    page._edit_record(page.current_selected_record())
    qapp.processEvents()

    assert seen_originals == [record.id]
    updated = vault.get_record(record.id)
    assert updated.title == "New title"
    assert updated.username == "me"
    assert updated.password == "New-Pass-2!r"
    assert updated.id == record.id
    assert page.current_selected_record() is not None
    assert page.current_selected_record().title == "New title"


def test_items_page_deletes_record_after_confirmation(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Temp item", password="pw-123456"))
    shell.nav_button("all").click()
    page = shell.items_all
    page.select_record(record.id)

    asked: list[str] = []

    def fake_ask(cls: Any, parent: Any, title: str, message: str, **kwargs: Any) -> bool:
        asked.append(title)
        return True

    monkeypatch.setattr(items_module.ConfirmDialog, "ask", classmethod(fake_ask))
    page._delete_record(page.current_selected_record())
    qapp.processEvents()

    assert asked == ["Delete item?"]
    assert page.current_records() == []
    assert page.selected_id is None
    assert vault.get_record(record.id) is None


def test_items_page_delete_is_cancelled_when_not_confirmed(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Keep me", password="pw-123456"))
    shell.nav_button("all").click()
    page = shell.items_all
    page.select_record(record.id)

    monkeypatch.setattr(items_module.ConfirmDialog, "ask", classmethod(lambda *a, **k: False))
    page._delete_record(page.current_selected_record())
    assert vault.get_record(record.id).title == "Keep me"
    assert [r.id for r in page.current_records()] == [record.id]


def test_items_page_toggles_favorite(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Favorite me", password="pw-123456"))
    shell.nav_button("all").click()
    page = shell.items_all
    page.select_record(record.id)
    assert vault.get_record(record.id).favorite is False

    page._toggle_favorite(record.id, True)
    assert vault.get_record(record.id).favorite is True
    assert page.current_selected_record().favorite is True

    shell.nav_button("favorites").click()
    assert [r.id for r in shell.items_favorites.current_records()] == [record.id]

    shell.items_favorites._toggle_favorite(record.id, False)
    assert vault.get_record(record.id).favorite is False
    assert shell.items_favorites.current_records() == []


def test_items_page_attachment_add_export_and_delete(
    unlocked_window: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    qapp: Any,
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Documents", password="pw-123456"))
    source = tmp_path / "recovery-codes.txt"
    source.write_bytes(b"alpha beta gamma - attachment bytes")
    exported = tmp_path / "exported" / "recovery-codes.txt"
    exported.parent.mkdir()

    class FakeFileDialog:
        @staticmethod
        def getOpenFileName(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
            return str(source), ""

        @staticmethod
        def getSaveFileName(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
            return str(exported), ""

    monkeypatch.setattr(items_module, "QFileDialog", FakeFileDialog)
    shell.nav_button("all").click()
    page = shell.items_all
    page.select_record(record.id)

    page._add_attachment(record.id)
    qapp.processEvents()
    selected = page.current_selected_record()
    assert selected is not None
    assert len(selected.attachments) == 1
    attachment = selected.attachments[0]
    assert attachment.filename == "recovery-codes.txt"
    assert attachment.size == source.stat().st_size
    assert page.current_attachments() == []  # only populated in the Attachments scope

    # Encrypted at rest: the stored blob must not contain the plaintext.
    attachments_dir = window.controller.paths.attachments_dir
    stored = list(attachments_dir.glob("*.cnatt"))
    assert len(stored) == 1
    assert b"alpha beta gamma" not in stored[0].read_bytes()

    page._export_attachment(record.id, attachment.id, attachment.filename)
    qapp.processEvents()
    assert exported.read_bytes() == source.read_bytes()

    asked: list[str] = []

    def fake_ask(cls: Any, parent: Any, title: str, message: str, **kwargs: Any) -> bool:
        asked.append(title)
        return True

    monkeypatch.setattr(items_module.ConfirmDialog, "ask", classmethod(fake_ask))
    page._delete_attachment(record.id, attachment.id, attachment.filename)
    qapp.processEvents()
    assert asked == ["Delete attachment?"]
    assert vault.get_record(record.id).attachments == []
    assert list(attachments_dir.glob("*.cnatt")) == []


def test_items_page_cancel_attachment_pickers_do_nothing(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "No files", password="pw-123456"))
    shell.nav_button("all").click()
    page = shell.items_all

    class CancelDialog:
        @staticmethod
        def getOpenFileName(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
            return "", ""

        @staticmethod
        def getSaveFileName(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
            return "", ""

    monkeypatch.setattr(items_module, "QFileDialog", CancelDialog)
    page._add_attachment(record.id)
    page._export_attachment(record.id, "missing", "missing.bin")
    assert vault.get_record(record.id).attachments == []


def test_items_page_attachments_scope_lists_and_searches(
    unlocked_window: Any, tmp_path: Path
) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Tax documents", password="pw-123456"))
    source = tmp_path / "2025-return.pdf"
    source.write_bytes(b"%PDF-1.4 encrypted attachment test payload")
    vault.add_attachment(record.id, source)

    from ciphernest.ui.pages.items import ItemsPage

    page = ItemsPage(
        window.controller,
        shell.runner,
        copy_secret=lambda *_: None,
        copy_plain=lambda *_: None,
        toast=lambda *a, **k: None,
        on_changed=lambda: None,
        open_record=lambda _rid: None,
    )
    page.set_scope("attachments")
    items = page.current_attachments()
    assert len(items) == 1
    assert items[0].filename == "2025-return.pdf"
    assert items[0].record_title == "Tax documents"

    page.set_query("tax")
    assert len(page.current_attachments()) == 1
    page.set_query("no-such-file")
    assert page.current_attachments() == []
    page.set_query("")
    page._select_attachment((items[0].record_id, items[0].attachment_id))
    assert page.selected_attachment == (items[0].record_id, items[0].attachment_id)
