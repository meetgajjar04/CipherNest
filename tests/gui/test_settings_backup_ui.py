"""GUI tests for settings tabs, credential dialogs, backups, exports, and restore."""

from __future__ import annotations

import datetime
import uuid
from pathlib import Path
from typing import Any, ClassVar

import pytest
from PySide6.QtWidgets import QDialog

from ciphernest.core.constants import AUTO_BACKUP_PREFIX, AUTO_BACKUP_SUFFIX
from ciphernest.core.errors import AuthenticationError
from ciphernest.models.vault import VaultRecord
from ciphernest.ui import dialogs as dialogs_module
from ciphernest.ui.app import ApplicationWindow
from ciphernest.ui.dialogs import (
    BackupInfoDialog,
    ChangePasswordDialog,
    CreateBackupDialog,
    ExportDialog,
    RegenerateRecoveryDialog,
    RotateKeyDialog,
)
from ciphernest.ui.pages import settings as settings_module

pytestmark = pytest.mark.gui

TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
NEW_PASSWORD = "Quartz!Harbor78#Lantern"
TEST_BACKUP_PASSPHRASE = "Harbor!Cobalt#Lantern74"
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


def _settings(window: ApplicationWindow) -> Any:
    assert window.shell is not None
    return window.shell.settings


# --------------------------------------------------------------------------- settings tabs
def test_settings_tabs_navigation_and_defaults(unlocked_window: Any, qapp: Any) -> None:
    window = unlocked_window
    shell = window.shell
    shell.nav_button("settings").click()
    page = shell.settings

    assert [button.accessibleName() for button in page._tab_buttons] == [
        "General",
        "Security",
        "Backup & Restore",
        "Import & Export",
        "About",
    ]
    # Ampersands are escaped for Qt so they render literally instead of as mnemonics.
    assert [button.text().replace("&&", "&") for button in page._tab_buttons] == [
        "General",
        "Security",
        "Backup & Restore",
        "Import & Export",
        "About",
    ]
    assert page.stack.currentIndex() == 0
    assert page._tab_buttons[0].isChecked()

    for index, title in enumerate(
        ("General", "Security", "Backup & Restore", "Import & Export", "About")
    ):
        page.select_tab_named(title)
        assert page.stack.currentIndex() == index
        assert page._tab_buttons[index].isChecked()
        assert sum(button.isChecked() for button in page._tab_buttons) == 1

    # Out-of-range selection is clamped.
    page.select_tab(99)
    assert page.stack.currentIndex() == 4
    page.select_tab(-5)
    assert page.stack.currentIndex() == 0

    # General tab shows the real data directory and does not contain secrets.
    assert page.data_dir_label.text() == str(window.controller.paths.data_dir)

    # Security tab loads the stored vault settings.
    page.select_tab_named("Security")
    assert page.auto_lock_spin.value() == 5
    assert page.clipboard_spin.value() == 30
    assert page.lock_session_switch.isChecked() is True
    assert page.lock_suspend_switch.isChecked() is True


def test_settings_general_theme_rebuild_and_preferences(
    unlocked_window: Any, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    shell = window.shell
    shell.nav_button("settings").click()
    page = shell.settings

    assert controller.preferences.get_theme() == "dark"
    assert page._theme_buttons["dark"].isChecked()

    page._theme_buttons["light"].click()
    assert controller.preferences.get_theme() == "light"
    qapp.processEvents()  # let the queued theme rebuild run
    shell = window.shell
    assert shell is not None
    assert shell.current_key == "settings"
    assert shell.settings._theme_buttons["light"].isChecked()

    current_minimize = controller.preferences.get_minimize_to_tray()
    page = shell.settings
    page.minimize_switch.setChecked(not current_minimize)
    assert controller.preferences.get_minimize_to_tray() is (not current_minimize)
    page.minimize_switch.setChecked(current_minimize)
    assert controller.preferences.get_minimize_to_tray() is current_minimize

    autostart_calls: list[bool] = []

    def fake_set_autostart(enabled: bool) -> None:
        autostart_calls.append(enabled)
        controller.preferences.set_autostart_enabled(enabled)

    monkeypatch.setattr(controller, "set_autostart", fake_set_autostart)
    page.autostart_switch.setChecked(True)
    assert autostart_calls == [True]
    assert controller.preferences.get_autostart_enabled() is True
    page.autostart_switch.setChecked(False)
    assert autostart_calls == [True, False]
    assert controller.preferences.get_autostart_enabled() is False

    # Restore dark theme so later assertions on global tokens are stable.
    page._theme_buttons["dark"].click()
    qapp.processEvents()
    assert controller.preferences.get_theme() == "dark"


def test_settings_security_tab_saves_and_refreshes_shell(unlocked_window: Any, qapp: Any) -> None:
    window = unlocked_window
    shell = window.shell
    shell.nav_button("settings").click()
    page = shell.settings
    page.select_tab_named("Security")

    page.auto_lock_spin.setValue(12)
    page.clipboard_spin.setValue(45)
    page.lock_suspend_switch.setChecked(False)
    page.save_security_button.click()
    qapp.processEvents()

    settings = window.controller.require_session().settings
    assert settings.auto_lock_minutes == 12
    assert settings.clipboard_timeout_seconds == 45
    assert settings.lock_on_session_lock is True
    assert settings.lock_on_suspend is False
    assert "12 min" in shell.auto_lock_caption.text()
    assert shell.timeout.timeout_minutes == 12
    assert window._clipboard_timeout() == 45
    assert window.controller.recent_events(1)[0].event_type == "settings_updated"

    # Leaving suspend locking off means OS suspend events no longer lock.
    shell._on_os_event("suspend")
    qapp.processEvents()
    assert window.controller.is_unlocked is True
    window.controller.update_settings(lock_on_suspend=True)
    shell._on_os_event("suspend")
    qapp.processEvents()
    assert window.controller.is_unlocked is False


def test_settings_recent_events_are_listed(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    vault.create_record(_record("login", "Evented", password="pw-123456"))
    shell.nav_button("settings").click()
    page = shell.settings
    page.select_tab_named("Security")
    from PySide6.QtWidgets import QLabel

    texts = [label.text() for label in page.events_layout.parentWidget().findChildren(QLabel)]
    assert texts  # events or the explicit "No security activity" fallback are rendered
    assert all("pw-123456" not in text for text in texts)


# --------------------------------------------------------------------------- credential dialogs
def test_change_password_dialog_validates_and_changes_credentials(
    unlocked_window: Any, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    changed: list[bool] = []
    dialog = ChangePasswordDialog(
        window, controller, window.runner, on_changed=lambda: changed.append(True)
    )

    # Mismatched confirmation never calls the controller.
    dialog.current.setText(TEST_PASSWORD)
    dialog.new.setText(NEW_PASSWORD)
    dialog.confirm.setText(NEW_PASSWORD + "x")
    dialog.primary.click()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert not dialog.error_label.isHidden()
    assert changed == []

    # Wrong current password surfaces the safe authentication message.
    dialog.confirm.setText(NEW_PASSWORD)
    dialog.current.setText("Definitely-Wrong-Password-42!")
    dialog.primary.click()
    qapp.processEvents()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert dialog.error_label.text() == (
        "Current master password is incorrect or the vault is damaged."
    )
    assert "Definitely-Wrong-Password-42!" not in dialog.error_label.text()
    assert changed == []

    # Correct current password with a strong new one succeeds and clears fields.
    dialog.current.setText(TEST_PASSWORD)
    dialog.primary.click()
    qapp.processEvents()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert changed == [True]
    assert dialog.current.text() == ""
    assert dialog.new.text() == ""
    assert dialog.confirm.text() == ""
    assert all(field.echoMode().name == "Password" for field in (dialog.current, dialog.new))

    controller.lock("test")
    with pytest.raises(AuthenticationError):
        controller.unlock(TEST_PASSWORD)
    controller.unlock(NEW_PASSWORD)
    assert controller.is_unlocked


def test_regenerate_recovery_dialog_flow_and_early_close(
    unlocked_window: Any, clipboard_backend: Any, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    saved: list[bool] = []
    closed_early: list[bool] = []
    copied: list[tuple[str, str]] = []
    dialog = RegenerateRecoveryDialog(
        window,
        controller,
        window.runner,
        on_saved=lambda: saved.append(True),
        on_closed_early=lambda: closed_early.append(True),
        copy_cb=lambda value, label: copied.append((value, label)),
    )

    dialog.current.setText("Definitely-Wrong-Password-42!")
    dialog.primary.click()
    qapp.processEvents()
    assert dialog.stack.currentIndex() == 0
    assert not dialog.error_label.isHidden()
    assert dialog.new_key is None
    assert saved == []

    dialog.current.setText(TEST_PASSWORD)
    dialog.primary.click()
    qapp.processEvents()
    assert dialog.stack.currentIndex() == 1
    new_key = dialog.new_key
    assert new_key is not None and len(new_key) > 20
    assert dialog.key_label.text() == new_key
    assert dialog.current.text() == ""
    assert dialog.primary.isEnabled() is False
    assert saved == []

    dialog._submit()  # still unchecked: no close
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert not dialog.error_label.isHidden()

    dialog.ack.setChecked(True)
    assert dialog.primary.isEnabled() is True
    dialog.primary.click()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert saved == [True]

    # The displayed key is what unlock accepts; the old one no longer works.
    old_key = None
    # Early-close variant: regenerating again and closing without acknowledgment warns.
    dialog2 = RegenerateRecoveryDialog(
        window,
        controller,
        window.runner,
        on_saved=lambda: saved.append(False),
        on_closed_early=lambda: closed_early.append(True),
        copy_cb=lambda value, label: copied.append((value, label)),
    )
    dialog2.current.setText(TEST_PASSWORD)
    dialog2.primary.click()
    qapp.processEvents()
    second_key = dialog2.new_key
    assert second_key is not None and second_key != new_key
    dialog2.reject()
    assert closed_early == [True]
    assert dialog2.result() != QDialog.DialogCode.Accepted
    assert dialog2.current.text() == ""
    old_key = new_key
    _ = old_key

    controller.lock("test")
    with pytest.raises(AuthenticationError):
        controller.unlock(new_key, "recovery")
    controller.unlock(second_key, "recovery")
    assert controller.is_unlocked


def test_rotate_key_dialog_reencrypts_records_and_attachments(
    unlocked_window: Any, tmp_path: Path, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    vault = _vault(window)
    record = vault.create_record(
        _record("login", "Rotation login", username="me", password="Rotate-Pass-123!")
    )
    source = tmp_path / "rotate.bin"
    source.write_bytes(b"attachment payload before rotation" * 8)
    vault.add_attachment(record.id, source)
    old_key_id = controller.require_session().key_manager.active_dek_id
    rotated: list[str] = []

    dialog = RotateKeyDialog(
        window, controller, window.runner, on_rotated=lambda key_id: rotated.append(key_id)
    )
    dialog.current.setText("Definitely-Wrong-Password-42!")
    dialog.primary.click()
    qapp.processEvents()
    assert dialog.form_box.isHidden() is False
    assert not dialog.error_label.isHidden()
    assert rotated == []

    dialog.current.setText(TEST_PASSWORD)
    dialog.primary.click()
    qapp.processEvents()
    assert len(rotated) == 1
    assert rotated[0] != old_key_id
    assert controller.require_session().key_manager.active_dek_id == rotated[0]
    assert dialog.current.text() == ""
    assert dialog.form_box.isHidden()
    assert dialog.result_box.isHidden() is False
    assert "Rotation complete." in dialog.result_label.text()
    assert "1 item(s)" in dialog.result_label.text()
    assert "1 attachment(s)" in dialog.result_label.text()
    assert dialog.primary.text() == "Close"
    assert dialog.cancel_button.isHidden()

    dialog.primary.click()
    assert dialog.result() == QDialog.DialogCode.Accepted

    # Data still decrypts after rotation, including the attachment bytes.
    assert vault.get_record(record.id).password == "Rotate-Pass-123!"
    destination = tmp_path / "rotated-export.bin"
    vault.export_attachment(record.id, vault.get_record(record.id).attachments[0].id, destination)
    assert destination.read_bytes() == source.read_bytes()


# --------------------------------------------------------------------------- backup dialogs
class FakeSaveFileDialog:
    calls: ClassVar[list[tuple[str, ...]]] = []
    result: str = ""

    @staticmethod
    def getSaveFileName(*args: Any, **_kwargs: Any) -> tuple[str, str]:
        FakeSaveFileDialog.calls.append(tuple(str(arg) for arg in args))
        return FakeSaveFileDialog.result, ""


class FakeOpenFileDialog:
    result: tuple[str, str] = ("", "")

    @staticmethod
    def getOpenFileName(*_args: Any, **_kwargs: Any) -> tuple[str, str]:
        return FakeOpenFileDialog.result

    @staticmethod
    def getExistingDirectory(*_args: Any, **_kwargs: Any) -> str:
        return ""


def test_create_backup_dialog_validates_and_creates_cnbak(
    unlocked_window: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    window = unlocked_window
    controller = window.controller
    vault = _vault(window)
    vault.create_record(
        _record(
            "login",
            "Backup marker item",
            username="marker-user",
            password="UNIQUE-SECRET-MARKER-123",
        )
    )
    destination = tmp_path / "CipherNest-Backup-test.cnbak"
    FakeSaveFileDialog.calls = []
    FakeSaveFileDialog.result = str(destination)
    monkeypatch.setattr(dialogs_module, "QFileDialog", FakeSaveFileDialog)
    created: list[Path] = []

    dialog = CreateBackupDialog(None, controller, window.runner, on_created=created.append)
    dialog.passphrase.setText("short")
    dialog.confirm.setText("short")
    dialog.primary.click()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert not dialog.error_label.isHidden()
    assert FakeSaveFileDialog.calls == []

    dialog.passphrase.setText(TEST_BACKUP_PASSPHRASE)
    dialog.confirm.setText(TEST_BACKUP_PASSPHRASE + "x")
    dialog.primary.click()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert FakeSaveFileDialog.calls == []

    dialog.confirm.setText(TEST_BACKUP_PASSPHRASE)
    dialog.primary.click()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert len(FakeSaveFileDialog.calls) == 1
    assert created == [destination]
    assert destination.is_file()
    assert destination.stat().st_size > 0
    assert dialog.passphrase.text() == ""
    assert dialog.confirm.text() == ""

    raw = destination.read_bytes()
    assert b"UNIQUE-SECRET-MARKER-123" not in raw
    assert b"marker-user" not in raw

    info = controller.verify_backup(destination, TEST_BACKUP_PASSPHRASE)
    assert info.kind == "manual"
    assert info.encrypted is True
    info_dialog = BackupInfoDialog(None, info)
    assert info_dialog.close_button.text() == "Close"


def test_export_dialog_csv_and_json_with_warnings_and_wrong_password(
    unlocked_window: Any, tmp_path: Path, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    vault = _vault(window)
    vault.create_record(
        _record(
            "login",
            "Export login",
            username="exporter",
            password="Export-Me-Pass-123!",
            url="https://export.example.com",
        )
    )
    vault.create_record(_record("note", "Export note", body="NOTE-BODY-SECRET-456"))
    vault.create_record(
        _record(
            "totp",
            "Export totp",
            totp={
                "secret": TOTP_SECRET,
                "issuer": "Export",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
            },
        )
    )

    # CSV export: logins only, warned as plaintext.
    csv_path = tmp_path / "logins.csv"
    exported_csv: list[Path] = []
    csv_dialog = ExportDialog(
        None, controller, window.runner, kind="csv", on_exported=exported_csv.append
    )
    from PySide6.QtWidgets import QLabel

    warnings = " ".join(label.text() for label in csv_dialog.findChildren(QLabel))
    assert "NOT encrypted" in warnings
    assert csv_dialog.dest.text().endswith(".csv")
    csv_dialog.dest.setText(str(csv_path))
    csv_dialog.password.setText(TEST_PASSWORD)
    csv_dialog.primary.click()
    qapp.processEvents()
    assert csv_dialog.result() == QDialog.DialogCode.Accepted
    assert csv_dialog.password.text() == ""
    assert exported_csv == [csv_path]
    csv_text = csv_path.read_text(encoding="utf-8")
    assert "Export login" in csv_text
    assert "Export-Me-Pass-123!" in csv_text
    assert "NOTE-BODY-SECRET-456" not in csv_text

    # JSON export: everything, including notes and authenticator secrets.
    json_path = tmp_path / "vault.json"
    exported_json: list[Path] = []
    json_dialog = ExportDialog(
        None, controller, window.runner, kind="json", on_exported=exported_json.append
    )
    json_dialog.dest.setText(str(json_path))
    json_dialog.password.setText("Definitely-Wrong-Password-42!")
    json_dialog.primary.click()
    qapp.processEvents()
    assert json_dialog.result() != QDialog.DialogCode.Accepted
    assert not json_dialog.error_label.isHidden()
    assert "Current master password is incorrect" in json_dialog.error_label.text()
    assert exported_json == []
    assert not json_path.exists()

    json_dialog.password.setText(TEST_PASSWORD)
    json_dialog.primary.click()
    qapp.processEvents()
    assert json_dialog.result() == QDialog.DialogCode.Accepted
    assert exported_json == [json_path]
    json_text = json_path.read_text(encoding="utf-8")
    assert "NOTE-BODY-SECRET-456" in json_text
    assert TOTP_SECRET in json_text

    # Missing destination is caught before any password check.
    bad_dialog = ExportDialog(None, controller, window.runner, kind="csv")
    bad_dialog.dest.setText("   ")
    bad_dialog.password.setText(TEST_PASSWORD)
    bad_dialog.primary.click()
    assert bad_dialog.result() != QDialog.DialogCode.Accepted
    assert not bad_dialog.error_label.isHidden()


# --------------------------------------------------------------------------- backups / imports
def test_settings_backup_tab_snapshot_now_and_folder_choice(
    unlocked_window: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    shell = window.shell
    shell.nav_button("settings").click()
    page = shell.settings
    page.select_tab_named("Backup & Restore")

    backups_dir = controller.paths.default_backups_dir
    assert page.snapshot_dir_label.text() == str(backups_dir)
    assert page.last_snapshot_label.text() == "No automatic snapshot has been created yet."
    assert page.auto_snapshot_switch.isChecked() is True
    assert page.snapshot_interval_spin.value() == 24
    assert page.snapshot_keep_spin.value() == 7

    chosen_dir = tmp_path / "custom backups"
    chosen_dir.mkdir()
    FakeOpenFileDialog.result = ("", "")

    class ChooseFolderDialog(FakeOpenFileDialog):
        @staticmethod
        def getExistingDirectory(*_args: Any, **_kwargs: Any) -> str:
            return str(chosen_dir)

    monkeypatch.setattr(settings_module, "QFileDialog", ChooseFolderDialog)
    page._choose_backup_dir()
    assert page.snapshot_dir_label.text() == str(chosen_dir)

    page.snapshot_interval_spin.setValue(6)
    page.snapshot_keep_spin.setValue(3)
    page.save_snapshot_button.click()
    qapp.processEvents()
    settings = controller.require_session().settings
    assert settings.auto_backup_enabled is True
    assert settings.auto_backup_interval_hours == 6
    assert settings.auto_backup_rotation == 3
    assert settings.backup_directory == str(chosen_dir)
    assert page.snapshot_dir_label.text() == str(chosen_dir)

    page.snapshot_now_button.click()
    qapp.processEvents()
    snapshots = sorted(chosen_dir.glob(f"{AUTO_BACKUP_PREFIX}*{AUTO_BACKUP_SUFFIX}"))
    assert len(snapshots) == 1
    assert page.last_snapshot_label.text().startswith("Last automatic snapshot: ")
    info = controller.verify_backup(snapshots[0])
    assert info.kind == "auto"
    assert info.encrypted is False

    # Disabling automatic snapshots is persisted.
    page.auto_snapshot_switch.setChecked(False)
    page.save_snapshot_button.click()
    qapp.processEvents()
    assert controller.require_session().settings.auto_backup_enabled is False


def test_settings_verify_backup_shows_info_dialog(
    unlocked_window: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    controller = window.controller
    shell = window.shell
    snapshot = tmp_path / f"{AUTO_BACKUP_PREFIX}20260101-0000{AUTO_BACKUP_SUFFIX}"
    controller.create_snapshot_now()
    # Copy the snapshot we just created so the page verifies a known fast file.
    actual = sorted(controller.paths.default_backups_dir.glob(f"*{AUTO_BACKUP_SUFFIX}"))[-1]
    snapshot.write_bytes(actual.read_bytes())

    shell.nav_button("settings").click()
    page = shell.settings
    page.select_tab_named("Backup & Restore")
    monkeypatch.setattr(page, "_choose_backup", lambda _title: snapshot)

    seen: list[Any] = []

    class FakeInfoDialog:
        def __init__(self, parent: Any, info: Any) -> None:
            seen.append(info)

        def exec(self) -> int:
            return 1

    monkeypatch.setattr(settings_module, "BackupInfoDialog", FakeInfoDialog)
    page.verify_button.click()
    qapp.processEvents()
    assert len(seen) == 1
    assert seen[0].kind == "auto"


def test_settings_import_csv_creates_encrypted_logins(
    unlocked_window: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = unlocked_window
    shell = window.shell
    csv_path = tmp_path / "import.csv"
    csv_path.write_text(
        "title,username,password,url,notes,tags,type\n"
        "Imported Mail,alex@example.com,Import-Pass-123!,https://mail.example.com,"
        "Migrated from CSV,work;email,login\n"
        "No Password,user,,https://example.com,,,login\n",
        encoding="utf-8",
    )
    FakeOpenFileDialog.result = (str(csv_path), "")
    monkeypatch.setattr(settings_module, "QFileDialog", FakeOpenFileDialog)

    shell.nav_button("settings").click()
    page = shell.settings
    page.select_tab_named("Import & Export")
    page.import_button.click()
    qapp.processEvents()

    records = _vault(window).all_records()
    assert len(records) == 1
    record = records[0]
    assert record.title == "Imported Mail"
    assert record.username == "alex@example.com"
    assert record.password == "Import-Pass-123!"
    assert record.url == "https://mail.example.com"
    assert record.notes == "Migrated from CSV"
    assert set(record.tags) == {"work", "email"}
    assert "Import-Pass-123!" not in window.windowTitle()


# --------------------------------------------------------------------------- locked restore flow
def test_locked_restore_from_manual_backup_replaces_vault_and_requires_unlock(
    locked_window: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = locked_window
    controller = window.controller
    backup_path = tmp_path / "restore-source.cnbak"

    # Build a backup with one marker item using a temporary unlocked session.
    controller.unlock(TEST_PASSWORD)
    vault = controller.require_session().vault
    vault.create_record(_record("login", "In backup", password="Backup-Pass-123!"))
    controller.create_backup(TEST_BACKUP_PASSPHRASE, backup_path, confirm=TEST_BACKUP_PASSPHRASE)
    vault.create_record(_record("login", "Added after backup", password="Later-Pass-456!"))
    controller.lock("test")
    assert not controller.is_unlocked
    assert window.current_view() == "auth"

    monkeypatch.setattr(window, "_choose_backup_file", lambda _title: backup_path)

    def fake_passphrase_exec(self: Any) -> Any:
        self.field.setText(TEST_BACKUP_PASSPHRASE)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(dialogs_module.PassphraseDialog, "exec", fake_passphrase_exec)
    monkeypatch.setattr(
        dialogs_module.RestoreConfirmDialog, "ask", classmethod(lambda cls, *a, **k: True)
    )

    window.restore_from_backup_dialog()
    qapp.processEvents()

    assert window.current_view() == "auth"
    assert window.shell is None
    assert controller.is_unlocked is False
    assert controller.has_complete_vault() is True
    # The restore replaced the whole vault: unlock to inspect the restored contents.
    controller.unlock(TEST_PASSWORD)
    titles = {record.title for record in controller.require_session().vault.all_records()}
    assert titles == {"In backup"}
    with pytest.raises(AuthenticationError):
        controller.verify_password(TEST_BACKUP_PASSPHRASE)


def test_locked_restore_can_be_cancelled_at_each_step(
    locked_window: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    window = locked_window
    controller = window.controller
    backup_path = tmp_path / "cancel.cnbak"
    backup_path.write_bytes(b"not a real backup")

    # Cancelled file chooser: nothing happens.
    monkeypatch.setattr(window, "_choose_backup_file", lambda _title: None)
    window.restore_from_backup_dialog()
    assert controller.is_unlocked is False
    assert window.current_view() == "auth"

    # Cancelled passphrase prompt: nothing happens.
    monkeypatch.setattr(window, "_choose_backup_file", lambda _title: backup_path)
    monkeypatch.setattr(dialogs_module.PassphraseDialog, "exec", lambda self: 0)
    window.restore_from_backup_dialog()
    assert controller.has_complete_vault() is True

    # Declined confirmation: nothing happens.
    monkeypatch.setattr(
        dialogs_module.PassphraseDialog,
        "exec",
        lambda self: QDialog.DialogCode.Accepted,
    )
    monkeypatch.setattr(
        dialogs_module.RestoreConfirmDialog, "ask", classmethod(lambda cls, *a, **k: False)
    )
    window.restore_from_backup_dialog()
    qapp.processEvents()
    assert controller.is_unlocked is False
    assert controller.has_complete_vault() is True
    # A failed restore (bad file) is reported without leaving the app broken.
    monkeypatch.setattr(
        dialogs_module.RestoreConfirmDialog, "ask", classmethod(lambda cls, *a, **k: True)
    )
    window.restore_from_backup_dialog()
    qapp.processEvents()
    assert controller.is_unlocked is False
    assert controller.has_complete_vault() is True
    assert window.current_view() == "auth"
    controller.unlock(TEST_PASSWORD)
    assert controller.is_unlocked
