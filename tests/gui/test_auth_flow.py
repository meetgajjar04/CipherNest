"""GUI tests for first-run setup, unlock, recovery key unlock, and password reset."""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication, QLineEdit

from ciphernest.security.recovery import normalize_recovery_key
from ciphernest.services.controller import ApplicationController
from ciphernest.ui.auth import (
    _PAGE_DAMAGED,
    _PAGE_SETUP_1,
    _PAGE_SETUP_2,
    _PAGE_UNLOCK_PASSWORD,
    _PAGE_UNLOCK_RECOVERY,
    _PAGE_WELCOME,
    AuthScreen,
)

pytestmark = pytest.mark.gui

TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
NEW_PASSWORD = "Harbor!Cobalt#Lantern74"


def _auth(window: Any) -> AuthScreen:
    screen = window.auth_screen
    assert screen is not None
    return screen


def test_fresh_install_shows_welcome_and_never_autostarts_setup(
    fresh_window: Any,
) -> None:
    window = fresh_window
    assert window.current_view() == "auth"
    auth = _auth(window)
    assert auth.current_page() == _PAGE_WELCOME
    assert window.windowTitle() == "CipherNest"
    assert window.controller.has_vault() is False


def test_full_setup_flow_with_recovery_key_acknowledgement(
    fresh_window: Any, clipboard_backend: Any, qapp: QApplication
) -> None:
    window = fresh_window
    controller: ApplicationController = window.controller
    auth = _auth(window)

    auth.welcome_create_button.click()
    qapp.processEvents()
    assert auth.current_page() == _PAGE_SETUP_1

    pw, confirm = auth.setup_fields()
    pw.setText(TEST_PASSWORD)
    confirm.setText(TEST_PASSWORD)
    auth._setup_continue_button.click()
    qapp.processEvents()
    assert auth.current_page() == _PAGE_SETUP_2

    key = auth.recovery_key_value()
    assert len(normalize_recovery_key(key)) == 52
    assert controller.has_vault() is False  # nothing written until acknowledged

    # Copying the recovery key goes through the masked clipboard manager.
    auth._copy_recovery_key()
    assert clipboard_backend.value == key

    assert not auth._create_button.isEnabled()
    auth._create_button.click()
    qapp.processEvents()
    assert controller.has_vault() is False  # still blocked: ack missing

    auth._recovery_ack.setChecked(True)
    assert auth._create_button.isEnabled()
    auth._create_button.click()
    qapp.processEvents()

    assert controller.is_unlocked
    assert controller.has_complete_vault()
    assert window.current_view() == "shell"
    assert window.shell is not None
    # The unlock screen's secrets are wiped once the vault opens.
    assert auth.recovery_key_value() == ""
    assert pw.text() == ""
    assert confirm.text() == ""
    assert TEST_PASSWORD not in window.windowTitle()


def test_setup_validation_errors_are_shown_inline(fresh_window: Any, qapp: QApplication) -> None:
    auth = _auth(fresh_window)
    auth.start_setup()
    qapp.processEvents()
    pw, confirm = auth.setup_fields()

    auth._setup_continue_button.click()
    assert auth._setup_step1_error.isVisible()
    auth._setup_continue_button.click()
    assert "password" in auth._setup_step1_error.text().lower()

    pw.setText("short")
    confirm.setText("short")
    auth._setup_continue_button.click()
    assert auth.current_page() == _PAGE_SETUP_1
    assert auth._setup_step1_error.isVisible()

    pw.setText(TEST_PASSWORD)
    confirm.setText(TEST_PASSWORD + "x")
    auth._setup_continue_button.click()
    assert auth.current_page() == _PAGE_SETUP_1

    pw.setText(TEST_PASSWORD)
    confirm.setText(TEST_PASSWORD)
    auth._setup_continue_button.click()
    assert auth.current_page() == _PAGE_SETUP_2


def test_back_from_recovery_step_discards_the_key(fresh_window: Any, qapp: QApplication) -> None:
    auth = _auth(fresh_window)
    auth.start_setup()
    pw, confirm = auth.setup_fields()
    pw.setText(TEST_PASSWORD)
    confirm.setText(TEST_PASSWORD)
    auth._setup_continue_button.click()
    assert auth.recovery_key_value()
    auth._setup_back_to_step1()
    qapp.processEvents()
    assert auth.current_page() == _PAGE_SETUP_1
    assert auth.recovery_key_value() == ""
    assert pw.text() == ""
    assert confirm.text() == ""


def test_unlock_with_wrong_then_correct_password(locked_window: Any, qapp: QApplication) -> None:
    window = locked_window
    auth = _auth(window)
    fields = auth.unlock_fields()
    assert auth.current_page() == _PAGE_UNLOCK_PASSWORD

    fields["password"].setText("Definitely-Wrong-Password-42!")
    fields["password_button"].click()
    qapp.processEvents()
    assert window.current_view() == "auth"
    assert not window.controller.is_unlocked
    message = auth._unlock_password_error.text()
    assert message == "Incorrect master password or damaged vault."
    assert "Definitely-Wrong-Password-42!" not in message
    assert fields["password"].echoMode() == QLineEdit.EchoMode.Password

    fields["password"].setText(TEST_PASSWORD)
    fields["password_button"].click()
    qapp.processEvents()
    assert window.controller.is_unlocked
    assert window.current_view() == "shell"
    # Secret input cleared from the widget after a successful unlock.
    assert fields["password"].text() == ""


def test_unlock_with_recovery_key_ignores_formatting(
    locked_window: Any, recovery_key: str, qapp: QApplication
) -> None:
    window = locked_window
    auth = _auth(window)
    auth._show_page(_PAGE_UNLOCK_RECOVERY)
    fields = auth.unlock_fields()

    fields["recovery"].setText("not a real recovery key")
    fields["recovery_button"].click()
    qapp.processEvents()
    assert window.current_view() == "auth"
    assert auth._unlock_recovery_error.isVisible()

    formatted = recovery_key.lower().replace(" ", "-")
    fields["recovery"].setText(formatted)
    fields["recovery_button"].click()
    qapp.processEvents()
    assert window.controller.is_unlocked
    assert window.current_view() == "shell"


def test_reset_password_with_recovery_key_then_unlock_with_new_password(
    locked_window: Any, recovery_key: str, qapp: QApplication
) -> None:
    window = locked_window
    controller: ApplicationController = window.controller
    auth = _auth(window)
    auth._show_page(_PAGE_UNLOCK_RECOVERY)
    auth._show_page(5)  # reset password page
    fields = auth.unlock_fields()

    fields["reset_key"].setText(recovery_key)
    fields["reset_new"].setText(NEW_PASSWORD)
    fields["reset_confirm"].setText(NEW_PASSWORD)
    fields["reset_button"].click()
    qapp.processEvents()
    assert controller.is_unlocked
    assert window.current_view() == "shell"

    window.lock("manual")
    qapp.processEvents()
    auth = _auth(window)
    assert auth.current_page() == _PAGE_UNLOCK_PASSWORD

    fields = auth.unlock_fields()
    fields["password"].setText(TEST_PASSWORD)
    fields["password_button"].click()
    qapp.processEvents()
    assert window.current_view() == "auth"

    fields["password"].setText(NEW_PASSWORD)
    fields["password_button"].click()
    qapp.processEvents()
    assert window.current_view() == "shell"


def test_recovery_unlock_on_locked_window_then_auto_lock_returns_to_auth(
    locked_window: Any, recovery_key: str, qapp: QApplication
) -> None:
    window = locked_window
    auth = _auth(window)
    auth._show_page(_PAGE_UNLOCK_RECOVERY)
    fields = auth.unlock_fields()
    fields["recovery"].setText(recovery_key)
    fields["recovery_button"].click()
    qapp.processEvents()
    assert window.current_view() == "shell"
    window.lock("manual")
    qapp.processEvents()
    assert window.current_view() == "auth"
    assert window.controller.is_unlocked is False
    assert window.shell is None


def test_damaged_vault_page_offers_restore_only(
    controller: ApplicationController,
    controller_factory: Any,
    window_factory: Any,
    qapp: QApplication,
) -> None:
    # Simulate an interrupted/partial vault: metadata exists but wrappers/keys do not.
    with sqlite3.connect(controller.paths.db_path) as conn:
        conn.execute("INSERT INTO vault_meta (key, value) VALUES ('vault_id', 'partial-vault')")
    controller.shutdown()

    reopened = controller_factory()
    reopened.start()
    window = window_factory(reopened)
    assert window.current_view() == "auth"
    auth = _auth(window)
    assert auth.current_page() == _PAGE_DAMAGED
    assert auth.recovery_key_value() == ""
    qapp.processEvents()


def test_main_version_flag_prints_version_without_starting_qt(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ciphernest.main import main

    assert main(["--version"]) == 0
    assert "CipherNest 1.0.1" in capsys.readouterr().out
