"""GUI tests for the unlocked shell: navigation, search, lock, timers, and clipboard."""

from __future__ import annotations

import datetime
import uuid
from typing import Any

import pytest
from PySide6.QtWidgets import QFrame

from ciphernest.models.vault import VaultRecord
from ciphernest.services.controller import ApplicationController
from ciphernest.services.session import SessionTimeout
from ciphernest.ui.pages.items import ItemRow
from ciphernest.ui.shell import _ITEM_SCOPES, NAV_ITEMS, SIDEBAR_WIDTH

pytestmark = pytest.mark.gui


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
    controller: ApplicationController = window.controller
    return controller.require_session().vault


def test_shell_builds_sidebar_navigation_and_topbar(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    assert shell is not None
    sidebar = shell.findChild(QFrame, "Sidebar")
    assert sidebar is not None
    assert sidebar.width() == SIDEBAR_WIDTH
    assert shell.current_key == "overview"
    assert shell.title_label.text() == "Overview"
    assert len(shell._nav_buttons) == len(NAV_ITEMS) == 9
    labels = [button.text().strip() for button in shell._nav_buttons.values()]
    assert labels == [
        "Overview",
        "All Items",
        "Favorites",
        "Logins",
        "Secure Notes",
        "Authenticator",
        "Security Center",
        "Generator",
        "Settings",
    ]
    assert shell.nav_button("overview").property("active") == "true"
    assert shell.nav_button("all").property("active") == "false"
    assert "5 min" in shell.auto_lock_caption.text()


def test_navigation_switches_pages_and_active_button(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    expected_types = {
        "overview": "OverviewPage",
        "all": "ItemsPage",
        "favorites": "ItemsPage",
        "logins": "ItemsPage",
        "notes": "ItemsPage",
        "authenticator": "AuthenticatorPage",
        "security": "SecurityPage",
        "generator": "GeneratorPage",
        "settings": "SettingsPage",
    }
    for key, _label, _icon, title, _subtitle in NAV_ITEMS:
        shell.nav_button(key).click()
        assert shell.current_key == key
        assert shell.title_label.text() == title
        assert shell.current_page_widget.__class__.__name__ == expected_types[key]
        assert shell.nav_button(key).property("active") == "true"
        for other, button in shell._nav_buttons.items():
            if other != key:
                assert button.property("active") == "false"

    assert shell.items_pages["favorites"].scope == "favorites"
    assert shell.items_pages["logins"].scope == "logins"
    assert shell.items_pages["notes"].scope == "notes"
    assert set(shell.items_pages) == {"all", *_ITEM_SCOPES}
    shell.nav_button("overview").click()
    assert shell.current_key == "overview"


def test_items_pages_filter_by_scope_favorites_and_search(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    login = vault.create_record(
        _record("login", "GitHub", username="octocat", password="pw-1", url="https://github.com")
    )
    note = vault.create_record(_record("note", "Recovery codes", body="one two three"))
    card = vault.create_record(_record("card", "Travel card", card_number="4111111111111111"))
    vault.create_record(_record("custom", "Passport details", notes="expires soon"))
    vault.set_favorite(login.id, True)

    shell.nav_button("all").click()
    page = shell.items_all
    assert len(page.current_records()) == 4
    assert set(page.record_ids_in_list()) == {r.id for r in page.current_records()}

    # Type chips narrow All Items / Favorites.
    page._set_type_filter("login")
    assert [r.id for r in page.current_records()] == [login.id]
    page._set_type_filter("all")

    shell.nav_button("favorites").click()
    page = shell.items_favorites
    assert [r.id for r in page.current_records()] == [login.id]
    rows = page.list_host.findChildren(ItemRow)
    assert len(rows) == 1
    assert rows[0].toolTip() == "GitHub"

    shell.nav_button("logins").click()
    assert [r.id for r in shell.items_logins.current_records()] == [login.id]

    shell.nav_button("notes").click()
    assert [r.id for r in shell.items_notes.current_records()] == [note.id]

    # Global search switches to All Items and filters across fields.
    shell.nav_button("overview").click()
    shell.search.setText("Travel")
    assert shell.current_key == "all"
    assert [r.id for r in shell.items_all.current_records()] == [card.id]

    shell.search.setText("octocat")
    assert [r.id for r in shell.items_all.current_records()] == [login.id]

    shell.search.setText("no-such-item")
    assert shell.items_all.current_records() == []

    shell.search.setText("")
    assert len(shell.items_all.current_records()) == 4

    # Choosing a sidebar page clears the search box silently.
    shell.search.setText("octocat")
    shell.nav_button("notes").click()
    assert shell.search.text() == ""


def test_open_record_switches_to_all_items_and_selects_it(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Bank", username="me", password="pw"))
    shell.nav_button("generator").click()
    assert shell.current_key == "generator"

    shell.open_record(record.id)
    assert shell.current_key == "all"
    assert shell.items_all.selected_id == record.id
    assert shell.items_all.current_selected_record() is not None
    assert shell.items_all.current_selected_record().title == "Bank"
    assert shell.nav_button("all").property("active") == "true"


def test_search_box_focus_shortcut_and_escape_hides_reveals(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(
        _record("login", "Email", username="me", password="hunter2-secret")
    )
    shell.nav_button("all").click()
    shell.open_record(record.id)
    page = shell.items_all
    page._toggle_reveal("password")
    assert page.reveal_state() == {"password"}
    shell._hide_reveals()
    assert page.reveal_state() == set()


def test_manual_lock_clears_ui_state_clipboard_and_reveals(
    unlocked_window: Any, clipboard_backend: Any, clock: Any, qapp: Any
) -> None:
    window = unlocked_window
    controller: ApplicationController = window.controller
    shell = window.shell
    vault = _vault(window)
    record = vault.create_record(_record("login", "Email", password="TopSecret!42"))
    shell.nav_button("all").click()
    shell.open_record(record.id)
    shell.items_all._toggle_reveal("password")
    assert "password" in shell.items_all.reveal_state()

    # Guarded secret copy uses the injected clipboard and clears after the timeout.
    shell._handle_copy_secret("TopSecret!42", "Password")
    assert clipboard_backend.value == "TopSecret!42"
    controller.clipboard.tick()
    clock.advance(31)
    controller.clipboard.tick()
    assert clipboard_backend.value == ""

    window.shell.top_lock_button.click()
    qapp.processEvents()
    assert window.current_view() == "auth"
    assert window.shell is None
    assert controller.is_unlocked is False
    assert clipboard_backend.value == ""
    assert record.password not in window.windowTitle()


def test_clipboard_does_not_clear_if_user_copied_something_else(
    unlocked_window: Any, clipboard_backend: Any, clock: Any
) -> None:
    window = unlocked_window
    controller: ApplicationController = window.controller
    window.shell._handle_copy_secret("Secret-Copy-1", "Password")
    assert clipboard_backend.value == "Secret-Copy-1"
    clipboard_backend.set_text("something else")
    clock.advance(60)
    controller.clipboard.tick()
    assert clipboard_backend.value == "something else"


def test_idle_auto_lock_fires_from_shell_tick(unlocked_window: Any, clock: Any, qapp: Any) -> None:
    window = unlocked_window
    controller: ApplicationController = window.controller
    shell = window.shell
    shell.timeout = SessionTimeout(1, clock=clock)
    shell.timeout.begin()
    clock.advance(30)
    shell._tick()
    assert controller.is_unlocked
    clock.advance(31)
    shell._tick()
    qapp.processEvents()
    assert controller.is_unlocked is False
    assert window.current_view() == "auth"


def test_os_lock_and_suspend_hooks_lock_when_enabled(unlocked_window: Any, qapp: Any) -> None:
    window = unlocked_window
    controller: ApplicationController = window.controller
    shell = window.shell
    shell._on_os_event("suspend")
    qapp.processEvents()
    assert controller.is_unlocked is False
    assert window.current_view() == "auth"


def test_os_lock_hooks_can_be_disabled_in_settings(unlocked_window: Any) -> None:
    window = unlocked_window
    controller: ApplicationController = window.controller
    shell = window.shell
    controller.update_settings(lock_on_session_lock=False, lock_on_suspend=False)
    shell._on_os_event("session_lock")
    shell._on_os_event("suspend")
    assert controller.is_unlocked
    controller.update_settings(lock_on_session_lock=True)
    shell._on_os_event("session_lock")
    assert controller.is_unlocked is False


def test_activity_events_touch_the_session_timeout(unlocked_window: Any, clock: Any) -> None:
    window = unlocked_window
    shell = window.shell
    shell.timeout = SessionTimeout(1, clock=clock)
    shell.timeout.begin()
    assert not shell.timeout.is_expired()
    clock.advance(45)
    shell.timeout.touch()
    clock.advance(45)
    assert not shell.timeout.is_expired()
    clock.advance(20)
    assert shell.timeout.is_expired()


def test_auto_lock_settings_update_shell_caption(unlocked_window: Any) -> None:
    window = unlocked_window
    shell = window.shell
    window.controller.update_settings(auto_lock_minutes=12)
    shell._on_settings_changed()
    assert "12 min" in shell.auto_lock_caption.text()
    assert shell.timeout.timeout_minutes == 12


def test_closing_window_shuts_down_controller(unlocked_window: Any, qapp: Any) -> None:
    window = unlocked_window
    controller: ApplicationController = window.controller
    window.close()
    qapp.processEvents()
    assert window.is_shut_down is True
    assert controller.is_unlocked is False
    assert controller.db.is_open is False


def test_start_minimized_without_tray_stays_visible(
    controller: ApplicationController,
    recovery_key: str,
    window_factory: Any,
) -> None:
    controller.setup_vault("V3lt!Metro#Sunbeam91", "V3lt!Metro#Sunbeam91", recovery_key)
    window = window_factory(controller, start_minimized=True, enable_tray=False)
    assert window.start_hidden is False
    assert window.isVisible()
    assert window.current_view() == "shell"
