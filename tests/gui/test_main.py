"""GUI tests for the real application entry point: lock, startup, event loop, shutdown."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import QTimer

from ciphernest import main as main_module
from ciphernest.platform.paths import AppPaths
from ciphernest.platform.single_instance import SingleInstanceLock
from ciphernest.ui.app import ApplicationWindow
from ciphernest.utils import logging as logging_module

pytestmark = pytest.mark.gui


@pytest.fixture(autouse=True)
def _keep_app_alive_after_window_destruction(themed_app: Any) -> Iterator[None]:
    """Stop destroyed windows from calling ``QApplication.quit()`` between tests.

    These tests run the real event loop and then let the window be destroyed after ``exec()``
    returns. If ``quitOnLastWindowClosed`` is enabled, destroying that last window calls
    ``quit()`` outside an event loop, leaving Qt's quit flag set so later tests' nested event
    loops (for example ``qtbot.waitUntil``) return immediately.
    """
    previous = themed_app.quitOnLastWindowClosed()
    themed_app.setQuitOnLastWindowClosed(False)
    try:
        yield
    finally:
        themed_app.setQuitOnLastWindowClosed(previous)


def _no_logging(*_args: Any, **_kwargs: Any) -> None:
    """Keep the rotating file handler out of temporary test directories."""


def test_main_refuses_second_instance_and_keeps_first_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, themed_app: Any
) -> None:
    data_dir = tmp_path / "CipherNestMainLocked"
    monkeypatch.setenv("CIPHERNEST_DATA_DIR", str(data_dir))
    monkeypatch.setattr(logging_module, "configure_logging", _no_logging)
    shown_info: list[tuple[Any, str, str]] = []
    monkeypatch.setattr(
        main_module,
        "_show_information",
        lambda parent, title, text: shown_info.append((parent, title, text)),
    )
    monkeypatch.setattr(
        main_module,
        "_show_critical",
        lambda *_args: pytest.fail("second instance must not report a critical error"),
    )

    paths = AppPaths.resolve(data_dir)
    first = SingleInstanceLock(paths.lock_path)
    assert first.acquire() is True
    try:
        assert main_module.main([]) == 1
        assert len(shown_info) == 1
        assert shown_info[0][1] == "CipherNest"
        assert "already running" in shown_info[0][2]
        assert first.is_locked is True  # the rejected second instance never touches the lock
    finally:
        first.release()

    # After release, a new instance may acquire the same lock.
    replacement = SingleInstanceLock(paths.lock_path)
    assert replacement.acquire() is True
    replacement.release()


def test_main_starts_event_loop_shows_window_and_releases_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, themed_app: Any, qapp: Any
) -> None:
    data_dir = tmp_path / "CipherNestMainSmoke"
    monkeypatch.setenv("CIPHERNEST_DATA_DIR", str(data_dir))
    monkeypatch.setattr(logging_module, "configure_logging", _no_logging)
    monkeypatch.setattr(
        main_module,
        "_show_information",
        lambda *_args: pytest.fail("first instance must not show the already-running dialog"),
    )
    monkeypatch.setattr(
        main_module,
        "_show_critical",
        lambda *_args: pytest.fail("startup must not show a critical error"),
    )

    original_show = ApplicationWindow.show
    shown: list[ApplicationWindow] = []

    def show_and_quit(self: ApplicationWindow) -> None:
        shown.append(self)
        original_show(self)
        QTimer.singleShot(0, qapp.quit)

    monkeypatch.setattr(ApplicationWindow, "show", show_and_quit)

    assert main_module.main([]) == 0
    assert len(shown) == 1
    window = shown[0]
    assert window.is_shut_down is True
    assert window.current_view() == "auth"
    assert window.auth_screen is not None
    # The fresh data directory was initialized and the single-instance lock released.
    assert AppPaths.resolve(data_dir).db_path.is_file()
    lock = SingleInstanceLock(AppPaths.resolve(data_dir).lock_path)
    assert lock.acquire() is True
    lock.release()


def test_main_minimized_flag_without_vault_still_shows_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, themed_app: Any, qapp: Any
) -> None:
    data_dir = tmp_path / "CipherNestMainMinimized"
    monkeypatch.setenv("CIPHERNEST_DATA_DIR", str(data_dir))
    monkeypatch.setattr(logging_module, "configure_logging", _no_logging)
    monkeypatch.setattr(main_module, "_show_information", lambda *_args: None)

    original_show = ApplicationWindow.show
    states: list[tuple[bool, bool]] = []

    def show_and_quit(self: ApplicationWindow) -> None:
        states.append((self.start_hidden, self.current_view() == "auth"))
        original_show(self)
        QTimer.singleShot(0, qapp.quit)

    monkeypatch.setattr(ApplicationWindow, "show", show_and_quit)
    assert main_module.main(["--minimized"]) == 0
    # Without an existing vault there is nothing to protect, so the auth screen is shown.
    assert states == [(False, True)]


def test_main_reports_unusable_data_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, themed_app: Any
) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("this path is a file, not a folder", encoding="utf-8")
    monkeypatch.setenv("CIPHERNEST_DATA_DIR", str(blocker))
    monkeypatch.setattr(logging_module, "configure_logging", _no_logging)
    critical: list[str] = []
    monkeypatch.setattr(
        main_module, "_show_critical", lambda _parent, _title, text: critical.append(text)
    )
    monkeypatch.setattr(
        main_module,
        "_show_information",
        lambda *_args: pytest.fail("unusable data directory must not look like a second instance"),
    )

    assert main_module.main([]) == 1
    assert len(critical) == 1
    assert "could not open its vault data directory" in critical[0]
    assert "not-a-directory" not in critical[0]  # details stay generic; no stack trace shown


def test_main_reports_controller_start_failure_and_releases_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, themed_app: Any
) -> None:
    data_dir = tmp_path / "CipherNestMainBrokenDb"
    data_dir.mkdir()
    # A directory where the database file belongs makes controller.start() fail.
    (data_dir / "vault.sqlite3").mkdir()
    monkeypatch.setenv("CIPHERNEST_DATA_DIR", str(data_dir))
    monkeypatch.setattr(logging_module, "configure_logging", _no_logging)
    critical: list[str] = []
    monkeypatch.setattr(
        main_module, "_show_critical", lambda _parent, _title, text: critical.append(text)
    )
    monkeypatch.setattr(ApplicationWindow, "show", lambda self: pytest.fail("window must not show"))

    assert main_module.main([]) == 1
    assert len(critical) == 1
    assert "could not open its vault data directory" in critical[0]

    lock = SingleInstanceLock(AppPaths.resolve(data_dir).lock_path)
    assert lock.acquire() is True
    lock.release()
