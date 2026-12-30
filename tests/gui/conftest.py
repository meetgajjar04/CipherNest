"""Headless GUI fixtures: an offscreen QApplication plus real application windows."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import suppress

import pytest
from PySide6.QtCore import QEvent
from PySide6.QtWidgets import QApplication

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.*=false")

from ciphernest.services.controller import ApplicationController
from ciphernest.ui.app import ApplicationWindow
from ciphernest.ui.themes import apply_theme


@pytest.fixture
def themed_app(qapp: QApplication) -> QApplication:
    apply_theme(qapp, "dark")
    return qapp


@pytest.fixture
def window_factory(
    themed_app: QApplication,
) -> Iterator[Callable[..., ApplicationWindow]]:
    """Build real ``ApplicationWindow`` instances with a synchronous task runner."""
    windows: list[ApplicationWindow] = []

    def make(
        controller: ApplicationController,
        *,
        start_minimized: bool = False,
        enable_tray: bool = False,
    ) -> ApplicationWindow:
        window = ApplicationWindow(
            controller,
            enable_tray=enable_tray,
            synchronous_runner=True,
            start_minimized=start_minimized,
        )
        windows.append(window)
        window.show()
        themed_app.processEvents()
        return window

    yield make
    for window in windows:
        with suppress(Exception):
            window.shutdown()
        with suppress(Exception):
            window.close()
        window.deleteLater()
    # Flush deferred deletes explicitly: a bare processEvents() can leave closed
    # windows (and their child widgets) alive, making later app-wide restyles slow.
    themed_app.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    themed_app.processEvents()


@pytest.fixture
def locked_window(
    controller: ApplicationController,
    recovery_key: str,
    window_factory: Callable[..., ApplicationWindow],
) -> ApplicationWindow:
    """A vault that exists and is locked, shown on the unlock screen."""
    controller.setup_vault("V3lt!Metro#Sunbeam91", "V3lt!Metro#Sunbeam91", recovery_key)
    controller.lock("test")
    return window_factory(controller)


@pytest.fixture
def fresh_window(
    controller: ApplicationController,
    window_factory: Callable[..., ApplicationWindow],
) -> ApplicationWindow:
    """A first-run window with no vault yet (welcome screen)."""
    return window_factory(controller)


@pytest.fixture
def unlocked_window(
    controller: ApplicationController,
    recovery_key: str,
    window_factory: Callable[..., ApplicationWindow],
) -> ApplicationWindow:
    """A configured vault left unlocked, so the window opens straight into the shell."""
    controller.setup_vault("V3lt!Metro#Sunbeam91", "V3lt!Metro#Sunbeam91", recovery_key)
    return window_factory(controller)
