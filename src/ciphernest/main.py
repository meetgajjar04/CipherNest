"""CipherNest GUI entry point: ``python -m ciphernest.main`` or the ``ciphernest`` script."""

from __future__ import annotations

import argparse
import contextlib
import sys
from collections.abc import Sequence

from ciphernest.core.constants import APP_NAME, APP_ORG, APP_VERSION


def _parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ciphernest",
        description="CipherNest - a local-first, zero-knowledge desktop password manager.",
    )
    parser.add_argument(
        "--minimized",
        action="store_true",
        help="start hidden in the system tray (used by autostart when a vault exists)",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="print the CipherNest version and exit",
    )
    return parser.parse_args(list(argv))


def _show_information(parent: object, title: str, text: str) -> None:
    """Show a modal information box (kept separate so startup can be tested headlessly)."""
    from PySide6.QtWidgets import QMessageBox

    QMessageBox.information(parent, title, text)  # type: ignore[arg-type]


def _show_critical(parent: object, title: str, text: str) -> None:
    """Show a fatal startup error box (kept separate so startup can be tested headlessly)."""
    from PySide6.QtWidgets import QMessageBox

    QMessageBox.critical(parent, title, text)  # type: ignore[arg-type]


def main(argv: Sequence[str] | None = None) -> int:
    """Launch the desktop application and return a process exit code."""
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    if args.version:
        print(f"{APP_NAME} {APP_VERSION}")
        return 0

    # Imports that require Qt are deferred so ``--version`` works even without a display.
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QApplication

    from ciphernest.platform.paths import AppPaths
    from ciphernest.platform.single_instance import SingleInstanceLock
    from ciphernest.services.controller import ApplicationController
    from ciphernest.ui import icons
    from ciphernest.ui.app import ApplicationWindow
    from ciphernest.ui.themes import apply_theme
    from ciphernest.ui.worker import error_message
    from ciphernest.utils.logging import configure_logging

    with contextlib.suppress(Exception):
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )

    existing_app = QApplication.instance()
    app = existing_app if isinstance(existing_app, QApplication) else QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setOrganizationName(APP_ORG)
    app.setApplicationVersion(APP_VERSION)
    app.setWindowIcon(icons.brand_icon(64))

    paths = AppPaths.resolve()
    with contextlib.suppress(OSError):
        # Logging must never prevent the application from starting.
        configure_logging(paths.logs_dir)

    lock = SingleInstanceLock(paths.lock_path)
    try:
        acquired = lock.acquire()
    except OSError as exc:
        _show_critical(
            None,
            APP_NAME,
            f"CipherNest could not open its vault data directory.\n\n{error_message(exc)}",
        )
        return 1
    if not acquired:
        _show_information(
            None,
            APP_NAME,
            "CipherNest is already running for this data directory.\n\n"
            "Look for the CipherNest window or its icon in the system tray.",
        )
        return 1

    controller = ApplicationController(paths)
    window: ApplicationWindow | None = None
    exit_code = 1
    try:
        try:
            controller.start()
        except Exception as exc:  # pragma: no cover - startup failure path
            _show_critical(
                None,
                APP_NAME,
                f"CipherNest could not open its vault data directory.\n\n{error_message(exc)}",
            )
            return 1

        preference = "dark"
        with contextlib.suppress(Exception):
            preference = controller.preferences.get_theme()
        apply_theme(app, preference)

        start_minimized = bool(args.minimized and controller.has_vault())
        window = ApplicationWindow(controller, start_minimized=start_minimized)
        if window.start_hidden and window.tray is not None:
            window.notify_started_minimized()
        else:
            window.show()

        exit_code = int(app.exec())
    finally:
        if window is not None:
            with contextlib.suppress(Exception):
                window.shutdown()
        else:
            with contextlib.suppress(Exception):
                controller.shutdown()
        lock.release()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
