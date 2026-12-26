"""Main application window: auth/shell switching, guarded clipboard, restore, tray."""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QMainWindow,
    QMenu,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.constants import (
    APP_NAME,
    AUTO_BACKUP_SUFFIX,
    BACKUP_SUFFIX,
)
from ciphernest.platform.qt_clipboard import QtClipboardBackend
from ciphernest.services.clipboard import (
    DEFAULT_CLIPBOARD_TIMEOUT_SECONDS,
    ClipboardManager,
)
from ciphernest.services.controller import ApplicationController
from ciphernest.ui import icons
from ciphernest.ui.auth import AuthScreen
from ciphernest.ui.components import ToastManager
from ciphernest.ui.dialogs import BusyDialog, PassphraseDialog, RestoreConfirmDialog
from ciphernest.ui.shell import UnlockedShell
from ciphernest.ui.themes import apply_theme
from ciphernest.ui.worker import TaskRunner, error_message


class ApplicationWindow(QMainWindow):
    """Owns the stacked auth/unlocked views, system tray, theme, and clipboard guard."""

    def __init__(
        self,
        controller: ApplicationController,
        runner: TaskRunner | None = None,
        *,
        start_minimized: bool = False,
        enable_tray: bool = True,
        synchronous_runner: bool = False,
    ) -> None:
        super().__init__()
        self.controller = controller
        self._clipboard = controller.clipboard
        if self._clipboard is None and QtClipboardBackend is not None:
            with contextlib.suppress(Exception):
                self._clipboard = ClipboardManager(QtClipboardBackend())
                controller.clipboard = self._clipboard
        self.runner = runner or TaskRunner(self, synchronous=synchronous_runner)
        self._auth: AuthScreen | None = None
        self._shell: UnlockedShell | None = None
        self._shutting_down = False
        self._tray_menu: QMenu | None = None
        self.tray: QSystemTrayIcon | None = None
        self.tray_lock_action: QAction | None = None

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(icons.brand_icon(64))
        self.setMinimumSize(1120, 720)
        self.resize(1320, 840)

        central = QWidget()
        central.setObjectName("AppRoot")
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.stack = QStackedWidget()
        layout.addWidget(self.stack)
        self.setCentralWidget(central)
        self.toasts = ToastManager(central)

        if enable_tray:
            self.tray = self._build_tray()
        self._start_hidden = bool(start_minimized and self.tray is not None)
        if self._start_hidden:
            self.setAttribute(Qt.WidgetAttribute.WA_QuitOnClose, False)

        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setInterval(1000)
        self._clipboard_timer.timeout.connect(self._tick_clipboard)
        self._clipboard_timer.start()

        if controller.is_unlocked:
            self._show_shell()
        else:
            self._show_auth()
        self._update_tray()

    # ------------------------------------------------------------------ properties
    @property
    def auth_screen(self) -> AuthScreen | None:
        return self._auth

    @property
    def shell(self) -> UnlockedShell | None:
        return self._shell

    @property
    def start_hidden(self) -> bool:
        return self._start_hidden

    @property
    def is_shut_down(self) -> bool:
        return self._shutting_down

    def current_view(self) -> str:
        return "shell" if self._shell is not None else "auth"

    # ------------------------------------------------------------------ tray
    def _build_tray(self) -> QSystemTrayIcon | None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return None
        tray = QSystemTrayIcon(icons.brand_icon(64), self)
        tray.setToolTip(APP_NAME)
        menu = QMenu(self)
        show_action = menu.addAction("Show CipherNest")
        show_action.triggered.connect(self._show_from_tray)
        lock_action = menu.addAction("Lock vault")
        lock_action.triggered.connect(lambda _checked=False: self.lock("manual"))
        menu.addSeparator()
        quit_action = menu.addAction("Quit CipherNest")
        quit_action.triggered.connect(lambda _checked=False: self.quit_application())
        tray.setContextMenu(menu)
        tray.activated.connect(self._on_tray_activated)
        self._tray_menu = menu
        self.tray_lock_action = lock_action
        tray.show()
        return tray

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self._show_from_tray()

    def _show_from_tray(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _update_tray(self) -> None:
        if self.tray is None:
            return
        unlocked = self._shell is not None
        self.tray.setToolTip(f"{APP_NAME} — {'unlocked' if unlocked else 'locked'}")
        if self.tray_lock_action is not None:
            self.tray_lock_action.setEnabled(unlocked)

    def notify_started_minimized(self) -> None:
        """Inform the user (non-secret) that CipherNest is running in the tray."""
        if self.tray is not None:
            self.tray.showMessage(
                APP_NAME,
                "CipherNest is running in the system tray. Open it to unlock your vault.",
                icons.brand_icon(64),
                4000,
            )

    # ------------------------------------------------------------------ view switching
    def _dispose_shell(self, shell: UnlockedShell | None = None) -> None:
        target = shell if shell is not None else self._shell
        if target is None:
            return
        target.hide()
        self.stack.removeWidget(target)
        target.deleteLater()
        if self._shell is target:
            self._shell = None

    def _show_auth(self) -> None:
        if self._shell is not None:
            shell = self._shell
            with contextlib.suppress(Exception):
                shell.clear_sensitive_state()
            self._dispose_shell(shell)
        if self._auth is None:
            auth = AuthScreen(self.controller, self.runner)
            auth.unlocked.connect(self._on_unlocked)
            auth.restore_requested.connect(self.restore_from_backup_dialog)
            auth.copy_requested.connect(self._on_auth_copy)
            self._auth = auth
            self.stack.addWidget(auth)
        self.stack.setCurrentWidget(self._auth)
        self._auth.refresh()
        self._update_tray()

    def _show_shell(self) -> None:
        if self._shell is not None:
            return
        shell = UnlockedShell(
            self.controller,
            self.runner,
            copy_secret=self._copy_secret_raw,
            copy_plain=self._copy_plain_raw,
            toast=self.show_toast,
            apply_theme=self.apply_theme_preference,
        )
        shell.lock_requested.connect(self.lock)
        shell.restore_finished.connect(self._on_shell_restore_finished)
        self._shell = shell
        self.stack.addWidget(shell)
        self.stack.setCurrentWidget(shell)
        self._update_tray()

    def _on_unlocked(self) -> None:
        self._show_shell()
        self._update_tray()

    def lock(self, reason: str = "manual") -> None:
        """Lock the vault from the UI, tear down the shell, and show the unlock screen."""
        shell = self._shell
        if shell is None:
            return
        with contextlib.suppress(Exception):
            shell.clear_sensitive_state()
        with contextlib.suppress(Exception):
            self.controller.lock(reason=reason)
        self._dispose_shell(shell)
        self._show_auth()

    def _on_shell_restore_finished(self, success: bool, message: str) -> None:
        shell = self._shell
        if shell is not None:
            with contextlib.suppress(Exception):
                shell.clear_sensitive_state()
            self._dispose_shell(shell)
        self._show_auth()
        self.show_toast(message, "success" if success else "danger")

    # ------------------------------------------------------------------ guarded clipboard
    def _clipboard_timeout(self) -> int:
        session = self.controller.session
        if session is not None and not session.key_manager.is_locked:
            return int(session.settings.clipboard_timeout_seconds)
        return DEFAULT_CLIPBOARD_TIMEOUT_SECONDS

    def _copy_secret_raw(self, value: str, _label: str) -> None:
        if self._clipboard is None:
            return
        self._clipboard.copy_secret(value, self._clipboard_timeout())

    def _copy_plain_raw(self, value: str) -> None:
        if self._clipboard is None:
            return
        self._clipboard.copy_plain(value)

    def _on_auth_copy(self, value: str, label: str) -> None:
        try:
            self._copy_secret_raw(value, label)
        except Exception as exc:
            self.show_toast(error_message(exc), "danger")
            return
        self.show_toast(f"Copied — clipboard clears in {self._clipboard_timeout()} s")

    def _tick_clipboard(self) -> None:
        if self._clipboard is None:
            return
        with contextlib.suppress(Exception):
            self._clipboard.tick()

    def show_toast(self, message: str, kind: str = "info", **kwargs: Any) -> None:
        self.toasts.show(message, kind, **kwargs)

    # ------------------------------------------------------------------ theme
    def apply_theme_preference(self, preference: str) -> None:
        """Apply the theme app-wide and rebuild inline-styled widgets to match."""
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, preference)
        QTimer.singleShot(0, self._rebuild_for_theme)

    def _rebuild_for_theme(self) -> None:
        if self._shutting_down:
            return
        was_unlocked = self._shell is not None
        key = "overview"
        if was_unlocked and self._shell is not None:
            key = self._shell.current_key or "overview"
            old_shell = self._shell
            with contextlib.suppress(Exception):
                old_shell.stop()
            self._dispose_shell(old_shell)
        if self._auth is not None:
            old_auth = self._auth
            self._auth = None
            self.stack.removeWidget(old_auth)
            old_auth.deleteLater()
        if was_unlocked:
            self._show_shell()
            if self._shell is not None:
                self._shell.navigate(key, from_user=True)
        else:
            self._show_auth()

    # ------------------------------------------------------------------ restore (locked)
    def _choose_backup_file(self, title: str) -> Path | None:
        start = str(self.controller.paths.default_backups_dir)
        chosen, _selected = QFileDialog.getOpenFileName(
            self,
            title,
            start,
            f"CipherNest backups (*{BACKUP_SUFFIX} *{AUTO_BACKUP_SUFFIX});;All files (*)",
        )
        if not chosen:
            return None
        path = Path(chosen)
        if path.suffix.lower() not in (BACKUP_SUFFIX, AUTO_BACKUP_SUFFIX):
            self.show_toast(
                f"Choose a CipherNest backup ({BACKUP_SUFFIX} or {AUTO_BACKUP_SUFFIX}).", "warning"
            )
            return None
        return path

    def restore_from_backup_dialog(self) -> None:
        """Restore a backup while locked: picker, passphrase, warning, worker, relock."""
        if self.runner.is_busy:
            self.show_toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )
            return
        path = self._choose_backup_file("Restore vault from backup")
        if path is None:
            return
        passphrase: str | None = None
        if path.suffix.lower() == BACKUP_SUFFIX:
            prompt = PassphraseDialog(
                self,
                "Backup passphrase required",
                f"Enter the backup passphrase for {path.name}. It is not your master password "
                "unless you chose the same text when creating the backup.",
            )
            if prompt.exec() != QDialog.DialogCode.Accepted:
                return
            passphrase = prompt.passphrase
        kind = "manual" if path.suffix.lower() == BACKUP_SUFFIX else "auto"
        if not RestoreConfirmDialog.ask(self, path, kind):
            return
        busy = BusyDialog(
            self,
            "Restoring vault",
            f"Validating and restoring {path.name}. CipherNest stages the contents, verifies the "
            "backup, and rolls back if anything fails.",
        )
        busy.show()

        def finish(success: bool, message: str) -> None:
            busy.finish()
            busy.deleteLater()
            self._after_locked_restore(success, message)

        def restored(_result: Any) -> None:
            finish(
                True,
                "Vault restored. Unlock with the master password or recovery key that belongs to "
                "the backup.",
            )

        def failed(exc: BaseException) -> None:
            finish(False, error_message(exc))

        if not self.runner.submit(
            lambda: self.controller.restore_backup(path, passphrase),
            on_success=restored,
            on_error=failed,
        ):
            busy.finish()
            busy.deleteLater()
            self.show_toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    def _after_locked_restore(self, success: bool, message: str) -> None:
        if self._shell is not None:
            shell = self._shell
            with contextlib.suppress(Exception):
                shell.clear_sensitive_state()
            self._dispose_shell(shell)
        self._show_auth()
        self.show_toast(message, "success" if success else "danger")

    # ------------------------------------------------------------------ shutdown
    def shutdown(self) -> None:
        """Stop timers, clear decrypted UI state, lock the session, and close the database."""
        if self._shutting_down:
            return
        self._shutting_down = True
        self._clipboard_timer.stop()
        if self.tray is not None:
            self.tray.hide()
        shell = self._shell
        if shell is not None:
            with contextlib.suppress(Exception):
                shell.clear_sensitive_state()
            self._dispose_shell(shell)
        with contextlib.suppress(Exception):
            self.controller.shutdown()
        if self._auth is not None:
            with contextlib.suppress(Exception):
                self._auth.refresh()
        with contextlib.suppress(Exception):
            self.runner.wait_for_done(5000)

    def quit_application(self) -> None:
        self.shutdown()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._shutting_down:
            event.accept()
            return
        minimize = False
        with contextlib.suppress(Exception):
            minimize = bool(self.controller.preferences.get_minimize_to_tray())
        if self.tray is not None and minimize:
            event.ignore()
            self.hide()
            self.tray.showMessage(
                APP_NAME,
                "CipherNest is still running in the system tray. Use the tray menu to quit.",
                icons.brand_icon(64),
                3500,
            )
            return
        self.shutdown()
        event.accept()
