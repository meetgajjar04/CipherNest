"""Modal dialogs: confirmations, credential changes, backups, restore, exports."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.constants import BACKUP_SUFFIX
from ciphernest.security.strength import (
    backup_passphrase_error,
    estimate_strength,
    master_password_error,
)
from ciphernest.services.backup import BackupInfo
from ciphernest.services.controller import ApplicationController
from ciphernest.ui import icons
from ciphernest.ui.components import (
    AppDialog,
    Banner,
    PasswordField,
    StrengthMeter,
    make_button,
    make_label,
)
from ciphernest.ui.format import format_bytes, format_local
from ciphernest.ui.themes import current_tokens, mono_font
from ciphernest.ui.worker import TaskRunner, error_message
from ciphernest.utils.timeutil import utc_now


# --------------------------------------------------------------------------- generic
class ConfirmDialog(AppDialog):
    """Modal confirmation with a cancel/confirm pair; default focus favors safety."""

    def __init__(
        self,
        parent: QWidget | None,
        title: str,
        message: str,
        *,
        confirm_text: str = "Confirm",
        cancel_text: str = "Cancel",
        danger: bool = True,
    ) -> None:
        super().__init__(parent, title, width=470)
        self.confirmed = False
        t = current_tokens()
        row = QHBoxLayout()
        row.setSpacing(12)
        glyph = QLabel()
        glyph.setPixmap(
            icons.pixmap(
                "warning" if danger else "info", t["danger"] if danger else t["accent"], 28
            )
        )
        glyph.setFixedSize(32, 32)
        glyph.setAlignment(Qt.AlignmentFlag.AlignTop)
        row.addWidget(glyph)
        body = make_label(message, "body", wrap=True)
        row.addWidget(body, 1)
        self.content.addLayout(row)
        self._cancel = make_button(cancel_text, variant="ghost", on_click=self.reject)
        self._confirm = make_button(
            confirm_text, variant="danger" if danger else "primary", on_click=self._accept
        )
        self.footer.addWidget(self._cancel)
        self.footer.addWidget(self._confirm)
        if danger:
            self._cancel.setDefault(True)
            self._cancel.setFocus()
        else:
            self._confirm.setDefault(True)
            self._confirm.setFocus()

    def _accept(self) -> None:
        self.confirmed = True
        self.accept()

    @classmethod
    def ask(
        cls,
        parent: QWidget | None,
        title: str,
        message: str,
        *,
        confirm_text: str = "Confirm",
        cancel_text: str = "Cancel",
        danger: bool = True,
    ) -> bool:
        dialog = cls(
            parent,
            title,
            message,
            confirm_text=confirm_text,
            cancel_text=cancel_text,
            danger=danger,
        )
        dialog.exec()
        return dialog.confirmed


class TaskDialog(AppDialog):
    """Dialog base for operations that run in the shared background task runner."""

    def __init__(
        self,
        parent: QWidget | None,
        title: str,
        *,
        controller: ApplicationController,
        runner: TaskRunner,
        width: int = 500,
    ) -> None:
        super().__init__(parent, title, width=width)
        self.controller = controller
        self.runner = runner
        self._busy = False
        self._lockable: list[QWidget] = []
        self._primary: QPushButton | None = None
        self._primary_text = ""
        self.error_label = make_label("", "error", wrap=True)
        self.error_label.setVisible(False)
        self.cancel_button = make_button("Cancel", variant="ghost", on_click=self.reject)
        self.footer.addWidget(self.cancel_button)

    def add_primary(
        self, text: str, on_click: Callable[[], Any], *, variant: str = "primary"
    ) -> QPushButton:
        button = make_button(text, variant=variant, on_click=on_click)
        button.setMinimumHeight(40)
        self._primary = button
        self._primary_text = text
        self.footer.addWidget(button)
        return button

    def lock_widgets(self, *widgets: QWidget) -> None:
        self._lockable.extend(widgets)

    def show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))

    def clear_error(self) -> None:
        self.error_label.clear()
        self.error_label.setVisible(False)

    def set_busy(self, busy: bool, busy_text: str = "") -> None:
        self._busy = busy
        for widget in self._lockable:
            widget.setEnabled(not busy)
        if self._primary is not None:
            if busy:
                self._primary_text = self._primary.text()
                self._primary.setText(busy_text)
                self._primary.setEnabled(False)
            else:
                self._primary.setText(self._primary_text)
                self._primary.setEnabled(True)
        self.cancel_button.setEnabled(not busy)

    def _run(
        self,
        busy_text: str,
        fn: Callable[[], Any],
        on_success: Callable[[Any], None],
        *,
        on_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        if self._busy:
            return
        self.clear_error()
        self.set_busy(True, busy_text)

        def succeeded(result: Any) -> None:
            self.set_busy(False)
            on_success(result)

        def failed(exc: BaseException) -> None:
            self.show_error(error_message(exc))
            if on_error is not None:
                on_error(exc)

        def finished() -> None:
            if self._busy:
                self.set_busy(False)

        if not self.runner.submit(fn, on_success=succeeded, on_error=failed, on_done=finished):
            self.set_busy(False)
            self.show_error("Another operation is still running. Please wait for it to finish.")

    def reject(self) -> None:
        if self._busy:
            return
        super().reject()


# --------------------------------------------------------------------------- master password
class ChangePasswordDialog(TaskDialog):
    def __init__(
        self,
        parent: QWidget | None,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        on_changed: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(parent, "Change master password", controller=controller, runner=runner)
        self.on_changed = on_changed
        self.content.addWidget(
            make_label(
                "Choose a new master password. Your items stay as they are, and your existing "
                "recovery key continues to work.",
                "body",
                wrap=True,
            )
        )
        self.current = PasswordField("Current master password")
        self.new = PasswordField("New master password")
        self.confirm = PasswordField("Confirm new master password")
        for field in (self.current, self.new, self.confirm):
            field.setFont(mono_font(10.5))
            field.setMinimumHeight(38)
        self.content.addWidget(make_label("Current master password", "fieldLabel"))
        self.content.addWidget(self.current)
        self.content.addWidget(make_label("New master password", "fieldLabel"))
        self.content.addWidget(self.new)
        self.content.addWidget(make_label("Confirm new master password", "fieldLabel"))
        self.content.addWidget(self.confirm)
        self.meter = StrengthMeter()
        self.content.addWidget(self.meter)
        self.content.addWidget(self.error_label)
        self.lock_widgets(self.current, self.new, self.confirm)
        self.primary = self.add_primary("Change password", self._submit)
        self.new.textChanged.connect(self._meter_changed)
        self.current.returnPressed.connect(self._submit)
        self.new.returnPressed.connect(self._submit)
        self.confirm.returnPressed.connect(self._submit)
        self.current.setFocus()

    def _meter_changed(self, text: str) -> None:
        self.meter.set_strength(estimate_strength(text) if text else None)

    def _submit(self) -> None:
        if self._busy:
            return
        self.clear_error()
        current = self.current.text()
        new = self.new.text()
        confirm = self.confirm.text()
        if not current:
            self.show_error("Enter your current master password.")
            return
        if not new or not confirm:
            self.show_error("Enter and confirm a new master password.")
            return
        problem = master_password_error(new, confirm=confirm)
        if problem:
            self.show_error(problem)
            return

        def changed(_result: Any) -> None:
            self.current.clear()
            self.new.clear()
            self.confirm.clear()
            self.accept()
            if self.on_changed is not None:
                self.on_changed()

        self._run(
            "Changing password…",
            lambda: self.controller.change_password(current, new, confirm),
            changed,
        )


class RegenerateRecoveryDialog(TaskDialog):
    """Two-step flow: confirm current password, then display the new key once."""

    def __init__(
        self,
        parent: QWidget | None,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        on_saved: Callable[[], None] | None = None,
        on_closed_early: Callable[[], None] | None = None,
        copy_cb: Callable[[str, str], None] | None = None,
    ) -> None:
        super().__init__(parent, "Regenerate recovery key", controller=controller, runner=runner)
        self.on_saved = on_saved
        self.on_closed_early = on_closed_early
        self.copy_cb = copy_cb
        self.new_key: str | None = None
        self._acknowledged = False
        self.stack = QStackedWidget()
        self.content.addWidget(self.stack)
        self.content.addWidget(self.error_label)

        step1 = QWidget()
        s1 = QVBoxLayout(step1)
        s1.setContentsMargins(0, 0, 0, 0)
        s1.setSpacing(12)
        s1.addWidget(
            make_label(
                "A new 52-character recovery key will replace the current one. As soon as it is "
                "created, your old recovery key stops working. Your master password is unchanged.",
                "body",
                wrap=True,
            )
        )
        s1.addWidget(
            Banner(
                "You will see the new key once. CipherNest does not store it anywhere — write it "
                "down or copy it to a safe place before closing the dialog.",
                "info",
            )
        )
        self.current = PasswordField("Current master password")
        self.current.setFont(mono_font(10.5))
        self.current.setMinimumHeight(38)
        s1.addWidget(make_label("Current master password", "fieldLabel"))
        s1.addWidget(self.current)
        self.stack.addWidget(step1)

        step2 = QWidget()
        s2 = QVBoxLayout(step2)
        s2.setContentsMargins(0, 0, 0, 0)
        s2.setSpacing(12)
        s2.addWidget(make_label("Your new recovery key", "cardTitle"))
        self.key_label = make_label("", "recoveryKey", wrap=True, selectable=True, mono=True)
        s2.addWidget(self.key_label)
        row = QHBoxLayout()
        copy_button = make_button(
            "Copy key", variant="ghost", icon_name="copy", on_click=self._copy
        )
        copy_button.setEnabled(copy_cb is not None)
        row.addWidget(copy_button)
        row.addWidget(make_label("Your old recovery key no longer works.", "muted"))
        row.addStretch(1)
        s2.addLayout(row)
        self.ack = QCheckBox("I have saved the new recovery key somewhere safe")
        self.ack.toggled.connect(self._ack_changed)
        s2.addWidget(self.ack)
        s2.addWidget(
            make_label(
                "Store it separately from your master password. If you lose both, the vault cannot "
                "be recovered.",
                "muted",
                wrap=True,
            )
        )
        self.stack.addWidget(step2)
        self.stack.setCurrentIndex(0)

        self.lock_widgets(self.current)
        self.primary = self.add_primary("Regenerate key", self._submit)
        self.current.returnPressed.connect(self._submit)
        self.current.setFocus()

    def _copy(self) -> None:
        if self.new_key and self.copy_cb is not None:
            self.copy_cb(self.new_key, "Recovery key")

    def _ack_changed(self, _checked: bool) -> None:
        if self.primary is not None and self.new_key is not None:
            self.primary.setEnabled(self.ack.isChecked() and not self._busy)

    def _submit(self) -> None:
        if self._busy:
            return
        if self.stack.currentIndex() == 1:
            if not self.ack.isChecked():
                self.show_error("Confirm that you saved the new recovery key.")
                return
            self._acknowledged = True
            self.accept()
            if self.on_saved is not None:
                self.on_saved()
            return
        self.clear_error()
        current = self.current.text()
        if not current:
            self.show_error("Enter your current master password.")
            return

        def generated(key: Any) -> None:
            self.new_key = str(key)
            self.current.clear()
            self.key_label.setText(self.new_key)
            self.ack.setChecked(False)
            self.stack.setCurrentIndex(1)
            self.set_busy(False)
            # The primary button now closes the dialog once acknowledged.
            self._primary_text = "Done"
            assert self.primary is not None
            self.primary.setText("Done")
            self.primary.setEnabled(False)
            self.cancel_button.setText("Close")
            self.cancel_button.setEnabled(True)

        def failed(exc: BaseException) -> None:
            self.show_error(error_message(exc))
            self.current.selectAll()

        self._run(
            "Generating…",
            lambda: self.controller.regenerate_recovery_key(current),
            generated,
            on_error=failed,
        )

    def reject(self) -> None:
        if self._busy:
            return
        if self.new_key is not None and not self._acknowledged and self.on_closed_early is not None:
            self.on_closed_early()
        super().reject()


class RotateKeyDialog(TaskDialog):
    """Re-encrypt records and attachments under a fresh data encryption key."""

    def __init__(
        self,
        parent: QWidget | None,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        on_rotated: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(parent, "Rotate data encryption key", controller=controller, runner=runner)
        self.on_rotated = on_rotated
        self.content.addWidget(
            make_label(
                "CipherNest will generate a new data encryption key and re-encrypt every item and "
                "attachment under it. Your master password and recovery key do not change.",
                "body",
                wrap=True,
            )
        )
        self.form_box = QWidget()
        form = QVBoxLayout(self.form_box)
        form.setContentsMargins(0, 0, 0, 0)
        form.setSpacing(8)
        form.addWidget(
            Banner(
                "Rotation cannot be cancelled once it starts. Keep CipherNest open until it "
                "finishes; if interrupted, your vault remains consistent.",
                "warning",
            )
        )
        self.current = PasswordField("Current master password")
        self.current.setFont(mono_font(10.5))
        self.current.setMinimumHeight(38)
        form.addWidget(make_label("Current master password", "fieldLabel"))
        form.addWidget(self.current)
        self.content.addWidget(self.form_box)
        self.result_box = QFrame()
        self.result_box.setObjectName("SuccessBanner")
        result_layout = QVBoxLayout(self.result_box)
        result_layout.setContentsMargins(14, 12, 14, 12)
        self.result_label = make_label("", "body", wrap=True)
        self.result_label.setStyleSheet("background: transparent;")
        result_layout.addWidget(self.result_label)
        self.result_box.setVisible(False)
        self.content.addWidget(self.result_box)
        self.content.addWidget(self.error_label)
        self.lock_widgets(self.current)
        self.primary = self.add_primary("Rotate data key", self._submit)
        self.current.returnPressed.connect(self._submit)
        self.current.setFocus()

    def _submit(self) -> None:
        if self._busy:
            return
        if not self.result_box.isHidden():
            self.accept()
            return
        self.clear_error()
        current = self.current.text()
        if not current:
            self.show_error("Enter your current master password.")
            return

        def rotated(summary: Any) -> None:
            self.current.clear()
            self.form_box.setVisible(False)
            self.result_label.setText(
                f"Rotation complete. {summary.records_reencrypted} item(s) and "
                f"{summary.attachments_reencrypted} attachment(s) were re-encrypted. "
                f"{summary.keys_removed} old key removed. New key ID: {summary.new_key_id[:8]}…"
            )
            self.result_box.setVisible(True)
            self._primary_text = "Close"
            assert self.primary is not None
            self.primary.setText("Close")
            self.cancel_button.setVisible(False)
            if self.on_rotated is not None:
                self.on_rotated(summary.new_key_id)

        self._run(
            "Rotating key…",
            lambda: self.controller.rotate_data_key(current),
            rotated,
        )


# --------------------------------------------------------------------------- backup
def _suggested_name(prefix: str, suffix: str) -> str:
    return f"{prefix}-{utc_now().astimezone().strftime('%Y%m%d-%H%M')}{suffix}"


class CreateBackupDialog(TaskDialog):
    """Create a passphrase-protected manual backup (``.cnbak``)."""

    def __init__(
        self,
        parent: QWidget | None,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        on_created: Callable[[Path], None] | None = None,
        start_dir: Path | None = None,
    ) -> None:
        super().__init__(parent, "Create encrypted backup", controller=controller, runner=runner)
        self.on_created = on_created
        self.start_dir = start_dir
        self.content.addWidget(
            make_label(
                "A manual backup bundles a consistent copy of your encrypted vault and its "
                "attachments into one file, protected with its own passphrase using Argon2id and "
                "AES-256-GCM.",
                "body",
                wrap=True,
            )
        )
        self.passphrase = PasswordField("Backup passphrase")
        self.confirm = PasswordField("Confirm backup passphrase")
        for field in (self.passphrase, self.confirm):
            field.setFont(mono_font(10.5))
            field.setMinimumHeight(38)
        self.content.addWidget(make_label("Backup passphrase", "fieldLabel"))
        self.content.addWidget(self.passphrase)
        self.content.addWidget(make_label("Confirm backup passphrase", "fieldLabel"))
        self.content.addWidget(self.confirm)
        self.meter = StrengthMeter()
        self.content.addWidget(self.meter)
        self.content.addWidget(
            Banner(
                "Use a passphrase you can remember — it cannot be recovered, and it must be "
                "different from your master password. Without it the backup is unreadable.",
                "warning",
            )
        )
        self.content.addWidget(self.error_label)
        self.lock_widgets(self.passphrase, self.confirm)
        self.primary = self.add_primary("Choose file & create…", self._submit)
        self.passphrase.textChanged.connect(self._meter_changed)
        self.passphrase.returnPressed.connect(self._submit)
        self.confirm.returnPressed.connect(self._submit)
        self.passphrase.setFocus()

    def _meter_changed(self, text: str) -> None:
        self.meter.set_strength(estimate_strength(text) if text else None)

    def _submit(self) -> None:
        if self._busy:
            return
        self.clear_error()
        passphrase = self.passphrase.text()
        confirm = self.confirm.text()
        if not passphrase or not confirm:
            self.show_error("Enter and confirm a backup passphrase.")
            return
        problem = backup_passphrase_error(passphrase, confirm=confirm)
        if problem:
            self.show_error(problem)
            return
        directory = self.start_dir or self.controller.paths.default_backups_dir
        directory.mkdir(parents=True, exist_ok=True)
        chosen, _filter = QFileDialog.getSaveFileName(
            self,
            "Save encrypted backup",
            str(directory / _suggested_name("CipherNest-Backup", BACKUP_SUFFIX)),
            "CipherNest encrypted backup (*.cnbak)",
        )
        if not chosen:
            return
        destination = Path(chosen)
        if destination.suffix.lower() != BACKUP_SUFFIX:
            destination = destination.with_name(destination.name + BACKUP_SUFFIX)

        def created(result: Any) -> None:
            self.passphrase.clear()
            self.confirm.clear()
            self.accept()
            if self.on_created is not None:
                self.on_created(Path(result))

        self._run(
            "Encrypting backup…",
            lambda: self.controller.create_backup(passphrase, destination, confirm=confirm),
            created,
        )


class PassphraseDialog(AppDialog):
    """Prompt for the passphrase of an encrypted backup."""

    def __init__(self, parent: QWidget | None, title: str, message: str) -> None:
        super().__init__(parent, title, width=460)
        self.content.addWidget(make_label(message, "body", wrap=True))
        self.field = PasswordField("Backup passphrase")
        self.field.setFont(mono_font(10.5))
        self.field.setMinimumHeight(40)
        self.content.addWidget(make_label("Backup passphrase", "fieldLabel"))
        self.content.addWidget(self.field)
        self.error_label = make_label("", "error", wrap=True)
        self.error_label.setVisible(False)
        self.content.addWidget(self.error_label)
        self.cancel_button = make_button("Cancel", variant="ghost", on_click=self.reject)
        self.primary = make_button("Continue", variant="primary", on_click=self._submit)
        self.footer.addWidget(self.cancel_button)
        self.footer.addWidget(self.primary)
        self.field.returnPressed.connect(self._submit)
        self.field.setFocus()

    def _submit(self) -> None:
        if not self.field.text():
            self.error_label.setText("Enter the backup passphrase.")
            self.error_label.setVisible(True)
            return
        self.accept()

    @property
    def passphrase(self) -> str:
        return self.field.text()


class BackupInfoDialog(AppDialog):
    """Display verified metadata about a backup file."""

    def __init__(self, parent: QWidget | None, info: BackupInfo) -> None:
        title = "Backup verified"
        super().__init__(parent, title, width=500)
        t = current_tokens()
        self.info = info
        row = QHBoxLayout()
        row.setSpacing(10)
        glyph = QLabel()
        glyph.setPixmap(icons.pixmap("check-circle", t["success"], 26))
        row.addWidget(glyph, 0, Qt.AlignmentFlag.AlignTop)
        intro = (
            "This backup is intact and ready to restore."
            if info.kind == "manual"
            else "This automatic snapshot is intact and ready to restore."
        )
        row.addWidget(make_label(intro, "body", wrap=True), 1)
        self.content.addLayout(row)
        kind = (
            "Manual encrypted backup (.cnbak)"
            if info.kind == "manual"
            else "Automatic snapshot (.cnauto)"
        )
        rows = [
            ("Kind", kind),
            ("Created", format_local(info.created_at)),
            ("App version", info.app_version),
            ("Files", str(info.files_count)),
            ("Contents size", format_bytes(info.total_plaintext_bytes)),
            ("Archive size", format_bytes(info.archive_bytes)),
            ("Separate backup passphrase", "Yes" if info.encrypted else "No"),
        ]
        grid = QFrame()
        grid.setObjectName("SubCard")
        grid_layout = QVBoxLayout(grid)
        grid_layout.setContentsMargins(16, 12, 16, 12)
        grid_layout.setSpacing(8)
        for label, value in rows:
            line = QHBoxLayout()
            key_label = make_label(label, "muted")
            key_label.setFixedWidth(190)
            line.addWidget(key_label)
            value_label = make_label(value, "body", selectable=True)
            line.addWidget(value_label, 1)
            grid_layout.addLayout(line)
        self.content.addWidget(grid)
        self.close_button = make_button("Close", variant="primary", on_click=self.accept)
        self.footer.addWidget(self.close_button)


class RestoreConfirmDialog(AppDialog):
    def __init__(self, parent: QWidget | None, backup_path: Path, kind: str) -> None:
        super().__init__(parent, "Replace vault from backup?", width=520)
        self.confirmed = False
        self.content.addWidget(
            Banner(
                "Restoring replaces the current vault and its attachments. Anything not "
                "included in this backup will be lost.",
                "warning",
            )
        )
        lines = [
            f"Backup file: {backup_path.name}",
            "The current vault database and all current attachments will be replaced.",
            "CipherNest will lock, then ask you to unlock with the master password that "
            "belongs to the backup (or its recovery key).",
        ]
        if kind == "auto":
            lines.append(
                "Automatic snapshots are not protected by a separate passphrase; they rely on "
                "your vault credentials. Keep this file as safe as your vault."
            )
        for text in lines:
            self.content.addWidget(make_label("•  " + text, "body", wrap=True))
        self.cancel_button = make_button("Cancel", variant="ghost", on_click=self.reject)
        self.confirm_button = make_button("Replace vault", variant="danger", on_click=self._confirm)
        self.footer.addWidget(self.cancel_button)
        self.footer.addWidget(self.confirm_button)
        self.cancel_button.setDefault(True)
        self.cancel_button.setFocus()

    def _confirm(self) -> None:
        self.confirmed = True
        self.accept()

    @classmethod
    def ask(cls, parent: QWidget | None, backup_path: Path, kind: str) -> bool:
        dialog = cls(parent, backup_path, kind)
        dialog.exec()
        return dialog.confirmed


class BusyDialog(AppDialog):
    """Non-cancellable progress dialog for restore, shown while a worker runs."""

    def __init__(self, parent: QWidget | None, title: str, message: str) -> None:
        super().__init__(parent, title, width=420)
        self._finished = False
        t = current_tokens()
        row = QHBoxLayout()
        row.setSpacing(12)
        glyph = QLabel()
        glyph.setPixmap(icons.pixmap("shield", t["accent"], 26))
        row.addWidget(glyph, 0, Qt.AlignmentFlag.AlignTop)
        row.addWidget(make_label(message, "body", wrap=True), 1)
        self.content.addLayout(row)
        footer_note = make_label("Please keep CipherNest open.", "muted")
        self.content.addWidget(footer_note)

    def finish(self) -> None:
        self._finished = True
        self.accept()

    def reject(self) -> None:
        if not self._finished:
            return
        super().reject()

    def closeEvent(self, event: Any) -> None:
        if not self._finished:
            event.ignore()
            return
        super().closeEvent(event)


# --------------------------------------------------------------------------- export
class ExportDialog(TaskDialog):
    """Explicit, warned, re-authenticated plaintext export (CSV or JSON)."""

    def __init__(
        self,
        parent: QWidget | None,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        kind: str,
        on_exported: Callable[[Path], None] | None = None,
    ) -> None:
        title = (
            "Export logins as CSV (plaintext)"
            if kind == "csv"
            else "Export vault as JSON (plaintext)"
        )
        super().__init__(parent, title, controller=controller, runner=runner, width=560)
        self.kind = kind
        self.on_exported = on_exported
        self.content.addWidget(
            Banner(
                "The exported file is NOT encrypted. Anyone who can open it can read your "
                "passwords. Store it securely and delete it when you no longer need it.",
                "danger",
            )
        )
        if kind == "csv":
            detail = (
                "The CSV contains login records only (title, username, password, URL, notes, "
                "tags). Secure notes, cards, identities, and authenticator entries are not "
                "included."
            )
        else:
            detail = (
                "The JSON contains every record in your vault in plaintext, including secure "
                "notes, cards, identities, authenticator secrets, and custom fields."
            )
        self.content.addWidget(make_label(detail, "body", wrap=True))
        self.dest = QLineEdit()
        suggested_dir = Path.home() / "Documents"
        if not suggested_dir.is_dir():
            suggested_dir = Path.home()
        suffix = ".csv" if kind == "csv" else ".json"
        prefix = "CipherNest-Logins" if kind == "csv" else "CipherNest-Vault"
        self.dest.setText(str(suggested_dir / _suggested_name(prefix, suffix)))
        self.dest.setMinimumHeight(36)
        browse = make_button("Browse…", variant="ghost", icon_name="folder", on_click=self._browse)
        dest_row = QHBoxLayout()
        dest_row.setSpacing(8)
        dest_row.addWidget(self.dest, 1)
        dest_row.addWidget(browse)
        self.content.addWidget(make_label("Destination file", "fieldLabel"))
        self.content.addLayout(dest_row)
        self.password = PasswordField("Current master password")
        self.password.setFont(mono_font(10.5))
        self.password.setMinimumHeight(38)
        self.content.addWidget(make_label("Confirm your master password to export", "fieldLabel"))
        self.content.addWidget(self.password)
        self.content.addWidget(self.error_label)
        self.lock_widgets(self.dest, self.password)
        self.primary = self.add_primary("Export plaintext file", self._submit, variant="danger")
        self.password.returnPressed.connect(self._submit)
        self.password.setFocus()

    def _browse(self) -> None:
        file_filter = "CSV files (*.csv)" if self.kind == "csv" else "JSON files (*.json)"
        chosen, _selected = QFileDialog.getSaveFileName(
            self, "Choose export destination", self.dest.text(), file_filter
        )
        if chosen:
            self.dest.setText(chosen)

    def _submit(self) -> None:
        if self._busy:
            return
        self.clear_error()
        raw_path = self.dest.text().strip()
        password = self.password.text()
        if not raw_path:
            self.show_error("Choose a destination file for the export.")
            return
        if not password:
            self.show_error("Enter your master password to confirm the export.")
            return
        destination = Path(raw_path).expanduser()
        suffix = ".csv" if self.kind == "csv" else ".json"
        if destination.suffix.lower() != suffix:
            destination = destination.with_name(destination.name + suffix)
        if not destination.parent.is_dir():
            self.show_error("The export folder does not exist.")
            return

        if self.kind == "csv":
            fn = lambda: self.controller.export_logins_csv(destination, password)  # noqa: E731
        else:
            fn = lambda: self.controller.export_vault_json(destination, password)  # noqa: E731

        def exported(result: Any) -> None:
            self.password.clear()
            self.accept()
            if self.on_exported is not None:
                self.on_exported(Path(result))

        self._run("Writing plaintext export…", fn, exported)
