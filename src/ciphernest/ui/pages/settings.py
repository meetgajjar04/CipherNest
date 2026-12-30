"""Settings tabs: General, Security, Backup & Restore, Import & Export, and About."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.constants import (
    APP_NAME,
    APP_VERSION,
    AUTO_BACKUP_SUFFIX,
    BACKUP_SUFFIX,
)
from ciphernest.services.clipboard import (
    MAX_CLIPBOARD_TIMEOUT_SECONDS,
    MIN_CLIPBOARD_TIMEOUT_SECONDS,
)
from ciphernest.services.controller import ApplicationController
from ciphernest.services.session import MAX_AUTO_LOCK_MINUTES, MIN_AUTO_LOCK_MINUTES
from ciphernest.ui import icons
from ciphernest.ui.components import (
    Banner,
    Card,
    ToggleSwitch,
    clear_layout,
    make_button,
    make_label,
)
from ciphernest.ui.dialogs import (
    BackupInfoDialog,
    BusyDialog,
    ChangePasswordDialog,
    CreateBackupDialog,
    ExportDialog,
    PassphraseDialog,
    RegenerateRecoveryDialog,
    RestoreConfirmDialog,
    RotateKeyDialog,
)
from ciphernest.ui.format import (
    format_event_metadata,
    format_local,
    friendly_event,
)
from ciphernest.ui.themes import current_tokens
from ciphernest.ui.worker import TaskRunner, error_message

_TABS: tuple[str, ...] = ("General", "Security", "Backup & Restore", "Import & Export", "About")


def _setting_row(title: str, description: str, control: QWidget) -> QFrame:
    frame = QFrame()
    frame.setObjectName("SubCard")
    row = QHBoxLayout(frame)
    row.setContentsMargins(14, 10, 14, 10)
    row.setSpacing(12)
    col = QVBoxLayout()
    col.setSpacing(2)
    col.addWidget(make_label(title, "value"))
    if description:
        col.addWidget(make_label(description, "muted", wrap=True))
    row.addLayout(col, 1)
    row.addWidget(control, 0, Qt.AlignmentFlag.AlignVCenter)
    return frame


def _switch(checked: bool = False) -> ToggleSwitch:
    switch = ToggleSwitch()
    switch.setChecked(checked)
    return switch


def _blocked_set(widget: Any, value: Any) -> None:
    previous = widget.blockSignals(True)
    try:
        if isinstance(widget, QPushButton) and widget.isCheckable():
            widget.setChecked(bool(value))
        elif isinstance(widget, QSpinBox):
            widget.setValue(int(value))
        elif isinstance(widget, ToggleSwitch):
            widget.setChecked(bool(value))
    finally:
        widget.blockSignals(previous)


class SettingsPage(QWidget):
    """Five-tab settings page wired to the single application controller."""

    def __init__(
        self,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        copy_secret: Callable[[str, str], None],
        toast: Callable[..., None],
        apply_theme: Callable[[str], None],
        on_settings_changed: Callable[[], None],
        on_data_changed: Callable[[], None],
        on_restore_finished: Callable[[bool, str], None],
    ) -> None:
        super().__init__()
        self.controller = controller
        self.runner = runner
        self.copy_secret = copy_secret
        self.toast = toast
        self.apply_theme = apply_theme
        self.on_settings_changed = on_settings_changed
        self.on_data_changed = on_data_changed
        self.on_restore_finished = on_restore_finished
        self._loading = False
        self._chosen_backup_dir: str | None = None
        self._tab_buttons: list[QPushButton] = []
        self._build_ui()
        self.refresh()

    # ------------------------------------------------------------------ construction
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 8, 18, 18)
        root.setSpacing(14)
        tabs_row = QHBoxLayout()
        tabs_row.setSpacing(4)
        self._tab_group = QButtonGroup(self)
        self._tab_group.setExclusive(True)
        for index, title in enumerate(_TABS):
            # Qt treats a single "&" as a mnemonic marker; escape it so tabs show "&" literally.
            button = QPushButton(title.replace("&", "&&"))
            button.setAccessibleName(title)
            button.setProperty("variant", "tab")
            button.setCheckable(True)
            button.setChecked(index == 0)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, i=index: self.select_tab(i))
            self._tab_group.addButton(button)
            self._tab_buttons.append(button)
            tabs_row.addWidget(button)
        tabs_row.addStretch(1)
        root.addLayout(tabs_row)
        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)
        self.stack.addWidget(self._wrap_page(self._build_general_tab()))
        self.stack.addWidget(self._wrap_page(self._build_security_tab()))
        self.stack.addWidget(self._wrap_page(self._build_backup_tab()))
        self.stack.addWidget(self._wrap_page(self._build_import_export_tab()))
        self.stack.addWidget(self._wrap_page(self._build_about_tab()))

    @staticmethod
    def _wrap_page(content: QWidget) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(content)
        return scroll

    @staticmethod
    def _page_layout() -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 8, 24)
        layout.setSpacing(14)
        return page, layout

    def select_tab(self, index: int) -> None:
        index = max(0, min(len(_TABS) - 1, index))
        self.stack.setCurrentIndex(index)
        for i, button in enumerate(self._tab_buttons):
            button.setChecked(i == index)
        if index == 1:
            self._load_security()
        elif index == 2:
            self._load_backup()

    def select_tab_named(self, title: str) -> None:
        if title in _TABS:
            self.select_tab(_TABS.index(title))

    # ------------------------------------------------------------------ General tab
    def _build_general_tab(self) -> QWidget:
        page, layout = self._page_layout()
        appearance = Card()
        appearance.body.addWidget(make_label("Appearance", "cardTitle"))
        appearance.body.addWidget(
            make_label(
                "Choose how CipherNest looks. Changes apply immediately.", "muted", wrap=True
            )
        )
        row = QHBoxLayout()
        row.setSpacing(8)
        self._theme_group = QButtonGroup(self)
        self._theme_group.setExclusive(True)
        self._theme_buttons: dict[str, QPushButton] = {}
        for value, title in (("dark", "Dark"), ("light", "Light"), ("system", "System")):
            button = QPushButton(title)
            button.setProperty("variant", "chip")
            button.setCheckable(True)
            button.setMinimumWidth(110)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, v=value: self._choose_theme(v))
            self._theme_group.addButton(button)
            self._theme_buttons[value] = button
            row.addWidget(button)
        row.addStretch(1)
        appearance.body.addLayout(row)
        layout.addWidget(appearance)

        behavior = Card()
        behavior.body.addWidget(make_label("Window & startup", "cardTitle"))
        self.minimize_switch = _switch()
        self.minimize_switch.setAccessibleName("Keep running in tray when window is closed")
        self.minimize_switch.toggled.connect(self._minimize_toggled)
        behavior.body.addWidget(
            _setting_row(
                "Keep running in tray when window is closed",
                "Closing the window hides CipherNest to the system tray instead of quitting. Use "
                "the tray menu to quit completely.",
                self.minimize_switch,
            )
        )
        self.autostart_switch = _switch()
        self.autostart_switch.setAccessibleName("Start CipherNest when I sign in")
        self.autostart_switch.toggled.connect(self._autostart_toggled)
        behavior.body.addWidget(
            _setting_row(
                "Start CipherNest when I sign in",
                "Registers the app for this user account only and starts it minimized. You still "
                "need your master password to unlock.",
                self.autostart_switch,
            )
        )
        layout.addWidget(behavior)

        storage = Card()
        storage.body.addWidget(make_label("Data location", "cardTitle"))
        storage.body.addWidget(
            make_label(
                "Your encrypted vault, attachments, backups, and logs live in this folder. "
                "CipherNest does not sync it anywhere.",
                "muted",
                wrap=True,
            )
        )
        self.data_dir_label = make_label(
            str(self.controller.paths.data_dir), "mono", wrap=True, selectable=True
        )
        storage.body.addWidget(self.data_dir_label)
        path = self.controller.paths.data_dir
        storage.body.addWidget(
            make_label(f"Database: {path / 'vault.sqlite3'}", "caption", wrap=True, selectable=True)
        )
        layout.addWidget(storage)
        layout.addStretch(1)
        return page

    def _choose_theme(self, value: str) -> None:
        try:
            self.controller.preferences.set_theme(value)
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self.apply_theme(value)

    def _minimize_toggled(self, checked: bool) -> None:
        if self._loading:
            return
        try:
            self.controller.preferences.set_minimize_to_tray(bool(checked))
        except Exception as exc:
            self.toast(error_message(exc), "danger")

    def _autostart_toggled(self, checked: bool) -> None:
        if self._loading:
            return
        try:
            self.controller.set_autostart(bool(checked))
        except Exception as exc:
            _blocked_set(self.autostart_switch, not checked)
            self.toast(error_message(exc), "danger")
            return
        self.toast(
            "CipherNest will start minimized when you sign in."
            if checked
            else "Autostart disabled.",
            "success",
        )

    def _load_general(self) -> None:
        prefs = self.controller.preferences
        theme = prefs.get_theme()
        for value, button in self._theme_buttons.items():
            _blocked_set(button, value == theme)
        _blocked_set(self.minimize_switch, prefs.get_minimize_to_tray())
        _blocked_set(self.autostart_switch, prefs.get_autostart_enabled())
        self.data_dir_label.setText(str(self.controller.paths.data_dir))

    # ------------------------------------------------------------------ Security tab
    def _build_security_tab(self) -> QWidget:
        page, layout = self._page_layout()
        auto = Card()
        auto.body.addWidget(make_label("Locking & clipboard", "cardTitle"))
        auto.body.addWidget(
            make_label(
                "These preferences are stored encrypted inside your vault and apply on this "
                "device.",
                "muted",
                wrap=True,
            )
        )
        self.auto_lock_spin = QSpinBox()
        self.auto_lock_spin.setRange(MIN_AUTO_LOCK_MINUTES, MAX_AUTO_LOCK_MINUTES)
        self.auto_lock_spin.setSuffix(" min")
        auto.body.addWidget(
            _setting_row(
                "Auto-lock after inactivity",
                "Lock the vault after this many minutes without keyboard or mouse activity.",
                self.auto_lock_spin,
            )
        )
        self.clipboard_spin = QSpinBox()
        self.clipboard_spin.setRange(MIN_CLIPBOARD_TIMEOUT_SECONDS, MAX_CLIPBOARD_TIMEOUT_SECONDS)
        self.clipboard_spin.setSuffix(" s")
        auto.body.addWidget(
            _setting_row(
                "Clear copied secrets after",
                "Only clears the clipboard if it still contains the secret CipherNest copied.",
                self.clipboard_spin,
            )
        )
        self.lock_session_switch = _switch(True)
        self.lock_session_switch.setAccessibleName("Lock when OS session locks")
        auto.body.addWidget(
            _setting_row(
                "Lock when the OS session locks",
                "Best-effort platform hook. Manual lock (Ctrl+L) and auto-lock always remain "
                "available.",
                self.lock_session_switch,
            )
        )
        self.lock_suspend_switch = _switch(True)
        self.lock_suspend_switch.setAccessibleName("Lock on suspend")
        auto.body.addWidget(
            _setting_row(
                "Lock on sleep or suspend",
                "Uses OS notifications where available; unsupported platforms fall back to "
                "auto-lock.",
                self.lock_suspend_switch,
            )
        )
        self.save_security_button = make_button(
            "Save security settings",
            variant="primary",
            icon_name="save",
            on_click=self._save_security,
        )
        auto.body.addWidget(self.save_security_button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(auto)

        credentials = Card()
        credentials.body.addWidget(make_label("Credentials & encryption", "cardTitle"))
        credentials.body.addWidget(
            make_label(
                "Your master password and recovery key wrap the same root key, so changing one "
                "does not re-encrypt every item.",
                "muted",
                wrap=True,
            )
        )
        self.change_password_button = make_button(
            "Change master password…",
            variant="soft",
            icon_name="key",
            on_click=self._change_password,
        )
        self.regenerate_button = make_button(
            "Regenerate recovery key…",
            variant="soft",
            icon_name="refresh",
            on_click=self._regenerate_recovery,
        )
        self.rotate_button = make_button(
            "Rotate data encryption key…",
            variant="soft",
            icon_name="shield",
            on_click=self._rotate_data_key,
        )
        for button in (self.change_password_button, self.regenerate_button, self.rotate_button):
            credentials.body.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(credentials)

        activity = Card()
        header = QHBoxLayout()
        header.addWidget(make_label("Recent security activity", "cardTitle"))
        header.addStretch(1)
        activity.body.addLayout(header)
        activity.body.addWidget(
            make_label(
                "Informational only; stored in the vault without secrets.", "muted", wrap=True
            )
        )
        self.events_layout = QVBoxLayout()
        self.events_layout.setSpacing(4)
        activity.body.addLayout(self.events_layout)
        activity.body.addWidget(
            make_label(
                "Failed-attempt throttling happens in memory for this window only. The vault file "
                "itself is protected by Argon2id, so offline guessing remains expensive but not "
                "impossible for weak passwords.",
                "caption",
                wrap=True,
            )
        )
        layout.addWidget(activity)
        layout.addStretch(1)
        return page

    def _load_security(self) -> None:
        try:
            settings = self.controller.require_session().settings
        except Exception:
            return
        self._loading = True
        try:
            self.auto_lock_spin.setValue(settings.auto_lock_minutes)
            self.clipboard_spin.setValue(settings.clipboard_timeout_seconds)
            self.lock_session_switch.setChecked(settings.lock_on_session_lock)
            self.lock_suspend_switch.setChecked(settings.lock_on_suspend)
        finally:
            self._loading = False
        self._load_events()

    def _load_events(self) -> None:
        clear_layout(self.events_layout)
        try:
            events = self.controller.recent_events(10)
        except Exception:
            events = []
        if not events:
            self.events_layout.addWidget(make_label("No security activity recorded yet.", "muted"))
            return
        for event in events:
            frame = QFrame()
            frame.setObjectName("SubCard")
            row = QHBoxLayout(frame)
            row.setContentsMargins(10, 6, 10, 6)
            row.setSpacing(8)
            title = friendly_event(event.event_type)
            label = make_label(title, "body")
            row.addWidget(label, 1)
            meta = format_event_metadata(event.event_type, event.metadata)
            if meta:
                meta_label = make_label(meta, "caption")
                row.addWidget(meta_label)
            row.addWidget(make_label(format_local(event.created_at), "muted"))
            self.events_layout.addWidget(frame)

    def _save_security(self) -> None:
        try:
            self.controller.update_settings(
                auto_lock_minutes=int(self.auto_lock_spin.value()),
                clipboard_timeout_seconds=int(self.clipboard_spin.value()),
                lock_on_session_lock=self.lock_session_switch.isChecked(),
                lock_on_suspend=self.lock_suspend_switch.isChecked(),
            )
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self.on_settings_changed()
        self.toast("Security settings saved.", "success")
        self._load_events()

    def _change_password(self) -> None:
        ChangePasswordDialog(
            self,
            self.controller,
            self.runner,
            on_changed=lambda: self._after_password_change(),
        ).exec()

    def _after_password_change(self) -> None:
        self.toast("Master password changed. Use the new password next time you unlock.", "success")
        self._load_events()

    def _regenerate_recovery(self) -> None:
        dialog = RegenerateRecoveryDialog(
            self,
            self.controller,
            self.runner,
            on_saved=lambda: self._after_regenerate(),
            on_closed_early=lambda: self.toast(
                "Recovery key was regenerated. The new key is still valid — it was only shown "
                "once.",
                "warning",
            ),
            copy_cb=self.copy_secret,
        )
        dialog.exec()

    def _after_regenerate(self) -> None:
        self.toast("Recovery key regenerated. Store the new key safely.", "success")
        self._load_events()

    def _rotate_data_key(self) -> None:
        RotateKeyDialog(
            self,
            self.controller,
            self.runner,
            on_rotated=lambda _key_id: self._after_rotation(),
        ).exec()

    def _after_rotation(self) -> None:
        self.toast(
            "Data encryption key rotated. Items and attachments were re-encrypted.", "success"
        )
        self._load_events()

    # ------------------------------------------------------------------ Backup & Restore tab
    def _build_backup_tab(self) -> QWidget:
        page, layout = self._page_layout()
        snapshot = Card()
        snapshot.body.addWidget(make_label("Automatic snapshots", "cardTitle"))
        snapshot.body.addWidget(
            make_label(
                "Snapshots bundle a consistent encrypted vault copy with its attachments. They "
                "have no separate passphrase and rely on your vault credentials — anyone with the "
                "file and your master password or recovery key can open it, so keep snapshots as "
                "safe as your vault.",
                "body",
                wrap=True,
            )
        )
        self.auto_snapshot_switch = _switch(True)
        self.auto_snapshot_switch.setAccessibleName("Enable automatic snapshots")
        snapshot.body.addWidget(
            _setting_row(
                "Create automatic snapshots",
                "Created when due after unlock, periodic checks, and lock.",
                self.auto_snapshot_switch,
            )
        )
        self.snapshot_interval_spin = QSpinBox()
        self.snapshot_interval_spin.setRange(1, 168)
        self.snapshot_interval_spin.setSuffix(" h")
        snapshot.body.addWidget(
            _setting_row(
                "Snapshot interval",
                "How often a new snapshot may be created (1–168 hours).",
                self.snapshot_interval_spin,
            )
        )
        self.snapshot_keep_spin = QSpinBox()
        self.snapshot_keep_spin.setRange(1, 50)
        snapshot.body.addWidget(
            _setting_row(
                "Keep newest snapshots",
                "Older automatic snapshots are removed after a new one is saved (1–50).",
                self.snapshot_keep_spin,
            )
        )
        folder_row = QFrame()
        folder_row.setObjectName("SubCard")
        folder_layout = QHBoxLayout(folder_row)
        folder_layout.setContentsMargins(14, 10, 14, 10)
        folder_layout.setSpacing(10)
        folder_col = QVBoxLayout()
        folder_col.setSpacing(2)
        folder_col.addWidget(make_label("Snapshot folder", "value"))
        self.snapshot_dir_label = make_label("", "muted", wrap=True, selectable=True)
        folder_col.addWidget(self.snapshot_dir_label)
        folder_layout.addLayout(folder_col, 1)
        choose_folder = make_button(
            "Choose folder…", variant="ghost", icon_name="folder", on_click=self._choose_backup_dir
        )
        folder_layout.addWidget(choose_folder, 0, Qt.AlignmentFlag.AlignVCenter)
        snapshot.body.addWidget(folder_row)
        self.last_snapshot_label = make_label("", "caption", wrap=True)
        snapshot.body.addWidget(self.last_snapshot_label)
        snapshot_actions = QHBoxLayout()
        snapshot_actions.setSpacing(10)
        self.save_snapshot_button = make_button(
            "Save snapshot settings",
            variant="primary",
            icon_name="save",
            on_click=self._save_snapshot_settings,
        )
        snapshot_actions.addWidget(self.save_snapshot_button)
        self.snapshot_now_button = make_button(
            "Create snapshot now", variant="soft", icon_name="download", on_click=self._snapshot_now
        )
        snapshot_actions.addWidget(self.snapshot_now_button)
        snapshot_actions.addStretch(1)
        snapshot.body.addLayout(snapshot_actions)
        layout.addWidget(snapshot)

        manual = Card()
        manual.body.addWidget(make_label("Manual encrypted backup", "cardTitle"))
        manual.body.addWidget(
            make_label(
                "Create a portable .cnbak file protected by its own backup passphrase using "
                "Argon2id and AES-256-GCM. The passphrase is separate from your master password "
                "and cannot be recovered — without it the backup is unreadable.",
                "body",
                wrap=True,
            )
        )
        self.create_backup_button = make_button(
            "Create encrypted backup…",
            variant="primary",
            icon_name="download",
            on_click=self._create_backup,
        )
        manual.body.addWidget(self.create_backup_button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(manual)

        restore = Card()
        restore.body.addWidget(make_label("Verify or restore", "cardTitle"))
        restore.body.addWidget(
            make_label(
                "Verification checks the backup without changing your vault. Restoring replaces "
                "the current database and all attachments with the backup's contents, then asks "
                "you to unlock using the backup's master password or recovery key.",
                "body",
                wrap=True,
            )
        )
        restore_row = QHBoxLayout()
        restore_row.setSpacing(10)
        self.verify_button = make_button(
            "Verify backup…", variant="soft", icon_name="shield-check", on_click=self._verify_backup
        )
        self.restore_button = make_button(
            "Restore from backup…",
            variant="danger",
            icon_name="refresh",
            on_click=self._restore_backup,
        )
        restore_row.addWidget(self.verify_button)
        restore_row.addWidget(self.restore_button)
        restore_row.addStretch(1)
        restore.body.addLayout(restore_row)
        restore.body.addWidget(
            Banner(
                f".cnbak files need their backup passphrase. {AUTO_BACKUP_SUFFIX} snapshots have "
                "no separate passphrase and rely on your vault credentials. Keep both protected.",
                "info",
            )
        )
        layout.addWidget(restore)
        layout.addStretch(1)
        return page

    def _effective_backup_dir(self, settings: Any | None = None) -> str:
        if self._chosen_backup_dir:
            return self._chosen_backup_dir
        if settings is not None and settings.backup_directory:
            return str(settings.backup_directory)
        return str(self.controller.paths.default_backups_dir)

    def _load_backup(self) -> None:
        try:
            settings = self.controller.require_session().settings
            last = self.controller.backup.last_auto_backup_at()
        except Exception:
            return
        self._chosen_backup_dir = None
        self._loading = True
        try:
            self.auto_snapshot_switch.setChecked(settings.auto_backup_enabled)
            self.snapshot_interval_spin.setValue(settings.auto_backup_interval_hours)
            self.snapshot_keep_spin.setValue(settings.auto_backup_rotation)
        finally:
            self._loading = False
        self.snapshot_dir_label.setText(self._effective_backup_dir(settings))
        self.last_snapshot_label.setText(
            f"Last automatic snapshot: {format_local(last)}"
            if last
            else "No automatic snapshot has been created yet."
        )

    def _choose_backup_dir(self) -> None:
        current = self._chosen_backup_dir or self.snapshot_dir_label.text()
        chosen = QFileDialog.getExistingDirectory(self, "Choose snapshot folder", current)
        if chosen:
            self._chosen_backup_dir = chosen
            self.snapshot_dir_label.setText(chosen)

    def _save_snapshot_settings(self) -> None:
        chosen = self._chosen_backup_dir or self.snapshot_dir_label.text().strip() or None
        try:
            self.controller.update_settings(
                auto_backup_enabled=self.auto_snapshot_switch.isChecked(),
                auto_backup_interval_hours=int(self.snapshot_interval_spin.value()),
                auto_backup_rotation=int(self.snapshot_keep_spin.value()),
                backup_directory=chosen,
            )
        except Exception as exc:
            self.toast(error_message(exc), "danger")
            return
        self._chosen_backup_dir = None
        self.on_settings_changed()
        self.toast("Snapshot settings saved.", "success")
        self._load_backup()

    def _snapshot_now(self) -> None:
        def created(path: Any) -> None:
            self.toast("Automatic snapshot created.", "success")
            self._load_backup()
            _ = path

        def failed(exc: BaseException) -> None:
            self.toast(error_message(exc), "danger")

        if not self.runner.submit(
            self.controller.create_snapshot_now, on_success=created, on_error=failed
        ):
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    def _create_backup(self) -> None:
        CreateBackupDialog(
            self,
            self.controller,
            self.runner,
            on_created=lambda path: self._backup_created(path),
        ).exec()

    def _backup_created(self, path: Path) -> None:
        self.toast("Encrypted backup created. Keep the file and its passphrase safe.", "success")
        self._load_backup()
        _ = path

    def _choose_backup(self, title: str) -> Path | None:
        chosen, _selected = QFileDialog.getOpenFileName(
            self,
            title,
            self._effective_backup_dir(),
            f"CipherNest backups (*{BACKUP_SUFFIX} *{AUTO_BACKUP_SUFFIX});;All files (*)",
        )
        if not chosen:
            return None
        path = Path(chosen)
        suffix = path.suffix.lower()
        if suffix not in (BACKUP_SUFFIX, AUTO_BACKUP_SUFFIX):
            self.toast(
                f"Choose a CipherNest backup ({BACKUP_SUFFIX} or {AUTO_BACKUP_SUFFIX}).", "warning"
            )
            return None
        return path

    def _passphrase_for(self, path: Path, title: str) -> tuple[bool, str | None]:
        if path.suffix.lower() != BACKUP_SUFFIX:
            return True, None
        dialog = PassphraseDialog(
            self,
            "Backup passphrase required",
            f"Enter the backup passphrase for {path.name}. It is not your master password unless "
            "you chose the same text when creating the backup.",
        )
        if dialog.exec() != PassphraseDialog.DialogCode.Accepted:
            return False, None
        return True, dialog.passphrase

    def _verify_backup(self) -> None:
        path = self._choose_backup("Verify encrypted backup")
        if path is None:
            return
        proceed, passphrase = self._passphrase_for(path, "Verify backup")
        if not proceed:
            return

        def verified(info: Any) -> None:
            self.toast("Backup verified successfully.", "success")
            dialog = BackupInfoDialog(self, info)
            dialog.exec()

        def failed(exc: BaseException) -> None:
            self.toast(error_message(exc), "danger")

        if not self.runner.submit(
            lambda: self.controller.verify_backup(path, passphrase),
            on_success=verified,
            on_error=failed,
        ):
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    def _restore_backup(self) -> None:
        path = self._choose_backup("Restore vault from backup")
        if path is None:
            return
        proceed, passphrase = self._passphrase_for(path, "Restore backup")
        if not proceed:
            return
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
            self.on_restore_finished(success, message)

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
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    # ------------------------------------------------------------------ Import & Export tab
    def _build_import_export_tab(self) -> QWidget:
        page, layout = self._page_layout()
        import_card = Card()
        import_card.body.addWidget(make_label("Import logins from CSV", "cardTitle"))
        import_card.body.addWidget(
            make_label(
                "Import logins from a standard CSV file (up to 5 MiB and 5,000 rows). Supported "
                "headers include title/name, username/login, password, URL/website, notes, and "
                "tags. Rows with empty passwords or too many columns are skipped. Imported items "
                "are encrypted into your vault; the CSV file is never modified.",
                "body",
                wrap=True,
            )
        )
        self.import_button = make_button(
            "Import CSV…", variant="primary", icon_name="upload", on_click=self._import_csv
        )
        import_card.body.addWidget(self.import_button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(import_card)

        export_card = Card()
        export_card.body.addWidget(make_label("Export plaintext copies", "cardTitle"))
        export_card.body.addWidget(
            Banner(
                "Exported files are NOT encrypted. Anyone who can open them can read your "
                "passwords, notes, and codes. Export only when you need a plaintext copy, store "
                "it securely, and delete it when finished.",
                "danger",
            )
        )
        self.export_csv_button = make_button(
            "Export logins as CSV…",
            variant="soft",
            icon_name="download",
            on_click=lambda: self._export("csv"),
        )
        self.export_json_button = make_button(
            "Export vault as JSON…",
            variant="soft",
            icon_name="download",
            on_click=lambda: self._export("json"),
        )
        for button in (self.export_csv_button, self.export_json_button):
            export_card.body.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)
        export_card.body.addWidget(
            make_label(
                "Each export asks you to re-enter your master password and choose a destination "
                "file. CipherNest never exports automatically.",
                "muted",
                wrap=True,
            )
        )
        layout.addWidget(export_card)
        layout.addStretch(1)
        return page

    def _import_csv(self) -> None:
        chosen, _selected = QFileDialog.getOpenFileName(
            self, "Import logins from CSV", "", "CSV files (*.csv);;All files (*)"
        )
        if not chosen:
            return
        path = Path(chosen)

        def imported(summary: Any) -> None:
            kind = "success" if summary.imported else "warning"
            self.toast(
                f"Imported {summary.imported} login(s); skipped {summary.skipped} row(s).", kind
            )
            self.on_data_changed()

        def failed(exc: BaseException) -> None:
            self.toast(error_message(exc), "danger")

        if not self.runner.submit(
            lambda: self.controller.import_logins_csv(path),
            on_success=imported,
            on_error=failed,
        ):
            self.toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    def _export(self, kind: str) -> None:
        def exported(_path: Any) -> None:
            self.toast(
                "Plaintext export written. Store it securely and delete it when no longer needed.",
                "warning",
            )

        ExportDialog(self, self.controller, self.runner, kind=kind, on_exported=exported).exec()

    # ------------------------------------------------------------------ About tab
    def _build_about_tab(self) -> QWidget:
        page, layout = self._page_layout()
        about = Card(margins=(22, 20, 22, 20), spacing=10)
        row = QHBoxLayout()
        row.setSpacing(14)
        mark = QLabel()
        mark.setPixmap(icons.brand_pixmap(64, current_tokens()["accent"]))
        mark.setFixedSize(68, 68)
        row.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
        col = QVBoxLayout()
        col.setSpacing(3)
        col.addWidget(make_label(APP_NAME, "pageTitle"))
        col.addWidget(make_label(f"Version {APP_VERSION} · MIT License", "muted"))
        col.addWidget(
            make_label(
                "A local-first, zero-knowledge desktop password manager. Your secrets are "
                "encrypted on this device before they are written to disk.",
                "body",
                wrap=True,
            )
        )
        row.addLayout(col, 1)
        about.body.addLayout(row)
        stack = [
            "Python 3.12+",
            "PySide6 (Qt 6) desktop interface",
            "SQLite with application-level AES-256-GCM encryption",
            "Argon2id password-based key derivation",
            "cryptography (AES-GCM, HKDF)",
            "zxcvbn local strength estimation",
            "EFF large wordlist for passphrases",
            "Qt image reader + zxing-cpp for local QR reading",
        ]
        about.body.addWidget(make_label("BUILT WITH", "sectionTitle"))
        for item in stack:
            about.body.addWidget(make_label(f"•  {item}", "body", wrap=True))
        about.body.addWidget(make_label("DATA LOCATION", "sectionTitle"))
        about.body.addWidget(
            make_label(str(self.controller.paths.data_dir), "mono", wrap=True, selectable=True)
        )
        layout.addWidget(about)

        limits = Card()
        limits.body.addWidget(make_label("Security limits", "cardTitle"))
        for text in (
            "Protects data at rest: the vault database, attachment files, and backups are "
            "encrypted on disk. Nothing is sent to a cloud service or telemetry endpoint.",
            "Does not protect an unlocked vault on a compromised computer: malware, a keylogger, "
            "screen capture, debuggers, or an administrator-level attacker with access while you "
            "are unlocked can read secrets before they are encrypted.",
            "Python cannot guarantee complete memory zeroization; CipherNest clears caches and "
            "overwrites key buffers on lock as a best effort.",
            "Lost master password and recovery key means the vault cannot be recovered. A backup "
            "passphrase cannot be recovered either.",
            "Plaintext exports and decrypted attachments are unprotected copies once written. The "
            "optional breach check is off by default and contacts Have I Been Pwned only when you "
            "enable it and run a check.",
        ):
            limits.body.addWidget(make_label("•  " + text, "body", wrap=True))
        layout.addWidget(limits)
        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------ refresh
    def refresh(self) -> None:
        """Reload all tabs from preferences and the unlocked session."""
        self._load_general()
        self._load_security()
        self._load_backup()
