"""Unlocked application shell: sidebar, top bar, search, pages, timers, OS hooks."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QEvent, QObject, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.constants import APP_NAME
from ciphernest.platform.session_monitor import SessionMonitor
from ciphernest.services.clipboard import DEFAULT_CLIPBOARD_TIMEOUT_SECONDS
from ciphernest.services.controller import ApplicationController
from ciphernest.services.session import SessionTimeout
from ciphernest.ui import icons
from ciphernest.ui.components import IconButton, make_label, make_search_field
from ciphernest.ui.pages.authenticator import AuthenticatorPage
from ciphernest.ui.pages.generator import GeneratorPage
from ciphernest.ui.pages.items import ItemsPage
from ciphernest.ui.pages.overview import OverviewPage
from ciphernest.ui.pages.security import SecurityPage
from ciphernest.ui.pages.settings import SettingsPage
from ciphernest.ui.themes import current_tokens
from ciphernest.ui.worker import TaskRunner, error_message

SIDEBAR_WIDTH = 248

#: key -> (nav label, icon, top-bar title, top-bar subtitle)
NAV_ITEMS: tuple[tuple[str, str, str, str, str], ...] = (
    ("overview", "Overview", "overview", "Overview", "Your vault at a glance"),
    ("all", "All Items", "items", "All Items", "Every encrypted item in your vault"),
    ("favorites", "Favorites", "star", "Favorites", "Items you marked as favorite"),
    ("logins", "Logins", "login", "Logins", "Usernames, passwords, and websites"),
    ("notes", "Secure Notes", "note", "Secure Notes", "Private notes encrypted at rest"),
    ("authenticator", "Authenticator", "totp", "Authenticator", "Offline one-time codes"),
    (
        "security",
        "Security Center",
        "shield-check",
        "Security Center",
        "Password health and breach checks",
    ),
    ("generator", "Generator", "wand", "Generator", "Create strong passwords and passphrases"),
    ("settings", "Settings", "sliders", "Settings", "Preferences, backups, import and export"),
)

_ITEM_SCOPES: dict[str, str] = {
    "all": "all",
    "favorites": "favorites",
    "logins": "logins",
    "notes": "notes",
}

_ACTIVITY_EVENTS = frozenset(
    {
        QEvent.Type.MouseButtonPress,
        QEvent.Type.MouseButtonDblClick,
        QEvent.Type.KeyPress,
        QEvent.Type.Wheel,
        QEvent.Type.TouchBegin,
    }
)


class UnlockedShell(QWidget):
    """Main unlocked experience; owns pages, idle lock, clipboard ticking, snapshots."""

    lock_requested = Signal(str)
    restore_finished = Signal(bool, str)

    def __init__(
        self,
        controller: ApplicationController,
        runner: TaskRunner,
        *,
        copy_secret: Callable[[str, str], None],
        copy_plain: Callable[[str], None],
        toast: Callable[..., None],
        apply_theme: Callable[[str], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("AppRoot")
        self.controller = controller
        self.runner = runner
        self._copy_secret_cb = copy_secret
        self._copy_plain_cb = copy_plain
        self._toast_cb = toast
        self._apply_theme_cb = apply_theme

        self._nav_buttons: dict[str, QPushButton] = {}
        self._page_index: dict[str, int] = {}
        self.items_pages: dict[str, ItemsPage] = {}
        self._current_key: str | None = None
        self._closing = False
        self._events_installed = False
        self._monitor_started = False
        self._snapshot_tick = 0

        session = controller.require_session()
        self.timeout = SessionTimeout(session.settings.auto_lock_minutes)
        self.timeout.begin()

        self._build_ui()
        self._tick_timer = QTimer(self)
        self._tick_timer.setInterval(1000)
        self._tick_timer.timeout.connect(self._tick)

        app = QApplication.instance()
        self._app: QApplication | None = app if isinstance(app, QApplication) else None
        if self._app is not None:
            self._app.installEventFilter(self)
            self._events_installed = True

        self.session_monitor = SessionMonitor(self)
        self.session_monitor.os_event.connect(self._on_os_event)

        self._build_shortcuts()
        self.navigate("overview")
        self._tick_timer.start()
        QTimer.singleShot(1500, self._maybe_snapshot_async)

    # ------------------------------------------------------------------ construction
    def _build_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_sidebar())
        main = QWidget()
        main_layout = QVBoxLayout(main)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        main_layout.addWidget(self._build_topbar())
        self.pages = QStackedWidget()
        self.pages.setObjectName("PageStack")
        main_layout.addWidget(self.pages, 1)
        root.addWidget(main, 1)
        self._build_pages()

    def _sidebar_label(
        self, text: str, color: str, *, size: float | None = None, bold: bool = False
    ) -> QLabel:
        label = make_label(text, "body")
        weight = "font-weight: 700;" if bold else ""
        point = f"font-size: {size}px;" if size else ""
        label.setStyleSheet(f"color: {color}; background: transparent; {weight} {point}")
        return label

    def _build_sidebar(self) -> QFrame:
        t = current_tokens()
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(SIDEBAR_WIDTH)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 20, 14, 16)
        layout.setSpacing(6)

        brand = QHBoxLayout()
        brand.setContentsMargins(8, 0, 4, 0)
        brand.setSpacing(10)
        mark = QLabel()
        mark.setPixmap(icons.brand_pixmap(34, "#5EEAD4"))
        mark.setFixedSize(34, 34)
        brand.addWidget(mark)
        name_col = QVBoxLayout()
        name_col.setSpacing(0)
        name_col.addWidget(self._sidebar_label(APP_NAME, t["sidebar_text"], size=17, bold=True))
        name_col.addWidget(self._sidebar_label("Local-first vault", t["sidebar_muted"], size=10))
        brand.addLayout(name_col, 1)
        layout.addLayout(brand)
        layout.addSpacing(18)

        for key, label, icon_name, _title, _subtitle in NAV_ITEMS:
            button = QPushButton(f"  {label}")
            button.setProperty("nav", "true")
            button.setProperty("active", "false")
            button.setIcon(icons.icon(icon_name, t["sidebar_text"], 18))
            button.setIconSize(QSize(18, 18))
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setMinimumHeight(40)
            button.setAccessibleName(label)
            button.setToolTip(label)
            button.clicked.connect(lambda _checked=False, k=key: self.navigate(k, from_user=True))
            layout.addWidget(button)
            self._nav_buttons[key] = button

        layout.addStretch(1)

        card = QFrame()
        card.setObjectName("SidebarCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(12, 12, 12, 12)
        card_layout.setSpacing(8)
        status = QHBoxLayout()
        status.setSpacing(6)
        dot = self._sidebar_label("●", t["success"], size=13)
        dot.setAccessibleName("Vault unlocked")
        status.addWidget(dot)
        status.addWidget(
            self._sidebar_label("Vault unlocked", t["sidebar_text"], size=13, bold=True)
        )
        status.addStretch(1)
        card_layout.addLayout(status)
        self.auto_lock_caption = self._sidebar_label("", t["sidebar_muted"], size=11)
        card_layout.addWidget(self.auto_lock_caption)
        lock_button = QPushButton("  Lock vault")
        lock_button.setObjectName("LockButton")
        lock_button.setIcon(icons.icon("lock", "#FFFFFF", 16))
        lock_button.setIconSize(QSize(16, 16))
        lock_button.setCursor(Qt.CursorShape.PointingHandCursor)
        lock_button.setMinimumHeight(38)
        lock_button.setToolTip("Lock the vault (Ctrl+L)")
        lock_button.setAccessibleName("Lock vault")
        lock_button.clicked.connect(lambda _checked=False: self.request_lock("manual"))
        card_layout.addWidget(lock_button)
        layout.addWidget(card)
        self._update_auto_lock_caption()
        return sidebar

    def _build_topbar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(28, 18, 28, 14)
        layout.setSpacing(16)
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self.title_label = make_label("Overview", "pageTitle")
        self.subtitle_label = make_label("", "muted")
        title_col.addWidget(self.title_label)
        title_col.addWidget(self.subtitle_label)
        layout.addLayout(title_col, 1)

        self.search = make_search_field("Search items…  (Ctrl+K)")
        self.search.setAccessibleName("Search vault items")
        self.search.setMaxLength(200)
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(280)
        self.search.setMaximumWidth(420)
        self.search.textChanged.connect(self._on_search_changed)
        layout.addWidget(self.search, 0, Qt.AlignmentFlag.AlignVCenter)
        self.top_lock_button = IconButton(
            "lock", "Lock vault (Ctrl+L)", color=current_tokens()["text_secondary"], size=19
        )
        self.top_lock_button.clicked.connect(lambda _checked=False: self.request_lock("manual"))
        layout.addWidget(self.top_lock_button, 0, Qt.AlignmentFlag.AlignVCenter)
        return bar

    def _build_pages(self) -> None:
        self.overview = OverviewPage(
            self.controller,
            on_new=self._new_item,
            on_generator=lambda: self.navigate("generator"),
            on_security=lambda: self.navigate("security"),
            on_backup=self._backup_now,
            on_open_record=self.open_record,
        )
        self.overview.on_view_all = lambda: self.navigate("all", from_user=True)
        self._add_page("overview", self.overview)

        for key, scope in _ITEM_SCOPES.items():
            page = ItemsPage(
                self.controller,
                self.runner,
                copy_secret=self._handle_copy_secret,
                copy_plain=self._handle_copy_plain,
                toast=self._toast,
                on_changed=self._on_data_changed,
                open_record=self.open_record,
                open_generator=lambda: self.navigate("generator"),
            )
            if scope != "all":
                page.set_scope(scope)
            self.items_pages[key] = page
            self._add_page(key, page)
        self.items_all = self.items_pages["all"]
        self.items_favorites = self.items_pages["favorites"]
        self.items_logins = self.items_pages["logins"]
        self.items_notes = self.items_pages["notes"]

        self.authenticator = AuthenticatorPage(
            self.controller,
            copy_secret=self._handle_copy_secret,
            toast=self._toast,
            on_changed=self._on_data_changed,
            open_item=self.open_record,
        )
        self._add_page("authenticator", self.authenticator)

        self.security = SecurityPage(
            self.controller,
            self.runner,
            toast=self._toast,
            open_item=self.open_record,
            on_settings_changed=self._on_settings_changed,
        )
        self._add_page("security", self.security)

        self.generator = GeneratorPage(copy_secret=self._handle_copy_secret, toast=self._toast)
        self._add_page("generator", self.generator)

        self.settings = SettingsPage(
            self.controller,
            self.runner,
            copy_secret=self._handle_copy_secret,
            toast=self._toast,
            apply_theme=self._apply_theme_cb,
            on_settings_changed=self._on_settings_changed,
            on_data_changed=self._on_data_changed,
            on_restore_finished=self._on_restore_finished,
        )
        self._add_page("settings", self.settings)

    def _add_page(self, key: str, page: QWidget) -> None:
        self._page_index[key] = self.pages.addWidget(page)

    def _build_shortcuts(self) -> None:
        self.shortcut_search = QShortcut(QKeySequence("Ctrl+K"), self)
        self.shortcut_search.activated.connect(self._focus_search)
        self.shortcut_lock = QShortcut(QKeySequence("Ctrl+L"), self)
        self.shortcut_lock.activated.connect(lambda: self.request_lock("manual"))
        self.shortcut_new = QShortcut(QKeySequence("Ctrl+N"), self)
        self.shortcut_new.activated.connect(self._new_item)
        self.shortcut_escape = QShortcut(QKeySequence(Qt.Key.Key_Escape), self)
        self.shortcut_escape.activated.connect(self._hide_reveals)

    # ------------------------------------------------------------------ properties / helpers
    @property
    def current_key(self) -> str | None:
        return self._current_key

    @property
    def current_page_widget(self) -> QWidget | None:
        return self.pages.currentWidget()

    @property
    def current_items_page(self) -> ItemsPage | None:
        return self.items_pages.get(self._current_key or "")

    def nav_button(self, key: str) -> QPushButton:
        return self._nav_buttons[key]

    def _meta(self, key: str) -> tuple[str, str]:
        for item_key, _label, _icon, title, subtitle in NAV_ITEMS:
            if item_key == key:
                return title, subtitle
        return "", ""

    def _focus_search(self) -> None:
        self.search.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self.search.selectAll()

    def _hide_reveals(self) -> None:
        page = self.current_items_page
        if page is not None:
            page.hide_reveals()

    def _toast(self, message: str, kind: str = "info", **kwargs: Any) -> None:
        self._toast_cb(message, kind, **kwargs)

    def _clipboard_timeout(self) -> int:
        session = self.controller.session
        if session is not None and not session.key_manager.is_locked:
            return int(session.settings.clipboard_timeout_seconds)
        return DEFAULT_CLIPBOARD_TIMEOUT_SECONDS

    def _handle_copy_secret(self, value: str, label: str) -> None:
        try:
            self._copy_secret_cb(value, label)
        except Exception as exc:
            self._toast(error_message(exc), "danger")
            return
        self._toast(f"Copied — clipboard clears in {self._clipboard_timeout()} s")

    def _handle_copy_plain(self, value: str) -> None:
        try:
            self._copy_plain_cb(value)
        except Exception as exc:
            self._toast(error_message(exc), "danger")
            return
        self._toast("Copied to clipboard.")

    # ------------------------------------------------------------------ navigation
    def _update_nav_active(self, key: str) -> None:
        t = current_tokens()
        for name, button in self._nav_buttons.items():
            active = name == key
            button.setProperty("active", "true" if active else "false")
            icon_name = next(icon for k, _label, icon, _t, _s in NAV_ITEMS if k == name)
            color = "#8DF2E4" if active else t["sidebar_text"]
            button.setIcon(icons.icon(icon_name, color, 18))
            button.style().unpolish(button)
            button.style().polish(button)
            button.update()

    def _leave_current(self) -> None:
        page = self.current_items_page
        if page is not None:
            page.leave()
        if self._current_key == "authenticator":
            self.authenticator.leave()
        elif self._current_key == "security":
            self.security.leave()

    def _set_search_silent(self, text: str) -> None:
        previous = self.search.blockSignals(True)
        try:
            self.search.setText(text)
        finally:
            self.search.blockSignals(previous)

    def navigate(self, key: str, *, from_user: bool = False) -> None:
        """Switch to a sidebar page and refresh its data."""
        if key not in self._page_index:
            key = "overview"
        if self._current_key is not None and self._current_key != key:
            self._leave_current()
        if from_user:
            self._set_search_silent("")
        self.pages.setCurrentIndex(self._page_index[key])
        self._current_key = key
        self._update_nav_active(key)
        title, subtitle = self._meta(key)
        self.title_label.setText(title)
        self.subtitle_label.setText(subtitle)

        items_page = self.items_pages.get(key)
        if items_page is not None:
            if from_user:
                items_page.set_scope(items_page.scope, keep_query=False)
            else:
                items_page.set_query(self.search.text().strip())
            return
        if key == "overview":
            self.overview.refresh()
        elif key == "authenticator":
            self.authenticator.refresh()
        elif key == "security":
            self.security.refresh()
        elif key == "settings":
            self.settings.refresh()

    def _on_search_changed(self, text: str) -> None:
        query = text.strip()
        if self._current_key not in self.items_pages:
            if not query:
                return
            self.navigate("all")
        page = self.current_items_page
        if page is not None:
            page.set_query(query)

    def open_record(self, record_id: str) -> None:
        """Open the All Items view with the given record selected."""
        if self._current_key is not None and self._current_key != "all":
            self._leave_current()
        self._set_search_silent("")
        self.pages.setCurrentIndex(self._page_index["all"])
        self._current_key = "all"
        self._update_nav_active("all")
        title, subtitle = self._meta("all")
        self.title_label.setText(title)
        self.subtitle_label.setText(subtitle)
        self.items_all.set_scope("all", keep_query=False)
        self.items_all.select_record(record_id)

    def _new_item(self) -> None:
        page = self.current_items_page
        if page is None:
            self.navigate("all", from_user=True)
            page = self.items_all
        page.new_item()

    def _backup_now(self) -> None:
        def created(_path: Any) -> None:
            self._toast("Automatic snapshot created.", "success")

        def failed(exc: BaseException) -> None:
            self._toast(error_message(exc), "danger")

        if not self.runner.submit(
            self.controller.create_snapshot_now, on_success=created, on_error=failed
        ):
            self._toast(
                "Another operation is still running. Please wait for it to finish.", "warning"
            )

    # ------------------------------------------------------------------ callbacks from pages
    def _on_data_changed(self) -> None:
        # Visible pages refresh themselves; keep derived views current lazily.
        if self._current_key == "overview":
            self.overview.refresh()
        elif self._current_key in self.items_pages:
            self._update_auto_lock_caption()

    def _on_settings_changed(self) -> None:
        try:
            session = self.controller.require_session()
            self.timeout.set_timeout_minutes(session.settings.auto_lock_minutes)
        except Exception:
            return
        self._update_auto_lock_caption()

    def _update_auto_lock_caption(self) -> None:
        try:
            minutes = self.timeout.timeout_minutes
        except Exception:
            minutes = 5
        self.auto_lock_caption.setText(f"Auto-locks after {minutes} min idle")

    def _on_restore_finished(self, success: bool, message: str) -> None:
        self.restore_finished.emit(success, message)

    # ------------------------------------------------------------------ locking / lifecycle
    def request_lock(self, reason: str = "manual") -> None:
        if self._closing:
            return
        self.lock_requested.emit(reason)

    def clear_sensitive_state(self) -> None:
        """Stop timers, drop decrypted UI state, and detach OS hooks (called on lock)."""
        self._closing = True
        self._tick_timer.stop()
        for page in self.items_pages.values():
            page.clear_sensitive_state()
        self.authenticator.clear_sensitive_state()
        self.security.clear_sensitive_state()
        if self._events_installed and self._app is not None:
            self._app.removeEventFilter(self)
            self._events_installed = False
        self.session_monitor.stop()
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)

    def stop(self) -> None:
        """Release timers/OS hooks without needing decrypted state (window shutdown)."""
        self._closing = True
        self._tick_timer.stop()
        if self._events_installed and self._app is not None:
            self._app.removeEventFilter(self)
            self._events_installed = False
        self.session_monitor.stop()

    # ------------------------------------------------------------------ timers / OS events
    def _tick(self) -> None:
        if self._closing:
            return
        if not self.controller.is_unlocked:
            return
        clipboard = self.controller.clipboard
        if clipboard is not None:
            with contextlib.suppress(Exception):
                clipboard.tick()
        if self.timeout.is_expired():
            self.request_lock("idle")
            return
        self._snapshot_tick += 1
        if self._snapshot_tick >= 60:
            self._snapshot_tick = 0
            self._maybe_snapshot_async()

    def _maybe_snapshot_async(self) -> None:
        if self._closing or not self.controller.is_unlocked or self.runner.is_busy:
            return

        def failed(exc: BaseException) -> None:
            _ = exc  # logged by the controller; automatic snapshots fail quietly

        self.runner.submit(self.controller.maybe_auto_snapshot, on_error=failed)

    def _on_os_event(self, event: str) -> None:
        if self._closing or not self.controller.is_unlocked:
            return
        try:
            settings = self.controller.require_session().settings
        except Exception:
            return
        if event == "session_lock" and settings.lock_on_session_lock:
            self.request_lock("session_lock")
        elif event == "suspend" and settings.lock_on_suspend:
            self.request_lock("suspend")

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if event.type() in _ACTIVITY_EVENTS and not self._closing and self.controller.is_unlocked:
            self.timeout.touch()
        return super().eventFilter(watched, event)

    def showEvent(self, event: Any) -> None:
        super().showEvent(event)
        if not self._monitor_started and not self._closing:
            self._monitor_started = True
            try:
                window = self.window()
                handle = int(window.winId()) if window is not None else 0
            except Exception:
                handle = 0
            self.session_monitor.start(handle)
