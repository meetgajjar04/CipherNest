"""Best-effort OS session lock/suspend notifications.

Windows: native event filter for ``WM_WTSSESSION_CHANGE`` and ``WM_POWERBROADCAST``.
Linux: D-Bus signals for the screen saver and systemd-logind suspend preparation.
If a platform hook is unavailable, the application still locks manually and by idle timeout.
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QAbstractNativeEventFilter, QObject, Signal


class _WindowsNativeFilter(QAbstractNativeEventFilter):
    def __init__(self, callback: Callable[[str], None]) -> None:
        super().__init__()
        self._callback = callback

    def nativeEventFilter(self, eventType: Any, message: Any) -> tuple[bool, int]:
        try:
            if bytes(eventType) not in (b"windows_generic_MSG", b"windows_dispatcher_MSG"):
                return False, 0
            from ctypes import wintypes

            address = int(message)
            if address == 0:
                return False, 0
            msg = wintypes.MSG.from_address(address)
            if msg.message == 0x02B1 and int(msg.wParam) == 7:  # WM_WTSSESSION_CHANGE, lock
                self._callback("session_lock")
            elif msg.message == 0x0218 and int(msg.wParam) == 4:  # WM_POWERBROADCAST, suspend
                self._callback("suspend")
        except Exception:
            return False, 0
        return False, 0


class SessionMonitor(QObject):
    """Emits ``os_event`` with "session_lock" or "suspend" when the OS reports them."""

    os_event = Signal(str)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._native_filter: Any | None = None
        self._hwnd: int | None = None
        self._dbus_connections: list[tuple[str, str, str, str, Callable[..., None]]] = []
        self._dbus_bus: Any | None = None
        self._started = False

    def start(self, window_handle: int | None = None) -> None:
        """Start listening using best-effort platform hooks (never raises)."""
        if self._started:
            return
        try:
            if sys.platform == "win32":
                self._start_windows(window_handle)
            elif sys.platform.startswith("linux"):
                self._start_linux()
            self._started = True
        except Exception:
            self._started = False

    def _start_windows(self, window_handle: int | None) -> None:
        import ctypes
        from ctypes import wintypes

        from PySide6.QtCore import QCoreApplication

        application = QCoreApplication.instance()
        if application is None or not window_handle:
            return
        self._hwnd = int(window_handle)
        # ``ctypes.windll`` exists only on Windows, so look it up dynamically.
        windll = getattr(ctypes, "windll")  # noqa: B009
        windll.wtsapi32.WTSRegisterSessionNotification(wintypes.HWND(self._hwnd), 0)
        self._native_filter = _WindowsNativeFilter(self.os_event.emit)
        application.installNativeEventFilter(self._native_filter)

    def _start_linux(self) -> None:
        try:
            from PySide6.QtDBus import QDBusConnection
        except ImportError:
            return
        bus = QDBusConnection.sessionBus()
        if bus is None or not bus.isConnected():
            return
        self._dbus_bus = bus
        self._connect_dbus(
            "org.freedesktop.ScreenSaver",
            "/org/freedesktop/ScreenSaver",
            "org.freedesktop.ScreenSaver",
            "ActiveChanged",
            self._on_screen_saver,
        )
        self._connect_dbus(
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "PrepareForSleep",
            self._on_prepare_for_sleep,
        )

    def _connect_dbus(
        self,
        service: str,
        path: str,
        interface: str,
        signal: str,
        slot: Callable[..., None],
    ) -> None:
        assert self._dbus_bus is not None
        if self._dbus_bus.connect(service, path, interface, signal, slot):
            self._dbus_connections.append((service, path, interface, signal, slot))

    def _on_screen_saver(self, active: bool) -> None:
        if active:
            self.os_event.emit("session_lock")

    def _on_prepare_for_sleep(self, sleeping: bool) -> None:
        if sleeping:
            self.os_event.emit("suspend")

    def stop(self) -> None:
        """Remove native filters, unregister session notifications, disconnect D-Bus."""
        if not self._started:
            return
        self._started = False
        if self._native_filter is not None:
            with contextlib.suppress(Exception):
                from PySide6.QtCore import QCoreApplication

                application = QCoreApplication.instance()
                if application is not None:
                    application.removeNativeEventFilter(self._native_filter)
        if sys.platform == "win32" and self._hwnd:
            with contextlib.suppress(Exception):
                import ctypes
                from ctypes import wintypes

                windll = getattr(ctypes, "windll")  # noqa: B009
                windll.wtsapi32.WTSUnRegisterSessionNotification(wintypes.HWND(self._hwnd))
        if self._dbus_bus is not None:
            for service, path, interface, signal, slot in self._dbus_connections:
                with contextlib.suppress(Exception):
                    self._dbus_bus.disconnect(service, path, interface, signal, slot)
            self._dbus_connections.clear()
            self._dbus_bus = None
        self._native_filter = None
        self._hwnd = None
