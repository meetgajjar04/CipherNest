"""Platform-layer tests: autostart, clipboard adapter, session hooks, and paths."""

from __future__ import annotations

import ctypes
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from PySide6.QtGui import QGuiApplication

from ciphernest.core.errors import PlatformError
from ciphernest.platform import autostart
from ciphernest.platform.paths import AppPaths
from ciphernest.platform.qt_clipboard import QtClipboardBackend
from ciphernest.platform.session_monitor import SessionMonitor, _WindowsNativeFilter


class FakeWinreg(types.ModuleType):
    """In-memory stand-in for the Windows ``winreg`` module."""

    HKEY_CURRENT_USER = object()
    KEY_SET_VALUE = 1
    REG_SZ = 1

    def __init__(self) -> None:
        super().__init__("winreg")
        self.values: dict[str, str] = {}
        self.fail_set = False
        self.fail_read = False

    @contextmanager
    def _key(self) -> Iterator[FakeWinreg]:
        yield self

    def CreateKeyEx(self, *_args: object) -> Any:
        return self._key()

    def OpenKey(self, *_args: object) -> Any:
        if self.fail_read:
            raise OSError("read failed")
        return self._key()

    def SetValueEx(
        self, _key: object, name: str, _reserved: object, _kind: object, value: str
    ) -> None:
        if self.fail_set:
            raise OSError("write failed")
        self.values[name] = value

    def QueryValueEx(self, _key: object, name: str) -> tuple[str, int]:
        try:
            return self.values[name], self.REG_SZ
        except KeyError as exc:
            raise FileNotFoundError(name) from exc

    def DeleteValue(self, _key: object, name: str) -> None:
        try:
            del self.values[name]
        except KeyError as exc:
            raise FileNotFoundError(name) from exc


class FakeBus:
    """Fake QDBusConnection capturing signal subscriptions."""

    def __init__(self, *, connected: bool = True) -> None:
        self.connected = connected
        self.connections: list[tuple[str, str, str, str, Any]] = []
        self.disconnects: list[tuple[str, str, str, str, Any]] = []

    def isConnected(self) -> bool:
        return self.connected

    def connect(self, service: str, path: str, interface: str, signal: str, slot: Any) -> bool:
        self.connections.append((service, path, interface, signal, slot))
        return True

    def disconnect(self, service: str, path: str, interface: str, signal: str, slot: Any) -> bool:
        self.disconnects.append((service, path, interface, signal, slot))
        return True


class FakeWtsApi:
    """Fake wtsapi32.dll recording WTS session notification calls."""

    def __init__(self, *, fail_register: bool = False) -> None:
        self.registered: list[tuple[int, int]] = []
        self.unregistered: list[int] = []
        self.fail_register = fail_register

    def WTSRegisterSessionNotification(self, hwnd: Any, flags: int) -> int:
        if self.fail_register:
            raise OSError("register failed")
        self.registered.append((int(hwnd.value or 0), flags))
        return 1

    def WTSUnRegisterSessionNotification(self, hwnd: Any) -> int:
        self.unregistered.append(int(hwnd.value or 0))
        return 1


class TestAutostart:
    def test_command_for_source_frozen_and_pythonw_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delattr(sys, "frozen", raising=False)
        executable = tmp_path / "python.exe"
        executable.write_bytes(b"")
        monkeypatch.setattr(sys, "executable", str(executable))
        assert autostart.autostart_command() == f'"{executable}" -m ciphernest.main --minimized'
        pythonw = tmp_path / "pythonw.exe"
        pythonw.write_bytes(b"")
        assert autostart.autostart_command() == f'"{pythonw}" -m ciphernest.main --minimized'

        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", r"C:\Apps\CipherNest\CipherNest.exe")
        assert autostart.autostart_command() == r'"C:\Apps\CipherNest\CipherNest.exe" --minimized'

    def test_linux_xdg_entry_round_trip_and_percent_escaping(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
        command = '"/opt/Cipher Nest/ciphernest" --minimized --label=100%'
        path = tmp_path / "xdg" / "autostart" / "ciphernest.desktop"
        assert autostart.is_autostart_enabled(command=command) is False

        autostart.set_autostart(True, command=command)
        content = path.read_text(encoding="utf-8")
        assert 'Exec="/opt/Cipher Nest/ciphernest" --minimized --label=100%%' in content
        assert "X-GNOME-Autostart-enabled=true" in content
        assert autostart.is_autostart_enabled(command=command) is True
        assert autostart.is_autostart_enabled(command='"/other/app" --minimized') is False
        assert not path.with_name(path.name + ".tmp").exists()

        autostart.set_autostart(False)
        assert not path.exists()
        autostart.set_autostart(False)  # deleting a missing entry is a no-op
        assert autostart.is_autostart_enabled(command=command) is False

    def test_linux_default_config_home_and_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        path = tmp_path / ".config" / "autostart" / "ciphernest.desktop"
        autostart.set_autostart(True, command='"/opt/app" --minimized')
        assert path.is_file()

        original_replace = autostart.os.replace

        def fail_replace(_source: object, _destination: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(autostart.os, "replace", fail_replace)
        with pytest.raises(PlatformError, match="Autostart could not be updated"):
            autostart.set_autostart(True, command='"/opt/app" --minimized')
        monkeypatch.setattr(autostart.os, "replace", original_replace)
        # A temporary file may remain after the failed replace, but the old entry still works.
        assert autostart.is_autostart_enabled(command='"/opt/app" --minimized') is True

        monkeypatch.setattr(
            Path, "read_text", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("denied"))
        )
        assert autostart.is_autostart_enabled(command='"/opt/app" --minimized') is False

    def test_windows_registry_round_trip_and_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = FakeWinreg()
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setitem(sys.modules, "winreg", fake)
        command = r'"C:\Apps\CipherNest\CipherNest.exe" --minimized'
        assert autostart.is_autostart_enabled(command=command) is False
        autostart.set_autostart(True, command=command)
        assert fake.values["CipherNest"] == command
        assert autostart.is_autostart_enabled(command=command) is True
        assert autostart.is_autostart_enabled(command='"C:\\Other\\app.exe" --minimized') is False

        autostart.set_autostart(False)
        assert "CipherNest" not in fake.values
        autostart.set_autostart(False)
        assert autostart.is_autostart_enabled(command=command) is False

        fake.fail_set = True
        with pytest.raises(PlatformError, match="updated in the user registry"):
            autostart.set_autostart(True, command=command)
        fake.fail_set = False
        fake.fail_read = True
        with pytest.raises(PlatformError, match="read from the user registry"):
            autostart.is_autostart_enabled(command=command)

    def test_unsupported_platform_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "darwin")
        with pytest.raises(PlatformError, match="not supported"):
            autostart.set_autostart(True, command='"app"')
        with pytest.raises(PlatformError, match="not supported"):
            autostart.is_autostart_enabled(command='"app"')


class FakeQtClipboard:
    """In-memory clipboard so this test does not depend on a platform clipboard plugin."""

    def __init__(self) -> None:
        self.value = ""

    def setText(self, text: str) -> None:
        self.value = text

    def text(self) -> str:
        return self.value

    def clear(self) -> None:
        self.value = ""


class TestQtClipboard:
    def test_round_trip_and_missing_clipboard_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_clipboard = FakeQtClipboard()
        monkeypatch.setattr(QGuiApplication, "clipboard", staticmethod(lambda: fake_clipboard))
        backend = QtClipboardBackend()
        backend.set_text("clipboard-test-value")
        assert backend.text() == "clipboard-test-value"
        assert fake_clipboard.value == "clipboard-test-value"
        backend.clear()
        assert backend.text() == ""
        assert fake_clipboard.value == ""

        monkeypatch.setattr(QGuiApplication, "clipboard", staticmethod(lambda: None))
        backend.set_text("ignored")
        assert backend.text() == ""
        backend.clear()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows session monitor adapter")
class TestSessionMonitorWindows:
    def test_native_filter_maps_lock_and_suspend_messages(self) -> None:
        from ctypes import wintypes

        events: list[str] = []
        native_filter = _WindowsNativeFilter(events.append)

        def dispatch(event_type: bytes, message_code: int, wparam: int) -> tuple[bool, int]:
            msg = wintypes.MSG()
            msg.message = message_code
            msg.wParam = wparam
            return native_filter.nativeEventFilter(event_type, ctypes.addressof(msg))

        assert dispatch(b"windows_generic_MSG", 0x02B1, 7) == (False, 0)
        assert dispatch(b"windows_dispatcher_MSG", 0x0218, 4) == (False, 0)
        assert dispatch(b"windows_generic_MSG", 0x02B1, 8) == (False, 0)
        assert dispatch(b"windows_generic_MSG", 0x0218, 0) == (False, 0)
        assert dispatch(b"other_event", 0x02B1, 7) == (False, 0)
        assert native_filter.nativeEventFilter(b"windows_generic_MSG", 0) == (False, 0)
        assert events == ["session_lock", "suspend"]

    def test_start_and_stop_register_and_unregister_session_notifications(
        self, qapp: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_wts = FakeWtsApi()
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(ctypes, "windll", SimpleNamespace(wtsapi32=fake_wts), raising=False)
        monitor = SessionMonitor()
        try:
            monitor.start(1234)
            assert monitor._started is True
            assert fake_wts.registered == [(1234, 0)]
            assert monitor._native_filter is not None
            monitor.start(1234)  # idempotent while started
            assert len(fake_wts.registered) == 1

            native_filter = monitor._native_filter
            assert native_filter is not None
            monitor.stop()
            assert monitor._started is False
            assert fake_wts.unregistered == [1234]
            assert monitor._native_filter is None
            monitor.stop()  # idempotent after stop
            assert fake_wts.unregistered == [1234]
        finally:
            monitor.stop()

    def test_start_without_window_handle_or_on_registration_failure_is_non_fatal(
        self, qapp: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_wts = FakeWtsApi()
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(ctypes, "windll", SimpleNamespace(wtsapi32=fake_wts), raising=False)
        monitor = SessionMonitor()
        monitor.start(None)
        assert monitor._started is True
        assert fake_wts.registered == []
        monitor.stop()
        assert fake_wts.unregistered == []

        failing = FakeWtsApi(fail_register=True)
        monkeypatch.setattr(ctypes, "windll", SimpleNamespace(wtsapi32=failing), raising=False)
        monitor.start(99)
        assert monitor._started is False
        assert monitor._native_filter is None


class TestSessionMonitorLinux:
    def test_dbus_signals_emit_events_and_disconnect(
        self, qapp: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bus = FakeBus()
        fake_module = types.ModuleType("PySide6.QtDBus")

        class FakeConnection:
            @classmethod
            def sessionBus(cls) -> FakeBus:
                return bus

        fake_module.QDBusConnection = FakeConnection  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "PySide6.QtDBus", fake_module)
        monkeypatch.setattr(sys, "platform", "linux")
        monitor = SessionMonitor()
        events: list[str] = []
        monitor.os_event.connect(events.append)
        try:
            monitor.start()
            assert monitor._started is True
            assert len(bus.connections) == 2
            assert [item[0] for item in bus.connections] == [
                "org.freedesktop.ScreenSaver",
                "org.freedesktop.login1",
            ]
            screen_saver_slot = bus.connections[0][4]
            sleep_slot = bus.connections[1][4]
            screen_saver_slot(True)
            screen_saver_slot(False)
            sleep_slot(True)
            sleep_slot(False)
            assert events == ["session_lock", "suspend"]
            monitor.start()
            assert len(bus.connections) == 2
            monitor.stop()
            assert len(bus.disconnects) == 2
            assert monitor._dbus_bus is None
            assert monitor._dbus_connections == []
        finally:
            monitor.stop()

    def test_missing_or_disconnected_dbus_is_best_effort(
        self, qapp: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        disconnected = FakeBus(connected=False)
        fake_module = types.ModuleType("PySide6.QtDBus")

        class FakeConnection:
            @classmethod
            def sessionBus(cls) -> FakeBus:
                return disconnected

        fake_module.QDBusConnection = FakeConnection  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "PySide6.QtDBus", fake_module)
        monitor = SessionMonitor()
        monitor.start()
        assert monitor._started is True
        assert monitor._dbus_connections == []
        monitor.stop()

        monkeypatch.setitem(sys.modules, "PySide6.QtDBus", None)
        monitor.start()
        assert monitor._started is True
        assert monitor._dbus_connections == []
        monitor.stop()


class TestPaths:
    def test_resolution_env_override_and_layout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        explicit = AppPaths.resolve(tmp_path / "explicit")
        assert explicit.data_dir == (tmp_path / "explicit").resolve()
        assert explicit.db_path.name == "vault.sqlite3"
        assert explicit.attachments_dir.name == "attachments"
        assert explicit.default_backups_dir.name == "backups"
        assert explicit.logs_dir.name == "logs"
        assert explicit.lock_path.name == "ciphernest.lock"
        assert explicit.restore_journal_path.name == ".restore-journal.json"

        monkeypatch.setenv("CIPHERNEST_DATA_DIR", str(tmp_path / "from-env"))
        assert AppPaths.default_data_dir() == (tmp_path / "from-env").resolve()
        assert AppPaths.resolve().data_dir == (tmp_path / "from-env").resolve()

        layout = AppPaths.resolve(tmp_path / "layout")
        layout.ensure_layout()
        for directory in (
            layout.data_dir,
            layout.attachments_dir,
            layout.default_backups_dir,
            layout.logs_dir,
        ):
            assert directory.is_dir()

        monkeypatch.delenv("CIPHERNEST_DATA_DIR", raising=False)
        assert AppPaths.default_data_dir().name == "CipherNest"
