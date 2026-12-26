"""Per-user autostart registration (Windows HKCU Run key, Linux XDG autostart)."""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path

from ciphernest.core.errors import PlatformError
from ciphernest.platform.permissions import ensure_private_dir

_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_VALUE_NAME = "CipherNest"


def autostart_command() -> str:
    """Build the command line used to start CipherNest minimized at sign-in."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized'
    executable = Path(sys.executable)
    pythonw = executable.with_name("pythonw.exe")
    runner = pythonw if pythonw.exists() else executable
    return f'"{runner}" -m ciphernest.main --minimized'


def _xdg_autostart_file() -> Path:
    config_home = os.environ.get("XDG_CONFIG_HOME")
    base = Path(config_home) if config_home else Path.home() / ".config"
    return base / "autostart" / "ciphernest.desktop"


def _desktop_entry(command: str) -> str:
    exec_line = command.replace("%", "%%")
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=CipherNest\n"
        "Comment=Local-first password manager\n"
        f"Exec={exec_line}\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


def set_autostart(enabled: bool, *, command: str | None = None) -> None:
    """Enable or disable starting CipherNest minimized at user sign-in."""
    effective = command or autostart_command()
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER,
                _RUN_KEY,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                if enabled:
                    winreg.SetValueEx(key, _VALUE_NAME, 0, winreg.REG_SZ, effective)
                else:
                    with contextlib.suppress(FileNotFoundError):
                        winreg.DeleteValue(key, _VALUE_NAME)
        except OSError as exc:
            raise PlatformError("Autostart could not be updated in the user registry.") from exc
        return
    if sys.platform.startswith("linux"):
        path = _xdg_autostart_file()
        try:
            if enabled:
                ensure_private_dir(path.parent)
                temp = path.with_name(path.name + ".tmp")
                temp.write_text(_desktop_entry(effective), encoding="utf-8")
                os.replace(temp, path)
            else:
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
        except OSError as exc:
            raise PlatformError("Autostart could not be updated.") from exc
        return
    raise PlatformError("Autostart is not supported on this system.")


def is_autostart_enabled(*, command: str | None = None) -> bool:
    """Return True if a CipherNest autostart entry currently exists for this user."""
    effective = command or autostart_command()
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY) as key:
                value, _kind = winreg.QueryValueEx(key, _VALUE_NAME)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise PlatformError("Autostart could not be read from the user registry.") from exc
        return str(value) == effective
    if sys.platform.startswith("linux"):
        path = _xdg_autostart_file()
        try:
            if not path.is_file():
                return False
            return f"Exec={effective.replace('%', '%%')}" in path.read_text(encoding="utf-8")
        except OSError:
            return False
    raise PlatformError("Autostart is not supported on this system.")
