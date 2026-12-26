"""Single-instance guard using Qt's PID-aware lock file."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QLockFile

from ciphernest.platform.permissions import ensure_private_dir


class SingleInstanceLock:
    """Prevents two CipherNest processes from using the same data directory."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = Path(lock_path)
        self._lock = QLockFile(str(self.lock_path))

    def acquire(self) -> bool:
        ensure_private_dir(self.lock_path.parent)
        return bool(self._lock.tryLock(0))

    def release(self) -> None:
        if self._lock.isLocked():
            self._lock.unlock()

    @property
    def is_locked(self) -> bool:
        return bool(self._lock.isLocked())
