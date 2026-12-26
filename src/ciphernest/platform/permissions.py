"""Private filesystem permission helpers (best effort on Windows, enforced on POSIX)."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def _chmod(path: Path, mode: int) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def ensure_private_dir(path: Path) -> Path:
    """Create a directory if needed and restrict it to the current user where supported."""
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
    _chmod(path, PRIVATE_DIR_MODE)
    return path


def ensure_private_file(path: Path, *, mode: int = PRIVATE_FILE_MODE) -> Path:
    """Create an empty file if missing and restrict its mode where supported."""
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "xb"):
            pass
    _chmod(path, mode)
    return path


def restrict_file(path: Path, *, mode: int = PRIVATE_FILE_MODE) -> None:
    """Apply a restrictive permission mode to an existing file (best effort)."""
    _chmod(Path(path), mode)
