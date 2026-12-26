"""Application data path resolution (Windows LOCALAPPDATA, XDG on Linux)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from platformdirs import user_data_dir

from ciphernest.core.constants import (
    APP_NAME,
    ATTACHMENTS_DIRNAME,
    BACKUPS_DIRNAME,
    DB_FILENAME,
    ENV_DATA_DIR,
    LOCK_FILENAME,
    LOGS_DIRNAME,
    RESTORE_JOURNAL_FILENAME,
)
from ciphernest.platform.permissions import ensure_private_dir


@dataclass(frozen=True)
class AppPaths:
    """Resolved filesystem locations for one CipherNest data directory."""

    data_dir: Path

    @property
    def db_path(self) -> Path:
        return self.data_dir / DB_FILENAME

    @property
    def attachments_dir(self) -> Path:
        return self.data_dir / ATTACHMENTS_DIRNAME

    @property
    def default_backups_dir(self) -> Path:
        return self.data_dir / BACKUPS_DIRNAME

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / LOGS_DIRNAME

    @property
    def lock_path(self) -> Path:
        return self.data_dir / LOCK_FILENAME

    @property
    def restore_journal_path(self) -> Path:
        return self.data_dir / RESTORE_JOURNAL_FILENAME

    @classmethod
    def default_data_dir(cls) -> Path:
        """Return the OS-appropriate per-user data directory, honoring the env override."""
        override = os.environ.get(ENV_DATA_DIR)
        if override:
            return Path(override).expanduser().resolve()
        return Path(user_data_dir(APP_NAME, appauthor=False))

    @classmethod
    def resolve(cls, data_dir: str | os.PathLike[str] | None = None) -> AppPaths:
        """Resolve paths from an explicit directory or the platform default."""
        if data_dir is not None:
            base = Path(data_dir).expanduser().resolve()
        else:
            base = cls.default_data_dir().resolve()
        return cls(base)

    def ensure_layout(self) -> None:
        """Create the private directory layout used by the application."""
        ensure_private_dir(self.data_dir)
        ensure_private_dir(self.attachments_dir)
        ensure_private_dir(self.default_backups_dir)
        ensure_private_dir(self.logs_dir)
