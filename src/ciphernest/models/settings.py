"""Encrypted vault settings model with strict bounds and defaults."""

from __future__ import annotations

import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class VaultSettings(BaseModel):
    """Security-relevant preferences stored encrypted under a VEK-derived key."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    auto_lock_minutes: int = Field(default=5, ge=1, le=120)
    clipboard_timeout_seconds: int = Field(default=30, ge=15, le=300)
    lock_on_session_lock: bool = True
    lock_on_suspend: bool = True
    auto_backup_enabled: bool = True
    auto_backup_interval_hours: int = Field(default=24, ge=1, le=168)
    auto_backup_rotation: int = Field(default=7, ge=1, le=50)
    backup_directory: str | None = None
    breach_check_enabled: bool = False

    @field_validator("backup_directory")
    @classmethod
    def _backup_directory(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > 1024 or any(ord(ch) < 32 for ch in cleaned):
            raise ValueError("Backup directory path is not valid.")
        if not os.path.isabs(cleaned):
            raise ValueError("Backup directory must be an absolute path.")
        return os.path.normpath(cleaned)
