"""Idle-session timeout tracking with an injectable clock."""

from __future__ import annotations

import time
from collections.abc import Callable

MIN_AUTO_LOCK_MINUTES = 1
MAX_AUTO_LOCK_MINUTES = 120
DEFAULT_AUTO_LOCK_MINUTES = 5


class SessionTimeout:
    """Tracks the last user activity and reports when the vault should auto-lock."""

    def __init__(
        self,
        timeout_minutes: int = DEFAULT_AUTO_LOCK_MINUTES,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._clock = clock
        self._timeout_seconds = self._validate_minutes(timeout_minutes) * 60
        self._last_activity = self._clock()

    @staticmethod
    def _validate_minutes(minutes: int) -> int:
        if isinstance(minutes, bool) or not isinstance(minutes, int):
            raise ValueError("Auto-lock minutes must be a whole number.")
        if not MIN_AUTO_LOCK_MINUTES <= minutes <= MAX_AUTO_LOCK_MINUTES:
            raise ValueError(
                f"Auto-lock minutes must be between {MIN_AUTO_LOCK_MINUTES} and "
                f"{MAX_AUTO_LOCK_MINUTES}."
            )
        return minutes

    @property
    def timeout_minutes(self) -> int:
        return self._timeout_seconds // 60

    def set_timeout_minutes(self, minutes: int) -> None:
        """Update the timeout without resetting the activity timestamp."""
        self._timeout_seconds = self._validate_minutes(minutes) * 60

    def begin(self) -> None:
        """Start a fresh unlocked period (called on setup/unlock)."""
        self._last_activity = self._clock()

    def touch(self) -> None:
        """Record user activity, postponing auto-lock."""
        self._last_activity = self._clock()

    def remaining_seconds(self) -> float:
        """Return seconds until auto-lock (never negative)."""
        elapsed = self._clock() - self._last_activity
        return max(0.0, self._timeout_seconds - elapsed)

    def is_expired(self) -> bool:
        """Return True when no activity occurred within the configured timeout."""
        return (self._clock() - self._last_activity) >= self._timeout_seconds
