"""Guarded clipboard tracking for secret copies.

The manager remembers at most one copied secret. The UI calls ``tick()`` periodically;
when the timeout elapses (or on lock), the clipboard is cleared only if it still holds
the exact value CipherNest copied. Non-secret copies cancel tracking.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

MIN_CLIPBOARD_TIMEOUT_SECONDS = 15
MAX_CLIPBOARD_TIMEOUT_SECONDS = 300
DEFAULT_CLIPBOARD_TIMEOUT_SECONDS = 30


class ClipboardBackend(Protocol):
    """Minimal clipboard interface implemented by Qt or test doubles."""

    def set_text(self, text: str) -> None: ...

    def text(self) -> str: ...

    def clear(self) -> None: ...


class ClipboardManager:
    """Tracks a single secret copy with timeout and conditional clearing."""

    def __init__(
        self,
        backend: ClipboardBackend,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._backend = backend
        self._clock = clock
        self._secret: str | None = None
        self._expires_at = 0.0

    @property
    def has_pending_secret(self) -> bool:
        return self._secret is not None

    def seconds_remaining(self) -> float:
        """Return seconds until the tracked secret would clear (0 if none)."""
        if self._secret is None:
            return 0.0
        return max(0.0, self._expires_at - self._clock())

    def copy_secret(
        self, value: str, timeout_seconds: int = DEFAULT_CLIPBOARD_TIMEOUT_SECONDS
    ) -> None:
        """Copy a secret and schedule conditional clearing after ``timeout_seconds``."""
        if not isinstance(value, str) or not value:
            raise ValueError("Nothing to copy.")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
            raise ValueError("Clipboard timeout must be a whole number of seconds.")
        if not MIN_CLIPBOARD_TIMEOUT_SECONDS <= timeout_seconds <= MAX_CLIPBOARD_TIMEOUT_SECONDS:
            raise ValueError(
                f"Clipboard timeout must be between {MIN_CLIPBOARD_TIMEOUT_SECONDS} and "
                f"{MAX_CLIPBOARD_TIMEOUT_SECONDS} seconds."
            )
        self._backend.set_text(value)
        self._secret = value
        self._expires_at = self._clock() + timeout_seconds

    def copy_plain(self, value: str) -> None:
        """Copy non-secret text; any previously tracked secret is forgotten."""
        self._secret = None
        self._expires_at = 0.0
        self._backend.set_text(value)

    def tick(self) -> bool:
        """Clear the clipboard if the tracked secret expired and is still present.

        Returns True if the clipboard was cleared by this call.
        """
        if self._secret is None:
            return False
        if self._clock() < self._expires_at:
            return False
        secret = self._secret
        self._secret = None
        self._expires_at = 0.0
        try:
            current = self._backend.text()
        except Exception:
            return False
        if current == secret:
            try:
                self._backend.clear()
            except Exception:
                return False
            return True
        return False

    def lock(self) -> bool:
        """Immediately clear a clipboard that still contains a CipherNest secret."""
        if self._secret is None:
            return False
        secret = self._secret
        self._secret = None
        self._expires_at = 0.0
        try:
            if self._backend.text() != secret:
                return False
            self._backend.clear()
        except Exception:
            return False
        return True
