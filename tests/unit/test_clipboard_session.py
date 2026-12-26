"""Clipboard auto-clear and idle-session timeout tests with injectable clocks."""

from __future__ import annotations

import pytest

from ciphernest.services.clipboard import (
    DEFAULT_CLIPBOARD_TIMEOUT_SECONDS,
    MAX_CLIPBOARD_TIMEOUT_SECONDS,
    MIN_CLIPBOARD_TIMEOUT_SECONDS,
    ClipboardManager,
)
from ciphernest.services.session import (
    DEFAULT_AUTO_LOCK_MINUTES,
    MAX_AUTO_LOCK_MINUTES,
    MIN_AUTO_LOCK_MINUTES,
    SessionTimeout,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeClipboardBackend:
    def __init__(self) -> None:
        self.value = ""

    def set_text(self, text: str) -> None:
        self.value = text

    def text(self) -> str:
        return self.value

    def clear(self) -> None:
        self.value = ""


class TestClipboardManager:
    def test_copy_secret_sets_clipboard_and_tracks_expiry(self) -> None:
        backend = FakeClipboardBackend()
        clock = FakeClock()
        manager = ClipboardManager(backend, clock=clock)
        manager.copy_secret("s3cret value", 30)
        assert backend.value == "s3cret value"
        assert manager.has_pending_secret
        assert manager.seconds_remaining() == pytest.approx(30.0)
        clock.advance(10)
        assert manager.tick() is False
        assert backend.value == "s3cret value"
        clock.advance(20)
        assert manager.tick() is True
        assert backend.value == ""
        assert not manager.has_pending_secret

    def test_timeout_does_not_clear_a_different_clipboard_value(self) -> None:
        backend = FakeClipboardBackend()
        clock = FakeClock()
        manager = ClipboardManager(backend, clock=clock)
        manager.copy_secret("secret", 15)
        backend.value = "user copied something else"
        clock.advance(20)
        assert manager.tick() is False
        assert backend.value == "user copied something else"
        assert not manager.has_pending_secret

    def test_copy_plain_cancels_secret_tracking(self) -> None:
        backend = FakeClipboardBackend()
        clock = FakeClock()
        manager = ClipboardManager(backend, clock=clock)
        manager.copy_secret("secret", 15)
        manager.copy_plain("hello")
        assert backend.value == "hello"
        assert not manager.has_pending_secret
        clock.advance(100)
        assert manager.tick() is False
        assert backend.value == "hello"

    def test_lock_clears_only_matching_secret_immediately(self) -> None:
        backend = FakeClipboardBackend()
        clock = FakeClock()
        manager = ClipboardManager(backend, clock=clock)
        manager.copy_secret("secret", 300)
        clock.advance(1)
        assert manager.lock() is True
        assert backend.value == ""
        assert not manager.has_pending_secret

        manager.copy_secret("secret2", 30)
        backend.value = "someone else's text"
        assert manager.lock() is False
        assert backend.value == "someone else's text"

    def test_defaults_and_bounds(self) -> None:
        assert (MIN_CLIPBOARD_TIMEOUT_SECONDS, MAX_CLIPBOARD_TIMEOUT_SECONDS) == (15, 300)
        assert DEFAULT_CLIPBOARD_TIMEOUT_SECONDS == 30
        manager = ClipboardManager(FakeClipboardBackend())
        manager.copy_secret("x")
        assert manager.has_pending_secret
        for bad in ("", None):
            with pytest.raises(ValueError):
                manager.copy_secret(bad)  # type: ignore[arg-type]
        for bad_timeout in (14, 301, True, 30.5, "30"):
            with pytest.raises(ValueError):
                manager.copy_secret("x", bad_timeout)  # type: ignore[arg-type]

    def test_same_secret_copied_twice_extends_deadline(self) -> None:
        backend = FakeClipboardBackend()
        clock = FakeClock()
        manager = ClipboardManager(backend, clock=clock)
        manager.copy_secret("same", 20)
        clock.advance(15)
        manager.copy_secret("same", 20)
        clock.advance(10)
        assert manager.tick() is False
        clock.advance(10)
        assert manager.tick() is True


class TestSessionTimeout:
    def test_expires_after_configured_minutes_and_touch_resets(self) -> None:
        clock = FakeClock()
        session = SessionTimeout(5, clock=clock)
        assert session.timeout_minutes == 5
        assert session.remaining_seconds() == pytest.approx(300.0)
        clock.advance(299)
        assert not session.is_expired()
        session.touch()
        clock.advance(299)
        assert not session.is_expired()
        clock.advance(1)
        assert session.is_expired()
        assert session.remaining_seconds() == 0.0

    def test_begin_resets_activity_and_update_keeps_progress(self) -> None:
        clock = FakeClock()
        session = SessionTimeout(10, clock=clock)
        clock.advance(400)
        assert session.remaining_seconds() == pytest.approx(200.0)
        session.set_timeout_minutes(5)
        assert session.remaining_seconds() == pytest.approx(0.0)
        assert session.is_expired()
        session.begin()
        assert session.remaining_seconds() == pytest.approx(300.0)
        assert not session.is_expired()

    @pytest.mark.parametrize("bad", [0, 121, -1, True, 5.0, "5"])
    def test_invalid_minutes_rejected(self, bad: object) -> None:
        with pytest.raises(ValueError):
            SessionTimeout(bad)  # type: ignore[arg-type]
        session = SessionTimeout()
        with pytest.raises(ValueError):
            session.set_timeout_minutes(bad)  # type: ignore[arg-type]

    def test_defaults(self) -> None:
        assert (MIN_AUTO_LOCK_MINUTES, MAX_AUTO_LOCK_MINUTES, DEFAULT_AUTO_LOCK_MINUTES) == (
            1,
            120,
            5,
        )
