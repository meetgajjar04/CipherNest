"""UTC time helpers. All persisted timestamps are ISO-8601 UTC strings."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""
    return datetime.now(UTC)


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return utc_now().isoformat()


def parse_iso(value: str) -> datetime:
    """Parse an ISO-8601 timestamp; naive timestamps are treated as UTC."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def format_local(value: datetime | str, *, with_time: bool = True) -> str:
    """Format a UTC timestamp in the local timezone for display."""
    dt = parse_iso(value) if isinstance(value, str) else value.astimezone(UTC)
    local = dt.astimezone()
    return local.strftime("%b %d, %Y %H:%M" if with_time else "%b %d, %Y")


def age_days(value: datetime | str, *, now: datetime | None = None) -> float:
    """Return the age of a timestamp in days."""
    dt = parse_iso(value) if isinstance(value, str) else value
    ref = now or utc_now()
    return max(0.0, (ref - dt.astimezone(UTC)).total_seconds() / 86_400.0)
