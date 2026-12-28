"""Pure UI formatting helper tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from ciphernest.ui.format import (
    RECORD_TYPE_ICONS,
    RECORD_TYPE_LABELS,
    RECORD_TYPE_ORDER,
    as_utc,
    format_bytes,
    format_date,
    format_event_metadata,
    format_local,
    format_relative,
    friendly_event,
)


class TestBytesAndDates:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (-1, "0 B"),
            (0, "0 B"),
            (512, "512 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1536, "1.5 KiB"),
            (1024**2, "1.0 MiB"),
            (1024**2 * 2.5, "2.5 MiB"),
            (1024**3, "1.0 GiB"),
            (1024**3 * 3, "3.0 GiB"),
            (1024**4 * 3, "3072.0 GiB"),
        ],
    )
    def test_format_bytes(self, value: float, expected: str) -> None:
        assert format_bytes(value) == expected  # type: ignore[arg-type]

    def test_as_utc_normalizes_naive_and_offset_values(self) -> None:
        naive = datetime(2026, 3, 4, 5, 6, 7)
        assert as_utc(naive) == datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)
        offset = datetime(2026, 3, 4, 7, 6, 7, tzinfo=timezone(timedelta(hours=2)))
        assert as_utc(offset) == datetime(2026, 3, 4, 5, 6, 7, tzinfo=UTC)

    def test_format_local_handles_none_strings_and_datetimes(self) -> None:
        assert format_local(None) == "—"
        assert format_local("not-a-date") == "not-a-date"
        assert format_local("2026-03-04T05:06:07") == format_local(datetime(2026, 3, 4, 5, 6, 7))
        assert format_local(datetime(2026, 3, 4, 5, 6, tzinfo=UTC)) == format_local(
            "2026-03-04T05:06:00Z"
        )
        assert len(format_local("2026-03-04T05:06:07+00:00")) == 16

    def test_format_date(self) -> None:
        assert format_date(None) == "—"
        value = datetime(2026, 3, 4, 23, 59, tzinfo=UTC)
        first = format_date(value)
        assert len(first) == 10
        second = format_date(datetime(2026, 3, 5, 0, 1, tzinfo=UTC))
        assert len(second) == 10

    def test_format_relative_buckets(self) -> None:
        now = datetime(2026, 3, 10, 12, 0, 0, tzinfo=UTC)
        assert format_relative(now + timedelta(seconds=5), now=now) == format_local(now)
        assert format_relative(now - timedelta(seconds=10), now=now) == "Just now"
        assert format_relative(now - timedelta(seconds=45), now=now) == "1 min ago"
        assert format_relative(now - timedelta(minutes=5), now=now) == "5 min ago"
        assert format_relative(now - timedelta(hours=3), now=now) == "3 h ago"
        assert format_relative(now - timedelta(days=1), now=now) == "1 day ago"
        assert format_relative(now - timedelta(days=3), now=now) == "3 days ago"
        assert format_relative(now - timedelta(days=8), now=now) == format_local(
            now - timedelta(days=8)
        )
        # A naive datetime is treated as UTC, and omitting ``now`` uses the current time.
        assert isinstance(format_relative(now.replace(tzinfo=None)), str)


class TestFormattingMetadata:
    def test_record_type_maps_are_complete(self) -> None:
        assert set(RECORD_TYPE_LABELS) == set(RECORD_TYPE_ICONS) == set(RECORD_TYPE_ORDER)
        assert RECORD_TYPE_LABELS["login"] == "Login"
        assert RECORD_TYPE_ORDER[0] == "login"

    def test_friendly_event_known_and_unknown(self) -> None:
        assert friendly_event("vault_created") == "Vault created"
        assert friendly_event("attachment_deleted") == "Attachment removed"
        assert friendly_event("new_custom_event") == "New custom event"

    @pytest.mark.parametrize(
        ("event_type", "metadata", "expected"),
        [
            ("unlock_failure", {"method": "password"}, "Method: password"),
            ("unlock_failure", {}, ""),
            ("unlock_failure", {"method": 5}, ""),
            ("vault_locked", {"reason": "timeout"}, "Reason: timeout"),
            ("vault_locked", {"reason": None}, ""),
            ("vault_locked", {}, ""),
            (
                "csv_imported",
                {"imported": 3, "skipped": 1, "nested": {"x": 1}},
                "imported: 3, skipped: 1",
            ),
            ("breach_check_completed", {"checked": 2, "items": [1, 2]}, "checked: 2"),
            ("data_key_rotated", {"records": 4, "attachments": 2}, "Items: 4, attachments: 2"),
            ("data_key_rotated", {"records": 0}, "Items: 0, attachments: 0"),
            ("data_key_rotated", {}, ""),
            ("record_created", {"ignored": 1}, ""),
        ],
    )
    def test_format_event_metadata(
        self, event_type: str, metadata: dict[str, object], expected: str
    ) -> None:
        assert format_event_metadata(event_type, metadata) == expected
