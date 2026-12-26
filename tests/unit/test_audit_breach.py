"""Local security audit and opt-in HIBP k-anonymity breach check tests."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from ciphernest.core.errors import NetworkCheckError, ValidationError
from ciphernest.models.vault import VaultRecord
from ciphernest.services.breach import (
    BreachChecker,
    hash_password_prefix,
    parse_range_response,
)
from ciphernest.services.security_audit import analyze_security

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
STRONG = "V3lt!Metro#Sunbeam91"
STRONG_TWO = "Quartz!Harbor78#Lantern"


def login(
    title: str,
    *,
    username: str = "alice",
    password: str = STRONG,
    url: str = "https://example.com",
    changed_days_ago: int = 0,
) -> VaultRecord:
    changed = NOW - timedelta(days=changed_days_ago)
    return VaultRecord(
        id=str(uuid.uuid4()),
        type="login",
        title=title,
        username=username,
        password=password,
        url=url,
        created_at=changed,
        updated_at=changed,
        password_changed_at=changed,
    )


class TestSecurityAudit:
    def test_clean_vault_scores_excellent(self) -> None:
        records = [login("Bank", username="alice", password=STRONG, url="https://bank.example")]
        summary = analyze_security(records, now=NOW)
        assert summary.score == 100
        assert summary.rating == "Excellent"
        assert summary.total_logins == 1
        assert summary.issues == ()
        assert summary.recommendations == ()

    def test_empty_vault_scores_excellent(self) -> None:
        summary = analyze_security([], now=NOW)
        assert summary.score == 100
        assert summary.total_logins == 0

    def test_non_login_records_are_ignored(self) -> None:
        note = VaultRecord(
            id=str(uuid.uuid4()),
            type="note",
            title="Note",
            body="password123",
            created_at=NOW,
            updated_at=NOW,
        )
        summary = analyze_security([note], now=NOW)
        assert summary.total_logins == 0
        assert summary.score == 100

    def test_weak_password_detected_and_penalized(self) -> None:
        records = [login("Weak", password="password123")]
        summary = analyze_security(records, now=NOW)
        assert summary.count("weak") == 1
        issue = summary.issues_of("weak")[0]
        assert issue.record_id == records[0].id
        assert issue.kind == "weak"
        assert summary.score == 80
        assert summary.rating == "Good"
        assert [rec.kind for rec in summary.recommendations] == ["weak"]

    def test_reused_password_detected_and_penalized(self) -> None:
        records = [
            login("Site A", password=STRONG, url="https://a.example"),
            login("Site B", password=STRONG, url="https://b.example"),
        ]
        summary = analyze_security(records, now=NOW)
        assert summary.count("reused") == 2
        assert summary.count("duplicate") == 0
        assert summary.score == 70
        assert summary.rating == "Fair"
        assert summary.affected_record_ids("reused") == {r.id for r in records}

    def test_old_password_detected_at_threshold(self) -> None:
        old = login("Old", password=STRONG, changed_days_ago=180)
        recent = login("Recent", password=STRONG_TWO, changed_days_ago=179, username="bob")
        summary = analyze_security([old, recent], now=NOW)
        assert summary.count("old") == 1
        assert summary.issues_of("old")[0].record_id == old.id
        assert summary.score == 95
        assert summary.rating == "Excellent"

    def test_duplicate_logins_detected_across_www_and_scheme(self) -> None:
        records = [
            login("One", url="https://www.example.com/login", username="Alice"),
            login("Two", url="example.com", username="alice", password=STRONG_TWO),
        ]
        summary = analyze_security(records, now=NOW)
        assert summary.count("duplicate") == 2
        assert summary.score == 90
        assert [rec.kind for rec in summary.recommendations] == ["duplicate"]

    def test_duplicate_uses_title_when_url_missing(self) -> None:
        records = [
            login("Portal", url="", username="alice"),
            login("portal", url="", username="ALICE", password=STRONG_TWO),
        ]
        summary = analyze_security(records, now=NOW)
        assert summary.count("duplicate") == 2

    def test_combined_deductions_can_reach_zero(self) -> None:
        records = [
            login(f"Site {i}", password="password", url=f"https://s{i}.example") for i in range(6)
        ]
        for i, record in enumerate(records):
            records[i] = record.model_copy(
                update={"password_changed_at": NOW - timedelta(days=365)}
            )
        summary = analyze_security(records, now=NOW)
        assert summary.score == 0
        assert summary.rating == "Needs attention"
        assert summary.count("weak") == 6
        assert summary.count("reused") == 6
        assert summary.count("old") == 6

    def test_record_without_password_skips_weak_reused_old(self) -> None:
        record = login("Empty", password="")
        summary = analyze_security([record], now=NOW)
        assert summary.issues == ()

    def test_issue_ordering_is_deterministic(self) -> None:
        records = [
            login("b site", password="password123", url="https://b.example", username="u1"),
            login("A site", password="password123", url="https://a.example", username="u2"),
            login("A site", password="password123", url="https://a.example", username="u2"),
        ]
        summary = analyze_security(records, now=NOW)
        kinds = [issue.kind for issue in summary.issues]
        assert kinds == sorted(
            kinds, key=lambda kind: ["weak", "reused", "old", "duplicate"].index(kind)
        )


class TestBreachHashProtocol:
    def test_known_sha1_prefix_and_suffix(self) -> None:
        prefix, suffix = hash_password_prefix("password")
        assert prefix == "5BAA6"
        assert suffix == "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
        assert len(prefix) == 5 and len(suffix) == 35

    def test_parse_range_response_matches_exact_suffix(self) -> None:
        suffix = hash_password_prefix("password")[1]
        body = (
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"
            f"{suffix}:3861493\r\n"
            f"{suffix[:-1]}0:99\r\n"
            "not-a-valid-line\r\n"
            "0000000000000000000000000000000000A:0\r\n"
        ).encode("ascii")
        assert parse_range_response(body, suffix) == 3861493
        assert parse_range_response(body, "0" * 35) == 0
        assert parse_range_response(b"", suffix) == 0

    def test_parse_range_response_rejects_bad_input(self) -> None:
        with pytest.raises(ValidationError):
            parse_range_response(b"", "short")
        with pytest.raises(NetworkCheckError):
            parse_range_response(b"\xff\xfe", "A" * 35)
        with pytest.raises(NetworkCheckError):
            parse_range_response(b"A" * (5 * 1024 * 1024 + 1), "A" * 35)


class FakeResponse:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def read(self, limit: int) -> bytes:
        return self._data[:limit]


class TestBreachChecker:
    def test_only_prefix_is_requested_over_https(self, monkeypatch: pytest.MonkeyPatch) -> None:
        prefix, suffix = hash_password_prefix("password")
        body = f"{suffix}:42\r\n".encode("ascii")
        captured: dict[str, object] = {}

        def fake_urlopen(request: object, timeout: float) -> FakeResponse:
            captured["url"] = request.full_url  # type: ignore[attr-defined]
            captured["headers"] = dict(request.header_items())  # type: ignore[attr-defined]
            captured["timeout"] = timeout
            return FakeResponse(body)

        monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
        checker = BreachChecker(timeout=3.5)
        assert checker.count_for_password("password") == 42
        assert captured["url"] == f"https://api.pwnedpasswords.com/range/{prefix}"
        headers = {name.lower(): value for name, value in captured["headers"].items()}  # type: ignore[union-attr]
        assert headers["add-padding"] == "true"
        assert headers["user-agent"].startswith("CipherNest/")
        assert captured["timeout"] == 3.5
        assert str(captured["url"]).endswith(f"/range/{prefix}")

    def test_invalid_prefix_rejected_before_network(self) -> None:
        checker = BreachChecker()
        with pytest.raises(ValidationError):
            checker._fetch_range("ZZZZZ")

    def test_network_errors_become_generic_errors(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fail(*args: object, **kwargs: object) -> None:
            raise OSError("boom")

        monkeypatch.setattr("urllib.request.urlopen", fail)
        with pytest.raises(NetworkCheckError):
            BreachChecker().count_for_password("password")

    def test_records_grouped_by_prefix_and_sorted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        breached_password = "password"
        prefix, suffix = hash_password_prefix(breached_password)
        other_prefix, other_suffix = hash_password_prefix(STRONG_TWO)
        bodies = {
            prefix: f"{suffix}:100\r\n".encode("ascii"),
            other_prefix: f"{other_suffix}:3\r\n".encode("ascii"),
        }
        requested: list[str] = []

        def fake_urlopen(request: object, timeout: float) -> FakeResponse:
            url = request.full_url  # type: ignore[attr-defined]
            requested.append(url.rsplit("/", 1)[-1])
            return FakeResponse(bodies.get(url.rsplit("/", 1)[-1], b""))

        monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
        records = [
            login("Breached", password=breached_password, url="https://a.example"),
            login("Also breached", password=breached_password, url="https://b.example"),
            login("Other", password=STRONG_TWO, url="https://c.example"),
            login("Safe", password=STRONG, url="https://d.example"),
            VaultRecord(
                id=str(uuid.uuid4()),
                type="note",
                title="No password",
                body="ignored",
                created_at=NOW,
                updated_at=NOW,
            ),
        ]
        report = BreachChecker().check_records(records)
        assert report.checked == 4
        assert report.prefixes_queried == len(set(requested)) == 3
        assert report.breached_count == 3
        assert {finding.title for finding in report.findings} == {
            "Breached",
            "Also breached",
            "Other",
        }
        # Sorted by count descending.
        assert [f.count for f in report.findings] == [100, 100, 3]
        # Only 5-character prefixes ever leave the machine.
        assert all(len(prefix_text) == 5 for prefix_text in requested)

    def test_empty_password_rejected(self) -> None:
        with pytest.raises(ValidationError):
            BreachChecker().count_for_password("")
        with pytest.raises(ValidationError):
            BreachChecker().count_for_password("x" * 1025)
