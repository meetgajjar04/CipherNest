"""Local security posture analysis: weak, reused, old, and duplicate logins.

All analysis happens in memory on decrypted records. Nothing is persisted or logged.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from ciphernest.models.vault import VaultRecord
from ciphernest.security.strength import estimate_strength
from ciphernest.utils.timeutil import age_days, utc_now

OLD_PASSWORD_DAYS = 180
WEAK_SCORE_THRESHOLD = 3

ISSUE_KINDS: tuple[str, ...] = ("weak", "reused", "old", "duplicate")


@dataclass(frozen=True)
class SecurityIssue:
    """One actionable finding about a single login record."""

    record_id: str
    title: str
    kind: str
    label: str
    detail: str


@dataclass(frozen=True)
class Recommendation:
    """A prioritized, human-readable improvement suggestion."""

    priority: int
    kind: str
    title: str
    detail: str
    count: int


@dataclass(frozen=True)
class SecuritySummary:
    """Full local audit result for the Security Center."""

    score: int
    rating: str
    total_logins: int
    issues: tuple[SecurityIssue, ...]
    recommendations: tuple[Recommendation, ...]

    def issues_of(self, kind: str) -> tuple[SecurityIssue, ...]:
        return tuple(issue for issue in self.issues if issue.kind == kind)

    def count(self, kind: str) -> int:
        return sum(1 for issue in self.issues if issue.kind == kind)

    def affected_record_ids(self, kind: str | None = None) -> set[str]:
        return {issue.record_id for issue in self.issues if kind is None or issue.kind == kind}


def _rating_for(score: int) -> str:
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Fair"
    return "Needs attention"


def _duplicate_key(record: VaultRecord) -> tuple[str, str] | None:
    username = record.username.strip().casefold()
    if not username:
        return None
    raw_site = record.url.strip().casefold()
    if raw_site:
        candidate = raw_site if "://" in raw_site else f"https://{raw_site}"
        try:
            host = urlsplit(candidate).hostname or ""
        except ValueError:
            host = ""
        host = host.removeprefix("www.")
        site = host or raw_site
    else:
        site = record.title.strip().casefold()
    return username, site


def analyze_security(
    records: Iterable[VaultRecord],
    *,
    now: datetime | None = None,
) -> SecuritySummary:
    """Analyze decrypted records and return a deterministic local security summary."""
    reference = now or utc_now()
    logins = [record for record in records if record.type == "login"]
    issues: list[SecurityIssue] = []

    # Weak passwords
    for record in logins:
        if not record.password:
            continue
        result = estimate_strength(record.password)
        if result.score < WEAK_SCORE_THRESHOLD:
            issues.append(
                SecurityIssue(
                    record_id=record.id,
                    title=record.title,
                    kind="weak",
                    label="Weak password",
                    detail=(
                        f"Strength score {result.score}/4 ({result.label}). "
                        + (result.warning or "Use a longer, less predictable password.")
                    ).strip(),
                )
            )

    # Reused passwords (grouped by SHA-256 digest, never by logging values)
    groups: dict[bytes, list[VaultRecord]] = defaultdict(list)
    for record in logins:
        if record.password:
            digest = hashlib.sha256(record.password.encode("utf-8")).digest()
            groups[digest].append(record)
    for members in groups.values():
        if len(members) < 2:
            continue
        for record in members:
            issues.append(
                SecurityIssue(
                    record_id=record.id,
                    title=record.title,
                    kind="reused",
                    label="Reused password",
                    detail=f"This password is shared by {len(members)} logins.",
                )
            )

    # Old passwords
    for record in logins:
        if not record.password:
            continue
        anchor = record.password_changed_at or record.updated_at
        days = age_days(anchor, now=reference)
        if days >= OLD_PASSWORD_DAYS:
            issues.append(
                SecurityIssue(
                    record_id=record.id,
                    title=record.title,
                    kind="old",
                    label="Old password",
                    detail=f"Password unchanged for {int(days)} days.",
                )
            )

    # Duplicate logins
    duplicate_groups: dict[tuple[str, str], list[VaultRecord]] = defaultdict(list)
    for record in logins:
        key = _duplicate_key(record)
        if key is not None:
            duplicate_groups[key].append(record)
    for members in duplicate_groups.values():
        if len(members) < 2:
            continue
        for record in members:
            issues.append(
                SecurityIssue(
                    record_id=record.id,
                    title=record.title,
                    kind="duplicate",
                    label="Possibly duplicate login",
                    detail=f"Same username and site as {len(members) - 1} other login(s).",
                )
            )

    affected = {
        kind: {issue.record_id for issue in issues if issue.kind == kind} for kind in ISSUE_KINDS
    }
    deductions = (
        20 * len(affected["weak"])
        + 15 * len(affected["reused"])
        + 5 * len(affected["old"])
        + 5 * len(affected["duplicate"])
    )
    score = max(0, 100 - deductions)

    recommendation_specs: list[tuple[int, str, str, str]] = [
        (
            1,
            "weak",
            "Strengthen weak passwords",
            "Replace weak logins with generated 20+ character passwords.",
        ),
        (
            2,
            "reused",
            "Stop reusing passwords",
            "Give every login a unique password so one leak cannot unlock others.",
        ),
        (
            3,
            "duplicate",
            "Review duplicate logins",
            "Merge or remove logins that share the same username and site.",
        ),
        (
            4,
            "old",
            "Refresh older passwords",
            "Review passwords that have not changed in more than 180 days.",
        ),
    ]
    recommendations = tuple(
        Recommendation(
            priority=priority,
            kind=kind,
            title=title,
            detail=detail,
            count=len(affected[kind]),
        )
        for priority, kind, title, detail in recommendation_specs
        if affected[kind]
    )

    order = {kind: index for index, kind in enumerate(ISSUE_KINDS)}
    ordered_issues = tuple(
        sorted(
            issues,
            key=lambda issue: (order.get(issue.kind, 99), issue.title.casefold(), issue.record_id),
        )
    )
    return SecuritySummary(
        score=score,
        rating=_rating_for(score),
        total_logins=len(logins),
        issues=ordered_issues,
        recommendations=recommendations,
    )
