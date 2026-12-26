"""Opt-in Have I Been Pwned k-anonymity breach check.

Disabled by default. When explicitly enabled and run, only the first five hexadecimal
characters of a password's SHA-1 digest are sent to ``api.pwnedpasswords.com`` using
the Range API with ``Add-Padding: true``. Passwords and full hashes never leave the
device and results are kept in memory only.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import urllib.error
import urllib.request
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from ciphernest.core.constants import (
    APP_VERSION,
    HIBP_MAX_RESPONSE_BYTES,
    HIBP_RANGE_URL,
    HIBP_TIMEOUT_SECONDS,
    MAX_MASTER_PASSWORD_LEN,
)
from ciphernest.core.errors import NetworkCheckError, ValidationError
from ciphernest.models.vault import VaultRecord
from ciphernest.utils.logging import get_logger

_logger = get_logger("breach")
_PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")
_SUFFIX_RE = re.compile(r"^[0-9A-F]{35}$")


@dataclass(frozen=True)
class BreachFinding:
    """One login whose password appeared in the queried breach corpus."""

    record_id: str
    title: str
    count: int


@dataclass(frozen=True)
class BreachReport:
    """In-memory result of an explicit breach check run."""

    checked: int
    findings: tuple[BreachFinding, ...]
    prefixes_queried: int

    @property
    def breached_count(self) -> int:
        return len(self.findings)


def hash_password_prefix(password: str) -> tuple[str, str]:
    """Return (5-char SHA-1 prefix, 35-char suffix), both uppercase hex.

    SHA-1 is required solely by the HIBP k-anonymity protocol and is not used for
    password storage or key derivation.
    """
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range_response(data: bytes, suffix: str) -> int:
    """Parse an HIBP range response and return the count for ``suffix`` (0 if absent)."""
    if len(data) > HIBP_MAX_RESPONSE_BYTES:
        raise NetworkCheckError("Breach check returned too much data.")
    target = suffix.upper()
    if not _SUFFIX_RE.fullmatch(target):
        raise ValidationError("Invalid hash suffix.")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise NetworkCheckError("Breach check returned an invalid response.") from exc
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        candidate, _, count_text = line.partition(":")
        candidate = candidate.strip().upper()
        if not _SUFFIX_RE.fullmatch(candidate):
            continue
        if not hmac.compare_digest(candidate, target):
            continue
        try:
            count = int(count_text.strip())
        except ValueError:
            continue
        return max(0, count)
    return 0


class BreachChecker:
    """Minimal HIBP Range API client with bounded responses and no persistent state."""

    def __init__(
        self,
        *,
        timeout: float = HIBP_TIMEOUT_SECONDS,
        max_response_bytes: int = HIBP_MAX_RESPONSE_BYTES,
    ) -> None:
        self.timeout = float(timeout)
        self.max_response_bytes = int(max_response_bytes)

    def _fetch_range(self, prefix: str) -> bytes:
        if not _PREFIX_RE.fullmatch(prefix):
            raise ValidationError("Invalid hash prefix.")
        url = f"{HIBP_RANGE_URL}{prefix}"
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": f"CipherNest/{APP_VERSION}",
                "Add-Padding": "true",
                "Accept": "text/plain",
            },
            method="GET",
        )
        try:
            # The URL is a constant HTTPS endpoint plus a validated 5-char hex prefix.
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310
                data = response.read(self.max_response_bytes + 1)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            _logger.warning("Breach check request failed: %s", type(exc).__name__)
            raise NetworkCheckError() from exc
        if len(data) > self.max_response_bytes:
            raise NetworkCheckError("Breach check returned too much data.")
        return bytes(data)

    def count_for_password(self, password: str) -> int:
        """Return how many times a password appears in the HIBP corpus (0 if none)."""
        if not isinstance(password, str) or not password:
            raise ValidationError("A password is required for a breach check.")
        if len(password) > MAX_MASTER_PASSWORD_LEN:
            raise ValidationError("The password is too long for a breach check.")
        prefix, suffix = hash_password_prefix(password)
        data = self._fetch_range(prefix)
        return parse_range_response(data, suffix)

    def check_records(self, records: Iterable[VaultRecord]) -> BreachReport:
        """Check passwords of login records, grouping requests by SHA-1 prefix."""
        candidates = [
            record for record in records if record.type == "login" and bool(record.password)
        ]
        grouped: dict[str, list[tuple[VaultRecord, str]]] = defaultdict(list)
        for record in candidates:
            prefix, suffix = hash_password_prefix(record.password)
            grouped[prefix].append((record, suffix))
        responses: dict[str, bytes] = {}
        for prefix in sorted(grouped):
            responses[prefix] = self._fetch_range(prefix)
        findings: list[BreachFinding] = []
        for prefix, members in grouped.items():
            data = responses[prefix]
            for record, suffix in members:
                count = parse_range_response(data, suffix)
                if count > 0:
                    findings.append(
                        BreachFinding(record_id=record.id, title=record.title, count=count)
                    )
        findings.sort(key=lambda item: (-item.count, item.title.casefold(), item.record_id))
        return BreachReport(
            checked=len(candidates),
            findings=tuple(findings),
            prefixes_queried=len(grouped),
        )
