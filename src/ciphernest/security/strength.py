"""Password strength estimation (zxcvbn) and master/backup passphrase policy."""

from __future__ import annotations

import string
from dataclasses import dataclass
from typing import Any

import zxcvbn as _zxcvbn

from ciphernest.core.constants import (
    MAX_BACKUP_PASSPHRASE_LEN,
    MAX_MASTER_PASSWORD_LEN,
    MIN_BACKUP_PASSPHRASE_LEN,
    MIN_MASTER_PASSWORD_LEN,
    MIN_PASSWORD_SCORE,
)
from ciphernest.core.errors import RecoveryKeyFormatError
from ciphernest.security.recovery import normalize_recovery_key

_ZXCVBN_MAX_INPUT = 72
_LABELS = {0: "Very weak", 1: "Weak", 2: "Fair", 3: "Good", 4: "Strong"}


@dataclass(frozen=True)
class StrengthResult:
    """Normalized zxcvbn result for UI and policy checks."""

    score: int
    label: str
    warning: str
    suggestions: tuple[str, ...]
    guesses_log10: float
    crack_time_text: str
    long_input: bool = False


def estimate_strength(password: str) -> StrengthResult:
    """Estimate password strength with zxcvbn.

    zxcvbn 4.5 rejects inputs longer than 72 characters. For longer inputs we evaluate
    the first 72 characters; weak prefixes therefore still score low, while long
    passphrases/random strings with a strong prefix score high.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    long_input = len(password) > _ZXCVBN_MAX_INPUT
    sample = password[:_ZXCVBN_MAX_INPUT] if long_input else password
    result: dict[str, Any] = (
        _zxcvbn.zxcvbn(sample)
        if sample
        else {
            "score": 0,
            "guesses_log10": 0.0,
            "feedback": {"warning": "Use a stronger password.", "suggestions": []},
            "crack_times_display": {"offline_slow_hashing_1e4_per_second": "less than a second"},
        }
    )
    feedback = result.get("feedback") or {}
    warning = str(feedback.get("warning") or "")
    suggestions = tuple(str(s) for s in (feedback.get("suggestions") or []))
    score = int(result.get("score", 0))
    crack_times = result.get("crack_times_display") or {}
    crack_text = str(crack_times.get("offline_slow_hashing_1e4_per_second", "unknown"))
    return StrengthResult(
        score=max(0, min(4, score)),
        label=_LABELS.get(score, "Very weak"),
        warning=warning,
        suggestions=suggestions,
        guesses_log10=float(result.get("guesses_log10", 0.0)),
        crack_time_text=crack_text,
        long_input=long_input,
    )


def _fail_message(password: str, min_len: int, max_len: int) -> str | None:
    if not isinstance(password, str):
        return "Password must be text."
    if len(password) < min_len:
        return (
            f"Use at least {min_len} characters. A long passphrase or random password works best."
        )
    if len(password) > max_len:
        return f"Use at most {max_len} characters."
    if any(ch in string.whitespace for ch in password) and password.strip() == "":
        return "Password cannot be only whitespace."
    return None


def _zxcvbn_reason(password: str) -> str | None:
    result = estimate_strength(password)
    if result.score < MIN_PASSWORD_SCORE:
        detail = result.warning or "It is too easy to guess."
        return f"Choose a stronger password. {detail}".strip()
    return None


def master_password_error(
    password: str,
    *,
    confirm: str | None = None,
    recovery_key: str | None = None,
) -> str | None:
    """Return a user-safe policy error for a master password, or None if acceptable."""
    error = _fail_message(password, MIN_MASTER_PASSWORD_LEN, MAX_MASTER_PASSWORD_LEN)
    if error:
        return error
    if confirm is not None and password != confirm:
        return "The passwords do not match."
    if recovery_key:
        try:
            normalized_recovery = normalize_recovery_key(recovery_key)
        except RecoveryKeyFormatError:
            normalized_recovery = ""
        candidate = "".join(password.split()).replace("-", "").upper()
        if normalized_recovery and candidate == normalized_recovery:
            return "The master password cannot be the same as the recovery key."
    return _zxcvbn_reason(password)


def backup_passphrase_error(passphrase: str, *, confirm: str | None = None) -> str | None:
    """Return a user-safe policy error for a backup passphrase, or None if acceptable."""
    error = _fail_message(passphrase, MIN_BACKUP_PASSPHRASE_LEN, MAX_BACKUP_PASSPHRASE_LEN)
    if error:
        return error
    if confirm is not None and passphrase != confirm:
        return "The passphrases do not match."
    return _zxcvbn_reason(passphrase)


def ensure_master_password(
    password: str,
    *,
    confirm: str | None = None,
    recovery_key: str | None = None,
) -> None:
    """Raise ``ValidationError`` with a safe message if the master password is not acceptable."""
    from ciphernest.core.errors import ValidationError

    error = master_password_error(password, confirm=confirm, recovery_key=recovery_key)
    if error:
        raise ValidationError(error)


def ensure_backup_passphrase(passphrase: str, *, confirm: str | None = None) -> None:
    """Raise ``ValidationError`` if a backup passphrase is not acceptable."""
    from ciphernest.core.errors import ValidationError

    error = backup_passphrase_error(passphrase, confirm=confirm)
    if error:
        raise ValidationError(error)
