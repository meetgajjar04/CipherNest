"""Recovery key generation, formatting, normalization, and validation.

A recovery key is 32 random bytes (256 bits) encoded as 52 RFC 4648 Base32 characters and
displayed in 13 groups of 4. It is never stored in plaintext; only a wrapped-key row is saved.
"""

from __future__ import annotations

import base64
import binascii
import re
import secrets
from typing import Final

from ciphernest.core.constants import RECOVERY_BYTES, RECOVERY_CHARS
from ciphernest.core.errors import RecoveryKeyFormatError

_GROUP_RE: Final = re.compile(r"^[A-Z2-7]+$")
_SEPARATORS_RE: Final = re.compile(r"[\s\-]+")


def generate_recovery_key() -> str:
    """Generate a formatted 256-bit recovery key (13 groups of 4 Base32 characters)."""
    raw = secrets.token_bytes(RECOVERY_BYTES)
    body = base64.b32encode(raw).decode("ascii").rstrip("=")
    groups = [body[i : i + 4] for i in range(0, len(body), 4)]
    return "-".join(groups)


def normalize_recovery_key(value: str) -> str:
    """Normalize user input: strip whitespace/hyphens and uppercase."""
    if not isinstance(value, str):
        raise RecoveryKeyFormatError()
    normalized = _SEPARATORS_RE.sub("", value).upper()
    if len(normalized) != RECOVERY_CHARS or not _GROUP_RE.fullmatch(normalized):
        raise RecoveryKeyFormatError()
    return normalized


def decode_recovery_key(value: str) -> bytes:
    """Normalize, validate, and decode a recovery key to its 32 raw bytes."""
    normalized = normalize_recovery_key(value)
    padding = "=" * (-len(normalized) % 8)
    try:
        raw = base64.b32decode(normalized + padding, casefold=False)
    except (binascii.Error, ValueError) as exc:
        raise RecoveryKeyFormatError() from exc
    if len(raw) != RECOVERY_BYTES:
        raise RecoveryKeyFormatError()
    return raw


def is_valid_recovery_key(value: str) -> bool:
    """Return True if the input is a structurally valid recovery key."""
    try:
        decode_recovery_key(value)
    except RecoveryKeyFormatError:
        return False
    return True
