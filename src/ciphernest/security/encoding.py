"""Encoding helpers for Base32 TOTP secrets."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Final

_BASE32_RE: Final = re.compile(r"^[A-Z2-7]+$")
_SEPARATORS_RE: Final = re.compile(r"[\s\-]+")
MIN_SECRET_BYTES: Final = 10
MAX_SECRET_BYTES: Final = 128


def normalize_base32_secret(value: str) -> str:
    """Normalize and validate a Base32 TOTP secret; returns uppercase without padding."""
    if not isinstance(value, str):
        raise ValueError("TOTP secret must be text.")
    cleaned = _SEPARATORS_RE.sub("", value).upper().rstrip("=")
    if not cleaned or "=" in cleaned or not _BASE32_RE.fullmatch(cleaned):
        raise ValueError("TOTP secret must use Base32 characters A-Z and 2-7.")
    decode_base32_secret(cleaned)
    return cleaned


def decode_base32_secret(value: str) -> bytes:
    """Decode a normalized (or user-entered) Base32 secret into raw key bytes."""
    if not isinstance(value, str):
        raise ValueError("TOTP secret must be text.")
    cleaned = value
    if any(ch.isspace() or ch == "-" or ch == "=" or ch.islower() for ch in value):
        cleaned = normalize_base32_secret(value)
    if not cleaned or not _BASE32_RE.fullmatch(cleaned):
        raise ValueError("TOTP secret must use Base32 characters A-Z and 2-7.")
    try:
        raw = base64.b32decode(cleaned + "=" * (-len(cleaned) % 8), casefold=False)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("TOTP secret is not valid Base32.") from exc
    if not (MIN_SECRET_BYTES <= len(raw) <= MAX_SECRET_BYTES):
        raise ValueError("TOTP secret must decode to between 10 and 128 bytes.")
    return raw
