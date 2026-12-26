"""Cryptographically secure password and passphrase generation.

All random selection uses ``secrets``. The passphrase wordlist is the EFF Large Wordlist
(7,776 words, CC BY 3.0 US) bundled with the application.
"""

from __future__ import annotations

import math
import re
import secrets
import string
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

from ciphernest.core.errors import ValidationError

UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = "0O1lI|"
DEFAULT_SEPARATOR = "-"
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
MIN_WORD_COUNT = 3
MAX_WORD_COUNT = 10
EXPECTED_WORDLIST_SIZE = 7776
_WORDLIST_PATH = Path(__file__).resolve().parent.parent / "assets" / "eff_large_wordlist.txt"
_WORD_RE = re.compile(r"[a-z]+(?:-[a-z]+)*")


@dataclass(frozen=True)
class GeneratedSecret:
    """A generated secret together with its estimated entropy."""

    value: str
    entropy_bits: float
    kind: Literal["password", "passphrase"]
    pool_size: int = 0
    word_count: int = 0


def _dedupe(pool: str) -> str:
    return "".join(dict.fromkeys(pool))


def _validate_charset_fragment(value: str, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{label} must be text.")
    if len(value) > max_len:
        raise ValidationError(f"{label} is too long (maximum {max_len} characters).")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError(f"{label} cannot contain control characters.")
    return value


@lru_cache(maxsize=1)
def load_eff_wordlist() -> tuple[str, ...]:
    """Load and validate the bundled EFF large wordlist (7,776 lowercase words)."""
    try:
        raw = _WORDLIST_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError("The bundled passphrase word list is unavailable.") from exc
    words: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        word = parts[1].strip() if len(parts) >= 2 else parts[0].strip()
        # The EFF list includes four lowercase hyphenated words (e.g. "t-shirt").
        if not _WORD_RE.fullmatch(word):
            continue
        words.append(word)
    if len(words) != EXPECTED_WORDLIST_SIZE or len(set(words)) != EXPECTED_WORDLIST_SIZE:
        raise ValidationError("The bundled passphrase word list is invalid.")
    return tuple(words)


def _shuffle(values: list[str]) -> None:
    # SystemRandom uses os.urandom-backed randomness; never the Mersenne Twister.
    secrets.SystemRandom().shuffle(values)


def generate_password(
    length: int = 20,
    *,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_chars: str = "",
    custom_chars: str = "",
    require_each: bool = True,
) -> GeneratedSecret:
    """Generate a random password from selected character classes.

    Raises ``ValidationError`` if the constraints cannot be satisfied.
    """
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValidationError("Password length must be a whole number.")
    if length < MIN_PASSWORD_LENGTH or length > MAX_PASSWORD_LENGTH:
        raise ValidationError(
            f"Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}."
        )
    exclude = _validate_charset_fragment(exclude_chars, "Excluded characters")
    custom = _validate_charset_fragment(custom_chars, "Custom characters")
    excluded = set(exclude)

    selected_groups: list[tuple[str, str]] = []
    if use_upper:
        selected_groups.append(
            ("Uppercase letters", "".join(c for c in UPPER if c not in excluded))
        )
    if use_lower:
        selected_groups.append(
            ("Lowercase letters", "".join(c for c in LOWER if c not in excluded))
        )
    if use_digits:
        selected_groups.append(("Numbers", "".join(c for c in DIGITS if c not in excluded)))
    if use_symbols:
        selected_groups.append(("Symbols", "".join(c for c in SYMBOLS if c not in excluded)))

    if not selected_groups and not custom:
        raise ValidationError("Select at least one character type or add custom characters.")
    for label, group in selected_groups:
        if not group:
            raise ValidationError(f"{label} are enabled but all of their characters are excluded.")

    custom_pool = _dedupe("".join(c for c in custom if c not in excluded))
    if custom and not custom_pool:
        raise ValidationError("All custom characters are excluded.")

    required: list[str] = []
    if require_each:
        required.extend(group for _, group in selected_groups if group)
        if custom_pool:
            required.append(custom_pool)
    if len(required) > length:
        raise ValidationError(
            "Password length is too short to include every selected character type."
        )

    combined = _dedupe("".join(group for _, group in selected_groups) + custom_pool)
    if not combined:
        raise ValidationError("No usable characters remain.")

    chars = [secrets.choice(group) for group in required]
    while len(chars) < length:
        chars.append(secrets.choice(combined))
    _shuffle(chars)
    value = "".join(chars)
    entropy = length * math.log2(len(combined))
    return GeneratedSecret(
        value=value, entropy_bits=entropy, kind="password", pool_size=len(combined)
    )


def generate_passphrase(
    word_count: int = 5,
    *,
    separator: str = DEFAULT_SEPARATOR,
    capitalize: bool = True,
    include_number: bool = True,
) -> GeneratedSecret:
    """Generate a Diceware-style passphrase using the bundled EFF large wordlist."""
    if isinstance(word_count, bool) or not isinstance(word_count, int):
        raise ValidationError("Word count must be a whole number.")
    if word_count < MIN_WORD_COUNT or word_count > MAX_WORD_COUNT:
        raise ValidationError(f"Word count must be between {MIN_WORD_COUNT} and {MAX_WORD_COUNT}.")
    if not isinstance(separator, str) or not (1 <= len(separator) <= 3):
        raise ValidationError("Separator must be 1 to 3 characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in separator):
        raise ValidationError("Separator cannot contain control characters.")
    words = list(load_eff_wordlist())
    chosen = [secrets.choice(words) for _ in range(word_count)]
    if capitalize:
        chosen = [word.capitalize() for word in chosen]
    if include_number:
        index = secrets.randbelow(word_count)
        chosen[index] = f"{chosen[index]}{secrets.randbelow(10)}"
    value = separator.join(chosen)
    entropy = word_count * math.log2(len(words))
    if include_number:
        entropy += math.log2(10)
    return GeneratedSecret(
        value=value,
        entropy_bits=entropy,
        kind="passphrase",
        pool_size=len(words),
        word_count=word_count,
    )
