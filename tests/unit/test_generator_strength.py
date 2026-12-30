"""Generator, strength estimation, and policy tests."""

from __future__ import annotations

import math

import pytest

from ciphernest.core.errors import ValidationError
from ciphernest.security.generator import (
    AMBIGUOUS,
    DIGITS,
    EXPECTED_WORDLIST_SIZE,
    LOWER,
    SYMBOLS,
    UPPER,
    generate_passphrase,
    generate_password,
    load_eff_wordlist,
)
from ciphernest.security.strength import (
    backup_passphrase_error,
    ensure_backup_passphrase,
    ensure_master_password,
    estimate_strength,
    master_password_error,
)


class TestWordlist:
    def test_eff_large_wordlist_is_complete_and_valid(self) -> None:
        words = load_eff_wordlist()
        assert len(words) == EXPECTED_WORDLIST_SIZE == 7776
        assert len(set(words)) == 7776
        assert words[0] == "abacus"
        assert words[-1] == "zoom"
        assert all(word == word.lower() for word in words)
        # The four hyphenated EFF entries remain available.
        assert {"drop-down", "felt-tip", "t-shirt", "yo-yo"} <= set(words)


class TestPasswordGenerator:
    def test_defaults_include_all_classes_and_length(self) -> None:
        secret = generate_password()
        assert secret.kind == "password"
        assert len(secret.value) == 20
        assert any(ch in UPPER for ch in secret.value)
        assert any(ch in LOWER for ch in secret.value)
        assert any(ch in DIGITS for ch in secret.value)
        assert any(ch in SYMBOLS for ch in secret.value)
        assert secret.pool_size == len(UPPER + LOWER + DIGITS + SYMBOLS)
        assert secret.entropy_bits == pytest.approx(20 * math.log2(secret.pool_size))

    def test_generated_passwords_are_unique(self) -> None:
        values = {generate_password(24).value for _ in range(25)}
        assert len(values) == 25

    def test_exclude_ambiguous_and_custom_chars(self) -> None:
        secret = generate_password(
            32,
            use_symbols=False,
            exclude_chars=AMBIGUOUS,
        )
        assert not (set(secret.value) & set(AMBIGUOUS))
        assert set(secret.value) <= set(
            "".join(c for c in UPPER + LOWER + DIGITS if c not in AMBIGUOUS)
        )

    def test_custom_only_pool(self) -> None:
        secret = generate_password(
            8,
            use_upper=False,
            use_lower=False,
            use_digits=False,
            use_symbols=False,
            custom_chars="abc",
        )
        assert set(secret.value) <= set("abc")
        assert len(secret.value) == 8

    def test_require_each_false_allows_single_class(self) -> None:
        secret = generate_password(
            12,
            use_upper=False,
            use_lower=False,
            use_symbols=False,
            use_digits=True,
            require_each=False,
        )
        assert secret.value.isdigit()

    @pytest.mark.parametrize("length", [7, 129, 0, -1, True, "20", 20.0])
    def test_invalid_lengths_rejected(self, length: object) -> None:
        with pytest.raises(ValidationError):
            generate_password(length)  # type: ignore[arg-type]

    def test_invalid_constraints_rejected(self) -> None:
        with pytest.raises(ValidationError):
            generate_password(
                8, use_upper=False, use_lower=False, use_digits=False, use_symbols=False
            )
        with pytest.raises(ValidationError):
            generate_password(12, exclude_chars=UPPER + LOWER)
        with pytest.raises(ValidationError):
            generate_password(12, custom_chars="a" * 200)
        with pytest.raises(ValidationError):
            generate_password(12, custom_chars="bad\x00char")


class TestPassphraseGenerator:
    def test_default_passphrase_shape(self) -> None:
        secret = generate_passphrase(5)
        assert secret.kind == "passphrase"
        assert secret.word_count == 5
        assert secret.pool_size == 7776
        assert secret.entropy_bits == pytest.approx(5 * math.log2(7776) + math.log2(10))
        parts = secret.value.split("-")
        # Four EFF words contain a hyphen themselves (drop-down, felt-tip, t-shirt, yo-yo),
        # so a dash separator can split those words into an extra part each.
        assert 5 <= len(parts) <= 10
        assert sum(part[-1].isdigit() for part in parts) == 1
        words = load_eff_wordlist()
        fragments = set(words)
        for word in words:
            if "-" in word:
                fragments.update(word.split("-"))
        for part in parts:
            fragment = part[:-1] if part[-1].isdigit() else part
            assert fragment.lower() in fragments

    def test_passphrase_options(self) -> None:
        secret = generate_passphrase(4, separator=".", capitalize=False, include_number=False)
        parts = secret.value.split(".")
        assert len(parts) == 4
        assert all(part in load_eff_wordlist() for part in parts)
        assert secret.entropy_bits == pytest.approx(4 * math.log2(7776))

    @pytest.mark.parametrize("count", [2, 11, 0, -1, True, "5"])
    def test_invalid_word_counts(self, count: object) -> None:
        with pytest.raises(ValidationError):
            generate_passphrase(count)  # type: ignore[arg-type]

    def test_invalid_separator(self) -> None:
        with pytest.raises(ValidationError):
            generate_passphrase(4, separator="")
        with pytest.raises(ValidationError):
            generate_passphrase(4, separator="\n")
        with pytest.raises(ValidationError):
            generate_passphrase(4, separator="-----")


class TestStrengthAndPolicy:
    def test_common_passwords_score_low(self) -> None:
        assert estimate_strength("password").score == 0
        assert estimate_strength("password123").score <= 1
        result = estimate_strength("password")
        assert result.label in {"Very weak", "Weak"}
        assert result.warning or result.suggestions

    def test_long_inputs_are_sampled_only_for_strength(self) -> None:
        result = estimate_strength("x" * 200)
        assert result.long_input is True
        assert result.score <= 1
        long_random = "Tr0ub4dor&3xK9!mQz" + "aB3$" * 40
        assert estimate_strength(long_random).long_input is True

    def test_master_password_policy(self) -> None:
        assert master_password_error("short") is not None
        assert master_password_error("password") is not None
        assert master_password_error("V3lt!Metro#Sunbeam91") is None
        assert master_password_error("V3lt!Metro#Sunbeam91", confirm="other") is not None
        with pytest.raises(ValidationError):
            ensure_master_password("password")
        ensure_master_password("V3lt!Metro#Sunbeam91", confirm="V3lt!Metro#Sunbeam91")

    def test_master_password_cannot_equal_recovery_key(self) -> None:
        from ciphernest.security.recovery import generate_recovery_key

        key = generate_recovery_key()
        # Use the recovery-key text as the candidate password; normalization catches it.
        error = master_password_error(key, recovery_key=key)
        assert error is not None and "recovery key" in error

    def test_backup_passphrase_policy(self) -> None:
        assert backup_passphrase_error("short") is not None
        assert backup_passphrase_error("password") is not None
        assert backup_passphrase_error("Quartz!Harbor78#Lantern") is None
        assert backup_passphrase_error("Quartz!Harbor78#Lantern", confirm="x") is not None
        with pytest.raises(ValidationError):
            ensure_backup_passphrase("password123")
        ensure_backup_passphrase("Quartz!Harbor78#Lantern", confirm="Quartz!Harbor78#Lantern")
