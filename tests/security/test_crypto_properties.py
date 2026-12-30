"""Hypothesis property tests for CipherNest's cryptographic and encoding primitives."""

from __future__ import annotations

import base64
import uuid

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ciphernest.core.errors import IntegrityError, RecoveryKeyFormatError, ValidationError
from ciphernest.models.totp import TotpConfig
from ciphernest.security.aead import (
    canonical_json_bytes,
    decrypt_aead,
    derive_subkey,
    encrypt_aead,
)
from ciphernest.security.encoding import decode_base32_secret, normalize_base32_secret
from ciphernest.security.generator import generate_passphrase, generate_password
from ciphernest.security.kdf import KdfConfig
from ciphernest.security.keys import unwrap_dek, unwrap_vek, wrap_dek, wrap_vek
from ciphernest.security.recovery import decode_recovery_key, normalize_recovery_key
from ciphernest.security.totp import build_otpauth_uri, generate_totp, parse_otpauth_uri

pytestmark = pytest.mark.security

FAST_CONFIG = KdfConfig(memory_kib=8192, iterations=1, parallelism=1)
PROPERTY_SETTINGS = settings(max_examples=60, deadline=None)


class TestAeadProperties:
    @PROPERTY_SETTINGS
    @given(
        key=st.binary(min_size=32, max_size=32),
        nonce=st.binary(min_size=12, max_size=12),
        plaintext=st.binary(min_size=0, max_size=1024),
        aad=st.binary(min_size=0, max_size=256),
    )
    def test_round_trip_and_ciphertext_expansion(
        self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes
    ) -> None:
        ciphertext = encrypt_aead(key, nonce, plaintext, aad)
        assert len(ciphertext) == len(plaintext) + 16
        assert decrypt_aead(key, nonce, ciphertext, aad) == plaintext
        # Same inputs are deterministic; plaintext is not embedded verbatim for non-empty data.
        assert encrypt_aead(key, nonce, plaintext, aad) == ciphertext
        assert ciphertext != plaintext

    @PROPERTY_SETTINGS
    @given(
        key=st.binary(min_size=32, max_size=32),
        nonce=st.binary(min_size=12, max_size=12),
        plaintext=st.binary(min_size=1, max_size=256),
        aad=st.binary(min_size=0, max_size=64),
        position=st.integers(min_value=0, max_value=64),
    )
    def test_any_ciphertext_bit_flip_is_rejected(
        self,
        key: bytes,
        nonce: bytes,
        plaintext: bytes,
        aad: bytes,
        position: int,
    ) -> None:
        ciphertext = bytearray(encrypt_aead(key, nonce, plaintext, aad))
        ciphertext[position % len(ciphertext)] ^= 0x80
        with pytest.raises(IntegrityError):
            decrypt_aead(key, nonce, bytes(ciphertext), aad)

    @PROPERTY_SETTINGS
    @given(
        key=st.binary(min_size=32, max_size=32),
        nonce=st.binary(min_size=12, max_size=12),
        plaintext=st.binary(min_size=1, max_size=128),
        aad=st.binary(min_size=0, max_size=64),
        wrong_aad=st.binary(min_size=0, max_size=64),
        wrong_key=st.binary(min_size=32, max_size=32),
    )
    def test_wrong_aad_or_key_is_rejected(
        self,
        key: bytes,
        nonce: bytes,
        plaintext: bytes,
        aad: bytes,
        wrong_aad: bytes,
        wrong_key: bytes,
    ) -> None:
        ciphertext = encrypt_aead(key, nonce, plaintext, aad)
        if wrong_aad != aad:
            with pytest.raises(IntegrityError):
                decrypt_aead(key, nonce, ciphertext, wrong_aad)
        if wrong_key != key:
            with pytest.raises(IntegrityError):
                decrypt_aead(wrong_key, nonce, ciphertext, aad)

    @PROPERTY_SETTINGS
    @given(
        lazy_aad=st.dictionaries(
            st.text(min_size=0, max_size=12),
            st.integers(min_value=-1000, max_value=1000),
            max_size=8,
        )
    )
    def test_canonical_json_is_key_order_independent(self, lazy_aad: dict[str, int]) -> None:
        forward = canonical_json_bytes(lazy_aad)
        reordered = dict(reversed(list(lazy_aad.items())))
        assert canonical_json_bytes(reordered) == forward
        assert forward == forward.strip()

    def test_canonical_json_rejects_non_finite_numbers(self) -> None:
        with pytest.raises(ValueError):
            canonical_json_bytes({"value": float("nan")})

    @PROPERTY_SETTINGS
    @given(
        ikm=st.binary(min_size=32, max_size=32),
        salt=st.binary(min_size=16, max_size=16),
        info=st.binary(min_size=1, max_size=32),
        other_info=st.binary(min_size=1, max_size=32),
    )
    def test_hkdf_is_deterministic_and_domain_separated(
        self, ikm: bytes, salt: bytes, info: bytes, other_info: bytes
    ) -> None:
        derived = derive_subkey(ikm, salt=salt, info=info)
        assert len(derived) == 32
        assert derive_subkey(ikm, salt=salt, info=info) == derived
        if other_info != info:
            assert derive_subkey(ikm, salt=salt, info=other_info) != derived

    def test_hkdf_rejects_other_key_lengths(self) -> None:
        with pytest.raises(ValueError):
            derive_subkey(b"k" * 32, salt=b"s" * 16, info=b"info", length=16)


class TestKeyWrappingProperties:
    @PROPERTY_SETTINGS
    @given(
        vek=st.binary(min_size=32, max_size=32),
        kek=st.binary(min_size=32, max_size=32),
        purpose=st.sampled_from(["password", "recovery"]),
    )
    def test_vek_wrap_round_trip_is_context_bound(
        self, vek: bytes, kek: bytes, purpose: str
    ) -> None:
        vault_id = str(uuid.uuid4())
        nonce, wrapped = wrap_vek(
            vek,
            kek,
            vault_id=vault_id,
            wrapper_id=purpose,
            purpose=purpose,
            config=FAST_CONFIG,
        )
        assert len(nonce) == 12
        assert len(wrapped) == 48
        unwrapped = unwrap_vek(
            wrapped,
            nonce,
            kek,
            vault_id=vault_id,
            wrapper_id=purpose,
            purpose=purpose,
            config=FAST_CONFIG,
        )
        assert unwrapped == vek

        tampered = bytearray(wrapped)
        tampered[0] ^= 0x01
        with pytest.raises(IntegrityError):
            unwrap_vek(
                bytes(tampered),
                nonce,
                kek,
                vault_id=vault_id,
                wrapper_id=purpose,
                purpose=purpose,
                config=FAST_CONFIG,
            )
        with pytest.raises(IntegrityError):
            unwrap_vek(
                wrapped,
                nonce,
                kek,
                vault_id=str(uuid.uuid4()),
                wrapper_id=purpose,
                purpose=purpose,
                config=FAST_CONFIG,
            )
        with pytest.raises(IntegrityError):
            unwrap_vek(
                wrapped,
                nonce,
                kek,
                vault_id=vault_id,
                wrapper_id="other",
                purpose=purpose,
                config=FAST_CONFIG,
            )
        with pytest.raises(IntegrityError):
            unwrap_vek(
                wrapped,
                nonce,
                kek,
                vault_id=vault_id,
                wrapper_id=purpose,
                purpose=purpose,
                config=KdfConfig(memory_kib=16384, iterations=1, parallelism=1),
            )

    @PROPERTY_SETTINGS
    @given(
        dek=st.binary(min_size=32, max_size=32),
        vek=st.binary(min_size=32, max_size=32),
        wrong_vek=st.binary(min_size=32, max_size=32),
    )
    def test_dek_wrap_round_trip_and_binding(
        self, dek: bytes, vek: bytes, wrong_vek: bytes
    ) -> None:
        vault_id = str(uuid.uuid4())
        key_id = str(uuid.uuid4())
        nonce, wrapped = wrap_dek(dek, vek, vault_id=vault_id, key_id=key_id)
        assert unwrap_dek(wrapped, nonce, vek, vault_id=vault_id, key_id=key_id) == dek
        if wrong_vek != vek:
            with pytest.raises(IntegrityError):
                unwrap_dek(wrapped, nonce, wrong_vek, vault_id=vault_id, key_id=key_id)
        with pytest.raises(IntegrityError):
            unwrap_dek(wrapped, nonce, vek, vault_id=vault_id, key_id=str(uuid.uuid4()))

    def test_wrap_helpers_validate_key_material(self) -> None:
        vault_id = str(uuid.uuid4())
        key_id = str(uuid.uuid4())
        with pytest.raises(ValueError):
            wrap_vek(
                b"short",
                b"k" * 32,
                vault_id=vault_id,
                wrapper_id="password",
                purpose="password",
                config=FAST_CONFIG,
            )
        with pytest.raises(ValueError):
            wrap_dek(b"short", b"k" * 32, vault_id=vault_id, key_id=key_id)
        with pytest.raises(IntegrityError, match="format"):
            unwrap_vek(
                b"short",
                b"n" * 12,
                b"k" * 32,
                vault_id=vault_id,
                wrapper_id="password",
                purpose="password",
                config=FAST_CONFIG,
            )
        with pytest.raises(IntegrityError, match="format"):
            unwrap_dek(b"short", b"n" * 12, b"k" * 32, vault_id=vault_id, key_id=key_id)


class TestEncodingProperties:
    @PROPERTY_SETTINGS
    @given(raw=st.binary(min_size=10, max_size=128))
    def test_base32_secret_round_trip_with_user_formatting(self, raw: bytes) -> None:
        canonical = base64.b32encode(raw).decode("ascii").rstrip("=")
        assert decode_base32_secret(canonical) == raw
        formatted = " - ".join(canonical[i : i + 4].lower() for i in range(0, len(canonical), 4))
        padded = f"  {formatted}==  "
        assert normalize_base32_secret(padded) == canonical
        assert decode_base32_secret(padded) == raw

    @PROPERTY_SETTINGS
    @given(raw=st.binary(min_size=0, max_size=9))
    def test_base32_secrets_outside_size_bounds_are_rejected(self, raw: bytes) -> None:
        encoded = base64.b32encode(raw).decode("ascii").rstrip("=")
        with pytest.raises(ValueError):
            decode_base32_secret(encoded)

    @given(st.text(alphabet="0189!@#", min_size=1, max_size=32))
    def test_base32_secrets_reject_non_alphabet_characters(self, bad: str) -> None:
        with pytest.raises(ValueError):
            decode_base32_secret(bad)

    @PROPERTY_SETTINGS
    @given(raw=st.binary(min_size=32, max_size=32))
    def test_recovery_key_round_trip_and_separator_tolerance(self, raw: bytes) -> None:
        body = base64.b32encode(raw).decode("ascii").rstrip("=")
        groups = [body[i : i + 4] for i in range(0, len(body), 4)]
        formatted = "-".join(groups)
        assert decode_recovery_key(formatted) == raw
        assert decode_recovery_key(formatted.lower()) == raw
        assert normalize_recovery_key(f"  {formatted.lower()}  ") == body
        assert decode_recovery_key("  ".join(groups)) == raw

    def test_recovery_key_rejects_wrong_length_and_characters(self) -> None:
        with pytest.raises(RecoveryKeyFormatError):
            decode_recovery_key("A" * 51)
        with pytest.raises(RecoveryKeyFormatError):
            decode_recovery_key("A" * 51 + "1")  # 1 is not valid Base32
        with pytest.raises(RecoveryKeyFormatError):
            normalize_recovery_key(123)  # type: ignore[arg-type]


class TestTotpAndGeneratorProperties:
    @PROPERTY_SETTINGS
    @given(
        raw=st.binary(min_size=20, max_size=64),
        timestamp=st.integers(min_value=0, max_value=2**32),
        digits=st.sampled_from([6, 7, 8]),
        period=st.sampled_from([15, 30, 60]),
        algorithm=st.sampled_from(["SHA1", "SHA256", "SHA512"]),
    )
    def test_totp_shape_determinism_and_window(
        self,
        raw: bytes,
        timestamp: int,
        digits: int,
        period: int,
        algorithm: str,
    ) -> None:
        secret = base64.b32encode(raw).decode("ascii").rstrip("=")
        config = TotpConfig(
            secret=secret,
            issuer="CipherNest",
            account="user@example.test",
            algorithm=algorithm,
            digits=digits,
            period=period,
        )
        first = generate_totp(config, at=timestamp)
        second = generate_totp(config, at=timestamp)
        assert first == second
        assert len(first.code) == digits
        assert first.code.isdigit()
        assert first.code == first.code.zfill(digits)
        assert first.counter == timestamp // period
        assert 0 < first.remaining_seconds <= period
        assert 0.0 < first.progress <= 1.0
        assert parse_otpauth_uri(build_otpauth_uri(config)) == config

    def test_totp_rejects_negative_timestamps(self) -> None:
        secret = base64.b32encode(b"0123456789abcdef").decode("ascii")
        with pytest.raises(ValueError):
            generate_totp(TotpConfig(secret=secret), at=-1)

    @PROPERTY_SETTINGS
    @given(
        length=st.integers(min_value=8, max_value=128),
        use_upper=st.booleans(),
        use_lower=st.booleans(),
        use_digits=st.booleans(),
        use_symbols=st.booleans(),
        use_custom=st.booleans(),
    )
    def test_generated_password_respects_selected_constraints(
        self,
        length: int,
        use_upper: bool,
        use_lower: bool,
        use_digits: bool,
        use_symbols: bool,
        use_custom: bool,
    ) -> None:
        classes = use_upper + use_lower + use_digits + use_symbols + use_custom
        custom = "xy" if use_custom else ""
        if classes == 0:
            with pytest.raises(ValidationError):
                generate_password(
                    length,
                    use_upper=use_upper,
                    use_lower=use_lower,
                    use_digits=use_digits,
                    use_symbols=use_symbols,
                )
            return
        secret = generate_password(
            length,
            use_upper=use_upper,
            use_lower=use_lower,
            use_digits=use_digits,
            use_symbols=use_symbols,
            custom_chars=custom,
        )
        assert len(secret.value) == length
        assert secret.kind == "password"
        assert secret.pool_size >= classes
        assert secret.entropy_bits > 0
        if use_upper:
            assert any(ch.isupper() for ch in secret.value)
        if use_lower:
            assert any(ch.islower() for ch in secret.value)
        if use_digits:
            assert any(ch.isdigit() for ch in secret.value)
        if use_symbols:
            assert any(ch in "!@#$%^&*()-_=+[]{};:,.?/" for ch in secret.value)
        if use_custom:
            assert any(ch in custom for ch in secret.value)

    @PROPERTY_SETTINGS
    @given(
        word_count=st.integers(min_value=3, max_value=10),
        separator=st.sampled_from(["-", ".", "_", "::"]),
    )
    def test_generated_passphrase_shape(self, word_count: int, separator: str) -> None:
        secret = generate_passphrase(
            word_count, separator=separator, capitalize=True, include_number=True
        )
        assert secret.kind == "passphrase"
        assert secret.word_count == word_count
        parts = secret.value.split(separator)
        if separator == "-":
            # Four EFF words themselves contain a hyphen (e.g. "t-shirt"), so a
            # dash separator can yield more dash-delimited parts than words chosen.
            assert word_count <= len(parts) <= word_count * 2
        else:
            assert len(parts) == word_count
        assert any(ch.isdigit() for ch in secret.value)
        assert secret.entropy_bits > 0

    def test_generator_validation_errors(self) -> None:
        with pytest.raises(ValidationError):
            generate_password(7)
        with pytest.raises(ValidationError):
            generate_password(129)
        with pytest.raises(ValidationError):
            generate_password(
                12, use_upper=False, use_lower=False, use_digits=False, use_symbols=False
            )
        with pytest.raises(ValidationError):
            generate_password(
                8,
                use_upper=False,
                use_lower=False,
                use_digits=True,
                use_symbols=False,
                exclude_chars="0123456789",
            )
        with pytest.raises(ValidationError):
            generate_password(
                12,
                use_upper=False,
                use_lower=False,
                use_digits=False,
                use_symbols=False,
                custom_chars="\n",
            )
        with pytest.raises(ValidationError):
            generate_passphrase(2)
        with pytest.raises(ValidationError):
            generate_passphrase(5, separator="")
