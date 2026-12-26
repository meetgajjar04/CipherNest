"""KDF, AEAD, recovery-key, and key-hierarchy tests."""

from __future__ import annotations

import uuid

import pytest
from pydantic import ValidationError as PydanticValidationError

from ciphernest.core.constants import KEY_BYTES, NONCE_BYTES, WRAPPED_KEY_BYTES
from ciphernest.core.errors import (
    IntegrityError,
    RecoveryKeyFormatError,
    ValidationError,
    VaultLockedError,
)
from ciphernest.security import keys
from ciphernest.security.aead import (
    canonical_json_bytes,
    decrypt_aead,
    derive_subkey,
    encrypt_aead,
    require_key_length,
)
from ciphernest.security.kdf import (
    CURRENT_KDF_ITERATIONS,
    CURRENT_KDF_MEMORY_KIB,
    KdfConfig,
    current_kdf_config,
    derive_kek,
)
from ciphernest.security.recovery import (
    decode_recovery_key,
    generate_recovery_key,
    is_valid_recovery_key,
    normalize_recovery_key,
)


class TestKdf:
    def test_current_config_matches_documented_production_parameters(self) -> None:
        config = current_kdf_config()
        assert config.version == 1
        assert config.algorithm == "argon2id"
        assert config.memory_kib == CURRENT_KDF_MEMORY_KIB == 262_144
        assert config.iterations == CURRENT_KDF_ITERATIONS == 3
        assert config.parallelism == 1
        assert config.hash_len == 32
        assert config.salt_len == 16

    def test_json_round_trip_is_canonical(self) -> None:
        config = current_kdf_config()
        text = config.to_json()
        assert text == (
            '{"algorithm":"argon2id","hash_len":32,"iterations":3,"memory_kib":262144,'
            '"parallelism":1,"salt_len":16,"version":1}'
        )
        assert KdfConfig.from_json(text) == config

    @pytest.mark.parametrize(
        "payload",
        [
            "not json",
            '{"memory_kib": 1}',
            '{"iterations": 0}',
            '{"parallelism": 0}',
            '{"algorithm": "scrypt"}',
            '{"version": 0}',
            '{"hash_len": 16}',
        ],
    )
    def test_from_json_rejects_invalid_or_out_of_range_configs(self, payload: str) -> None:
        with pytest.raises(ValidationError):
            KdfConfig.from_json(payload)

    def test_model_validation_rejects_extreme_parameters(self) -> None:
        with pytest.raises(PydanticValidationError):
            KdfConfig(memory_kib=4 * 1024 * 1024 + 1)
        with pytest.raises(PydanticValidationError):
            KdfConfig(iterations=21)
        with pytest.raises(PydanticValidationError):
            KdfConfig(parallelism=17)

    def test_derive_kek_is_deterministic_and_context_bound(
        self, fast_kdf_config: KdfConfig
    ) -> None:
        salt = b"0123456789abcdef"
        other_salt = b"fedcba9876543210"
        key_a = derive_kek(b"correct horse", salt, fast_kdf_config)
        key_b = derive_kek(b"correct horse", salt, fast_kdf_config)
        assert key_a == key_b
        assert len(key_a) == KEY_BYTES
        assert key_a != derive_kek(b"correct horsf", salt, fast_kdf_config)
        assert key_a != derive_kek(b"correct horse", other_salt, fast_kdf_config)

    def test_derive_kek_rejects_bad_inputs(self, fast_kdf_config: KdfConfig) -> None:
        with pytest.raises(ValidationError):
            derive_kek(b"", b"0" * 16, fast_kdf_config)
        with pytest.raises(ValidationError):
            derive_kek(b"secret", b"short", fast_kdf_config)


class TestAead:
    KEY = bytes(range(32))
    NONCE = bytes(range(12))

    def test_encrypt_decrypt_round_trip(self) -> None:
        ciphertext = encrypt_aead(self.KEY, self.NONCE, b"secret payload", b"aad")
        assert ciphertext != b"secret payload"
        assert len(ciphertext) == len(b"secret payload") + 16
        assert decrypt_aead(self.KEY, self.NONCE, ciphertext, b"aad") == b"secret payload"

    def test_empty_plaintext_round_trip(self) -> None:
        ciphertext = encrypt_aead(self.KEY, self.NONCE, b"", b"aad")
        assert len(ciphertext) == 16
        assert decrypt_aead(self.KEY, self.NONCE, ciphertext, b"aad") == b""

    def test_tampering_anywhere_fails_authentication(self) -> None:
        ciphertext = encrypt_aead(self.KEY, self.NONCE, b"secret payload", b"aad")
        flipped = bytearray(ciphertext)
        flipped[0] ^= 0x80
        with pytest.raises(IntegrityError):
            decrypt_aead(self.KEY, self.NONCE, bytes(flipped), b"aad")
        with pytest.raises(IntegrityError):
            decrypt_aead(self.KEY, self.NONCE, ciphertext, b"different")
        other_nonce = bytes([self.NONCE[0] ^ 1]) + self.NONCE[1:]
        with pytest.raises(IntegrityError):
            decrypt_aead(self.KEY, other_nonce, ciphertext, b"aad")
        other_key = bytes([self.KEY[0] ^ 1]) + self.KEY[1:]
        with pytest.raises(IntegrityError):
            decrypt_aead(other_key, self.NONCE, ciphertext, b"aad")

    def test_malformed_inputs_fail_closed(self) -> None:
        with pytest.raises(IntegrityError):
            decrypt_aead(self.KEY, b"short", b"x" * 32, b"")
        with pytest.raises(IntegrityError):
            decrypt_aead(self.KEY, self.NONCE, b"tooshort", b"")
        with pytest.raises(ValueError):
            encrypt_aead(b"short key", self.NONCE, b"data", b"")
        with pytest.raises(ValueError):
            encrypt_aead(self.KEY, b"short", b"data", b"")
        with pytest.raises(ValidationError):
            require_key_length(b"short", 32)

    def test_derive_subkey_domain_separation(self) -> None:
        a = derive_subkey(self.KEY, salt=b"s" * 16, info=b"one")
        b = derive_subkey(self.KEY, salt=b"s" * 16, info=b"two")
        c = derive_subkey(self.KEY, salt=b"t" * 16, info=b"one")
        assert len(a) == 32 and a != b and a != c
        with pytest.raises(ValueError):
            derive_subkey(self.KEY, salt=b"s" * 16, info=b"one", length=16)

    def test_canonical_json_is_deterministic(self) -> None:
        assert canonical_json_bytes({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
        assert canonical_json_bytes({"x": "é"}) == '{"x":"é"}'.encode()


class TestRecoveryKey:
    def test_generated_key_has_documented_shape(self) -> None:
        key = generate_recovery_key()
        groups = key.split("-")
        assert len(groups) == 13
        assert all(len(group) == 4 for group in groups)
        assert len(decode_recovery_key(key)) == 32
        assert len(key.replace("-", "")) == 52

    def test_generated_keys_are_unique(self) -> None:
        assert generate_recovery_key() != generate_recovery_key()

    def test_normalization_accepts_spacing_case_and_separators(self) -> None:
        key = generate_recovery_key()
        messy = "  " + key.lower().replace("-", " -  ") + "\n"
        assert is_valid_recovery_key(messy)
        assert normalize_recovery_key(key.replace("-", "")) == key.replace("-", "")
        assert decode_recovery_key(messy) == decode_recovery_key(key)

    @pytest.mark.parametrize(
        "candidate",
        ["", "short", "0" * 52, "A" * 51, "A" * 53, "=" * 52, "A" * 52 + "\x00"],
    )
    def test_invalid_keys_are_rejected(self, candidate: str) -> None:
        assert not is_valid_recovery_key(candidate)
        with pytest.raises(RecoveryKeyFormatError):
            decode_recovery_key(candidate)


class TestKeyHierarchy:
    def test_vek_and_dek_wrapping_bound_to_context(self) -> None:
        config = KdfConfig(memory_kib=8192, iterations=1, parallelism=1)
        vek = b"\x11" * 32
        kek = b"\x22" * 32
        vault_id = str(uuid.uuid4())
        wrapper_id = str(uuid.uuid4())
        nonce, wrapped = keys.wrap_vek(
            vek,
            kek,
            vault_id=vault_id,
            wrapper_id=wrapper_id,
            purpose="password",
            config=config,
        )
        assert len(nonce) == NONCE_BYTES
        assert len(wrapped) == WRAPPED_KEY_BYTES
        assert (
            keys.unwrap_vek(
                wrapped,
                nonce,
                kek,
                vault_id=vault_id,
                wrapper_id=wrapper_id,
                purpose="password",
                config=config,
            )
            == vek
        )
        # Wrong purpose, wrapper id, config, or vault id all fail authentication.
        for kwargs in (
            {"purpose": "recovery"},
            {"wrapper_id": str(uuid.uuid4())},
            {"vault_id": str(uuid.uuid4())},
            {"config": KdfConfig(memory_kib=8192, iterations=2, parallelism=1)},
        ):
            args = {
                "vault_id": vault_id,
                "wrapper_id": wrapper_id,
                "purpose": "password",
                "config": config,
                **kwargs,
            }
            with pytest.raises(IntegrityError):
                keys.unwrap_vek(wrapped, nonce, kek, **args)

        key_id = str(uuid.uuid4())
        dek = b"\x33" * 32
        dek_nonce, wrapped_dek = keys.wrap_dek(dek, vek, vault_id=vault_id, key_id=key_id)
        assert keys.unwrap_dek(wrapped_dek, dek_nonce, vek, vault_id=vault_id, key_id=key_id) == dek
        with pytest.raises(IntegrityError):
            keys.unwrap_dek(
                wrapped_dek,
                dek_nonce,
                vek,
                vault_id=vault_id,
                key_id=str(uuid.uuid4()),
            )

    def test_key_manager_derives_purpose_keys_and_locks(self) -> None:
        vault_id = str(uuid.uuid4())
        vek = b"\x44" * 32
        key_id = str(uuid.uuid4())
        dek = b"\x55" * 32
        nonce, wrapped = keys.wrap_dek(dek, vek, vault_id=vault_id, key_id=key_id)
        km = keys.KeyManager(vault_id, vek, key_id, {key_id: (nonce, wrapped)})
        assert not km.is_locked
        assert km.get_dek() == dek
        assert km.record_key() != km.settings_key()
        assert km.record_key() != dek
        salt = b"s" * 32
        assert km.attachment_key(str(uuid.uuid4()), key_id, salt) != km.record_key()
        # Key wrappers round-trip through the manager.
        new_id = str(uuid.uuid4())
        new_dek = b"\x66" * 32
        wrap_nonce, wrap_ct = km.wrap_dek_for_storage(new_id, new_dek)
        km.register_dek(new_id, new_dek)
        km.set_active_dek(new_id)
        assert km.active_dek_id == new_id
        km.remove_dek(key_id)
        assert not km.has_dek(key_id)
        with pytest.raises(IntegrityError):
            km.remove_dek(new_id)
        assert wrap_nonce and wrap_ct

        km.lock()
        assert km.is_locked
        with pytest.raises(VaultLockedError):
            km.get_dek()

    def test_key_manager_rejects_tampered_dek(self) -> None:
        vault_id = str(uuid.uuid4())
        vek = b"\x77" * 32
        key_id = str(uuid.uuid4())
        nonce, wrapped = keys.wrap_dek(b"\x88" * 32, vek, vault_id=vault_id, key_id=key_id)
        bad = bytearray(wrapped)
        bad[0] ^= 1
        with pytest.raises(IntegrityError):
            keys.KeyManager(vault_id, vek, key_id, {key_id: (nonce, bytes(bad))})
