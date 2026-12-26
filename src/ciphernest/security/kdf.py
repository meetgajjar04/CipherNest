"""Versioned Argon2id key derivation.

Parameters are stored with every wrapper/backup so they can be upgraded explicitly on
successful unlock. Production code creates new material only with ``current_kdf_config()``.
"""

from __future__ import annotations

from typing import Literal

from argon2.low_level import Type, hash_secret_raw
from pydantic import BaseModel, ConfigDict, Field

from ciphernest.core.constants import SALT_BYTES
from ciphernest.core.errors import ValidationError
from ciphernest.security.aead import canonical_json_bytes

CURRENT_KDF_VERSION = 1
CURRENT_KDF_MEMORY_KIB = 262_144  # 256 MiB
CURRENT_KDF_ITERATIONS = 3
CURRENT_KDF_PARALLELISM = 1

ARGON2_TYPE = Type.ID
ARGON2_VERSION = 19


class KdfConfig(BaseModel):
    """Validated, versioned Argon2id parameters stored alongside wrapped keys."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: int = Field(default=CURRENT_KDF_VERSION, ge=1, le=100)
    algorithm: Literal["argon2id"] = "argon2id"
    memory_kib: int = Field(default=CURRENT_KDF_MEMORY_KIB, ge=8 * 1024, le=4 * 1024 * 1024)
    iterations: int = Field(default=CURRENT_KDF_ITERATIONS, ge=1, le=20)
    parallelism: int = Field(default=CURRENT_KDF_PARALLELISM, ge=1, le=16)
    hash_len: Literal[32] = 32
    salt_len: Literal[16] = SALT_BYTES

    def to_json(self) -> str:
        """Serialize to compact canonical JSON (used in DB rows and AAD)."""
        return canonical_json_bytes(self.model_dump(mode="json")).decode("utf-8")

    @classmethod
    def from_json(cls, value: str) -> KdfConfig:
        """Parse stored canonical JSON into a validated config."""
        try:
            return cls.model_validate_json(value)
        except Exception as exc:  # pydantic ValidationError / ValueError
            raise ValidationError("Unsupported key derivation parameters.") from exc


def current_kdf_config() -> KdfConfig:
    """Return the current production KDF parameters (never lowered in production code)."""
    return KdfConfig(
        version=CURRENT_KDF_VERSION,
        algorithm="argon2id",
        memory_kib=CURRENT_KDF_MEMORY_KIB,
        iterations=CURRENT_KDF_ITERATIONS,
        parallelism=CURRENT_KDF_PARALLELISM,
        hash_len=32,
        salt_len=SALT_BYTES,
    )


def derive_kek(secret: bytes, salt: bytes, config: KdfConfig) -> bytes:
    """Derive a 32-byte key-encryption key with Argon2id.

    ``secret`` is used as raw bytes exactly as supplied by the caller (UTF-8 for passwords and
    backup passphrases; canonical Base32 for recovery keys). Raises ``ValidationError`` for
    malformed inputs rather than leaking backend details.
    """
    if not secret:
        raise ValidationError("A secret is required.")
    if len(salt) != config.salt_len:
        raise ValidationError("Salt length does not match the key derivation configuration.")
    try:
        derived = hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=config.iterations,
            memory_cost=config.memory_kib,
            parallelism=config.parallelism,
            hash_len=config.hash_len,
            type=ARGON2_TYPE,
            version=ARGON2_VERSION,
        )
    except (MemoryError, ValueError, OverflowError) as exc:
        raise ValidationError("Key derivation failed with the stored parameters.") from exc
    except Exception as exc:  # argon2.exceptions.HashingError and backend errors
        raise ValidationError("Key derivation failed.") from exc
    if len(derived) != config.hash_len:
        raise ValidationError("Key derivation produced an unexpected length.")
    return bytes(derived)
