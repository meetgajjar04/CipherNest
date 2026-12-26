"""AES-256-GCM and HKDF-SHA256 helpers (PyCA cryptography only)."""

from __future__ import annotations

import json
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ciphernest.core.constants import KEY_BYTES, NONCE_BYTES
from ciphernest.core.errors import IntegrityError, ValidationError


def canonical_json_bytes(value: Any) -> bytes:
    """Return deterministic UTF-8 JSON bytes for AAD and encrypted payloads."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def derive_subkey(
    ikm: bytes | bytearray,
    *,
    salt: bytes,
    info: bytes,
    length: int = KEY_BYTES,
) -> bytes:
    """Derive a purpose-specific 32-byte subkey using HKDF-SHA256."""
    if length != KEY_BYTES:
        raise ValueError("CipherNest uses 256-bit derived keys.")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    return hkdf.derive(bytes(ikm))


def encrypt_aead(
    key: bytes | bytearray,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes,
) -> bytes:
    """Encrypt and authenticate with AES-256-GCM."""
    key_bytes = bytes(key)
    if len(key_bytes) != KEY_BYTES:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    if len(nonce) != NONCE_BYTES:
        raise ValueError("AES-256-GCM requires a 12-byte nonce.")
    return AESGCM(key_bytes).encrypt(nonce, plaintext, aad)


def decrypt_aead(
    key: bytes | bytearray,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> bytes:
    """Authenticate and decrypt with AES-256-GCM.

    Raises ``IntegrityError`` on any authentication failure (wrong key, modified nonce,
    ciphertext, or AAD).
    """
    key_bytes = bytes(key)
    if len(key_bytes) != KEY_BYTES:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    if len(nonce) != NONCE_BYTES:
        raise IntegrityError("The encrypted data could not be authenticated.")
    if len(ciphertext) < 16:
        raise IntegrityError("The encrypted data could not be authenticated.")
    try:
        return AESGCM(key_bytes).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as exc:
        raise IntegrityError("The encrypted data could not be authenticated.") from exc


def require_key_length(key: bytes | bytearray, expected: int, label: str = "key") -> None:
    """Validate key material length, raising a safe validation error."""
    if len(key) != expected:
        raise ValidationError(f"Invalid {label} length.")
