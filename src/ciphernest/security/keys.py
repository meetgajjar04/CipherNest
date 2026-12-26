"""Key hierarchy helpers and the in-memory KeyManager.

Hierarchy:
    password/recovery -> Argon2id -> KEK -> wraps VEK (root, stable)
    VEK -> HKDF key-wrap key -> wraps DEKs (one active; old DEKs retained during rotation)
    DEK -> HKDF record key / per-file attachment keys
    VEK -> HKDF settings key

Key material is held in mutable bytearrays so ``lock()`` can best-effort overwrite it.
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Mapping

from ciphernest.core.constants import KEY_BYTES, NONCE_BYTES, WRAPPED_KEY_BYTES
from ciphernest.core.errors import IntegrityError, VaultLockedError
from ciphernest.security.aead import (
    canonical_json_bytes,
    decrypt_aead,
    derive_subkey,
    encrypt_aead,
)
from ciphernest.security.kdf import KdfConfig

_INFO_KEY_WRAP = b"CipherNest/v1/key-wrap"
_INFO_SETTINGS = b"CipherNest/v1/settings"
_INFO_RECORDS = b"CipherNest/v1/records"
_INFO_ATTACHMENTS = b"CipherNest/v1/attachments"


def vault_id_salt(vault_id: str) -> bytes:
    """Return the 16-byte UUID representation used as HKDF salt for vault-level subkeys."""
    try:
        return uuid.UUID(vault_id).bytes
    except (ValueError, AttributeError, TypeError) as exc:
        raise IntegrityError("Invalid vault identifier.") from exc


def wrapper_aad(
    vault_id: str,
    wrapper_id: str,
    purpose: str,
    config: KdfConfig,
) -> bytes:
    """AAD binding a VEK wrapper to the vault, wrapper id, purpose, and KDF params."""
    return canonical_json_bytes(
        {
            "format": 1,
            "kdf": config.model_dump(mode="json"),
            "purpose": purpose,
            "vault_id": vault_id,
            "wrapper_id": wrapper_id,
        }
    )


def wrap_vek(
    vek: bytes | bytearray,
    kek: bytes | bytearray,
    *,
    vault_id: str,
    wrapper_id: str,
    purpose: str,
    config: KdfConfig,
) -> tuple[bytes, bytes]:
    """Wrap the 32-byte VEK with a KEK; returns (nonce, wrapped_key)."""
    vek_bytes = bytes(vek)
    if len(vek_bytes) != KEY_BYTES:
        raise ValueError("VEK must be 32 bytes.")
    nonce = secrets.token_bytes(NONCE_BYTES)
    wrapped = encrypt_aead(
        kek,
        nonce,
        vek_bytes,
        wrapper_aad(vault_id, wrapper_id, purpose, config),
    )
    if len(wrapped) != WRAPPED_KEY_BYTES:
        raise IntegrityError("Unexpected wrapped key length.")
    return nonce, wrapped


def unwrap_vek(
    wrapped_key: bytes,
    nonce: bytes,
    kek: bytes | bytearray,
    *,
    vault_id: str,
    wrapper_id: str,
    purpose: str,
    config: KdfConfig,
) -> bytes:
    """Authenticate and unwrap the VEK; raises IntegrityError on failure."""
    if len(wrapped_key) != WRAPPED_KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise IntegrityError("Invalid wrapped key format.")
    vek = decrypt_aead(
        kek,
        nonce,
        wrapped_key,
        wrapper_aad(vault_id, wrapper_id, purpose, config),
    )
    if len(vek) != KEY_BYTES:
        raise IntegrityError("Unexpected unwrapped key length.")
    return vek


def dek_aad(vault_id: str, key_id: str) -> bytes:
    """AAD binding a wrapped DEK to its vault and key identifier."""
    return canonical_json_bytes(
        {"format": 1, "key_id": key_id, "purpose": "dek", "vault_id": vault_id}
    )


def _key_wrap_key(vek: bytes | bytearray, vault_id: str) -> bytes:
    return derive_subkey(vek, salt=vault_id_salt(vault_id), info=_INFO_KEY_WRAP)


def wrap_dek(
    dek: bytes | bytearray,
    vek: bytes | bytearray,
    *,
    vault_id: str,
    key_id: str,
) -> tuple[bytes, bytes]:
    """Wrap a DEK under the VEK-derived key-wrapping key; returns (nonce, wrapped_dek)."""
    dek_bytes = bytes(dek)
    if len(dek_bytes) != KEY_BYTES:
        raise ValueError("DEK must be 32 bytes.")
    kwk = _key_wrap_key(vek, vault_id)
    nonce = secrets.token_bytes(NONCE_BYTES)
    wrapped = encrypt_aead(kwk, nonce, dek_bytes, dek_aad(vault_id, key_id))
    return nonce, wrapped


def unwrap_dek(
    wrapped_key: bytes,
    nonce: bytes,
    vek: bytes | bytearray,
    *,
    vault_id: str,
    key_id: str,
) -> bytes:
    """Unwrap a DEK under the VEK-derived key-wrapping key."""
    if len(wrapped_key) != WRAPPED_KEY_BYTES or len(nonce) != NONCE_BYTES:
        raise IntegrityError("Invalid wrapped data key format.")
    kwk = _key_wrap_key(vek, vault_id)
    dek = decrypt_aead(kwk, nonce, wrapped_key, dek_aad(vault_id, key_id))
    if len(dek) != KEY_BYTES:
        raise IntegrityError("Unexpected data key length.")
    return dek


def record_aad(vault_id: str, record_id: str, key_id: str, format_version: int = 1) -> bytes:
    """AAD binding ciphertext to format version, vault, record id, and key id."""
    return f"CipherNest|record|{format_version}|{vault_id}|{record_id}|{key_id}".encode("ascii")


def settings_aad(vault_id: str, format_version: int = 1) -> bytes:
    """AAD binding encrypted settings to format version and vault id."""
    return f"CipherNest|vault-settings|{format_version}|{vault_id}".encode("ascii")


def _zero_bytearray(buffer: bytearray) -> None:
    """Best-effort overwrite of a mutable key buffer."""
    buffer[:] = b"\x00" * len(buffer)


class KeyManager:
    """Holds unwrapped VEK/DEK material for one unlocked session."""

    def __init__(
        self,
        vault_id: str,
        vek: bytes | bytearray,
        active_dek_id: str,
        wrapped_deks: Mapping[str, tuple[bytes, bytes]],
    ) -> None:
        """Unwrap all DEKs; ``wrapped_deks`` maps key_id -> (nonce, wrapped_key)."""
        if len(vek) != KEY_BYTES:
            raise ValueError("VEK must be 32 bytes.")
        self._vault_id = vault_id
        self._vk_salt = vault_id_salt(vault_id)
        self._vek: bytearray = bytearray(vek)
        self._deks: dict[str, bytearray] = {}
        self._active_dek_id = active_dek_id
        self._locked = False
        try:
            for key_id, (nonce, wrapped) in wrapped_deks.items():
                self._deks[key_id] = bytearray(
                    unwrap_dek(
                        wrapped,
                        nonce,
                        self._vek,
                        vault_id=vault_id,
                        key_id=key_id,
                    )
                )
        except Exception:
            self.lock()
            raise
        if active_dek_id not in self._deks:
            self.lock()
            raise IntegrityError("Active data key is missing from the key ring.")

    @property
    def vault_id(self) -> str:
        return self._vault_id

    @property
    def is_locked(self) -> bool:
        return self._locked

    def _require_unlocked(self) -> None:
        if self._locked:
            raise VaultLockedError()

    @property
    def active_dek_id(self) -> str:
        self._require_unlocked()
        return self._active_dek_id

    @property
    def key_ids(self) -> tuple[str, ...]:
        self._require_unlocked()
        return tuple(self._deks.keys())

    def has_dek(self, key_id: str) -> bool:
        self._require_unlocked()
        return key_id in self._deks

    def _dek(self, key_id: str | None) -> bytearray:
        self._require_unlocked()
        kid = key_id or self._active_dek_id
        try:
            return self._deks[kid]
        except KeyError as exc:
            raise IntegrityError("The data key required for this item is not available.") from exc

    def get_dek(self, key_id: str | None = None) -> bytes:
        """Return a copy of the selected (or active) DEK; use only ephemeral copies."""
        return bytes(self._dek(key_id))

    def register_dek(self, key_id: str, dek: bytes | bytearray) -> None:
        """Register a newly generated (or already wrapped) DEK for rotation."""
        self._require_unlocked()
        if len(dek) != KEY_BYTES:
            raise ValueError("DEK must be 32 bytes.")
        self._deks[key_id] = bytearray(dek)

    def set_active_dek(self, key_id: str) -> None:
        self._require_unlocked()
        if key_id not in self._deks:
            raise IntegrityError("Cannot activate a data key that is not loaded.")
        self._active_dek_id = key_id

    def wrap_dek_for_storage(
        self, key_id: str, dek: bytes | bytearray | None = None
    ) -> tuple[bytes, bytes]:
        """Wrap the given (or stored) DEK with the current VEK; returns (nonce, wrapped)."""
        self._require_unlocked()
        material = bytes(dek) if dek is not None else bytes(self._dek(key_id))
        return wrap_dek(material, self._vek, vault_id=self._vault_id, key_id=key_id)

    def record_key(self, key_id: str | None = None) -> bytes:
        """Derive the record encryption key for a DEK."""
        dek = self._dek(key_id)
        return derive_subkey(dek, salt=self._vk_salt, info=_INFO_RECORDS)

    def settings_key(self) -> bytes:
        """Derive the settings encryption key from the stable VEK."""
        self._require_unlocked()
        return derive_subkey(self._vek, salt=self._vk_salt, info=_INFO_SETTINGS)

    def attachment_key(self, attachment_id: str, key_id: str, salt: bytes) -> bytes:
        """Derive the per-file attachment key from a DEK, file salt, and binding info."""
        self._require_unlocked()
        if len(salt) != 32:
            raise ValueError("Attachment salt must be 32 bytes.")
        dek = self._dek(key_id)
        info = f"CipherNest/v1/attachments|{self._vault_id}|{attachment_id}|{key_id}".encode(
            "ascii"
        )
        return derive_subkey(dek, salt=salt, info=info)

    def remove_dek(self, key_id: str) -> None:
        """Forget and overwrite one non-active DEK after rotation cleanup."""
        self._require_unlocked()
        if key_id == self._active_dek_id:
            raise IntegrityError("The active data key cannot be removed.")
        buffer = self._deks.pop(key_id, None)
        if buffer is not None:
            _zero_bytearray(buffer)

    def lock(self) -> None:
        """Overwrite key buffers best-effort and make this manager unusable."""
        for buffer in self._deks.values():
            _zero_bytearray(buffer)
        self._deks.clear()
        _zero_bytearray(self._vek)
        self._locked = True
