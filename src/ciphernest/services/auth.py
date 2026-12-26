"""Authentication, recovery, re-authentication, throttling, and wrapper lifecycle."""

from __future__ import annotations

import contextlib
import math
import secrets
import time
import uuid
from collections.abc import Callable

from ciphernest.core.constants import (
    KEY_BYTES,
    MAX_MASTER_PASSWORD_LEN,
    THROTTLE_FREE_ATTEMPTS,
    THROTTLE_MAX_DELAY_SECONDS,
    VAULT_FORMAT_VERSION,
)
from ciphernest.core.errors import (
    AuthenticationError,
    CipherNestError,
    RecoveryKeyFormatError,
    ThrottleError,
    ValidationError,
)
from ciphernest.database.database import Database
from ciphernest.database.repositories import (
    MetaRepository,
    RecordRepository,
    SecurityEventRepository,
    VaultKeyRepository,
    VaultKeyRow,
    WrapperRepository,
    WrapperRow,
)
from ciphernest.models.settings import VaultSettings
from ciphernest.security.kdf import KdfConfig, current_kdf_config, derive_kek
from ciphernest.security.keys import KeyManager, unwrap_vek, wrap_dek, wrap_vek
from ciphernest.security.recovery import (
    decode_recovery_key,
    generate_recovery_key,
    normalize_recovery_key,
)
from ciphernest.security.strength import ensure_master_password
from ciphernest.services.settings import SettingsService
from ciphernest.utils.logging import get_logger
from ciphernest.utils.timeutil import now_iso

_logger = get_logger("auth")


class AuthThrottle:
    """In-memory incremental delay for failed interactive unlock attempts.

    This slows interactive guessing in a running app. It is NOT stored and provides no
    protection against offline attacks on a stolen database.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        free_attempts: int = THROTTLE_FREE_ATTEMPTS,
        max_delay_seconds: int = THROTTLE_MAX_DELAY_SECONDS,
    ) -> None:
        self._clock = clock
        self._free_attempts = max(0, int(free_attempts))
        self._max_delay = max(0, int(max_delay_seconds))
        self._failures = 0
        self._next_allowed_at = 0.0

    @property
    def failures(self) -> int:
        return self._failures

    def check(self) -> None:
        """Raise ThrottleError if the caller must wait before the next attempt."""
        remaining = self._next_allowed_at - self._clock()
        if remaining > 0:
            raise ThrottleError(math.ceil(remaining))

    def register_failure(self) -> None:
        self._failures += 1
        if self._failures > self._free_attempts:
            exponent = self._failures - self._free_attempts - 1
            delay = min(self._max_delay, 2**exponent)
            self._next_allowed_at = self._clock() + delay

    def register_success(self) -> None:
        self._failures = 0
        self._next_allowed_at = 0.0

    def reset(self) -> None:
        self.register_success()


class AuthService:
    """Vault authentication and key-wrapper operations over the encrypted database."""

    def __init__(
        self,
        db: Database,
        *,
        kdf_config_factory: Callable[[], KdfConfig] = current_kdf_config,
        throttle: AuthThrottle | None = None,
    ) -> None:
        self.db = db
        self.meta = MetaRepository(db)
        self.wrappers = WrapperRepository(db)
        self.keys = VaultKeyRepository(db)
        self.records = RecordRepository(db)
        self.events = SecurityEventRepository(db)
        self.kdf_config_factory = kdf_config_factory
        self.throttle = throttle or AuthThrottle()

    # ------------------------------------------------------------------ helpers
    def _safe_event(self, event_type: str, metadata: dict[str, object] | None = None) -> None:
        try:
            self.events.append(event_type, metadata)
        except CipherNestError:
            _logger.warning("Could not record security event: %s", event_type)

    def vault_exists(self) -> bool:
        """True if any vault artifact exists (even partial), preventing accidental overwrite."""
        return bool(
            self.meta.get("vault_id")
            or self.wrappers.list_all()
            or self.keys.list_all()
            or self.records.count() > 0
        )

    def is_initialized(self) -> bool:
        """True when the vault has its identifiers and both required wrappers."""
        try:
            self._vault_context()
        except AuthenticationError:
            return False
        return True

    def _vault_context(self) -> tuple[str, str]:
        vault_id = self.meta.get("vault_id")
        active_key_id = self.meta.get("active_dek_id")
        format_version = self.meta.get("format_version")
        if not vault_id or not active_key_id or format_version != str(VAULT_FORMAT_VERSION):
            raise AuthenticationError("The vault is not initialized or is damaged.")
        if not self.wrappers.get("password") or not self.wrappers.get("recovery"):
            raise AuthenticationError("The vault is not initialized or is damaged.")
        return vault_id, active_key_id

    @staticmethod
    def _recovery_secret(secret: str) -> tuple[bytes, str]:
        try:
            normalized = normalize_recovery_key(secret)
            decode_recovery_key(normalized)
        except RecoveryKeyFormatError as exc:
            raise AuthenticationError("The recovery key is not valid.") from exc
        return normalized.encode("ascii"), normalized

    @staticmethod
    def _password_secret(password: str) -> bytes:
        if not isinstance(password, str) or not password or len(password) > MAX_MASTER_PASSWORD_LEN:
            raise AuthenticationError("Invalid master password.")
        try:
            return password.encode("utf-8")
        except UnicodeError as exc:
            raise AuthenticationError("Invalid master password.") from exc

    def _build_key_manager(self, vault_id: str, vek: bytes, active_key_id: str) -> KeyManager:
        key_rows = self.keys.list_all()
        wrapped = {row.key_id: (row.nonce, row.wrapped_key) for row in key_rows}
        return KeyManager(vault_id, vek, active_key_id, wrapped)

    def _upgrade_wrapper(
        self,
        wrapper: WrapperRow,
        vek: bytes,
        secret_bytes: bytes,
        vault_id: str,
        new_config: KdfConfig,
    ) -> None:
        salt = secrets.token_bytes(new_config.salt_len)
        kek = derive_kek(secret_bytes, salt, new_config)
        nonce, wrapped = wrap_vek(
            vek,
            kek,
            vault_id=vault_id,
            wrapper_id=wrapper.wrapper_id,
            purpose=wrapper.purpose,
            config=new_config,
        )
        upgraded = WrapperRow(
            wrapper_id=wrapper.wrapper_id,
            purpose=wrapper.purpose,
            kdf_json=new_config.to_json(),
            salt=salt,
            nonce=nonce,
            wrapped_key=wrapped,
            created_at=wrapper.created_at,
            updated_at=now_iso(),
        )
        with self.db.transaction():
            self.wrappers.upsert(upgraded)
        _logger.info("Upgraded key wrapper to current KDF configuration: %s", wrapper.purpose)

    # ------------------------------------------------------------------ setup
    def setup(
        self,
        password: str,
        recovery_key: str,
        *,
        confirm: str | None = None,
    ) -> KeyManager:
        """Create a brand-new vault and return an unlocked KeyManager.

        The caller must have already ensured the user acknowledged the recovery key.
        """
        if self.vault_exists():
            raise ValidationError("A vault already exists in this data directory.")
        ensure_master_password(password, confirm=confirm, recovery_key=recovery_key)
        try:
            normalized_recovery = normalize_recovery_key(recovery_key)
            decode_recovery_key(normalized_recovery)
        except RecoveryKeyFormatError as exc:
            raise ValidationError("The recovery key is not valid.") from exc

        config = self.kdf_config_factory()
        vault_id = str(uuid.uuid4())
        key_id = str(uuid.uuid4())
        vek = secrets.token_bytes(KEY_BYTES)
        dek = secrets.token_bytes(KEY_BYTES)
        salt_password = secrets.token_bytes(config.salt_len)
        salt_recovery = secrets.token_bytes(config.salt_len)
        now = now_iso()

        password_bytes = password.encode("utf-8")
        recovery_bytes = normalized_recovery.encode("ascii")
        kek_password = derive_kek(password_bytes, salt_password, config)
        kek_recovery = derive_kek(recovery_bytes, salt_recovery, config)
        nonce_p, wrapped_p = wrap_vek(
            vek,
            kek_password,
            vault_id=vault_id,
            wrapper_id="password",
            purpose="password",
            config=config,
        )
        nonce_r, wrapped_r = wrap_vek(
            vek,
            kek_recovery,
            vault_id=vault_id,
            wrapper_id="recovery",
            purpose="recovery",
            config=config,
        )
        nonce_k, wrapped_k = wrap_dek(dek, vek, vault_id=vault_id, key_id=key_id)

        password_wrapper = WrapperRow(
            wrapper_id="password",
            purpose="password",
            kdf_json=config.to_json(),
            salt=salt_password,
            nonce=nonce_p,
            wrapped_key=wrapped_p,
            created_at=now,
            updated_at=now,
        )
        recovery_wrapper = WrapperRow(
            wrapper_id="recovery",
            purpose="recovery",
            kdf_json=config.to_json(),
            salt=salt_recovery,
            nonce=nonce_r,
            wrapped_key=wrapped_r,
            created_at=now,
            updated_at=now,
        )
        km = KeyManager(vault_id, vek, key_id, {key_id: (nonce_k, wrapped_k)})
        try:
            with self.db.transaction():
                self.meta.set("format_version", str(VAULT_FORMAT_VERSION))
                self.meta.set("vault_id", vault_id)
                self.meta.set("active_dek_id", key_id)
                self.meta.set("created_at", now)
                self.wrappers.upsert(password_wrapper)
                self.wrappers.upsert(recovery_wrapper)
                self.keys.insert(
                    VaultKeyRow(
                        key_id=key_id,
                        wrapped_key=wrapped_k,
                        nonce=nonce_k,
                        created_at=now,
                    )
                )
                SettingsService(self.db, km).save(VaultSettings())
            self.throttle.reset()
            self._safe_event("vault_created", {})
        except Exception:
            km.lock()
            raise
        return km

    # ------------------------------------------------------------------ unlock
    def unlock(self, secret: str, method: str = "password") -> KeyManager:
        """Unlock the vault using the master password or recovery key."""
        if method not in {"password", "recovery"}:
            raise ValueError("Unsupported unlock method.")
        self.throttle.check()
        try:
            vault_id, active_key_id = self._vault_context()
            wrapper = self.wrappers.get(method)
            if wrapper is None:
                raise AuthenticationError("The vault is not initialized or is damaged.")
            if method == "password":
                secret_bytes = self._password_secret(secret)
            else:
                secret_bytes, _normalized = self._recovery_secret(secret)
            config = KdfConfig.from_json(wrapper.kdf_json)
            kek = derive_kek(secret_bytes, wrapper.salt, config)
            vek = unwrap_vek(
                wrapper.wrapped_key,
                wrapper.nonce,
                kek,
                vault_id=vault_id,
                wrapper_id=wrapper.wrapper_id,
                purpose=wrapper.purpose,
                config=config,
            )
            km = self._build_key_manager(vault_id, vek, active_key_id)
        except (CipherNestError, ValueError, UnicodeError):
            self.throttle.register_failure()
            self._safe_event("unlock_failure", {"method": method})
            message = (
                "Incorrect master password or damaged vault."
                if method == "password"
                else "Incorrect recovery key or damaged vault."
            )
            raise AuthenticationError(message) from None

        current = self.kdf_config_factory()
        if config != current:
            self._upgrade_wrapper(wrapper, vek, secret_bytes, vault_id, current)
        self.throttle.register_success()
        self._safe_event("unlock_success", {"method": method})
        return km

    def _verify_password_internal(
        self, current_password: str
    ) -> tuple[str, str, WrapperRow, bytes]:
        """Verify the current password for re-authentication.

        Returns ``(vault_id, active_key_id, wrapper, vek)``.
        """
        self.throttle.check()
        try:
            vault_id, active_key_id = self._vault_context()
            wrapper = self.wrappers.get("password")
            if wrapper is None:
                raise AuthenticationError("The vault is not initialized or is damaged.")
            password_bytes = self._password_secret(current_password)
            config = KdfConfig.from_json(wrapper.kdf_json)
            kek = derive_kek(password_bytes, wrapper.salt, config)
            vek = unwrap_vek(
                wrapper.wrapped_key,
                wrapper.nonce,
                kek,
                vault_id=vault_id,
                wrapper_id=wrapper.wrapper_id,
                purpose=wrapper.purpose,
                config=config,
            )
        except (CipherNestError, ValueError, UnicodeError):
            self.throttle.register_failure()
            self._safe_event("unlock_failure", {"method": "password", "context": "reauth"})
            raise AuthenticationError(
                "Current master password is incorrect or the vault is damaged."
            ) from None
        self.throttle.register_success()
        return vault_id, active_key_id, wrapper, vek

    def verify_password(self, current_password: str) -> None:
        """Re-authenticate the current master password without changing session state."""
        self._verify_password_internal(current_password)

    def change_password(self, current_password: str, new_password: str) -> None:
        """Change the master password by rewrapping the same VEK with a fresh salt."""
        vault_id, _active, wrapper, vek = self._verify_password_internal(current_password)
        if new_password == current_password:
            raise ValidationError("The new master password must be different from the current one.")
        ensure_master_password(new_password)
        config = self.kdf_config_factory()
        salt = secrets.token_bytes(config.salt_len)
        kek = derive_kek(new_password.encode("utf-8"), salt, config)
        nonce, wrapped = wrap_vek(
            vek,
            kek,
            vault_id=vault_id,
            wrapper_id="password",
            purpose="password",
            config=config,
        )
        updated = WrapperRow(
            wrapper_id="password",
            purpose="password",
            kdf_json=config.to_json(),
            salt=salt,
            nonce=nonce,
            wrapped_key=wrapped,
            created_at=wrapper.created_at,
            updated_at=now_iso(),
        )
        with self.db.transaction():
            self.wrappers.upsert(updated)
        self._safe_event("password_changed", {})

    def regenerate_recovery(self, current_password: str) -> str:
        """Create and store a new recovery wrapper over the same VEK; returns the new key once."""
        vault_id, _active, wrapper, vek = self._verify_password_internal(current_password)
        recovery_key = generate_recovery_key()
        normalized = normalize_recovery_key(recovery_key)
        config = self.kdf_config_factory()
        salt = secrets.token_bytes(config.salt_len)
        kek = derive_kek(normalized.encode("ascii"), salt, config)
        nonce, wrapped = wrap_vek(
            vek,
            kek,
            vault_id=vault_id,
            wrapper_id="recovery",
            purpose="recovery",
            config=config,
        )
        now = now_iso()
        updated = WrapperRow(
            wrapper_id="recovery",
            purpose="recovery",
            kdf_json=config.to_json(),
            salt=salt,
            nonce=nonce,
            wrapped_key=wrapped,
            created_at=wrapper.created_at if wrapper else now,
            updated_at=now,
        )
        with self.db.transaction():
            self.wrappers.upsert(updated)
        self._safe_event("recovery_regenerated", {})
        return recovery_key

    def reset_password_with_recovery(self, recovery_key: str, new_password: str) -> KeyManager:
        """Reset the master password using the recovery key and unlock the vault."""
        self.throttle.check()
        ensure_master_password(new_password, recovery_key=recovery_key)
        try:
            vault_id, active_key_id = self._vault_context()
            wrapper_r = self.wrappers.get("recovery")
            if wrapper_r is None:
                raise AuthenticationError("The vault is not initialized or is damaged.")
            recovery_bytes, _normalized = self._recovery_secret(recovery_key)
            config_r = KdfConfig.from_json(wrapper_r.kdf_json)
            kek_r = derive_kek(recovery_bytes, wrapper_r.salt, config_r)
            vek = unwrap_vek(
                wrapper_r.wrapped_key,
                wrapper_r.nonce,
                kek_r,
                vault_id=vault_id,
                wrapper_id=wrapper_r.wrapper_id,
                purpose=wrapper_r.purpose,
                config=config_r,
            )
            km = self._build_key_manager(vault_id, vek, active_key_id)
        except (CipherNestError, ValueError, UnicodeError):
            self.throttle.register_failure()
            self._safe_event("unlock_failure", {"method": "recovery", "context": "reset"})
            raise AuthenticationError("Incorrect recovery key or damaged vault.") from None

        current = self.kdf_config_factory()
        now = now_iso()
        salt_p = secrets.token_bytes(current.salt_len)
        kek_p = derive_kek(new_password.encode("utf-8"), salt_p, current)
        nonce_p, wrapped_p = wrap_vek(
            vek,
            kek_p,
            vault_id=vault_id,
            wrapper_id="password",
            purpose="password",
            config=current,
        )
        now_wrapper = WrapperRow(
            wrapper_id="password",
            purpose="password",
            kdf_json=current.to_json(),
            salt=salt_p,
            nonce=nonce_p,
            wrapped_key=wrapped_p,
            created_at=now,
            updated_at=now,
        )
        upgraded_recovery: WrapperRow | None = None
        if config_r != current:
            salt_r = secrets.token_bytes(current.salt_len)
            kek_r_new = derive_kek(recovery_bytes, salt_r, current)
            nonce_r, wrapped_r = wrap_vek(
                vek,
                kek_r_new,
                vault_id=vault_id,
                wrapper_id="recovery",
                purpose="recovery",
                config=current,
            )
            upgraded_recovery = WrapperRow(
                wrapper_id="recovery",
                purpose="recovery",
                kdf_json=current.to_json(),
                salt=salt_r,
                nonce=nonce_r,
                wrapped_key=wrapped_r,
                created_at=wrapper_r.created_at,
                updated_at=now,
            )
        try:
            with self.db.transaction():
                self.wrappers.upsert(now_wrapper)
                if upgraded_recovery is not None:
                    self.wrappers.upsert(upgraded_recovery)
        except Exception:
            km.lock()
            raise
        self.throttle.register_success()
        self._safe_event("recovery_reset", {})
        return km

    def wrapper_kdf_json(self, purpose: str) -> str | None:
        """Expose stored KDF JSON for diagnostics/tests (contains no secret)."""
        wrapper = self.wrappers.get(purpose)
        return wrapper.kdf_json if wrapper else None

    def reset_throttle(self) -> None:
        """Clear in-memory throttle state (used by tests or after app restart)."""
        with contextlib.suppress(Exception):
            self.throttle.reset()
