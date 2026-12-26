"""Encrypted vault settings (security preferences) keyed from the stable VEK."""

from __future__ import annotations

import secrets

from ciphernest.core.constants import NONCE_BYTES, SETTINGS_FORMAT_VERSION
from ciphernest.core.errors import FormatError, IntegrityError, ValidationError, VaultLockedError
from ciphernest.database.database import Database
from ciphernest.database.repositories import (
    AppSettingsRepository,
    EncryptedSettingsRow,
    SettingsRepository,
)
from ciphernest.models.settings import VaultSettings
from ciphernest.security.aead import canonical_json_bytes, decrypt_aead, encrypt_aead
from ciphernest.security.keys import KeyManager, settings_aad

MAX_SETTINGS_JSON_BYTES = 64 * 1024


class SettingsService:
    """Loads and saves the encrypted ``vault_settings`` blob for an unlocked session."""

    def __init__(self, db: Database, key_manager: KeyManager) -> None:
        self.db = db
        self._km = key_manager
        self._repo = SettingsRepository(db)
        self._cached: VaultSettings | None = None

    def _require_unlocked(self) -> KeyManager:
        if self._km.is_locked:
            raise VaultLockedError()
        return self._km

    def _encode(self, settings: VaultSettings) -> EncryptedSettingsRow:
        km = self._require_unlocked()
        payload = canonical_json_bytes(settings.model_dump(mode="json"))
        key = km.settings_key()
        nonce = secrets.token_bytes(NONCE_BYTES)
        ciphertext = encrypt_aead(key, nonce, payload, settings_aad(km.vault_id))
        return EncryptedSettingsRow(
            format_version=SETTINGS_FORMAT_VERSION,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def save(self, settings: VaultSettings) -> None:
        """Encrypt and persist settings. Call inside an outer transaction for atomicity."""
        validated = VaultSettings.model_validate(settings.model_dump(mode="json"))
        row = self._encode(validated)
        self._repo.upsert(row)
        self._cached = validated.model_copy(deep=True)

    def load(self) -> VaultSettings:
        """Decrypt and validate settings; writes defaults on first use."""
        km = self._require_unlocked()
        row = self._repo.get()
        if row is None:
            defaults = VaultSettings()
            self.save(defaults)
            return defaults.model_copy(deep=True)
        if row.format_version != SETTINGS_FORMAT_VERSION:
            raise FormatError("Unsupported vault settings format.")
        if len(row.ciphertext) > MAX_SETTINGS_JSON_BYTES + 16:
            raise IntegrityError("Vault settings failed their integrity check.")
        plaintext = decrypt_aead(
            km.settings_key(),
            row.nonce,
            row.ciphertext,
            settings_aad(km.vault_id, row.format_version),
        )
        if len(plaintext) > MAX_SETTINGS_JSON_BYTES:
            raise FormatError("Vault settings are too large.")
        try:
            settings = VaultSettings.model_validate_json(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise FormatError("Vault settings are invalid.") from exc
        self._cached = settings.model_copy(deep=True)
        return settings

    def current(self) -> VaultSettings:
        """Return a copy of cached settings, loading them if necessary."""
        if self._cached is None:
            return self.load()
        return self._cached.model_copy(deep=True)

    def update(self, **changes: object) -> VaultSettings:
        """Validate, encrypt, and persist changed settings; returns a copy."""
        current = self.current()
        data = current.model_dump(mode="json")
        data.update(changes)
        try:
            updated = VaultSettings.model_validate(data)
        except ValueError as exc:
            raise FormatError("One or more settings values are not valid.") from exc
        self.save(updated)
        return updated.model_copy(deep=True)

    def clear(self) -> None:
        """Drop cached settings plaintext (called on lock)."""
        self._cached = None


VALID_THEMES = ("dark", "light", "system")


class AppPreferences:
    """Non-sensitive plaintext UI preferences stored in ``app_settings``."""

    def __init__(self, db: Database) -> None:
        self.repo = AppSettingsRepository(db)

    def get_theme(self) -> str:
        value = self.repo.get("theme", "dark")
        return value if value in VALID_THEMES else "dark"

    def set_theme(self, theme: str) -> None:
        if theme not in VALID_THEMES:
            raise ValidationError("Choose Dark, Light, or System theme.")
        self.repo.set("theme", theme)

    def get_minimize_to_tray(self) -> bool:
        return self.repo.get("minimize_to_tray", "false") == "true"

    def set_minimize_to_tray(self, enabled: bool) -> None:
        self.repo.set("minimize_to_tray", "true" if enabled else "false")

    def get_autostart_enabled(self) -> bool:
        return self.repo.get("autostart_enabled", "false") == "true"

    def set_autostart_enabled(self, enabled: bool) -> None:
        self.repo.set("autostart_enabled", "true" if enabled else "false")
