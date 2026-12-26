"""Application lifecycle controller and single unlocked-session ownership."""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from ciphernest.core.constants import APP_VERSION
from ciphernest.core.errors import (
    CipherNestError,
    DatabaseError,
    ValidationError,
    VaultLockedError,
)
from ciphernest.database.database import Database
from ciphernest.database.repositories import SecurityEventRepository, SecurityEventRow
from ciphernest.models.settings import VaultSettings
from ciphernest.platform.paths import AppPaths
from ciphernest.security.kdf import KdfConfig, current_kdf_config
from ciphernest.security.keys import KeyManager
from ciphernest.security.strength import ensure_master_password
from ciphernest.services.auth import AuthService, AuthThrottle
from ciphernest.services.backup import BackupInfo, BackupService, RestoreResult
from ciphernest.services.breach import BreachChecker, BreachReport
from ciphernest.services.clipboard import ClipboardManager
from ciphernest.services.import_export import (
    ImportSummary,
    export_logins_csv,
    export_vault_json,
    import_csv_file,
)
from ciphernest.services.security_audit import SecuritySummary, analyze_security
from ciphernest.services.settings import AppPreferences, SettingsService
from ciphernest.services.vault import RotationSummary, VaultService
from ciphernest.utils.logging import get_logger

_logger = get_logger("controller")


class UnlockedSession:
    """All in-memory state belonging to one unlocked vault session."""

    def __init__(self, db: Database, key_manager: KeyManager, attachments_dir: Path) -> None:
        self.key_manager = key_manager
        self.vault = VaultService(db, key_manager, attachments_dir)
        self.settings_service = SettingsService(db, key_manager)
        self.settings: VaultSettings = self.settings_service.load()

    def close(self) -> None:
        """Drop decrypted caches and zeroize in-memory key buffers (best effort)."""
        self.vault.clear()
        self.settings_service.clear()
        self.key_manager.lock()


class ApplicationController:
    """Single orchestration point used by the UI and integration tests."""

    def __init__(
        self,
        paths: AppPaths | None = None,
        *,
        kdf_config_factory: Callable[[], KdfConfig] = current_kdf_config,
        clock: Callable[[], float] = time.monotonic,
        clipboard: ClipboardManager | None = None,
        breach_checker: BreachChecker | None = None,
    ) -> None:
        self.paths = paths or AppPaths.resolve()
        self._kdf_config_factory = kdf_config_factory
        self.db = Database(self.paths.db_path)
        self.auth = AuthService(
            self.db,
            kdf_config_factory=kdf_config_factory,
            throttle=AuthThrottle(clock=clock),
        )
        self.backup = BackupService(self.db, self.paths, kdf_config_factory=kdf_config_factory)
        self.breach_checker = breach_checker or BreachChecker()
        self.clipboard = clipboard
        self.preferences = AppPreferences(self.db)
        self.events = SecurityEventRepository(self.db)
        self._session: UnlockedSession | None = None
        self._started = False

    # ------------------------------------------------------------------ lifecycle
    @property
    def started(self) -> bool:
        return self._started

    @property
    def session(self) -> UnlockedSession | None:
        return self._session

    @property
    def is_unlocked(self) -> bool:
        return self._session is not None and not self._session.key_manager.is_locked

    def start(self) -> None:
        """Recover any interrupted restore, open the database, and prepare services."""
        if self._started:
            return
        self.paths.ensure_layout()
        BackupService.recover_interrupted_restore(self.paths.data_dir)
        self.db.open()
        self._started = True
        _logger.info("CipherNest controller started.")

    def shutdown(self) -> None:
        """Lock any active session (creating a due snapshot first) and close the database."""
        if self._session is not None:
            self.lock(reason="exit")
        elif self.clipboard is not None:
            self.clipboard.lock()
        if self.db.is_open:
            self.db.close()
        if self._started:
            _logger.info("CipherNest controller stopped.")
        self._started = False

    def has_vault(self) -> bool:
        """True when any vault artifact exists (an unlock or restore is needed)."""
        if not self._started:
            return False
        return self.auth.vault_exists()

    def has_complete_vault(self) -> bool:
        """True when the vault is fully initialized and can be unlocked."""
        if not self._started:
            return False
        return self.auth.is_initialized()

    def require_session(self) -> UnlockedSession:
        """Return the active session or raise VaultLockedError / DatabaseError."""
        if not self._started:
            raise DatabaseError("The vault is not open.")
        session = self._session
        if session is None or session.key_manager.is_locked:
            raise VaultLockedError()
        return session

    def _activate_session(self, key_manager: KeyManager) -> None:
        try:
            session = UnlockedSession(self.db, key_manager, self.paths.attachments_dir)
        except Exception:
            key_manager.lock()
            raise
        self._session = session

    # ------------------------------------------------------------------ auth
    def setup_vault(self, password: str, confirm: str, recovery_key: str) -> None:
        """Create a new vault and open its first unlocked session."""
        if not self._started:
            raise DatabaseError("The vault is not open.")
        if self._session is not None:
            raise ValidationError("Lock the current vault before creating a new one.")
        key_manager = self.auth.setup(password, recovery_key, confirm=confirm)
        self._activate_session(key_manager)

    def unlock(self, secret: str, method: str = "password") -> None:
        """Unlock the vault with the master password or recovery key."""
        if not self._started:
            raise DatabaseError("The vault is not open.")
        if self._session is not None:
            raise ValidationError("The vault is already unlocked.")
        key_manager = self.auth.unlock(secret, method)
        self._activate_session(key_manager)

    def lock(self, reason: str = "manual", *, allow_snapshot: bool = True) -> None:
        """Clear secrets and return to the locked state; never raises."""
        try:
            if self._session is not None and allow_snapshot:
                self._auto_snapshot_safely()
            session = self._session
            self._session = None
            if session is not None:
                session.close()
            if self.clipboard is not None:
                self.clipboard.lock()
            if self._started:
                try:
                    self.events.append("vault_locked", {"reason": reason})
                except CipherNestError:
                    _logger.warning("Could not record vault lock event.")
                _logger.info("Vault locked: reason=%s", reason)
        except Exception:  # locking must always complete
            self._session = None
            _logger.exception("Unexpected error while locking; session cleared.")

    def verify_password(self, current_password: str) -> None:
        """Re-authenticate the master password for a sensitive action."""
        self.require_session()
        self.auth.verify_password(current_password)

    def change_password(self, current_password: str, new_password: str, confirm: str) -> None:
        """Change the master password after re-authenticating and policy checks."""
        self.require_session()
        ensure_master_password(new_password, confirm=confirm)
        self.auth.change_password(current_password, new_password)
        _logger.info("Master password changed.")

    def regenerate_recovery_key(self, current_password: str) -> str:
        """Regenerate the recovery key; the returned value must be shown only once."""
        self.require_session()
        recovery_key = self.auth.regenerate_recovery(current_password)
        _logger.info("Recovery key regenerated.")
        return recovery_key

    def reset_password_with_recovery(
        self,
        recovery_key: str,
        new_password: str,
        confirm: str,
    ) -> None:
        """Reset the master password with the recovery key and unlock the vault."""
        if not self._started:
            raise DatabaseError("The vault is not open.")
        if self._session is not None:
            self.lock(reason="recovery_reset", allow_snapshot=False)
        ensure_master_password(new_password, confirm=confirm, recovery_key=recovery_key)
        key_manager = self.auth.reset_password_with_recovery(recovery_key, new_password)
        self._activate_session(key_manager)
        _logger.info("Master password reset with recovery key.")

    def rotate_data_key(self, current_password: str) -> RotationSummary:
        """Re-authenticate and rotate the active data encryption key."""
        session = self.require_session()
        self.auth.verify_password(current_password)
        summary = session.vault.rotate_data_key()
        _logger.info(
            "Data key rotated: records=%d attachments=%d",
            summary.records_reencrypted,
            summary.attachments_reencrypted,
        )
        return summary

    # ------------------------------------------------------------------ settings
    def update_settings(self, **changes: object) -> VaultSettings:
        """Validate and persist encrypted vault settings, updating the cached copy."""
        session = self.require_session()
        updated = session.settings_service.update(**changes)
        session.settings = updated
        try:
            self.events.append("settings_updated", {"keys": sorted(changes.keys())})
        except CipherNestError:
            _logger.warning("Could not record settings update event.")
        return updated

    def set_autostart(self, enabled: bool) -> None:
        """Enable/disable OS sign-in autostart and remember the preference."""
        from ciphernest.platform import autostart

        autostart.set_autostart(enabled)
        self.preferences.set_autostart_enabled(enabled)

    def autostart_enabled(self) -> bool:
        return self.preferences.get_autostart_enabled()

    def recent_events(self, limit: int = 10) -> list[SecurityEventRow]:
        if not self._started:
            return []
        return self.events.recent(limit)

    # ------------------------------------------------------------------ analysis & breach
    def security_summary(self, *, now: datetime | None = None) -> SecuritySummary:
        """Run the local security audit over decrypted records."""
        session = self.require_session()
        return analyze_security(session.vault.all_records(), now=now)

    def run_breach_check(self) -> BreachReport:
        """Explicitly run the opt-in HIBP k-anonymity check on login passwords."""
        session = self.require_session()
        if not session.settings.breach_check_enabled:
            raise ValidationError(
                "Breach checking is off. Enable it first; CipherNest never contacts "
                "the network otherwise."
            )
        report = self.breach_checker.check_records(session.vault.filter_records("", "logins"))
        with contextlib.suppress(CipherNestError):
            self.events.append(
                "breach_check_completed",
                {"checked": report.checked, "breached": report.breached_count},
            )
        _logger.info(
            "Breach check completed: checked=%d breached=%d",
            report.checked,
            report.breached_count,
        )
        return report

    # ------------------------------------------------------------------ import/export
    def import_logins_csv(self, path: Path) -> ImportSummary:
        """Import logins from a bounded CSV file into the unlocked vault."""
        session = self.require_session()
        result = import_csv_file(Path(path), session.vault)
        with contextlib.suppress(CipherNestError):
            self.events.append(
                "csv_imported",
                {"imported": result.imported, "skipped": result.skipped},
            )
        _logger.info(
            "CSV import completed: imported=%d skipped=%d", result.imported, result.skipped
        )
        return result

    def export_logins_csv(self, path: Path, current_password: str) -> Path:
        """Re-authenticate, then export logins as warned plaintext CSV."""
        session = self.require_session()
        self.auth.verify_password(current_password)
        destination = export_logins_csv(session.vault.all_records(), Path(path))
        with contextlib.suppress(CipherNestError):
            self.events.append("export_created", {"format": "csv"})
        return destination

    def export_vault_json(self, path: Path, current_password: str) -> Path:
        """Re-authenticate, then export the full vault as warned plaintext JSON."""
        session = self.require_session()
        self.auth.verify_password(current_password)
        destination = export_vault_json(session.vault.all_records(), Path(path))
        with contextlib.suppress(CipherNestError):
            self.events.append("export_created", {"format": "json"})
        return destination

    # ------------------------------------------------------------------ backups
    def create_backup(
        self,
        passphrase: str,
        destination: Path,
        *,
        confirm: str | None = None,
    ) -> Path:
        """Create a passphrase-protected manual backup."""
        self.require_session()
        result = self.backup.create_manual_backup(passphrase, Path(destination), confirm=confirm)
        _logger.info("Manual backup created.")
        return result

    def create_snapshot_now(self) -> Path:
        """Create an automatic snapshot immediately (requires unlocked vault)."""
        session = self.require_session()
        result = self.backup.create_snapshot_now(session.settings)
        return result

    def maybe_auto_snapshot(self) -> Path | None:
        """Create a due automatic snapshot; errors are logged without secrets."""
        return self._auto_snapshot_safely()

    def _auto_snapshot_safely(self) -> Path | None:
        session = self._session
        if session is None or not self._started:
            return None
        try:
            created = self.backup.maybe_create_auto_snapshot(session.settings)
        except (CipherNestError, OSError) as exc:
            _logger.warning("Automatic snapshot skipped: %s", type(exc).__name__)
            return None
        if created is not None:
            _logger.info("Automatic snapshot saved.")
        return created

    def verify_backup(self, path: Path, passphrase: str | None = None) -> BackupInfo:
        """Validate a backup file without modifying the live vault (works while locked)."""
        return self.backup.inspect_backup(Path(path), passphrase)

    def restore_backup(self, path: Path, passphrase: str | None = None) -> RestoreResult:
        """Lock the session and replace the vault from a validated backup."""
        self.lock(reason="restore", allow_snapshot=False)
        result = self.backup.restore_backup(Path(path), passphrase)
        _logger.info("Vault restored; waiting for unlock with restored credentials.")
        return result

    # ------------------------------------------------------------------ info
    @property
    def version(self) -> str:
        return APP_VERSION
