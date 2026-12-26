"""Authentication lifecycle tests: setup, unlock, throttle, recovery, re-auth, KDF upgrade."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from ciphernest.core.errors import (
    AuthenticationError,
    ThrottleError,
    ValidationError,
    VaultLockedError,
)
from ciphernest.database.database import Database
from ciphernest.security.kdf import KdfConfig
from ciphernest.security.recovery import generate_recovery_key
from ciphernest.services.auth import AuthService
from ciphernest.services.controller import ApplicationController

TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
TEST_PASSWORD_2 = "Quartz!Harbor78#Lantern"


class TestSetupAndUnlock:
    def test_new_data_dir_starts_locked_without_vault(
        self, controller: ApplicationController
    ) -> None:
        assert controller.started
        assert not controller.has_vault()
        assert not controller.has_complete_vault()
        assert not controller.is_unlocked
        assert controller.session is None
        with pytest.raises(VaultLockedError):
            controller.require_session()

    def test_setup_creates_unlocked_vault(
        self, controller: ApplicationController, recovery_key: str
    ) -> None:
        controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, recovery_key)
        assert controller.is_unlocked
        assert controller.has_vault()
        assert controller.has_complete_vault()
        session = controller.require_session()
        assert session.vault.all_records() == []
        assert session.settings.auto_lock_minutes == 5
        assert session.settings.breach_check_enabled is False
        kinds = [event.event_type for event in controller.recent_events(10)]
        assert "vault_created" in kinds

    def test_setup_rejects_weak_or_mismatched_password(
        self, controller: ApplicationController, recovery_key: str
    ) -> None:
        with pytest.raises(ValidationError):
            controller.setup_vault("password", "password", recovery_key)
        assert not controller.has_vault()
        with pytest.raises(ValidationError):
            controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD + "x", recovery_key)
        assert not controller.has_vault()
        with pytest.raises(ValidationError):
            controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, "not-a-recovery-key")
        assert not controller.has_vault()

    def test_cannot_setup_twice(
        self, unlocked_controller: ApplicationController, recovery_key: str
    ) -> None:
        with pytest.raises(ValidationError):
            unlocked_controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, recovery_key)
        unlocked_controller.lock()
        with pytest.raises(ValidationError):
            unlocked_controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, recovery_key)

    def test_lock_clears_session_and_unlock_restores_data(
        self, unlocked_controller: ApplicationController
    ) -> None:
        vault = unlocked_controller.require_session().vault
        record = make_login(vault, "Persisted")
        unlocked_controller.lock()
        assert not unlocked_controller.is_unlocked
        assert unlocked_controller.session is None
        with pytest.raises(VaultLockedError):
            unlocked_controller.require_session()
        unlocked_controller.unlock(TEST_PASSWORD)
        assert unlocked_controller.is_unlocked
        restored = unlocked_controller.require_session().vault.get_record(record.id)
        assert restored is not None
        assert restored.title == "Persisted"
        assert restored.password == "s3cret-value"

    def test_unlock_rejects_wrong_password_and_unknown_method(
        self, unlocked_controller: ApplicationController
    ) -> None:
        unlocked_controller.lock()
        with pytest.raises(AuthenticationError):
            unlocked_controller.unlock("wrong password entirely")
        assert not unlocked_controller.is_unlocked
        with pytest.raises(ValueError):
            unlocked_controller.unlock(TEST_PASSWORD, method="pin")  # type: ignore[arg-type]
        unlocked_controller.unlock(TEST_PASSWORD)
        assert unlocked_controller.is_unlocked

    def test_cannot_unlock_when_already_unlocked(
        self, unlocked_controller: ApplicationController
    ) -> None:
        with pytest.raises(ValidationError):
            unlocked_controller.unlock(TEST_PASSWORD)
        with pytest.raises(ValidationError):
            unlocked_controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, generate_recovery_key())

    def test_unlock_with_recovery_key(
        self, unlocked_controller: ApplicationController, recovery_key: str
    ) -> None:
        make_login(unlocked_controller.require_session().vault, "Recovered")
        unlocked_controller.lock()
        # Recovery keys are accepted with lowercase/spaces as well.
        messy = "  " + recovery_key.lower().replace("-", " ") + " "
        unlocked_controller.unlock(messy, method="recovery")
        assert unlocked_controller.is_unlocked
        titles = [r.title for r in unlocked_controller.require_session().vault.all_records()]
        assert titles == ["Recovered"]

    def test_unlock_failure_records_event_without_secret(
        self, unlocked_controller: ApplicationController
    ) -> None:
        unlocked_controller.lock()
        with pytest.raises(AuthenticationError):
            unlocked_controller.unlock("SuperSecretWrongGuess!1")
        events = unlocked_controller.recent_events(10)
        assert events[0].event_type == "unlock_failure"
        assert events[0].metadata.get("method") == "password"
        assert "SuperSecretWrongGuess" not in str(events[0].metadata)


class TestThrottle:
    def test_third_failure_triggers_incremental_delay(
        self,
        controller_factory: Callable[..., ApplicationController],
        recovery_key: str,
        clock: object,
    ) -> None:
        controller = controller_factory()
        controller.start()
        controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, recovery_key)
        controller.lock()
        advance = clock.advance  # type: ignore[attr-defined]
        for _ in range(2):
            with pytest.raises(AuthenticationError):
                controller.unlock("definitely wrong")
        assert controller.auth.throttle.failures == 2
        with pytest.raises(AuthenticationError):
            controller.unlock("definitely wrong")
        # Third failure sets a 1 second delay.
        with pytest.raises(ThrottleError) as excinfo:
            controller.unlock(TEST_PASSWORD)
        assert excinfo.value.retry_after_seconds == 1
        advance(1)
        controller.unlock(TEST_PASSWORD)
        assert controller.is_unlocked
        assert controller.auth.throttle.failures == 0

    def test_throttle_backoff_caps_at_thirty_seconds(self, clock: object) -> None:
        from ciphernest.services.auth import AuthThrottle

        throttle = AuthThrottle(clock=clock)  # type: ignore[arg-type]
        for _ in range(2):
            throttle.register_failure()
        expected = [1, 2, 4, 8, 16, 30, 30]
        for delay in expected:
            throttle.register_failure()
            with pytest.raises(ThrottleError):
                throttle.check()
            clock.advance(delay - 0.1)  # type: ignore[attr-defined]
            with pytest.raises(ThrottleError):
                throttle.check()
            clock.advance(0.1)  # type: ignore[attr-defined]
            throttle.check()
        throttle.register_success()
        assert throttle.failures == 0
        throttle.check()


class TestReauthAndCredentials:
    def test_verify_password(self, unlocked_controller: ApplicationController) -> None:
        unlocked_controller.verify_password(TEST_PASSWORD)
        with pytest.raises(AuthenticationError):
            unlocked_controller.verify_password("wrong-password-here")
        assert unlocked_controller.is_unlocked

    def test_change_password_keeps_data_and_recovery(
        self, unlocked_controller: ApplicationController, recovery_key: str
    ) -> None:
        vault = unlocked_controller.require_session().vault
        record = make_login(vault, "Persistent")
        unlocked_controller.change_password(TEST_PASSWORD, TEST_PASSWORD_2, TEST_PASSWORD_2)
        assert unlocked_controller.is_unlocked
        unlocked_controller.lock()
        with pytest.raises(AuthenticationError):
            unlocked_controller.unlock(TEST_PASSWORD)
        unlocked_controller.unlock(TEST_PASSWORD_2)
        assert unlocked_controller.require_session().vault.get_record(record.id) is not None
        unlocked_controller.lock()
        unlocked_controller.unlock(recovery_key, method="recovery")
        assert unlocked_controller.require_session().vault.get_record(record.id) is not None

    def test_change_password_validation(self, unlocked_controller: ApplicationController) -> None:
        with pytest.raises(AuthenticationError):
            unlocked_controller.change_password("wrong", TEST_PASSWORD_2, TEST_PASSWORD_2)
        with pytest.raises(ValidationError):
            unlocked_controller.change_password(TEST_PASSWORD, TEST_PASSWORD, TEST_PASSWORD)
        with pytest.raises(ValidationError):
            unlocked_controller.change_password(TEST_PASSWORD, "weak", "weak")
        with pytest.raises(ValidationError):
            unlocked_controller.change_password(TEST_PASSWORD, TEST_PASSWORD_2, "mismatch")
        # Current password still valid after all the failures.
        unlocked_controller.verify_password(TEST_PASSWORD)

    def test_regenerate_recovery_key_invalidates_old_key(
        self, unlocked_controller: ApplicationController, recovery_key: str
    ) -> None:
        new_key = unlocked_controller.regenerate_recovery_key(TEST_PASSWORD)
        assert new_key != recovery_key
        unlocked_controller.lock()
        with pytest.raises(AuthenticationError):
            unlocked_controller.unlock(recovery_key, method="recovery")
        unlocked_controller.unlock(new_key, method="recovery")
        assert unlocked_controller.is_unlocked

    def test_reset_password_with_recovery_unlocks_and_swaps_password(
        self, unlocked_controller: ApplicationController, recovery_key: str
    ) -> None:
        vault = unlocked_controller.require_session().vault
        record = make_login(vault, "After Reset")
        unlocked_controller.lock()
        with pytest.raises(AuthenticationError):
            unlocked_controller.reset_password_with_recovery(
                generate_recovery_key(), TEST_PASSWORD_2, TEST_PASSWORD_2
            )
        unlocked_controller.reset_password_with_recovery(
            recovery_key, TEST_PASSWORD_2, TEST_PASSWORD_2
        )
        assert unlocked_controller.is_unlocked
        assert unlocked_controller.require_session().vault.get_record(record.id) is not None
        unlocked_controller.lock()
        with pytest.raises(AuthenticationError):
            unlocked_controller.unlock(TEST_PASSWORD)
        unlocked_controller.unlock(TEST_PASSWORD_2)
        # Recovery key remains valid after the reset.
        unlocked_controller.lock()
        unlocked_controller.unlock(recovery_key, method="recovery")
        assert unlocked_controller.is_unlocked

    def test_reset_password_validation(
        self, unlocked_controller: ApplicationController, recovery_key: str
    ) -> None:
        with pytest.raises(ValidationError):
            unlocked_controller.reset_password_with_recovery(recovery_key, "weak", "weak")


def make_login(vault: object, title: str) -> object:
    """Create a login record through the service (helper shared by integration tests)."""
    import uuid

    from ciphernest.models.vault import VaultRecord
    from ciphernest.utils.timeutil import utc_now

    now = utc_now()
    record = VaultRecord(
        id=str(uuid.uuid4()),
        type="login",
        title=title,
        username="alice",
        password="s3cret-value",
        url="https://example.com",
        created_at=now,
        updated_at=now,
    )
    return vault.create_record(record)  # type: ignore[attr-defined]


class TestKdfUpgrade:
    def test_successful_unlock_upgrades_old_wrapper_parameters(
        self, paths: object, recovery_key: str
    ) -> None:
        from ciphernest.platform.paths import AppPaths

        assert isinstance(paths, AppPaths)
        old_config = KdfConfig(memory_kib=8192, iterations=1, parallelism=1)
        new_config = KdfConfig(memory_kib=16384, iterations=2, parallelism=1)
        db = Database(paths.db_path)
        db.open()
        try:
            AuthService(db, kdf_config_factory=lambda: old_config).setup(
                TEST_PASSWORD, recovery_key
            )
            service = AuthService(db, kdf_config_factory=lambda: new_config)
            assert service.wrapper_kdf_json("password") == old_config.to_json()
            km = service.unlock(TEST_PASSWORD)
            km.lock()
            assert service.wrapper_kdf_json("password") == new_config.to_json()
            # Recovery wrapper upgrades only when it is used.
            assert service.wrapper_kdf_json("recovery") == old_config.to_json()
            km = service.unlock(recovery_key, method="recovery")
            km.lock()
            assert service.wrapper_kdf_json("recovery") == new_config.to_json()
            # Both wrappers still unlock after upgrading.
            km = service.unlock(TEST_PASSWORD)
            km.lock()
            km = service.unlock(recovery_key, method="recovery")
            km.lock()
        finally:
            db.close()
