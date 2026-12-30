"""Offline-by-default enforcement and opt-in k-anonymity request-audit tests."""

from __future__ import annotations

import socket
import urllib.request
import uuid

import pytest

from ciphernest.core.errors import ValidationError
from ciphernest.models.vault import VaultRecord
from ciphernest.security.recovery import generate_recovery_key
from ciphernest.services.breach import BreachChecker, hash_password_prefix
from ciphernest.services.controller import ApplicationController
from ciphernest.utils.timeutil import utc_now

pytestmark = pytest.mark.security

TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
TEST_BACKUP_PASSPHRASE = "Quartz!Harbor78#Lantern"


class NetworkBlocked(AssertionError):
    """Raised when application code unexpectedly tries to touch the network."""


def block_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    attempts: list[str] = []

    def deny(name: str):  # type: ignore[no-untyped-def]
        def blocked(*_args: object, **_kwargs: object) -> None:
            attempts.append(name)
            raise NetworkBlocked(f"unexpected network call: {name}")

        return blocked

    monkeypatch.setattr(socket.socket, "connect", deny("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", deny("socket.connect_ex"))
    monkeypatch.setattr(socket.socket, "sendto", deny("socket.sendto"))
    monkeypatch.setattr(socket, "create_connection", deny("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", deny("socket.getaddrinfo"))
    monkeypatch.setattr(urllib.request, "urlopen", deny("urllib.request.urlopen"))
    return attempts


def make_login(title: str, password: str) -> VaultRecord:
    now = utc_now()
    return VaultRecord(
        id=str(uuid.uuid4()),
        type="login",
        title=title,
        username="offline-user",
        password=password,
        url="https://example.test",
        created_at=now,
        updated_at=now,
    )


class TestOfflineByDefault:
    def test_full_local_lifecycle_never_attempts_network(
        self,
        controller_factory,  # type: ignore[no-untyped-def]
        tmp_path,  # type: ignore[no-untyped-def]
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        attempts = block_network(monkeypatch)
        controller: ApplicationController = controller_factory()
        controller.start()
        controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, generate_recovery_key())
        vault = controller.require_session().vault
        vault.create_record(make_login("Offline Login", "OfflinePassword!1"))
        vault.create_record(make_login("Second Login", "OfflinePassword!2"))

        settings = controller.update_settings(
            auto_lock_minutes=10,
            clipboard_timeout_seconds=45,
            auto_backup_enabled=True,
            breach_check_enabled=False,
        )
        assert settings.breach_check_enabled is False

        snapshot = controller.create_snapshot_now()
        backup = controller.create_backup(
            TEST_BACKUP_PASSPHRASE,
            tmp_path / "offline.cnbak",
            confirm=TEST_BACKUP_PASSPHRASE,
        )
        assert controller.verify_backup(backup, TEST_BACKUP_PASSPHRASE).vault_id
        assert controller.verify_backup(snapshot).kind == "auto"

        with pytest.raises(ValidationError, match="Breach checking is off"):
            controller.run_breach_check()

        controller.lock(reason="manual")
        controller.unlock(TEST_PASSWORD)
        assert controller.security_summary().total_logins == 2
        assert len(controller.require_session().vault.all_records()) == 2

        # Restore also works entirely offline.
        controller.restore_backup(backup, TEST_BACKUP_PASSPHRASE)
        controller.unlock(TEST_PASSWORD)
        assert len(controller.require_session().vault.all_records()) == 2
        controller.shutdown()

        assert attempts == []


class FakeResponse:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def read(self, limit: int = -1) -> bytes:
        return self._data if limit < 0 else self._data[:limit]


class TestOptInRequestAudit:
    def test_only_five_character_prefix_leaves_the_device(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        password = "P@ssw0rd-Only-In-Vault-42!"
        prefix, suffix = hash_password_prefix(password)
        body = (
            f"0000000000000000000000000000000000A:1\r\n"
            f"{suffix}:17\r\n"
            f"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:9\r\n"
        ).encode("ascii")
        captured: list[urllib.request.Request] = []

        def fake_urlopen(request: urllib.request.Request, timeout: float = 0) -> FakeResponse:
            assert timeout > 0
            captured.append(request)
            return FakeResponse(body)

        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
        checker = BreachChecker(timeout=7.5)
        assert checker.count_for_password(password) == 17

        assert len(captured) == 1
        request = captured[0]
        assert request.full_url == f"https://api.pwnedpasswords.com/range/{prefix}"
        assert request.get_method() == "GET"
        assert request.data is None
        assert len(prefix) == 5
        assert suffix not in request.full_url
        digest = prefix + suffix
        assert digest not in request.full_url
        assert password not in request.full_url
        headers = {key.lower(): value for key, value in request.header_items()}
        assert headers["add-padding"] == "true"
        assert headers["accept"] == "text/plain"
        assert headers["user-agent"] == "CipherNest/1.0.1"
        flattened = " ".join(
            [request.full_url, request.data.decode() if request.data else "", *headers.values()]
        )
        assert prefix in request.full_url
        assert suffix not in flattened
        assert password not in flattened
        assert digest not in flattened

    def test_opt_in_controller_check_issues_only_https_prefix_requests(
        self,
        unlocked_controller: ApplicationController,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        attempts = block_network(monkeypatch)
        vault = unlocked_controller.require_session().vault
        first_password = "Opt-In-Password-Alpha-2026!"
        second_password = "Opt-In-Password-Beta-2026!"
        vault.create_record(make_login("Alpha", first_password))
        vault.create_record(make_login("Beta", second_password))
        unlocked_controller.update_settings(breach_check_enabled=True)

        first_prefix, first_suffix = hash_password_prefix(first_password)
        second_prefix, second_suffix = hash_password_prefix(second_password)
        responses = {
            first_prefix: f"{first_suffix}:4\r\n".encode("ascii"),
            second_prefix: b"0000000000000000000000000000000000A:2\r\n",
        }
        captured: list[str] = []

        def fake_urlopen(request: urllib.request.Request, timeout: float = 0) -> FakeResponse:
            captured.append(request.full_url)
            assert request.full_url.startswith("https://api.pwnedpasswords.com/range/")
            tail = request.full_url.rsplit("/", 1)[1]
            assert len(tail) == 5 and all(ch in "0123456789ABCDEF" for ch in tail)
            return FakeResponse(responses[tail])

        monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
        report = unlocked_controller.run_breach_check()

        assert report.checked == 2
        assert report.prefixes_queried == len(set(captured)) == 2
        assert sorted(captured) == sorted(
            f"https://api.pwnedpasswords.com/range/{prefix}"
            for prefix in {first_prefix, second_prefix}
        )
        assert report.breached_count == 1
        assert report.findings[0].title == "Alpha"
        assert report.findings[0].count == 4
        assert all(first_password not in url and second_password not in url for url in captured)
        assert all(first_suffix not in url and second_suffix not in url for url in captured)
        # No raw socket activity occurred because the only transport was the fake urlopen.
        assert attempts == []
