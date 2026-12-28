"""End-to-end plaintext non-disclosure scan across every vault artifact on disk.

Sensitive markers are placed in every supported record type, settings, an attachment, and
logs. The test then asserts none of the markers (UTF-8 or UTF-16LE) appear anywhere in the
data directory, SQLite/WAL sidecars, logs, automatic snapshots, or manual encrypted backups.
"""

from __future__ import annotations

import base64
import contextlib
import logging
import uuid
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from ciphernest.core.constants import BACKUP_MAGIC
from ciphernest.core.errors import AuthenticationError
from ciphernest.models.totp import TotpConfig
from ciphernest.models.vault import CustomField, VaultRecord
from ciphernest.services.controller import ApplicationController
from ciphernest.utils.logging import LOGGER_NAME, configure_logging
from ciphernest.utils.timeutil import utc_now

pytestmark = pytest.mark.security

# Mirrors tests/conftest.py; imported values would require a tests package.
TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
TEST_BACKUP_PASSPHRASE = "Quartz!Harbor78#Lantern"

TITLE_MARKER = "Zx9SecretTitleMarker"
USER_MARKER = "Zx9SecretUserMarker"
PASSWORD_MARKER = "Zx9SecretPasswordMarker!"
URL_MARKER = "zx9-secret-url-marker.example"
NOTE_MARKER = "Zx9SecretNoteBodyMarker"
TAG_MARKER = "Zx9SecretTagMarker"
CUSTOM_LABEL_MARKER = "Zx9SecretCustomLabel"
CUSTOM_VALUE_MARKER = "Zx9SecretCustomValue"
ATTACHMENT_MARKER = "Zx9AttachmentPlaintextMarker"
CARDHOLDER_MARKER = "Zx9CardholderMarker"
CARD_NUMBER_MARKER = "4000001234567890"
CARD_EXPIRY_MARKER = "Zx9ExpiryMarker-12/2099"
CARD_CVV_MARKER = "Zx9CvvMarker-739"
IDENTITY_MARKER = "Zx9IdentityFullNameMarker"
ADDRESS_MARKER = "Zx9IdentityAddressMarker"
TOTP_ISSUER_MARKER = "Zx9TotpIssuerMarker"
TOTP_ACCOUNT_MARKER = "Zx9TotpAccountMarker"
TOTP_SECRET_MARKER = base64.b32encode(b"zx9-totp-secret-material-32bytes").decode("ascii")
MASTER_PASSWORD_MARKER = TEST_PASSWORD
BACKUP_PASSPHRASE_MARKER = TEST_BACKUP_PASSPHRASE


@contextlib.contextmanager
def capture_logs(log_dir: Path) -> Iterator[None]:
    """Configure the app logger for the duration of the test and restore it afterwards."""
    logger = logging.getLogger(LOGGER_NAME)
    original_handlers = list(logger.handlers)
    original_level = logger.level
    original_propagate = logger.propagate
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    try:
        configure_logging(log_dir)
        yield
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        for handler in original_handlers:
            logger.addHandler(handler)
        logger.setLevel(original_level)
        logger.propagate = original_propagate


def secrets_to_scan(recovery_key: str) -> list[str]:
    """Every sensitive value loaded into the vault, including formatting variants."""
    return [
        TITLE_MARKER,
        USER_MARKER,
        PASSWORD_MARKER,
        URL_MARKER,
        NOTE_MARKER,
        TAG_MARKER,
        CUSTOM_LABEL_MARKER,
        CUSTOM_VALUE_MARKER,
        ATTACHMENT_MARKER,
        CARDHOLDER_MARKER,
        CARD_NUMBER_MARKER,
        CARD_EXPIRY_MARKER,
        CARD_CVV_MARKER,
        IDENTITY_MARKER,
        ADDRESS_MARKER,
        TOTP_ISSUER_MARKER,
        TOTP_ACCOUNT_MARKER,
        TOTP_SECRET_MARKER,
        MASTER_PASSWORD_MARKER,
        BACKUP_PASSPHRASE_MARKER,
        recovery_key,
        recovery_key.replace("-", ""),
    ]


def assert_no_markers(data: bytes, secrets: list[str], *, source: str) -> None:
    for secret in secrets:
        for encoding in ("utf-8", "utf-16-le"):
            needle = secret.encode(encoding)
            assert needle not in data, f"{source} leaked {secret!r} ({encoding})"


def scan_tree(root: Path, secrets: list[str]) -> int:
    scanned = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        assert_no_markers(path.read_bytes(), secrets, source=str(path))
        scanned += 1
    return scanned


def scan_auto_snapshot(snapshot: Path, secrets: list[str]) -> None:
    assert snapshot.suffix == ".cnauto"
    with zipfile.ZipFile(snapshot) as archive:
        names = archive.namelist()
        assert "manifest.json" in names
        assert "vault.sqlite3" in names
        for info in archive.infolist():
            assert_no_markers(info.filename.encode("utf-8"), secrets, source="auto zip name")
            assert_no_markers(
                archive.read(info), secrets, source=f"{snapshot.name}:{info.filename}"
            )


def build_records() -> tuple[VaultRecord, VaultRecord, VaultRecord, VaultRecord, VaultRecord]:
    now = utc_now()

    def record(record_type: str, title: str, **fields: object) -> VaultRecord:
        return VaultRecord(
            id=str(uuid.uuid4()),
            type=record_type,  # type: ignore[arg-type]
            title=title,
            created_at=now,
            updated_at=now,
            **fields,  # type: ignore[arg-type]
        )

    login = record(
        "login",
        TITLE_MARKER,
        username=USER_MARKER,
        password=PASSWORD_MARKER,
        url=f"https://{URL_MARKER}/login",
        notes=NOTE_MARKER,
        tags=[TAG_MARKER],
        favorite=True,
        custom_fields=[
            CustomField(label=CUSTOM_LABEL_MARKER, value=CUSTOM_VALUE_MARKER, concealed=True)
        ],
    )
    note = record("note", "Zx9NoteTitleMarker", body=f"{NOTE_MARKER}\nsecond line")
    card = record(
        "card",
        "Zx9CardTitleMarker",
        cardholder=CARDHOLDER_MARKER,
        card_number=CARD_NUMBER_MARKER,
        card_expiry=CARD_EXPIRY_MARKER,
        card_cvv=CARD_CVV_MARKER,
    )
    identity = record(
        "identity",
        "Zx9IdentityTitleMarker",
        full_name=IDENTITY_MARKER,
        address=ADDRESS_MARKER,
        email="zx9-identity@example.test",
    )
    totp_record = record(
        "totp",
        "Zx9TotpTitleMarker",
        totp=TotpConfig(
            secret=TOTP_SECRET_MARKER,
            issuer=TOTP_ISSUER_MARKER,
            account=TOTP_ACCOUNT_MARKER,
        ),
    )
    return login, note, card, identity, totp_record


class TestPlaintextNonDisclosure:
    def test_no_plaintext_secret_in_any_vault_artifact(
        self,
        unlocked_controller: ApplicationController,
        recovery_key: str,
        tmp_path: Path,
    ) -> None:
        controller = unlocked_controller
        secrets = secrets_to_scan(recovery_key)
        backups_dir = tmp_path / "manual-backups"
        backups_dir.mkdir()

        with capture_logs(controller.paths.logs_dir):
            vault = controller.require_session().vault
            login, note, card, identity, totp_record = build_records()
            for record in (login, note, card, identity, totp_record):
                vault.create_record(record)

            attachment_source = tmp_path / "attachment-source.bin"
            attachment_source.write_bytes((ATTACHMENT_MARKER.encode("ascii") + b"\x00\xff") * 1024)
            descriptor = vault.add_attachment(login.id, attachment_source)
            assert descriptor.id

            controller.update_settings(
                auto_backup_enabled=True,
                auto_backup_interval_hours=24,
                auto_backup_rotation=7,
                breach_check_enabled=False,
                backup_directory=str(backups_dir),
            )

            # Rotate the data key so both original and re-encrypted variants are exercised.
            summary = controller.rotate_data_key(TEST_PASSWORD)
            assert summary.records_reencrypted == 5
            assert summary.attachments_reencrypted == 1

            manual_backup = controller.create_backup(
                TEST_BACKUP_PASSPHRASE,
                tmp_path / "manual-export.cnbak",
                confirm=TEST_BACKUP_PASSPHRASE,
            )
            controller.create_snapshot_now()

            # Lock, fail an unlock attempt, then unlock and export explicitly to verify the
            # attachment remained readable without ever writing plaintext into the data dir.
            controller.lock(reason="manual")
            with pytest.raises(AuthenticationError):
                controller.unlock("WrongPassphrase!9876")
            controller.unlock(TEST_PASSWORD)
            exported = tmp_path / "explicit-export.bin"
            controller.require_session().vault.export_attachment(login.id, descriptor.id, exported)
            assert ATTACHMENT_MARKER.encode("ascii") in exported.read_bytes()

            # Scan while the database and WAL are still open, then lock again.
            controller.lock(reason="manual")

        assert controller.db.is_open
        scanned_while_open = scan_tree(controller.paths.data_dir, secrets)
        assert scanned_while_open >= 3

        controller.shutdown()
        scanned_after_close = scan_tree(controller.paths.data_dir, secrets)
        assert scanned_after_close >= 3
        assert (controller.paths.logs_dir / "ciphernest.log").is_file()

        # Manual backup: encrypted stream header and no cleartext markers anywhere.
        raw_backup = manual_backup.read_bytes()
        assert raw_backup.startswith(BACKUP_MAGIC)
        assert raw_backup[:16] != b"PK\x03\x04"
        assert_no_markers(raw_backup, secrets, source=manual_backup.name)

        # Automatic snapshots: a ZIP whose members are themselves encrypted/opaque.
        auto_snapshots = sorted(backups_dir.glob("*.cnauto"))
        assert auto_snapshots, "expected at least one automatic snapshot on disk"
        for auto_snapshot in auto_snapshots:
            scan_auto_snapshot(auto_snapshot, secrets)

        # Backup destination configured through settings must not contain stray plaintext.
        scan_tree(backups_dir, secrets)

        # The only plaintext copies are the explicit source and explicit export outside the
        # application data directory.
        assert ATTACHMENT_MARKER.encode("ascii") in attachment_source.read_bytes()
