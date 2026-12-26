"""Encrypted backup, automatic snapshot, validation, restore, and crash-recovery tests."""

from __future__ import annotations

import json
import uuid
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest

from ciphernest.core.constants import BACKUP_CHUNK_SIZE, BACKUP_MAGIC
from ciphernest.core.errors import (
    BackupAuthenticationError,
    BackupError,
    DatabaseError,
    ValidationError,
)
from ciphernest.models.vault import VaultRecord
from ciphernest.security.kdf import KdfConfig
from ciphernest.services.backup import (
    BackupService,
    backup_kind_for_path,
    parse_manifest,
    validate_and_extract_archive,
)
from ciphernest.services.controller import ApplicationController
from ciphernest.utils.timeutil import now_iso, utc_now

TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
TEST_BACKUP_PASSPHRASE = "Quartz!Harbor78#Lantern"


def add_login(
    controller: ApplicationController, title: str, password: str = "s3cret-value"
) -> VaultRecord:
    now = utc_now()
    return controller.require_session().vault.create_record(
        VaultRecord(
            id=str(uuid.uuid4()),
            type="login",
            title=title,
            username="alice",
            password=password,
            url="https://example.com",
            notes=f"notes for {title}",
            created_at=now,
            updated_at=now,
        )
    )


def titles(controller: ApplicationController) -> set[str]:
    return {record.title for record in controller.require_session().vault.all_records()}


def extract_zip_bytes(data: bytes, target: Path) -> None:
    target.mkdir()
    with zipfile.ZipFile(__import__("io").BytesIO(data)) as zf:
        for info in zf.infolist():
            zf.extract(info, target)


def zip_bytes(source: Path) -> bytes:
    return source.read_bytes()


def build_zip(path: Path, entries: dict[str, bytes], *, symlink_entry: str | None = None) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            if name == symlink_entry:
                info.external_attr = 0o120777 << 16
            zf.writestr(info, data)
    return path


class TestManualBackup:
    def test_create_and_verify_manual_backup(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        login = add_login(controller, "Backup Login", password="BACKUP-MARKER-PASSWORD")
        source = tmp_path / "secret.txt"
        source.write_bytes(b"BACKUP-ATTACHMENT-MARKER" * 100)
        controller.require_session().vault.add_attachment(login.id, source)
        vault_id = controller.auth.meta.get("vault_id")

        destination = controller.create_backup(
            TEST_BACKUP_PASSPHRASE,
            tmp_path / "vault-backup",
            confirm=TEST_BACKUP_PASSPHRASE,
        )
        # .cnbak suffix appended automatically.
        assert destination.name == "vault-backup.cnbak"
        raw = destination.read_bytes()
        assert raw.startswith(BACKUP_MAGIC)
        assert b"PK\x03\x04" not in raw[:1024]
        assert b"BACKUP-MARKER-PASSWORD" not in raw
        assert b"BACKUP-ATTACHMENT-MARKER" not in raw
        assert b"Backup Login" not in raw

        info = controller.verify_backup(destination, TEST_BACKUP_PASSPHRASE)
        assert info.kind == "manual"
        assert info.encrypted is True
        assert info.files_count == 2
        assert info.vault_id == vault_id
        assert info.archive_bytes > 0
        assert info.total_plaintext_bytes > 0

        # Verification works while locked and leaves the live vault untouched.
        controller.lock()
        info_locked = controller.verify_backup(destination, TEST_BACKUP_PASSPHRASE)
        assert info_locked.kind == "manual"
        assert not controller.is_unlocked

    def test_wrong_or_empty_passphrase_fails_cleanly(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "One")
        path = controller.create_backup(TEST_BACKUP_PASSPHRASE, tmp_path / "b.cnbak")
        for wrong in ("WrongPassphrase!9876", "", " ", None):
            with pytest.raises(BackupAuthenticationError):
                controller.verify_backup(path, wrong)

    def test_passphrase_policy_and_confirm(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        with pytest.raises(ValidationError):
            controller.create_backup("short", tmp_path / "weak.cnbak")
        with pytest.raises(ValidationError):
            controller.create_backup("password12345", tmp_path / "common.cnbak")
        with pytest.raises(ValidationError):
            controller.create_backup(
                TEST_BACKUP_PASSPHRASE,
                tmp_path / "mismatch.cnbak",
                confirm="DifferentPassphrase!98",
            )
        assert not any(tmp_path.glob("*.cnbak"))

    def test_tampered_backup_fails_authentication(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "Tamper")
        path = controller.create_backup(TEST_BACKUP_PASSPHRASE, tmp_path / "b.cnbak")
        raw = bytearray(path.read_bytes())
        raw[-40] ^= 0x01
        tampered = tmp_path / "tampered.cnbak"
        tampered.write_bytes(bytes(raw))
        with pytest.raises(BackupAuthenticationError):
            controller.verify_backup(tampered, TEST_BACKUP_PASSPHRASE)
        # Truncated file
        truncated = tmp_path / "truncated.cnbak"
        truncated.write_bytes(path.read_bytes()[:-10])
        with pytest.raises(BackupAuthenticationError):
            controller.verify_backup(truncated, TEST_BACKUP_PASSPHRASE)

    def test_malicious_kdf_header_parameters_rejected_before_derivation(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        # A CNBAK file advertising 2 GiB of Argon2 memory must be rejected cheaply.
        config = KdfConfig(memory_kib=2 * 1024 * 1024, iterations=1, parallelism=1)
        kdf_bytes = config.to_json().encode("utf-8")
        header = (
            BACKUP_MAGIC
            + (BACKUP_CHUNK_SIZE).to_bytes(4, "big")
            + (1).to_bytes(8, "big")
            + b"s" * 16
            + b"n" * 4
            + len(kdf_bytes).to_bytes(2, "big")
            + kdf_bytes
        )
        path = tmp_path / "evil.cnbak"
        path.write_bytes(header + b"x" * 17)
        with pytest.raises(BackupAuthenticationError):
            BackupService.inspect_backup(
                unlocked_controller.backup, path, "SomeLongPassphrase!2026"
            ) if False else unlocked_controller.verify_backup(path, "SomeLongPassphrase!2026")

    def test_unsupported_suffix_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(BackupError):
            backup_kind_for_path(tmp_path / "file.zip")
        assert backup_kind_for_path(tmp_path / "a.CNBAK") == "manual"
        assert backup_kind_for_path(tmp_path / "a.cnauto") == "auto"


class TestAutoSnapshots:
    def test_snapshot_creation_due_check_and_rotation(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "Snapshot Login")
        controller.update_settings(
            auto_backup_enabled=True,
            auto_backup_interval_hours=24,
            auto_backup_rotation=2,
        )
        backups_dir = controller.paths.default_backups_dir

        first = controller.maybe_auto_snapshot()
        assert first is not None and first.exists()
        assert first.suffix == ".cnauto"
        assert first.parent == backups_dir
        # Not due again immediately.
        assert controller.maybe_auto_snapshot() is None

        info = controller.verify_backup(first)
        assert info.kind == "auto"
        assert info.encrypted is False
        assert info.files_count == 1

        # Force the interval to elapse.
        controller.backup.app_state.set(
            "last_auto_backup_at", (utc_now() - timedelta(hours=25)).isoformat()
        )
        second = controller.maybe_auto_snapshot()
        assert second is not None and second != first

        controller.backup.app_state.set(
            "last_auto_backup_at", (utc_now() - timedelta(hours=25)).isoformat()
        )
        third = controller.create_snapshot_now()
        snapshots = sorted(backups_dir.glob("*.cnauto"))
        assert len(snapshots) == 2  # rotation keeps newest 2
        assert first not in snapshots
        assert set(snapshots) == {second, third}

    def test_disabled_auto_backup_does_nothing(
        self, unlocked_controller: ApplicationController
    ) -> None:
        unlocked_controller.update_settings(auto_backup_enabled=False)
        assert unlocked_controller.maybe_auto_snapshot() is None
        assert not unlocked_controller.paths.default_backups_dir.exists() or not list(
            unlocked_controller.paths.default_backups_dir.glob("*.cnauto")
        )

    def test_lock_creates_due_snapshot(self, unlocked_controller: ApplicationController) -> None:
        add_login(unlocked_controller, "Before Lock")
        unlocked_controller.lock()
        snapshots = list(unlocked_controller.paths.default_backups_dir.glob("*.cnauto"))
        assert len(snapshots) == 1
        assert unlocked_controller.is_unlocked is False

    def test_due_calculation(self) -> None:
        from ciphernest.models.settings import VaultSettings
        from ciphernest.utils.timeutil import parse_iso

        settings = VaultSettings(auto_backup_enabled=True, auto_backup_interval_hours=6)
        now = utc_now()
        assert BackupService.is_auto_backup_due(settings, None, now=now) is True
        recent = (now - timedelta(hours=1)).isoformat()
        assert BackupService.is_auto_backup_due(settings, recent, now=now) is False
        old = (now - timedelta(hours=7)).isoformat()
        assert BackupService.is_auto_backup_due(settings, old, now=now) is True
        assert BackupService.is_auto_backup_due(settings, "garbage", now=now) is True
        disabled = VaultSettings(auto_backup_enabled=False)
        assert BackupService.is_auto_backup_due(disabled, None, now=now) is False
        assert parse_iso(recent).tzinfo is not None

    def test_snapshot_destination_without_attachments_works(
        self, unlocked_controller: ApplicationController
    ) -> None:
        add_login(unlocked_controller, "Plain")
        snapshot = unlocked_controller.create_snapshot_now()
        assert snapshot.exists()
        assert unlocked_controller.verify_backup(snapshot).files_count == 1


class TestRestore:
    def test_restore_manual_backup_reverts_data(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        original = add_login(controller, "Original")
        source = tmp_path / "note.txt"
        payload = b"ORIGINAL-ATTACHMENT-CONTENT"
        source.write_bytes(payload)
        descriptor = controller.require_session().vault.add_attachment(original.id, source)
        backup_path = controller.create_backup(TEST_BACKUP_PASSPHRASE, tmp_path / "v1.cnbak")

        # Diverge from the backup: edit, add, delete.
        vault = controller.require_session().vault
        changed = vault.get_record(original.id)
        assert changed is not None
        changed.title = "Changed After Backup"
        changed.password = "changed-password"
        vault.update_record(changed)
        add_login(controller, "Added After Backup")

        result = controller.restore_backup(backup_path, TEST_BACKUP_PASSPHRASE)
        assert result.kind == "manual"
        assert result.restored_files == 2
        assert result.vault_id == controller.auth.meta.get("vault_id")
        assert not controller.is_unlocked
        assert not controller.paths.restore_journal_path.exists()

        controller.unlock(TEST_PASSWORD)
        assert titles(controller) == {"Original"}
        restored = controller.require_session().vault.all_records()[0]
        assert restored.password == "s3cret-value"
        out = tmp_path / "restored-attachment.txt"
        controller.require_session().vault.export_attachment(restored.id, descriptor.id, out)
        assert out.read_bytes() == payload

    def test_restore_auto_snapshot(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "At Snapshot")
        snapshot = controller.create_snapshot_now()
        add_login(controller, "After Snapshot")
        controller.lock()
        result = controller.restore_backup(snapshot)
        assert result.kind == "auto"
        controller.unlock(TEST_PASSWORD)
        assert titles(controller) == {"At Snapshot"}

    def test_failed_restore_keeps_existing_vault_intact(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "Existing")
        backup_path = controller.create_backup(TEST_BACKUP_PASSPHRASE, tmp_path / "v1.cnbak")
        add_login(controller, "Current Only")

        with pytest.raises(BackupAuthenticationError):
            controller.restore_backup(backup_path, "WrongPassphrase!42")
        assert not controller.is_unlocked
        assert controller.db.is_open
        assert not controller.paths.restore_journal_path.exists()
        controller.unlock(TEST_PASSWORD)
        assert titles(controller) == {"Existing", "Current Only"}

    def test_corrupt_backup_and_wrong_kind_rejected(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "Keep Me")
        backup_path = controller.create_backup(TEST_BACKUP_PASSPHRASE, tmp_path / "v1.cnbak")
        raw = bytearray(backup_path.read_bytes())
        raw[-5] ^= 0xFF
        corrupt = tmp_path / "corrupt.cnbak"
        corrupt.write_bytes(bytes(raw))
        with pytest.raises((BackupAuthenticationError, BackupError)):
            controller.restore_backup(corrupt, TEST_BACKUP_PASSPHRASE)

        # A manual backup renamed to .cnauto is rejected as an invalid snapshot.
        disguised = tmp_path / "disguised.cnauto"
        disguised.write_bytes(backup_path.read_bytes())
        with pytest.raises(BackupError):
            controller.restore_backup(disguised)

        controller.unlock(TEST_PASSWORD)
        assert titles(controller) == {"Keep Me"}

    def test_restore_rolls_back_when_reopen_fails(
        self,
        unlocked_controller: ApplicationController,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        controller = unlocked_controller
        add_login(controller, "Original Vault")
        snapshot = controller.create_snapshot_now()
        add_login(controller, "Current State")

        real_open = controller.db.open
        calls = {"count": 0}

        def flaky_open() -> object:
            calls["count"] += 1
            if calls["count"] == 1:
                raise DatabaseError("Simulated failure while reopening the restored vault.")
            return real_open()

        monkeypatch.setattr(controller.db, "open", flaky_open)
        with pytest.raises(DatabaseError):
            controller.restore_backup(snapshot)
        assert controller.db.is_open
        assert not controller.paths.restore_journal_path.exists()
        controller.unlock(TEST_PASSWORD)
        assert titles(controller) == {"Original Vault", "Current State"}

    def test_restore_missing_file(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        with pytest.raises(BackupError):
            unlocked_controller.restore_backup(tmp_path / "missing.cnbak", TEST_BACKUP_PASSPHRASE)


class TestArchiveValidation:
    def _snapshot_entries(self, snapshot: Path) -> dict[str, bytes]:
        entries: dict[str, bytes] = {}
        with zipfile.ZipFile(snapshot) as zf:
            for info in zf.infolist():
                entries[info.filename] = zf.read(info)
        return entries

    def _valid_manifest(self, entries: dict[str, bytes]) -> dict[str, object]:
        return json.loads(entries["manifest.json"].decode("utf-8"))

    def test_extra_member_rejected(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        add_login(unlocked_controller, "Data")
        snapshot = unlocked_controller.create_snapshot_now()
        entries = self._snapshot_entries(snapshot)
        entries["evil.txt"] = b"extra"
        evil = build_zip(tmp_path / "extra.cnauto", entries)
        with pytest.raises(BackupError):
            unlocked_controller.verify_backup(evil)

    def test_modified_manifest_vault_id_mismatch_rejected(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        add_login(unlocked_controller, "Data")
        snapshot = unlocked_controller.create_snapshot_now()
        entries = self._snapshot_entries(snapshot)
        manifest = self._valid_manifest(entries)
        manifest["vault_id"] = str(uuid.uuid4())
        entries["manifest.json"] = json.dumps(manifest).encode("utf-8")
        tampered = build_zip(tmp_path / "vaultid.cnauto", entries)
        with pytest.raises(BackupError):
            unlocked_controller.verify_backup(tampered)

    def test_tampered_db_member_fails_hash(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        add_login(unlocked_controller, "Data")
        snapshot = unlocked_controller.create_snapshot_now()
        entries = self._snapshot_entries(snapshot)
        db = bytearray(entries["vault.sqlite3"])
        db[100] ^= 0x01
        entries["vault.sqlite3"] = bytes(db)
        tampered = build_zip(tmp_path / "hash.cnauto", entries)
        with pytest.raises(BackupError):
            unlocked_controller.verify_backup(tampered)

    def test_path_traversal_and_symlink_entries_rejected(self, tmp_path: Path) -> None:
        manifest = {
            "format": "CipherNestBackup",
            "version": 1,
            "kind": "auto",
            "created_at": now_iso(),
            "app_version": "1.0.0",
            "vault_id": None,
            "files": [{"path": "../evil", "size": 1, "sha256": "0" * 64}],
        }
        entries = {"manifest.json": json.dumps(manifest).encode(), "../evil": b"x"}
        evil = build_zip(tmp_path / "traversal.cnauto", entries)
        target = tmp_path / "extract-target"
        with pytest.raises(BackupError):
            validate_and_extract_archive(evil, target)
        assert not target.exists()
        assert not (tmp_path / "evil").exists()

        good_manifest = {
            "format": "CipherNestBackup",
            "version": 1,
            "kind": "auto",
            "created_at": now_iso(),
            "app_version": "1.0.0",
            "vault_id": None,
            "files": [{"path": "vault.sqlite3", "size": 4, "sha256": "0" * 64}],
        }
        entries = {"manifest.json": json.dumps(good_manifest).encode(), "vault.sqlite3": b"data"}
        symlinked = build_zip(tmp_path / "symlink.cnauto", entries, symlink_entry="vault.sqlite3")
        with pytest.raises(BackupError):
            validate_and_extract_archive(symlinked, tmp_path / "extract-symlink")

    @pytest.mark.parametrize(
        "mutations",
        [
            {"format": "Other"},
            {"version": 2},
            {"version": True},
            {"kind": "other"},
            {"created_at": ""},
            {"vault_id": "NOT-A-UUID"},
            {"files": []},
            {"files": "nope"},
            {"files": [{"path": "vault.sqlite3", "size": 1, "sha256": "nothex"}]},
            {"files": [{"path": "vault.sqlite3", "size": True, "sha256": "0" * 64}]},
            {"files": [{"path": "vault.sqlite3", "size": 0, "sha256": "0" * 64}]},
            {
                "files": [
                    {"path": "vault.sqlite3", "size": 1, "sha256": "0" * 64},
                    {"path": "vault.sqlite3", "size": 1, "sha256": "1" * 64},
                ]
            },
            {
                "files": [
                    {"path": "vault.sqlite3", "size": 1, "sha256": "0" * 64},
                    {"path": "attachments/not-a-uuid.cnatt", "size": 200, "sha256": "0" * 64},
                ]
            },
            {
                "files": [
                    {"path": "vault.sqlite3", "size": 1, "sha256": "0" * 64},
                    {"path": "other.txt", "size": 1, "sha256": "0" * 64},
                ]
            },
            {"files": [{"path": "vault.sqlite3", "size": 1, "sha256": "0" * 64, "extra": 1}]},
            {"unexpected": True},
        ],
    )
    def test_parse_manifest_rejects_malformed_documents(self, mutations: dict[str, object]) -> None:
        base: dict[str, object] = {
            "format": "CipherNestBackup",
            "version": 1,
            "kind": "auto",
            "created_at": now_iso(),
            "app_version": "1.0.0",
            "vault_id": None,
            "files": [{"path": "vault.sqlite3", "size": 1, "sha256": "0" * 64}],
        }
        base.update(mutations)
        with pytest.raises(BackupError):
            parse_manifest(json.dumps(base).encode("utf-8"), expected_kind="auto")

    def test_parse_manifest_rejects_non_json_and_wrong_kind(self) -> None:
        with pytest.raises(BackupError):
            parse_manifest(b"not json")
        with pytest.raises(BackupError):
            parse_manifest(b"[]")
        base = {
            "format": "CipherNestBackup",
            "version": 1,
            "kind": "manual",
            "created_at": now_iso(),
            "app_version": "1.0.0",
            "vault_id": str(uuid.uuid4()),
            "files": [{"path": "vault.sqlite3", "size": 1, "sha256": "0" * 64}],
        }
        parsed = parse_manifest(json.dumps(base).encode("utf-8"), expected_kind="manual")
        assert parsed.kind == "manual"
        with pytest.raises(BackupError):
            parse_manifest(json.dumps(base).encode("utf-8"), expected_kind="auto")


class TestInterruptedRestoreRecovery:
    def test_startup_removes_owned_temp_dirs_only(self, paths: object, tmp_path: Path) -> None:
        from ciphernest.platform.paths import AppPaths

        assert isinstance(paths, AppPaths)
        paths.ensure_layout()
        for prefix in (".restore-stage-", ".restore-safety-", ".staging-", ".verify-"):
            (paths.data_dir / f"{prefix}{'a' * 32}").mkdir()
        keep = paths.data_dir / "keep-me"
        keep.mkdir()
        unrelated = paths.data_dir / ".restore-stage-nothex"
        unrelated.mkdir()
        assert BackupService.recover_interrupted_restore(paths.data_dir) is False
        assert keep.exists() and unrelated.exists()
        assert not (paths.data_dir / f".restore-stage-{'a' * 32}").exists()
        assert not (paths.data_dir / f".restore-safety-{'a' * 32}").exists()
        assert not (paths.data_dir / f".staging-{'a' * 32}").exists()
        assert not (paths.data_dir / f".verify-{'a' * 32}").exists()

    def test_journal_rolls_back_safety_copy(self, paths: object) -> None:
        from ciphernest.platform.paths import AppPaths

        assert isinstance(paths, AppPaths)
        paths.ensure_layout()
        stage = paths.data_dir / f".restore-stage-{'b' * 32}"
        safety = paths.data_dir / f".restore-safety-{'c' * 32}"
        (stage / "payload").mkdir(parents=True)
        safety.mkdir()
        (stage / "payload" / "vault.sqlite3").write_bytes(b"staged-new")
        (safety / "vault.sqlite3").write_bytes(b"original-db")
        (safety / "attachments").mkdir()
        (safety / "attachments" / "old.cnatt").write_bytes(b"old-attachment")
        # The live directory currently holds the staged half-installed vault.
        paths.db_path.write_bytes(b"staged-new")
        paths.attachments_dir.mkdir(parents=True, exist_ok=True)
        (paths.attachments_dir / "partial.cnatt").write_bytes(b"partial")
        paths.restore_journal_path.write_text(
            json.dumps(
                {
                    "phase": "swap",
                    "stage_dir": stage.name,
                    "safety_dir": safety.name,
                    "created_at": now_iso(),
                }
            ),
            encoding="utf-8",
        )
        assert BackupService.recover_interrupted_restore(paths.data_dir) is True
        assert paths.db_path.read_bytes() == b"original-db"
        assert (paths.attachments_dir / "old.cnatt").read_bytes() == b"old-attachment"
        assert not (paths.attachments_dir / "partial.cnatt").exists()
        assert not paths.restore_journal_path.exists()
        assert not stage.exists() and not safety.exists()

    def test_malformed_journal_is_discarded(self, paths: object) -> None:
        from ciphernest.platform.paths import AppPaths

        assert isinstance(paths, AppPaths)
        paths.ensure_layout()
        paths.restore_journal_path.write_text("{not json", encoding="utf-8")
        BackupService.recover_interrupted_restore(paths.data_dir)
        assert not paths.restore_journal_path.exists()

    def test_controller_start_recovers_before_opening(
        self,
        controller_factory: object,
        paths: object,
    ) -> None:
        from ciphernest.platform.paths import AppPaths

        assert isinstance(paths, AppPaths)
        paths.ensure_layout()
        stale = paths.data_dir / f".restore-stage-{'d' * 32}"
        stale.mkdir()
        controller = controller_factory()  # type: ignore[operator]
        controller.start()
        assert not stale.exists()
        assert controller.db.is_open
