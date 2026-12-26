"""Vault CRUD, search, attachments, rotation, settings, import/export through the controller."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from ciphernest.core.constants import ATTACHMENT_MAGIC
from ciphernest.core.errors import (
    AttachmentTooLargeError,
    AuthenticationError,
    FormatError,
    IntegrityError,
    NotFoundError,
    ValidationError,
    VaultLockedError,
)
from ciphernest.models.totp import TotpConfig
from ciphernest.models.vault import VaultRecord
from ciphernest.services.attachments import (
    AttachmentStore,
    expected_ciphertext_size,
    parse_attachment_header,
    read_attachment_header,
)
from ciphernest.services.breach import BreachFinding, BreachReport
from ciphernest.services.controller import ApplicationController
from ciphernest.utils.timeutil import utc_now

TEST_PASSWORD = "V3lt!Metro#Sunbeam91"


def build_record(
    record_type: str = "login",
    *,
    title: str = "Example",
    **overrides: object,
) -> VaultRecord:
    now = utc_now()
    data: dict[str, object] = {
        "id": str(uuid.uuid4()),
        "type": record_type,
        "title": title,
        "created_at": now,
        "updated_at": now,
    }
    data.update(overrides)
    return VaultRecord(**data)  # type: ignore[arg-type]


def make_login(
    controller: ApplicationController,
    title: str,
    *,
    username: str = "alice",
    password: str = "s3cret-value",
    url: str = "https://example.com",
    **overrides: object,
) -> VaultRecord:
    return controller.require_session().vault.create_record(
        build_record(
            "login",
            title=title,
            username=username,
            password=password,
            url=url,
            **overrides,
        )
    )


class TestRecordCrud:
    def test_create_sets_timestamps_and_password_change_time(
        self, unlocked_controller: ApplicationController
    ) -> None:
        vault = unlocked_controller.require_session().vault
        old = utc_now().replace(year=2020)
        record = build_record(
            "login",
            title="  GitHub  ",
            username="octocat",
            password="pw",
            created_at=old,
            updated_at=old,
        )
        created = vault.create_record(record)
        assert created.title == "GitHub"
        assert created.created_at > old
        assert created.updated_at == created.created_at
        assert created.password_changed_at == created.created_at

    def test_create_rejects_duplicate_id_and_preset_attachments(
        self, unlocked_controller: ApplicationController
    ) -> None:
        vault = unlocked_controller.require_session().vault
        created = vault.create_record(build_record("note", title="N", body="hello"))
        with pytest.raises(ValidationError):
            vault.create_record(created.model_copy(deep=True))
        attachment_id = str(uuid.uuid4())
        from ciphernest.models.vault import AttachmentInfo

        bad = build_record("note", title="Other").model_copy(
            update={
                "attachments": [
                    AttachmentInfo(
                        id=attachment_id,
                        filename="x.txt",
                        size=1,
                        added_at=utc_now(),
                    )
                ]
            }
        )
        with pytest.raises(ValidationError):
            vault.create_record(bad)

    def test_get_returns_defensive_copies(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        created = make_login(unlocked_controller, "Copy Test")
        fetched = vault.get_record(created.id)
        assert fetched is not None
        fetched.title = "Mutated locally"
        assert vault.get_record(created.id).title == "Copy Test"  # type: ignore[union-attr]
        assert vault.get_record(str(uuid.uuid4())) is None

    def test_update_preserves_created_at_and_attachment_descriptors(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        vault = unlocked_controller.require_session().vault
        created = make_login(unlocked_controller, "Before")
        source = tmp_path / "file.txt"
        source.write_text("data", encoding="utf-8")
        descriptor = vault.add_attachment(created.id, source)

        record = vault.get_record(created.id)
        assert record is not None
        record.title = "After"
        record.username = "bob"
        record.attachments = []
        updated = vault.update_record(record)
        assert updated.title == "After"
        assert updated.username == "bob"
        assert updated.created_at == created.created_at
        assert updated.updated_at >= created.updated_at
        assert [item.id for item in updated.attachments] == [descriptor.id]
        assert updated.password_changed_at == created.password_changed_at

    def test_password_change_updates_password_changed_at(
        self, unlocked_controller: ApplicationController
    ) -> None:
        vault = unlocked_controller.require_session().vault
        created = make_login(unlocked_controller, "Password Age")
        original = created.password_changed_at
        record = vault.get_record(created.id)
        assert record is not None
        record.password = "a-new-password"
        updated = vault.update_record(record)
        assert updated.password_changed_at is not None
        assert updated.password_changed_at >= original  # type: ignore[operator]
        # Updating other fields keeps the password timestamp.
        record = vault.get_record(created.id)
        assert record is not None
        record.notes = "note only"
        same = vault.update_record(record)
        assert same.password_changed_at == updated.password_changed_at

    def test_non_login_clears_password_changed_at(
        self, unlocked_controller: ApplicationController
    ) -> None:
        vault = unlocked_controller.require_session().vault
        created = make_login(unlocked_controller, "Convert")
        record = vault.get_record(created.id)
        assert record is not None
        record.type = "note"
        record.body = "now a note"
        updated = vault.update_record(record)
        assert updated.password_changed_at is None

    def test_update_missing_record_raises(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        with pytest.raises(NotFoundError):
            vault.update_record(build_record("note", title="Ghost"))

    def test_favorite_and_delete(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        created = make_login(unlocked_controller, "Fav")
        assert not created.favorite
        favorite = vault.set_favorite(created.id, True)
        assert favorite.favorite is True
        assert [r.id for r in vault.filter_records(scope="favorites")] == [created.id]
        vault.delete_record(created.id)
        assert vault.get_record(created.id) is None
        with pytest.raises(NotFoundError):
            vault.delete_record(created.id)
        with pytest.raises(NotFoundError):
            vault.set_favorite(created.id, True)

    def test_count_by_type(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        login = make_login(unlocked_controller, "L", totp=TotpConfig(secret="JBSWY3DPEHPK3PXP"))
        vault.set_favorite(login.id, True)
        vault.create_record(build_record("note", title="N", body="text"))
        vault.create_record(build_record("card", title="C", card_number="4111111111111111"))
        vault.create_record(
            build_record("totp", title="T", totp=TotpConfig(secret="JBSWY3DPEHPK3PXP"))
        )
        counts = vault.count_by_type()
        assert counts["all"] == 4
        assert counts["login"] == 1
        assert counts["note"] == 1
        assert counts["card"] == 1
        assert counts["totp"] == 1
        assert counts["favorites"] == 1
        assert counts["identity"] == 0

    def test_duplicate_hint(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        existing = make_login(unlocked_controller, "Existing", url="https://www.example.com/a")
        duplicate = build_record(
            "login", title="Candidate", username="ALICE", password="other", url="example.com"
        )
        hint = vault.duplicate_hint(duplicate)
        assert [item.id for item in hint] == [existing.id]
        note = build_record("note", title="Note", body="x")
        assert vault.duplicate_hint(note) == []
        no_user = build_record("login", title="No user", username="")
        assert vault.duplicate_hint(no_user) == []


class TestSearchAndFilters:
    def test_search_tokens_and_scopes(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        totp = TotpConfig(secret="JBSWY3DPEHPK3PXP", issuer="Acme", account="alice@acme.test")
        login = make_login(
            unlocked_controller,
            "Acme Portal",
            username="alice",
            url="https://portal.acme.test",
            tags=["Work", "Important"],
            notes="recovery codes inside",
            totp=totp,
            custom_fields=[{"label": "Employee ID", "value": "E-4242"}],
        )
        note = vault.create_record(
            build_record("note", title="Recovery plan", body="SecretBody contents", tags=["ops"])
        )
        card = vault.create_record(build_record("card", title="Travel Card", cardholder="Alice"))
        favorite = vault.set_favorite(card.id, True)

        assert [r.id for r in vault.filter_records("acme work")] == [login.id]
        assert [r.id for r in vault.filter_records("e-4242")] == [login.id]
        assert [r.id for r in vault.filter_records("secretbody")] == [note.id]
        assert [r.id for r in vault.filter_records("", "favorites")] == [favorite.id]
        assert [r.id for r in vault.filter_records("", "notes")] == [note.id]
        assert [r.id for r in vault.filter_records("", "cards")] == [card.id]
        assert [r.id for r in vault.filter_records("", "totp")] == [login.id]
        assert vault.filter_records("", "identities") == []
        assert {r.id for r in vault.filter_records("", "all")} == {login.id, note.id, card.id}
        # Search never matches the password value.
        assert vault.filter_records("s3cret-value") == []

    def test_unknown_scope_rejected(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        with pytest.raises(ValidationError):
            vault.filter_records("", "bogus")

    def test_totp_entries(self, unlocked_controller: ApplicationController) -> None:
        vault = unlocked_controller.require_session().vault
        login_totp = make_login(
            unlocked_controller, "Login TOTP", totp=TotpConfig(secret="JBSWY3DPEHPK3PXP")
        )
        auth_record = vault.create_record(
            build_record(
                "totp",
                title="Authenticator Entry",
                totp=TotpConfig(secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", issuer="Acme"),
            )
        )
        entries = vault.totp_entries()
        assert {entry.record_id for entry in entries} == {login_totp.id, auth_record.id}


class TestAttachments:
    def test_add_export_delete_attachment(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        session = unlocked_controller.require_session()
        vault = session.vault
        record = make_login(unlocked_controller, "With File")
        source = tmp_path / "report.txt"
        payload = b"TOP-SECRET-ATTACHMENT-MARKER-12345 " * 200
        source.write_bytes(payload)

        descriptor = vault.add_attachment(record.id, source)
        assert descriptor.filename == "report.txt"
        assert descriptor.size == len(payload)
        stored = vault.store.path_for(descriptor.id)
        assert stored.is_file()
        raw = stored.read_bytes()
        assert raw.startswith(ATTACHMENT_MAGIC)
        assert b"TOP-SECRET-ATTACHMENT-MARKER" not in raw
        assert len(raw) == expected_ciphertext_size(len(payload))
        header = read_attachment_header(stored)
        assert header.plaintext_size == len(payload)
        assert header.key_id == session.key_manager.active_dek_id

        # Listed for the attachment browser.
        items = vault.attachment_items()
        assert len(items) == 1 and items[0].record_id == record.id
        assert vault.filter_records("", "attachments")[0].id == record.id

        exported = tmp_path / "exported.txt"
        vault.export_attachment(record.id, descriptor.id, exported)
        assert exported.read_bytes() == payload
        # Exporting to an existing directory uses the sanitized stored filename.
        export_dir = tmp_path / "out"
        export_dir.mkdir()
        final = vault.export_attachment(record.id, descriptor.id, export_dir)
        assert final == export_dir / "report.txt"
        assert final.read_bytes() == payload
        assert not list(tmp_path.glob(".*.part-*"))

        # Reload from database to confirm descriptor persistence.
        vault.clear()
        reloaded = vault.get_record(record.id)
        assert reloaded is not None and reloaded.attachments[0].id == descriptor.id

        vault.delete_attachment(record.id, descriptor.id)
        assert not stored.exists()
        assert vault.get_record(record.id).attachments == []  # type: ignore[union-attr]
        with pytest.raises(NotFoundError):
            vault.export_attachment(record.id, descriptor.id, tmp_path / "missing.txt")

    def test_delete_record_removes_attachment_files(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        vault = unlocked_controller.require_session().vault
        record = make_login(unlocked_controller, "Owner")
        paths = []
        for name in ("a.bin", "b.bin"):
            source = tmp_path / name
            source.write_bytes(b"contents-" + name.encode())
            descriptor = vault.add_attachment(record.id, source)
            paths.append(vault.store.path_for(descriptor.id))
        assert len(vault.attachment_items()) == 2
        vault.delete_record(record.id)
        assert all(not path.exists() for path in paths)
        assert vault.attachment_items() == []

    def test_empty_and_chunked_attachments_round_trip(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        from ciphernest.core.constants import ATTACHMENT_CHUNK_SIZE

        vault = unlocked_controller.require_session().vault
        record = make_login(unlocked_controller, "Chunks")
        for name, payload in (
            ("empty.bin", b""),
            ("exact.bin", b"A" * ATTACHMENT_CHUNK_SIZE),
            ("multi.bin", b"B" * (ATTACHMENT_CHUNK_SIZE + 17)),
        ):
            source = tmp_path / name
            source.write_bytes(payload)
            descriptor = vault.add_attachment(record.id, source)
            out = tmp_path / ("out-" + name)
            vault.export_attachment(record.id, descriptor.id, out)
            assert out.read_bytes() == payload
            assert vault.store.path_for(descriptor.id).stat().st_size == expected_ciphertext_size(
                len(payload)
            )

    def test_invalid_attachment_inputs(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        vault = unlocked_controller.require_session().vault
        record = make_login(unlocked_controller, "Bounds")
        with pytest.raises(NotFoundError):
            vault.add_attachment(str(uuid.uuid4()), tmp_path / "x")
        with pytest.raises(ValidationError):
            vault.add_attachment(record.id, tmp_path / "does-not-exist.txt")
        directory = tmp_path / "folder"
        directory.mkdir()
        with pytest.raises(ValidationError):
            vault.add_attachment(record.id, directory)

    def test_attachment_header_validation(self) -> None:
        with pytest.raises(IntegrityError):
            parse_attachment_header(b"short")
        header = bytearray(
            ATTACHMENT_MAGIC
            + (1024 * 1024).to_bytes(4, "big")
            + (10).to_bytes(8, "big")
            + b"s" * 32
            + str(uuid.uuid4()).encode("ascii")
        )
        parsed = parse_attachment_header(bytes(header))
        assert parsed.plaintext_size == 10
        bad_magic = bytearray(header)
        bad_magic[0] ^= 1
        with pytest.raises(IntegrityError):
            parse_attachment_header(bytes(bad_magic))
        bad_chunk = bytearray(header)
        bad_chunk[6:10] = (123).to_bytes(4, "big")
        with pytest.raises(IntegrityError):
            parse_attachment_header(bytes(bad_chunk))
        too_big = bytearray(header)
        too_big[10:18] = (250 * 1024 * 1024 + 1).to_bytes(8, "big")
        with pytest.raises(IntegrityError):
            parse_attachment_header(bytes(too_big))

    def test_attachment_store_rejects_wrong_id(self, tmp_path: Path) -> None:
        store = AttachmentStore(tmp_path)
        with pytest.raises(ValueError):
            store.path_for("not-a-uuid")
        with pytest.raises(ValueError):
            expected_ciphertext_size(-1)

    def test_oversized_attachment_rejected(
        self,
        unlocked_controller: ApplicationController,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import ciphernest.services.attachments as attachments_module
        import ciphernest.services.vault as vault_module

        record = make_login(unlocked_controller, "Too Big")
        source = tmp_path / "big.bin"
        source.write_bytes(b"x" * 100)
        monkeypatch.setattr(vault_module, "MAX_ATTACHMENT_BYTES", 50)
        monkeypatch.setattr(attachments_module, "MAX_ATTACHMENT_BYTES", 50)
        with pytest.raises(AttachmentTooLargeError):
            unlocked_controller.require_session().vault.add_attachment(record.id, source)


class TestRotation:
    def test_rotate_data_key_reencrypts_records_and_attachments(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        session = unlocked_controller.require_session()
        vault = session.vault
        old_key_id = session.key_manager.active_dek_id
        first = make_login(unlocked_controller, "First")
        vault.create_record(build_record("note", title="Second", body="body text"))
        source = tmp_path / "attach.bin"
        source.write_bytes(b"ROTATE-ATTACHMENT-MARKER" * 5000)
        descriptor = vault.add_attachment(first.id, source)

        summary = unlocked_controller.rotate_data_key(TEST_PASSWORD)
        assert summary.new_key_id != old_key_id
        assert summary.records_reencrypted == 2
        assert summary.attachments_reencrypted == 1
        assert summary.keys_removed == 1
        assert not session.key_manager.has_dek(old_key_id)
        assert session.key_manager.active_dek_id == summary.new_key_id

        # DB key table has only the new key; records/attachments point to it.
        conn = unlocked_controller.db.connection
        key_ids = [row["key_id"] for row in conn.execute("SELECT key_id FROM vault_keys")]
        assert key_ids == [summary.new_key_id]
        record_keys = {row["key_id"] for row in conn.execute("SELECT key_id FROM records")}
        assert record_keys == {summary.new_key_id}
        blob_keys = {row["key_id"] for row in conn.execute("SELECT key_id FROM attachment_blobs")}
        assert blob_keys == {summary.new_key_id}

        # Stored attachment now carries the new key id and still decrypts.
        stored = vault.store.path_for(descriptor.id)
        assert read_attachment_header(stored).key_id == summary.new_key_id
        out = tmp_path / "rotated-out.bin"
        vault.export_attachment(first.id, descriptor.id, out)
        assert out.read_bytes() == source.read_bytes()
        assert b"ROTATE-ATTACHMENT-MARKER" not in stored.read_bytes()

        # Everything survives a full lock/unlock cycle after rotation.
        unlocked_controller.lock()
        unlocked_controller.unlock(TEST_PASSWORD)
        vault = unlocked_controller.require_session().vault
        assert {r.title for r in vault.all_records()} == {"First", "Second"}
        out2 = tmp_path / "after-unlock.bin"
        vault.export_attachment(first.id, descriptor.id, out2)
        assert out2.read_bytes() == source.read_bytes()

    def test_rotation_requires_password(self, unlocked_controller: ApplicationController) -> None:
        with pytest.raises(AuthenticationError):
            unlocked_controller.rotate_data_key("not-the-password")


class TestSettingsAndPrefs:
    def test_update_settings_persists_encrypted(
        self, unlocked_controller: ApplicationController
    ) -> None:
        updated = unlocked_controller.update_settings(
            auto_lock_minutes=15,
            clipboard_timeout_seconds=45,
            lock_on_session_lock=False,
            lock_on_suspend=False,
            auto_backup_enabled=False,
            auto_backup_interval_hours=48,
            auto_backup_rotation=3,
            breach_check_enabled=True,
        )
        assert updated.auto_lock_minutes == 15
        assert unlocked_controller.require_session().settings == updated

        row = unlocked_controller.db.connection.execute(
            "SELECT ciphertext FROM vault_settings"
        ).fetchone()
        assert row is not None
        assert b"auto_lock_minutes" not in row["ciphertext"]
        assert b"breach_check_enabled" not in row["ciphertext"]

        unlocked_controller.lock()
        unlocked_controller.unlock(TEST_PASSWORD)
        restored = unlocked_controller.require_session().settings
        assert restored == updated

    def test_invalid_setting_raises_format_error(
        self, unlocked_controller: ApplicationController
    ) -> None:
        with pytest.raises(FormatError):
            unlocked_controller.update_settings(auto_lock_minutes=0)
        with pytest.raises(FormatError):
            unlocked_controller.update_settings(unknown_field=True)
        assert unlocked_controller.require_session().settings.auto_lock_minutes == 5

    def test_app_preferences(self, controller: ApplicationController) -> None:
        assert controller.preferences.get_theme() == "dark"
        controller.preferences.set_theme("light")
        assert controller.preferences.get_theme() == "light"
        with pytest.raises(ValidationError):
            controller.preferences.set_theme("neon")
        assert controller.preferences.get_minimize_to_tray() is False
        controller.preferences.set_minimize_to_tray(True)
        assert controller.preferences.get_minimize_to_tray() is True
        # Corrupt stored theme falls back to dark.
        controller.preferences.repo.set("theme", "garbage")
        assert controller.preferences.get_theme() == "dark"


class TestBreachAndExport:
    def test_breach_check_requires_opt_in(self, unlocked_controller: ApplicationController) -> None:
        unlocked_controller.require_session().vault.create_record(
            build_record("login", title="Weak", password="password")
        )
        with pytest.raises(ValidationError):
            unlocked_controller.run_breach_check()
        unlocked_controller.update_settings(breach_check_enabled=True)

        class StubChecker:
            def check_records(self, records: object) -> BreachReport:
                items = list(records)  # type: ignore[arg-type]
                return BreachReport(
                    checked=len(items),
                    findings=(BreachFinding(record_id="x", title="x", count=5),),
                    prefixes_queried=1,
                )

        unlocked_controller.breach_checker = StubChecker()  # type: ignore[assignment]
        report = unlocked_controller.run_breach_check()
        assert report.checked == 1
        assert report.breached_count == 1
        assert unlocked_controller.recent_events(1)[0].event_type == "breach_check_completed"

    def test_import_and_warned_exports(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        csv_path = tmp_path / "import.csv"
        csv_path.write_text(
            "title,username,password,url,notes,tags\n"
            "Imported,alice,ImportPass1!,https://imported.example,hello,one;two\n"
            ",bad,row,,,\n",
            encoding="utf-8",
        )
        summary = unlocked_controller.import_logins_csv(csv_path)
        assert summary.imported == 1 and summary.skipped == 1
        titles = [r.title for r in unlocked_controller.require_session().vault.all_records()]
        assert titles == ["Imported"]

        csv_out = tmp_path / "export.csv"
        with pytest.raises(AuthenticationError):
            unlocked_controller.export_logins_csv(csv_out, "wrong-password")
        assert not csv_out.exists()
        result_path = unlocked_controller.export_logins_csv(csv_out, TEST_PASSWORD)
        assert result_path == csv_out
        text = csv_out.read_text(encoding="utf-8")
        assert "Imported" in text and "ImportPass1!" in text

        json_out = tmp_path / "export.json"
        with pytest.raises(AuthenticationError):
            unlocked_controller.export_vault_json(json_out, "wrong-password")
        assert not json_out.exists()
        unlocked_controller.export_vault_json(json_out, TEST_PASSWORD)
        assert '"format": "CipherNestExport"' in json_out.read_text(encoding="utf-8")

        events = [e.event_type for e in unlocked_controller.recent_events(10)]
        assert "csv_imported" in events
        assert events.count("export_created") == 2

    def test_import_into_locked_controller_fails(
        self, unlocked_controller: ApplicationController, tmp_path: Path
    ) -> None:
        unlocked_controller.lock()
        with pytest.raises(VaultLockedError):
            unlocked_controller.import_logins_csv(tmp_path / "none.csv")
