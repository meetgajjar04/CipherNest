"""Model validation and CSV/JSON import-export tests."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError as PydanticValidationError

from ciphernest.core.errors import ImportExportError
from ciphernest.models.settings import VaultSettings
from ciphernest.models.vault import VaultRecord, sanitize_export_filename
from ciphernest.services.import_export import (
    build_login_csv,
    build_vault_json,
    escape_csv_cell,
    export_logins_csv,
    export_vault_json,
    parse_logins_csv,
)

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def make_record(**overrides: object) -> VaultRecord:
    data: dict[str, object] = {
        "id": str(uuid.uuid4()),
        "type": "login",
        "title": "Example Login",
        "username": "alice",
        "password": "s3cret",
        "url": "https://example.com",
        "tags": ["work"],
        "notes": "line one\nline two",
        "created_at": NOW,
        "updated_at": NOW,
    }
    data.update(overrides)
    return VaultRecord(**data)  # type: ignore[arg-type]


class TestVaultRecord:
    def test_valid_login_round_trip(self) -> None:
        record = make_record(notes="line1\r\nline2", tags=["Work", "work", "  ", "two"])
        assert record.tags == ["Work", "two"]
        restored = VaultRecord.model_validate(record.payload_dict())
        assert restored == record

    def test_title_is_trimmed_and_required(self) -> None:
        assert make_record(title="  Hello  ").title == "Hello"
        with pytest.raises(PydanticValidationError):
            make_record(title="   ")
        with pytest.raises(PydanticValidationError):
            make_record(title="bad\x00title")
        with pytest.raises(PydanticValidationError):
            make_record(title="bad\ttitle")

    def test_unknown_fields_and_type_rejected(self) -> None:
        with pytest.raises(PydanticValidationError):
            make_record(extra_field="nope")
        with pytest.raises(PydanticValidationError):
            make_record(type="password")

    def test_non_login_password_change_timestamp_is_ignored_only_by_service(self) -> None:
        # Model accepts any record type; service nulls non-login password timestamps.
        note = make_record(type="note", body="my secret note")
        assert note.type == "note"

    def test_multiline_fields_reject_nul_and_allow_newlines(self) -> None:
        note = make_record(type="note", body="a\nb\tc")
        assert note.body == "a\nb\tc"
        with pytest.raises(PydanticValidationError):
            make_record(type="note", body="bad\x00body")

    def test_ids_are_canonicalized(self) -> None:
        upper = str(uuid.uuid4()).upper()
        record = make_record(id=upper)
        assert record.id == upper.lower()
        with pytest.raises(PydanticValidationError):
            make_record(id="not-a-uuid")

    def test_naive_timestamps_become_utc(self) -> None:
        naive = datetime(2026, 1, 2, 3, 4, 5)
        record = make_record(created_at=naive, updated_at=naive)
        assert record.created_at.tzinfo == UTC

    def test_custom_fields_and_attachment_descriptor_validation(self) -> None:
        record = make_record(
            custom_fields=[{"label": "PIN", "value": "1234", "concealed": True}],
        )
        assert record.custom_fields[0].label == "PIN"
        with pytest.raises(PydanticValidationError):
            make_record(custom_fields=[{"label": "  ", "value": "x"}])
        attachment_id = str(uuid.uuid4())
        with pytest.raises(PydanticValidationError):
            make_record(
                attachments=[
                    {"id": attachment_id, "filename": "../evil", "size": 3, "added_at": NOW}
                ]
            )
        with pytest.raises(PydanticValidationError):
            make_record(
                attachments=[
                    {"id": attachment_id, "filename": "ok.txt", "size": 3, "added_at": NOW},
                    {"id": attachment_id, "filename": "ok2.txt", "size": 3, "added_at": NOW},
                ]
            )

    def test_too_many_tags_rejected(self) -> None:
        with pytest.raises(PydanticValidationError):
            make_record(tags=[f"tag{i}" for i in range(21)])
        with pytest.raises(PydanticValidationError):
            make_record(tags=["x" * 33])


class TestSanitizeFilename:
    @pytest.mark.parametrize(
        ("unsafe", "expected"),
        [
            ("report.pdf", "report.pdf"),
            ("../../etc/passwd", "passwd"),
            ("C:\\Users\\me\\secret.txt", "secret.txt"),
            ("a:b*c?.txt", "a_b_c_.txt"),
            ("CON.txt", "_CON.txt"),
            ("", "fallback.bin"),
            ("...", "fallback.bin"),
            ("..", "fallback.bin"),
            ("trail. ", "trail"),
        ],
    )
    def test_sanitization(self, unsafe: str, expected: str) -> None:
        assert sanitize_export_filename(unsafe, default="fallback.bin") == expected

    def test_long_names_are_bounded(self) -> None:
        name = "x" * 300 + ".txt"
        cleaned = sanitize_export_filename(name)
        assert len(cleaned) <= 180
        assert cleaned.endswith(".txt")


class TestVaultSettings:
    def test_defaults(self) -> None:
        settings = VaultSettings()
        assert settings.auto_lock_minutes == 5
        assert settings.clipboard_timeout_seconds == 30
        assert settings.lock_on_session_lock is True
        assert settings.lock_on_suspend is True
        assert settings.auto_backup_enabled is True
        assert settings.auto_backup_interval_hours == 24
        assert settings.auto_backup_rotation == 7
        assert settings.backup_directory is None
        assert settings.breach_check_enabled is False

    def test_bounds_and_path_validation(self) -> None:
        for bad in (
            {"auto_lock_minutes": 0},
            {"auto_lock_minutes": 121},
            {"clipboard_timeout_seconds": 14},
            {"clipboard_timeout_seconds": 301},
            {"auto_backup_interval_hours": 0},
            {"auto_backup_rotation": 51},
            {"backup_directory": "relative/path"},
            {"backup_directory": "bad\x00path"},
            {"unknown": True},
        ):
            with pytest.raises(PydanticValidationError):
                VaultSettings(**bad)  # type: ignore[arg-type]


class TestImportCsv:
    def test_imports_valid_rows_and_skips_invalid(self) -> None:
        csv_text = (
            "Title,Username,Password,URL,Notes,Tags,Type\n"
            "GitHub,alice,hunter2,https://github.com,work login,dev;code,login\n"
            ",nameless,pw,,,,login\n"
            "NoPass,user,,,,,login\n"
            "BadType,x,pw,,,,folder\n"
            "GoodTwo,bob,pw2,example.com,note,tag1,\n"
            "\n"
        )
        records, skipped = parse_logins_csv(csv_text.encode("utf-8"))
        assert [record.title for record in records] == ["GitHub", "GoodTwo"]
        assert records[0].tags == ["dev", "code"]
        assert records[1].username == "bob"
        assert records[1].password == "pw2"
        assert records[1].notes == "note"
        assert records[1].tags == ["tag1"]
        assert skipped == 3

    def test_empty_password_is_skipped(self) -> None:
        records, skipped = parse_logins_csv(b"title,username,password\nNoPass,user,\n")
        assert records == []
        assert skipped == 1

    def test_wrong_column_count_is_skipped(self) -> None:
        records, skipped = parse_logins_csv(
            b"title,username,password\nGood,user,pw\nExtra,user,pw,unexpected\n"
        )
        assert [record.title for record in records] == ["Good"]
        assert skipped == 1

    def test_bom_and_aliases(self) -> None:
        data = "\ufeffname,login,pass,site,comment\nMail,me@x.test,pw,mail.example.test,hi\n"
        records, skipped = parse_logins_csv(data.encode("utf-8"))
        assert skipped == 0
        assert len(records) == 1
        record = records[0]
        assert (record.title, record.username, record.password, record.url, record.notes) == (
            "Mail",
            "me@x.test",
            "pw",
            "mail.example.test",
            "hi",
        )

    def test_requires_title_and_password_headers(self) -> None:
        for header in ("title,username,url\nA,b,c\n", "username,password\na,b\n"):
            with pytest.raises(ImportExportError):
                parse_logins_csv(header.encode("utf-8"))
        with pytest.raises(ImportExportError):
            parse_logins_csv(b"title,title,password\na,b,c\n")

    def test_structural_errors(self) -> None:
        with pytest.raises(ImportExportError):
            parse_logins_csv(b"")
        with pytest.raises(ImportExportError):
            parse_logins_csv(b"   \n\n")
        with pytest.raises(ImportExportError):
            parse_logins_csv(b"\xff\xfe\x00\x01")
        with pytest.raises(ImportExportError):
            parse_logins_csv(b"title,password\n" + b"x" * (5 * 1024 * 1024 + 1))
        # Too many rows
        many = "title,password\n" + "".join(f"t{i},p{i}\n" for i in range(5001))
        with pytest.raises(ImportExportError):
            parse_logins_csv(many.encode("utf-8"))

    def test_malformed_quotes_rejected(self) -> None:
        with pytest.raises(ImportExportError):
            parse_logins_csv(b'title,password\n"unterminated,pw\n')

    def test_import_assigns_fresh_ids_and_timestamps(self) -> None:
        stamp = datetime(2025, 5, 6, 7, 8, 9, tzinfo=UTC)
        records, _ = parse_logins_csv(b"title,password\nOne,pw1\nTwo,pw2\n", now=stamp)
        assert len({record.id for record in records}) == 2
        assert all(record.created_at == stamp for record in records)
        assert all(record.type == "login" for record in records)


class TestExport:
    def test_csv_export_escapes_formula_cells(self) -> None:
        assert escape_csv_cell("=1+1") == "'=1+1"
        assert escape_csv_cell("+SUM(A1)") == "'+SUM(A1)"
        assert escape_csv_cell("-2") == "'-2"
        assert escape_csv_cell("@cmd") == "'@cmd"
        assert escape_csv_cell("\tx") == "'\tx"
        assert escape_csv_cell("plain") == "plain"

    def test_build_login_csv_only_logins_and_safe(self) -> None:
        login = make_record(title="=HYPERLINK(evil)", password='p,w"d', tags=["a", "b"])
        note = make_record(type="note", body="do not export")
        data = build_login_csv([login, note])
        rows = list(csv.reader(io.StringIO(data.decode("utf-8"), newline="")))
        assert rows[0] == ["type", "title", "username", "password", "url", "notes", "tags"]
        assert len(rows) == 2
        assert rows[1][0] == "login"
        assert rows[1][1] == "'=HYPERLINK(evil)"
        assert rows[1][3] == 'p,w"d'
        assert rows[1][6] == "a;b"
        assert "do not export" not in data.decode("utf-8")

    def test_build_vault_json_contains_all_records(self) -> None:
        login = make_record()
        note = make_record(type="note", title="Note", body="body text")
        raw = build_vault_json([login, note], exported_at="2026-01-01T00:00:00+00:00")
        document = json.loads(raw.decode("utf-8"))
        assert document["format"] == "CipherNestExport"
        assert document["version"] == 1
        assert document["exported_at"] == "2026-01-01T00:00:00+00:00"
        assert len(document["records"]) == 2
        assert document["records"][1]["body"] == "body text"

    def test_exports_written_atomically(self, tmp_path) -> None:
        records = [make_record()]
        csv_path = export_logins_csv(records, tmp_path / "logins.csv")
        json_path = export_vault_json(records, tmp_path / "vault.json")
        assert csv_path.read_bytes() == build_login_csv(records)
        assert b"CipherNestExport" in json_path.read_bytes()
        assert not list(tmp_path.glob(".*.part-*"))

    def test_export_rejects_missing_folder_and_directory_destination(self, tmp_path) -> None:
        records = [make_record()]
        with pytest.raises(ImportExportError):
            export_logins_csv(records, tmp_path / "missing" / "x.csv")
        with pytest.raises(ImportExportError):
            export_vault_json(records, tmp_path)
