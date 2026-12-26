"""Bounded CSV login import and warned plaintext CSV/JSON exports.

Plaintext exports are only produced after explicit user action and password re-authentication
(handled by the controller). CSV cells that begin with spreadsheet formula characters are
prefixed with an apostrophe to prevent formula injection.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError as PydanticValidationError

from ciphernest.core.constants import (
    MAX_CSV_BYTES,
    MAX_CSV_FIELD_CHARS,
    MAX_CSV_ROWS,
    MAX_FIELD_CHARS,
    MAX_NOTE_BODY_CHARS,
    MAX_TAG_CHARS,
    MAX_TAGS,
    MAX_TITLE_CHARS,
)
from ciphernest.core.errors import ImportExportError, ValidationError
from ciphernest.models.vault import VaultRecord
from ciphernest.platform.permissions import restrict_file
from ciphernest.services.vault import VaultService
from ciphernest.utils.timeutil import now_iso, utc_now

_CSV_HEADERS = (
    "type",
    "title",
    "username",
    "password",
    "url",
    "notes",
    "tags",
)
_ALIASES: dict[str, tuple[str, ...]] = {
    "title": ("title", "name", "account", "account_name"),
    "username": ("username", "login", "user", "userid", "user_name", "email"),
    "password": ("password", "pass", "pwd"),
    "url": ("url", "uri", "website", "site", "login_uri", "web_site"),
    "notes": ("notes", "note", "comment", "comments"),
    "tags": ("tags", "tag", "folder", "group", "collections"),
    "type": ("type",),
}
_LOGIN_TYPES = {"", "login", "password", "web login", "website"}
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_TAG_SPLIT_RE = re.compile(r"[;,]")


@dataclass(frozen=True)
class ImportSummary:
    """Counts returned after importing a CSV file."""

    imported: int
    skipped: int


def escape_csv_cell(value: object) -> str:
    """Escape a cell against spreadsheet formula injection and return text."""
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


def _csv_safe_row(cells: Iterable[object]) -> list[str]:
    return [escape_csv_cell(cell) for cell in cells]


def build_login_csv(records: Iterable[VaultRecord]) -> bytes:
    """Serialize login records to UTF-8 CSV with formula escaping."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(_CSV_HEADERS)
    for record in records:
        if record.type != "login":
            continue
        writer.writerow(
            _csv_safe_row(
                (
                    record.type,
                    record.title,
                    record.username,
                    record.password,
                    record.url,
                    record.notes,
                    ";".join(record.tags),
                )
            )
        )
    return buffer.getvalue().encode("utf-8")


def build_vault_json(records: Iterable[VaultRecord], *, exported_at: str | None = None) -> bytes:
    """Serialize every record to a versioned plaintext JSON export document."""
    document = {
        "format": "CipherNestExport",
        "version": 1,
        "exported_at": exported_at or now_iso(),
        "records": [record.model_dump(mode="json") for record in records],
    }
    return json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def _parse_tags(raw: str) -> list[str]:
    tags: list[str] = []
    seen: set[str] = set()
    for candidate in _TAG_SPLIT_RE.split(raw):
        tag = candidate.strip()
        if not tag or len(tag) > MAX_TAG_CHARS:
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in tag):
            continue
        key = tag.casefold()
        if key in seen:
            continue
        seen.add(key)
        tags.append(tag)
        if len(tags) >= MAX_TAGS:
            break
    return tags


def parse_logins_csv(
    data: bytes,
    *,
    now: datetime | None = None,
) -> tuple[list[VaultRecord], int]:
    """Parse bounded CSV bytes into new login records.

    Returns ``(records, skipped_rows)``. Structural problems (size, encoding, header,
    row count, malformed CSV) raise ``ImportExportError``; invalid individual rows are
    skipped and counted.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ImportExportError("CSV content must be bytes.")
    if len(data) > MAX_CSV_BYTES:
        raise ImportExportError("CSV file is too large (maximum 5 MiB).")
    if not data or not data.strip():
        raise ImportExportError("CSV file is empty.")
    if b"\x00" in data:
        raise ImportExportError("CSV file contains unsupported binary data.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ImportExportError("CSV file must be UTF-8 text.") from exc

    previous_limit = csv.field_size_limit()
    try:
        csv.field_size_limit(MAX_CSV_FIELD_CHARS + 1)
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        try:
            header = next(reader)
        except StopIteration as exc:
            raise ImportExportError("CSV file is empty.") from exc
        except csv.Error as exc:
            raise ImportExportError("CSV file is malformed.") from exc

        normalized_header = [cell.strip().lower() for cell in header]
        if not normalized_header or len(normalized_header) > 64:
            raise ImportExportError("CSV header row is invalid.")
        if any(not cell for cell in normalized_header):
            raise ImportExportError("CSV header row contains an empty column name.")
        if len(set(normalized_header)) != len(normalized_header):
            raise ImportExportError("CSV header row contains duplicate column names.")
        column_for: dict[str, int] = {}
        for canonical, aliases in _ALIASES.items():
            for index, name in enumerate(normalized_header):
                if name in aliases:
                    column_for[canonical] = index
                    break
        if "title" not in column_for or "password" not in column_for:
            raise ImportExportError(
                "CSV file must include a header row with title and password columns."
            )

        timestamp = now or utc_now()
        records: list[VaultRecord] = []
        skipped = 0
        seen_rows = 0

        def cell(row: list[str], key: str) -> str:
            index = column_for.get(key)
            if index is None or index >= len(row):
                return ""
            value = row[index]
            if len(value) > MAX_CSV_FIELD_CHARS:
                raise ValueError("CSV field is too long.")
            return value

        try:
            for row in reader:
                if not row or all(not item.strip() for item in row):
                    continue
                seen_rows += 1
                if seen_rows > MAX_CSV_ROWS:
                    raise ImportExportError(f"CSV file has too many rows (maximum {MAX_CSV_ROWS}).")
                if len(row) != len(normalized_header):
                    skipped += 1
                    continue
                try:
                    row_type = cell(row, "type").strip().lower()
                    if row_type not in _LOGIN_TYPES:
                        skipped += 1
                        continue
                    title = cell(row, "title").strip()
                    password = cell(row, "password")
                    username = cell(row, "username")
                    url = cell(row, "url").strip()
                    notes = cell(row, "notes")
                    tags = _parse_tags(cell(row, "tags"))
                    if (
                        not title
                        or len(title) > MAX_TITLE_CHARS
                        or not password
                        or len(password) > MAX_FIELD_CHARS
                        or len(username) > MAX_FIELD_CHARS
                        or len(url) > 2048
                        or len(notes) > MAX_NOTE_BODY_CHARS
                    ):
                        skipped += 1
                        continue
                    record = VaultRecord(
                        id=str(uuid.uuid4()),
                        type="login",
                        title=title,
                        username=username,
                        password=password,
                        url=url,
                        notes=notes,
                        tags=tags,
                        created_at=timestamp,
                        updated_at=timestamp,
                        password_changed_at=timestamp,
                    )
                except (ValueError, PydanticValidationError):
                    skipped += 1
                    continue
                records.append(record)
        except csv.Error as exc:
            raise ImportExportError("CSV file is malformed.") from exc
        return records, skipped
    finally:
        csv.field_size_limit(previous_limit)


def read_bounded_csv_file(path: Path) -> bytes:
    """Read a CSV file enforcing the configured byte limit."""
    path = Path(path)
    try:
        if not path.is_file():
            raise ImportExportError("The CSV file was not found.")
        size = path.stat().st_size
        if size > MAX_CSV_BYTES:
            raise ImportExportError("CSV file is too large (maximum 5 MiB).")
        return path.read_bytes()
    except ImportExportError:
        raise
    except OSError as exc:
        raise ImportExportError("The CSV file could not be read.") from exc


def import_csv_bytes(data: bytes, vault: VaultService) -> ImportSummary:
    """Parse CSV bytes and create the valid login records in the unlocked vault."""
    records, skipped = parse_logins_csv(data)
    imported = 0
    for record in records:
        try:
            vault.create_record(record)
        except ValidationError:
            skipped += 1
            continue
        imported += 1
    return ImportSummary(imported=imported, skipped=skipped)


def import_csv_file(path: Path, vault: VaultService) -> ImportSummary:
    """Import login records from a CSV file into the unlocked vault."""
    data = read_bounded_csv_file(path)
    return import_csv_bytes(data, vault)


def _write_plaintext_export(destination: Path, payload: bytes) -> Path:
    destination = Path(destination)
    try:
        if not destination.parent.is_dir():
            raise ImportExportError("The export folder does not exist.")
        if destination.exists() and destination.is_dir():
            raise ImportExportError("Choose a file name for the export.")
    except OSError as exc:
        raise ImportExportError("The export destination is not accessible.") from exc
    temp = destination.with_name(f".{destination.name}.part-{uuid.uuid4().hex[:12]}")
    try:
        with temp.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        restrict_file(temp)
        os.replace(temp, destination)
        restrict_file(destination)
    except OSError as exc:
        with contextlib.suppress(OSError):
            if temp.exists():
                temp.unlink()
        raise ImportExportError("The export could not be written.") from exc
    return destination


def export_logins_csv(records: Iterable[VaultRecord], destination: Path) -> Path:
    """Write an unencrypted CSV export of login records to ``destination``."""
    return _write_plaintext_export(destination, build_login_csv(records))


def export_vault_json(records: Iterable[VaultRecord], destination: Path) -> Path:
    """Write an unencrypted JSON export of all records to ``destination``."""
    return _write_plaintext_export(destination, build_vault_json(records))
