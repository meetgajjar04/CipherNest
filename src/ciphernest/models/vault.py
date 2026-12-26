"""Encrypted vault record models and their strict validators."""

from __future__ import annotations

import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ciphernest.core.constants import (
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_PER_RECORD,
    MAX_CUSTOM_FIELDS,
    MAX_CUSTOM_LABEL_CHARS,
    MAX_FIELD_CHARS,
    MAX_NOTE_BODY_CHARS,
    MAX_TAG_CHARS,
    MAX_TAGS,
    MAX_TITLE_CHARS,
)
from ciphernest.models.totp import TotpConfig

RecordType = Literal["login", "note", "card", "identity", "totp", "custom"]
RECORD_TYPES: tuple[str, ...] = ("login", "note", "card", "identity", "totp", "custom")


def _has_forbidden_control(value: str, *, allow_layout: bool) -> bool:
    """Return True if text contains controls beyond the allowed set."""
    allowed = {"\n", "\r", "\t"} if allow_layout else set()
    for ch in value:
        if ch in allowed:
            continue
        if unicodedata.category(ch) in {"Cc", "Cf"}:
            return True
    return False


def _single_line(value: str, *, label: str = "Value") -> str:
    if _has_forbidden_control(value, allow_layout=False):
        raise ValueError(f"{label} cannot contain control characters.")
    return value


def _multiline(value: str, *, label: str = "Text") -> str:
    if "\x00" in value or _has_forbidden_control(value, allow_layout=True):
        raise ValueError(f"{label} contains unsupported control characters.")
    return value


def _canonical_uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError("Identifier must be a valid UUID.") from exc


def _aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def sanitize_export_filename(name: str, *, default: str = "attachment.bin") -> str:
    """Reduce a proposed filename to a safe basename without path or reserved characters."""
    base = str(name or "").replace("\\", "/").split("/")[-1]
    base = "".join("_" if ch in '<>:"|?*' else ch for ch in base if ch.isprintable())
    base = base.strip().rstrip(". ")
    if not base or base in {".", ".."}:
        return default
    if len(base) > 180:
        stem, dot, ext = base.rpartition(".")
        if dot and 0 < len(ext) <= 16:
            base = (stem[: 180 - len(ext) - 1] + "." + ext)[:180]
        else:
            base = base[:180]
    # Windows reserved device names
    stem = base.split(".")[0].upper()
    if stem in {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }:
        base = f"_{base}"
    return base or default


class CustomField(BaseModel):
    """A user-defined label/value pair stored inside the encrypted record payload."""

    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=MAX_CUSTOM_LABEL_CHARS)
    value: str = Field(default="", max_length=MAX_FIELD_CHARS)
    concealed: bool = False

    @field_validator("label")
    @classmethod
    def _label(cls, value: str) -> str:
        cleaned = _single_line(value, label="Custom field label").strip()
        if not cleaned:
            raise ValueError("Custom field label cannot be empty.")
        return cleaned

    @field_validator("value")
    @classmethod
    def _value(cls, value: str) -> str:
        return _multiline(value, label="Custom field value")


class AttachmentInfo(BaseModel):
    """Encrypted attachment descriptor stored inside the owning record payload."""

    model_config = ConfigDict(extra="forbid")

    id: str
    filename: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=0, le=MAX_ATTACHMENT_BYTES)
    added_at: datetime

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        return _canonical_uuid(value)

    @field_validator("filename")
    @classmethod
    def _filename(cls, value: str) -> str:
        if (
            "/" in value
            or "\\" in value
            or value in {".", ".."}
            or _has_forbidden_control(value, allow_layout=False)
        ):
            raise ValueError("Attachment filename is not safe.")
        return value

    @field_validator("added_at")
    @classmethod
    def _added(cls, value: datetime) -> datetime:
        return _aware_utc(value)


class VaultRecord(BaseModel):
    """Decrypted vault record. Whole object is serialized and encrypted as one payload."""

    model_config = ConfigDict(extra="forbid")

    id: str
    type: RecordType
    title: str = Field(min_length=1, max_length=MAX_TITLE_CHARS)
    favorite: bool = False
    tags: list[str] = Field(default_factory=list, max_length=MAX_TAGS)
    notes: str = Field(default="", max_length=MAX_FIELD_CHARS)
    created_at: datetime
    updated_at: datetime

    # Login
    username: str = Field(default="", max_length=MAX_FIELD_CHARS)
    password: str = Field(default="", max_length=MAX_FIELD_CHARS)
    url: str = Field(default="", max_length=2048)
    password_changed_at: datetime | None = None
    totp: TotpConfig | None = None

    # Payment card
    cardholder: str = Field(default="", max_length=MAX_FIELD_CHARS)
    card_number: str = Field(default="", max_length=MAX_FIELD_CHARS)
    card_expiry: str = Field(default="", max_length=64)
    card_cvv: str = Field(default="", max_length=64)

    # Identity
    full_name: str = Field(default="", max_length=MAX_FIELD_CHARS)
    email: str = Field(default="", max_length=MAX_FIELD_CHARS)
    phone: str = Field(default="", max_length=MAX_FIELD_CHARS)
    address: str = Field(default="", max_length=MAX_FIELD_CHARS)
    date_of_birth: str = Field(default="", max_length=64)
    id_number: str = Field(default="", max_length=MAX_FIELD_CHARS)

    # Secure note / custom
    body: str = Field(default="", max_length=MAX_NOTE_BODY_CHARS)

    custom_fields: list[CustomField] = Field(default_factory=list, max_length=MAX_CUSTOM_FIELDS)
    attachments: list[AttachmentInfo] = Field(
        default_factory=list, max_length=MAX_ATTACHMENTS_PER_RECORD
    )

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        return _canonical_uuid(value)

    @field_validator("title")
    @classmethod
    def _title(cls, value: str) -> str:
        cleaned = _single_line(value, label="Title").strip()
        if not cleaned:
            raise ValueError("Title cannot be empty.")
        return cleaned

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: list[str]) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for raw in value:
            tag = _single_line(raw, label="Tag").strip()
            if not tag:
                continue
            if len(tag) > MAX_TAG_CHARS:
                raise ValueError(f"Tags are limited to {MAX_TAG_CHARS} characters.")
            key = tag.casefold()
            if key in seen:
                continue
            seen.add(key)
            result.append(tag)
        if len(result) > MAX_TAGS:
            raise ValueError(f"A record can have at most {MAX_TAGS} tags.")
        return result

    @field_validator("notes")
    @classmethod
    def _notes(cls, value: str) -> str:
        return _multiline(value, label="Notes")

    @field_validator("body")
    @classmethod
    def _body(cls, value: str) -> str:
        return _multiline(value, label="Note body")

    @field_validator(
        "username",
        "password",
        "url",
        "cardholder",
        "card_number",
        "card_expiry",
        "card_cvv",
        "full_name",
        "email",
        "phone",
        "date_of_birth",
        "id_number",
    )
    @classmethod
    def _fields(cls, value: str) -> str:
        return _single_line(value, label="Field")

    @field_validator("address")
    @classmethod
    def _address(cls, value: str) -> str:
        return _multiline(value, label="Address")

    @field_validator("created_at", "updated_at", "password_changed_at")
    @classmethod
    def _timestamps(cls, value: datetime | None) -> datetime | None:
        return _aware_utc(value) if value is not None else None

    @field_validator("attachments")
    @classmethod
    def _attachments(cls, value: list[AttachmentInfo]) -> list[AttachmentInfo]:
        seen: set[str] = set()
        for item in value:
            if item.id in seen:
                raise ValueError("Duplicate attachment identifier.")
            seen.add(item.id)
        return value

    def payload_dict(self) -> dict[str, object]:
        """Return the JSON-serializable payload stored in the encrypted record."""
        return self.model_dump(mode="json")
