"""Unlocked vault operations: encrypted record cache, CRUD, search, attachments, DEK rotation."""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError as PydanticValidationError

from ciphernest.core.constants import (
    ATTACHMENT_SUFFIX,
    KEY_BYTES,
    MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENTS_PER_RECORD,
    MAX_RECORD_JSON_BYTES,
    NONCE_BYTES,
    RECORD_FORMAT_VERSION,
)
from ciphernest.core.errors import (
    AttachmentTooLargeError,
    CipherNestError,
    IntegrityError,
    NotFoundError,
    ValidationError,
    VaultLockedError,
)
from ciphernest.database.database import Database
from ciphernest.database.repositories import (
    AttachmentBlobRow,
    AttachmentRepository,
    EncryptedRecordRow,
    MetaRepository,
    RecordRepository,
    SecurityEventRepository,
    VaultKeyRepository,
    VaultKeyRow,
)
from ciphernest.models.totp import TotpConfig
from ciphernest.models.vault import (
    AttachmentInfo,
    VaultRecord,
    sanitize_export_filename,
)
from ciphernest.security.aead import canonical_json_bytes, decrypt_aead, encrypt_aead
from ciphernest.security.keys import KeyManager, record_aad
from ciphernest.services.attachments import AttachmentStore
from ciphernest.utils.logging import get_logger
from ciphernest.utils.timeutil import now_iso, parse_iso

_logger = get_logger("vault")

_SCOPE_TYPES: dict[str, str] = {
    "login": "login",
    "logins": "login",
    "note": "note",
    "notes": "note",
    "card": "card",
    "cards": "card",
    "identity": "identity",
    "identities": "identity",
    "totp": "totp",
    "custom": "custom",
}
_VALID_SCOPES = {"all", "favorites", "attachments", *_SCOPE_TYPES}


@dataclass(frozen=True)
class AttachmentListItem:
    """One attachment descriptor joined with its parent record metadata."""

    attachment_id: str
    record_id: str
    record_title: str
    record_type: str
    filename: str
    size: int
    added_at: datetime


@dataclass(frozen=True)
class TotpEntry:
    """A TOTP configuration plus the record that owns it."""

    record_id: str
    title: str
    config: TotpConfig


@dataclass(frozen=True)
class RotationSummary:
    """Result of a completed data-key rotation."""

    new_key_id: str
    records_reencrypted: int
    attachments_reencrypted: int
    keys_removed: int


class VaultService:
    """Decrypted record cache and all record/attachment mutations for one unlocked session.

    The session layer creates one instance after successful setup/unlock and calls
    ``clear()`` together with ``KeyManager.lock()`` when locking.
    """

    def __init__(self, db: Database, key_manager: KeyManager, attachments_dir: Path) -> None:
        self.db = db
        self._km = key_manager
        self.store = AttachmentStore(attachments_dir)
        self.records = RecordRepository(db)
        self.attachments = AttachmentRepository(db)
        self.keys = VaultKeyRepository(db)
        self.meta = MetaRepository(db)
        self.events = SecurityEventRepository(db)
        self._cache: dict[str, VaultRecord] | None = None

    # ------------------------------------------------------------------ internals
    def _require_unlocked(self) -> KeyManager:
        if self._km.is_locked:
            raise VaultLockedError()
        return self._km

    def _event(self, event_type: str, metadata: dict[str, object] | None = None) -> None:
        try:
            self.events.append(event_type, metadata)
        except CipherNestError:
            _logger.warning("Could not record security event: %s", event_type)

    @staticmethod
    def _validated(data: dict[str, Any]) -> VaultRecord:
        try:
            return VaultRecord.model_validate(data)
        except PydanticValidationError as exc:
            raise ValidationError(
                "The item could not be validated. Check the fields and retry."
            ) from exc

    def _encrypt_record(self, record: VaultRecord, key_id: str | None = None) -> EncryptedRecordRow:
        km = self._require_unlocked()
        selected_key = key_id or km.active_dek_id
        payload = canonical_json_bytes(record.model_dump(mode="json"))
        if len(payload) > MAX_RECORD_JSON_BYTES:
            raise ValidationError("The item is too large to store.")
        nonce = secrets.token_bytes(NONCE_BYTES)
        key = km.record_key(selected_key)
        ciphertext = encrypt_aead(
            key,
            nonce,
            payload,
            record_aad(km.vault_id, record.id, selected_key, RECORD_FORMAT_VERSION),
        )
        return EncryptedRecordRow(
            id=record.id,
            key_id=selected_key,
            format_version=RECORD_FORMAT_VERSION,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def _decrypt_row(self, row: EncryptedRecordRow) -> VaultRecord:
        km = self._require_unlocked()
        if row.format_version != RECORD_FORMAT_VERSION:
            raise IntegrityError("Unsupported record format.")
        if len(row.nonce) != NONCE_BYTES or len(row.ciphertext) > MAX_RECORD_JSON_BYTES + 16:
            raise IntegrityError("A record failed its integrity check.")
        try:
            key = km.record_key(row.key_id)
        except IntegrityError:
            raise
        plaintext = decrypt_aead(
            key,
            row.nonce,
            row.ciphertext,
            record_aad(km.vault_id, row.id, row.key_id, row.format_version),
        )
        if len(plaintext) > MAX_RECORD_JSON_BYTES:
            raise IntegrityError("A record failed its integrity check.")
        try:
            record = VaultRecord.model_validate_json(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, PydanticValidationError) as exc:
            raise IntegrityError("A record failed its integrity check.") from exc
        if record.id != row.id:
            raise IntegrityError("A record failed its integrity check.")
        return record

    def _load(self) -> dict[str, VaultRecord]:
        self._require_unlocked()
        if self._cache is None:
            loaded: dict[str, VaultRecord] = {}
            for row in self.records.list_all():
                loaded[row.id] = self._decrypt_row(row)
            self._cache = loaded
        return self._cache

    def _get_internal(self, record_id: str) -> VaultRecord:
        record = self._load().get(record_id)
        if record is None:
            raise NotFoundError("The requested item was not found.")
        return record

    @staticmethod
    def _sorted(records: list[VaultRecord]) -> list[VaultRecord]:
        return sorted(
            records,
            key=lambda item: (item.updated_at.timestamp(), item.title.casefold()),
            reverse=True,
        )

    # ------------------------------------------------------------------ reads
    def all_records(self) -> list[VaultRecord]:
        """Return copies of all decrypted records, newest first."""
        cache = self._load()
        return [record.model_copy(deep=True) for record in self._sorted(list(cache.values()))]

    def get_record(self, record_id: str) -> VaultRecord | None:
        """Return a copy of one record, or None when it does not exist."""
        record = self._load().get(record_id)
        return record.model_copy(deep=True) if record is not None else None

    @staticmethod
    def _matches(record: VaultRecord, query: str, scope: str) -> bool:
        if scope == "favorites":
            if not record.favorite:
                return False
        elif scope == "attachments":
            if not record.attachments:
                return False
        elif scope in _SCOPE_TYPES:
            expected = _SCOPE_TYPES[scope]
            if record.type != expected and not (scope == "totp" and record.totp is not None):
                return False
        elif scope != "all":
            raise ValidationError("Unknown item filter.")
        if not query:
            return True
        haystack_parts: list[str] = [
            record.title,
            record.username,
            record.url,
            record.notes,
            " ".join(record.tags),
            record.cardholder,
            record.full_name,
            record.email,
            record.body,
        ]
        if record.totp is not None:
            haystack_parts.extend([record.totp.issuer, record.totp.account])
        for field in record.custom_fields:
            haystack_parts.extend([field.label, field.value])
        haystack_parts.extend(item.filename for item in record.attachments)
        haystack = "\n".join(haystack_parts).casefold()
        tokens = [token for token in query.casefold().split() if token]
        return all(token in haystack for token in tokens)

    def filter_records(self, query: str = "", scope: str = "all") -> list[VaultRecord]:
        """Search decrypted cached records by scope and case-insensitive token match."""
        if scope not in _VALID_SCOPES:
            raise ValidationError("Unknown item filter.")
        normalized_query = (query or "").strip()
        cache = self._load()
        returned = [
            record.model_copy(deep=True)
            for record in self._sorted(list(cache.values()))
            if self._matches(record, normalized_query, scope)
        ]
        return returned

    def count_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {
            "all": 0,
            "login": 0,
            "note": 0,
            "card": 0,
            "identity": 0,
            "totp": 0,
            "custom": 0,
            "favorites": 0,
            "attachments": 0,
        }
        for record in self._load().values():
            counts["all"] += 1
            counts[record.type] = counts.get(record.type, 0) + 1
            if record.favorite:
                counts["favorites"] += 1
            counts["attachments"] += len(record.attachments)
        return counts

    def attachment_items(self) -> list[AttachmentListItem]:
        """Return all attachment descriptors for the Attachments browser."""
        items: list[AttachmentListItem] = []
        for record in self._load().values():
            for descriptor in record.attachments:
                items.append(
                    AttachmentListItem(
                        attachment_id=descriptor.id,
                        record_id=record.id,
                        record_title=record.title,
                        record_type=record.type,
                        filename=descriptor.filename,
                        size=descriptor.size,
                        added_at=descriptor.added_at,
                    )
                )
        items.sort(
            key=lambda item: (item.added_at.timestamp(), item.filename.casefold()), reverse=True
        )
        return items

    def totp_entries(self) -> list[TotpEntry]:
        """Return every record that owns TOTP configuration (login TOTP or authenticator type)."""
        entries: list[TotpEntry] = []
        for record in self._sorted(list(self._load().values())):
            if record.totp is not None:
                entries.append(
                    TotpEntry(record_id=record.id, title=record.title, config=record.totp)
                )
        return entries

    # ------------------------------------------------------------------ CRUD
    def create_record(self, record: VaultRecord) -> VaultRecord:
        """Validate, encrypt, and persist a new record under the active DEK."""
        km = self._require_unlocked()
        cache = self._load()
        if record.id in cache:
            raise ValidationError("An item with this identifier already exists.")
        if record.attachments:
            raise ValidationError("Save the item before adding attachments.")
        data = record.model_dump(mode="json")
        timestamp = now_iso()
        data["created_at"] = timestamp
        data["updated_at"] = timestamp
        if data.get("type") != "login":
            data["password_changed_at"] = None
        elif data.get("password") and not data.get("password_changed_at"):
            data["password_changed_at"] = timestamp
        normalized = self._validated(data)
        encrypted = self._encrypt_record(normalized)
        try:
            with self.db.transaction():
                self.records.upsert(encrypted)
        except Exception:
            raise
        cache[normalized.id] = normalized
        self._event("record_created", {"type": normalized.type})
        _logger.info("Record created: type=%s key_id=%s", normalized.type, km.active_dek_id)
        return normalized.model_copy(deep=True)

    def update_record(self, record: VaultRecord) -> VaultRecord:
        """Persist edits to an existing record; attachment descriptors are preserved."""
        self._require_unlocked()
        cache = self._load()
        existing = cache.get(record.id)
        if existing is None:
            raise NotFoundError("The requested item was not found.")
        data = record.model_dump(mode="json")
        existing_data = existing.model_dump(mode="json")
        timestamp = now_iso()
        data["created_at"] = existing_data["created_at"]
        data["updated_at"] = timestamp
        data["attachments"] = existing_data["attachments"]
        if data.get("type") != "login":
            data["password_changed_at"] = None
        elif data.get("password") and data.get("password") != existing_data.get("password"):
            data["password_changed_at"] = timestamp
        else:
            data["password_changed_at"] = existing_data.get("password_changed_at")
        normalized = self._validated(data)
        encrypted = self._encrypt_record(normalized)
        with self.db.transaction():
            self.records.upsert(encrypted)
        cache[normalized.id] = normalized
        self._event("record_updated", {"type": normalized.type})
        return normalized.model_copy(deep=True)

    def set_favorite(self, record_id: str, favorite: bool) -> VaultRecord:
        record = self.get_record(record_id)
        if record is None:
            raise NotFoundError("The requested item was not found.")
        record.favorite = favorite
        return self.update_record(record)

    def delete_record(self, record_id: str) -> None:
        """Delete a record, cascading attachment metadata, then remove ciphertext files."""
        self._require_unlocked()
        cache = self._load()
        existing = cache.get(record_id)
        if existing is None:
            raise NotFoundError("The requested item was not found.")
        attachment_ids = [item.id for item in existing.attachments]
        with self.db.transaction():
            deleted = self.records.delete(record_id)
            if not deleted:
                raise NotFoundError("The requested item was not found.")
        cache.pop(record_id, None)
        for attachment_id in attachment_ids:
            self.store.remove_file(attachment_id)
        self._event("record_deleted", {"attachments": len(attachment_ids)})

    # ------------------------------------------------------------------ attachments
    def _attachment_context(
        self, record_id: str, attachment_id: str
    ) -> tuple[VaultRecord, AttachmentInfo, AttachmentBlobRow]:
        record = self._get_internal(record_id)
        descriptor = next((item for item in record.attachments if item.id == attachment_id), None)
        if descriptor is None:
            raise NotFoundError("The requested attachment was not found.")
        row = self.attachments.get(attachment_id)
        if row is None or row.record_id != record_id:
            raise IntegrityError("The attachment reference is inconsistent.")
        return record, descriptor, row

    def add_attachment(self, record_id: str, source: Path) -> AttachmentInfo:
        """Encrypt a file into the attachment store and link it to a record."""
        km = self._require_unlocked()
        cache = self._load()
        record = cache.get(record_id)
        if record is None:
            raise NotFoundError("The requested item was not found.")
        if len(record.attachments) >= MAX_ATTACHMENTS_PER_RECORD:
            raise ValidationError(
                f"An item can have at most {MAX_ATTACHMENTS_PER_RECORD} attachments."
            )
        source = Path(source)
        try:
            if not source.is_file():
                raise ValidationError("Choose a regular file to attach.")
            size = source.stat().st_size
        except ValidationError:
            raise
        except OSError as exc:
            raise ValidationError("The file could not be read.") from exc
        if size > MAX_ATTACHMENT_BYTES:
            raise AttachmentTooLargeError()
        attachment_id = str(uuid.uuid4())
        display_name = sanitize_export_filename(source.name)
        stored = self.store.encrypt_file(source, attachment_id, km)
        timestamp = now_iso()
        try:
            descriptor = AttachmentInfo(
                id=attachment_id,
                filename=display_name,
                size=stored.plaintext_size,
                added_at=parse_iso(timestamp),
            )
            data: dict[str, Any] = record.model_dump(mode="json")
            data["attachments"] = [
                *(item.model_dump(mode="json") for item in record.attachments),
                descriptor.model_dump(mode="json"),
            ]
            data["updated_at"] = timestamp
            updated = self._validated(data)
            blob = AttachmentBlobRow(
                attachment_id=attachment_id,
                record_id=record_id,
                key_id=stored.key_id,
                storage_name=f"{attachment_id}{ATTACHMENT_SUFFIX}",
                ciphertext_size=stored.ciphertext_size,
                created_at=timestamp,
            )
            encrypted = self._encrypt_record(updated)
            with self.db.transaction():
                self.records.upsert(encrypted)
                self.attachments.insert(blob)
        except Exception:
            self.store.remove_file(attachment_id)
            raise
        cache[record_id] = updated
        self._event("attachment_added", {"count": len(updated.attachments)})
        return descriptor

    def export_attachment(
        self,
        record_id: str,
        attachment_id: str,
        destination: Path,
    ) -> Path:
        """Decrypt one attachment to a user-chosen destination path or directory."""
        self._require_unlocked()
        _record, descriptor, row = self._attachment_context(record_id, attachment_id)
        destination = Path(destination)
        if destination.exists() and destination.is_dir():
            final_path = destination / sanitize_export_filename(descriptor.filename)
        else:
            final_path = destination
        source = self.store.attachments_dir / row.storage_name
        self.store.decrypt_file(source, final_path, attachment_id, self._km)
        self._event("attachment_exported", {})
        return final_path

    def delete_attachment(self, record_id: str, attachment_id: str) -> None:
        """Remove an attachment descriptor and blob row, then delete its ciphertext file."""
        self._require_unlocked()
        cache = self._load()
        record = cache.get(record_id)
        if record is None:
            raise NotFoundError("The requested item was not found.")
        _record, _descriptor, row = self._attachment_context(record_id, attachment_id)
        timestamp = now_iso()
        data: dict[str, Any] = record.model_dump(mode="json")
        data["attachments"] = [
            item.model_dump(mode="json") for item in record.attachments if item.id != attachment_id
        ]
        data["updated_at"] = timestamp
        updated = self._validated(data)
        encrypted = self._encrypt_record(updated)
        with self.db.transaction():
            self.attachments.delete(attachment_id)
            self.records.upsert(encrypted)
            if self.attachments.get(attachment_id) is not None:
                raise IntegrityError("The attachment could not be removed.")
        if row.storage_name == f"{attachment_id}{ATTACHMENT_SUFFIX}":
            self.store.remove_file(attachment_id)
        cache[record_id] = updated
        self._event("attachment_deleted", {})

    # ------------------------------------------------------------------ rotation
    def rotate_data_key(self) -> RotationSummary:
        """Rotate the active DEK, re-encrypting records and attachments crash-safely."""
        km = self._require_unlocked()
        cache = self._load()
        new_key_id = str(uuid.uuid4())
        new_dek = secrets.token_bytes(KEY_BYTES)
        nonce, wrapped = km.wrap_dek_for_storage(new_key_id, new_dek)
        created = now_iso()
        km.register_dek(new_key_id, new_dek)
        try:
            with self.db.transaction():
                self.keys.insert(
                    VaultKeyRow(
                        key_id=new_key_id,
                        wrapped_key=wrapped,
                        nonce=nonce,
                        created_at=created,
                    )
                )
                self.meta.set("active_dek_id", new_key_id)
        except Exception:
            km.remove_dek(new_key_id)
            raise
        km.set_active_dek(new_key_id)
        _logger.info("Data-key rotation started with a fresh active key.")

        records_done = 0
        for record in list(cache.values()):
            encrypted = self._encrypt_record(record, new_key_id)
            with self.db.transaction():
                self.records.upsert(encrypted)
            records_done += 1

        attachments_done = 0
        for blob in self.attachments.list_all():
            source = self.store.attachments_dir / blob.storage_name
            stored = self.store.reencrypt_file(
                source,
                blob.attachment_id,
                km,
                new_key_id=new_key_id,
            )
            with self.db.transaction():
                self.attachments.update_key(
                    blob.attachment_id,
                    new_key_id,
                    stored.ciphertext_size,
                )
            attachments_done += 1

        keys_removed = 0
        for key_row in self.keys.list_all():
            if key_row.key_id == new_key_id:
                continue
            removed = False
            with self.db.transaction():
                if self.keys.reference_count(key_row.key_id) == 0:
                    self.keys.delete(key_row.key_id)
                    removed = True
            if removed:
                keys_removed += 1
                if km.has_dek(key_row.key_id):
                    km.remove_dek(key_row.key_id)

        self._event(
            "data_key_rotated",
            {
                "records": records_done,
                "attachments": attachments_done,
                "keys_removed": keys_removed,
            },
        )
        _logger.info(
            "Data-key rotation completed: records=%d attachments=%d keys_removed=%d",
            records_done,
            attachments_done,
            keys_removed,
        )
        return RotationSummary(
            new_key_id=new_key_id,
            records_reencrypted=records_done,
            attachments_reencrypted=attachments_done,
            keys_removed=keys_removed,
        )

    # ------------------------------------------------------------------ misc
    def duplicate_hint(self, record: VaultRecord) -> list[VaultRecord]:
        """Return existing logins that look like duplicates of a candidate record."""
        if record.type != "login":
            return []
        target = _login_identity(record)
        if target is None:
            return []
        return [
            existing.model_copy(deep=True)
            for existing in self._load().values()
            if existing.id != record.id
            and existing.type == "login"
            and _login_identity(existing) == target
        ]

    def clear(self) -> None:
        """Drop all decrypted records from memory (called on lock)."""
        self._cache = None


def _login_identity(record: VaultRecord) -> tuple[str, str] | None:
    """A non-secret duplicate key: (casefolded username, normalized site)."""
    username = record.username.strip().casefold()
    if not username:
        return None
    site = record.url.strip().casefold()
    if site:
        candidate = site if "://" in site else f"https://{site}"
        try:
            host = urlsplit(candidate).hostname or ""
        except ValueError:
            host = ""
        host = host.removeprefix("www.")
        if host:
            site = host
    else:
        site = record.title.strip().casefold()
    return username, site
