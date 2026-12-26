"""Small pure formatting helpers shared by UI pages."""

from __future__ import annotations

from datetime import UTC, datetime

from ciphernest.utils.timeutil import utc_now

RECORD_TYPE_LABELS: dict[str, str] = {
    "login": "Login",
    "note": "Secure note",
    "card": "Payment card",
    "identity": "Identity",
    "totp": "Authenticator",
    "custom": "Custom",
}

RECORD_TYPE_ICONS: dict[str, str] = {
    "login": "login",
    "note": "note",
    "card": "card",
    "identity": "identity",
    "totp": "totp",
    "custom": "custom",
}

RECORD_TYPE_ORDER: tuple[str, ...] = ("login", "card", "identity", "note", "totp", "custom")


def format_bytes(size: int) -> str:
    """Human-readable binary size, e.g. ``1.5 MiB``."""
    value = float(max(0, int(size)))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def format_local(value: datetime | str | None) -> str:
    """Format a timestamp in local time, e.g. ``2026-12-24 09:41``."""
    if value is None:
        return "—"
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return value
        dt = as_utc(parsed)
    else:
        dt = as_utc(value)
    return dt.astimezone().strftime("%Y-%m-%d %H:%M")


def format_date(value: datetime | None) -> str:
    if value is None:
        return "—"
    return as_utc(value).astimezone().strftime("%Y-%m-%d")


def format_relative(value: datetime, *, now: datetime | None = None) -> str:
    """Relative description such as ``5 min ago`` or ``on 2026-03-04``."""
    current = as_utc(now) if now is not None else utc_now()
    target = as_utc(value)
    seconds = (current - target).total_seconds()
    if seconds < 0:
        return format_local(target)
    if seconds < 45:
        return "Just now"
    if seconds < 3600:
        return f"{max(1, int(seconds // 60))} min ago"
    if seconds < 86_400:
        return f"{int(seconds // 3600)} h ago"
    if seconds < 86_400 * 7:
        days = int(seconds // 86_400)
        return f"{days} day{'s' if days != 1 else ''} ago"
    return format_local(target)


def friendly_event(event_type: str) -> str:
    labels = {
        "vault_created": "Vault created",
        "unlock_success": "Vault unlocked",
        "unlock_failure": "Failed unlock attempt",
        "vault_locked": "Vault locked",
        "password_changed": "Master password changed",  # nosec B105 - event label, not a secret
        "recovery_regenerated": "Recovery key regenerated",
        "recovery_reset": "Password reset with recovery key",  # nosec B105 - event label, not a secret
        "data_key_rotated": "Data encryption key rotated",
        "settings_updated": "Security settings updated",
        "backup_created": "Encrypted backup created",
        "snapshot_created": "Automatic snapshot created",
        "backup_restored": "Vault restored from backup",
        "csv_imported": "Logins imported from CSV",
        "export_created": "Plaintext export created",
        "breach_check_completed": "Breach check completed",
        "record_created": "Item created",
        "record_updated": "Item updated",
        "record_deleted": "Item deleted",
        "attachment_added": "Attachment added",
        "attachment_exported": "Attachment exported",
        "attachment_deleted": "Attachment removed",
    }
    return labels.get(event_type, event_type.replace("_", " ").capitalize())


def format_event_metadata(event_type: str, metadata: dict[str, object]) -> str:
    """Return a short, non-secret summary for a security event row."""
    if event_type == "unlock_failure":
        method = metadata.get("method")
        return f"Method: {method}" if isinstance(method, str) else ""
    if event_type == "vault_locked":
        reason = metadata.get("reason")
        return f"Reason: {reason}" if isinstance(reason, str) else ""
    if event_type in ("csv_imported", "breach_check_completed"):
        parts = [
            f"{key}: {value}"
            for key, value in metadata.items()
            if not isinstance(value, (dict, list))
        ]
        return ", ".join(parts)
    if event_type == "data_key_rotated":
        records = metadata.get("records")
        attachments = metadata.get("attachments")
        if records is not None or attachments is not None:
            return f"Items: {records or 0}, attachments: {attachments or 0}"
    return ""
