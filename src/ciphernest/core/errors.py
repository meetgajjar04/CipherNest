"""Safe exception hierarchy.

Exceptions carry short, user-safe messages. They must never embed secrets, plaintext
records, passphrases, keys, or raw ciphertext.
"""

from __future__ import annotations


class CipherNestError(Exception):
    """Base class for expected application errors with a safe user message."""

    default_message = "Something went wrong."

    def __init__(self, message: str | None = None) -> None:
        self.user_message = message or self.default_message
        super().__init__(self.user_message)


class ValidationError(CipherNestError):
    """Input or model validation failed."""

    default_message = "The provided value is not valid."


class RecoveryKeyFormatError(CipherNestError):
    """Recovery key text is malformed."""

    default_message = "The recovery key format is not valid."


class AuthenticationError(CipherNestError):
    """Credentials could not authenticate the vault."""

    default_message = "Incorrect credentials or damaged vault."


class ThrottleError(CipherNestError):
    """Too many failed attempts; caller must wait."""

    default_message = "Too many attempts. Please wait and try again."

    def __init__(self, retry_after_seconds: int) -> None:
        self.retry_after_seconds = max(1, int(retry_after_seconds))
        super().__init__(
            f"Too many attempts. Try again in {self.retry_after_seconds} second"
            f"{'s' if self.retry_after_seconds != 1 else ''}."
        )


class VaultLockedError(CipherNestError):
    """An operation requiring an unlocked vault was attempted while locked."""

    default_message = "The vault is locked. Unlock it to continue."


class IntegrityError(CipherNestError):
    """Authenticated integrity verification failed."""

    default_message = "The vault data failed its integrity check."


class NotFoundError(CipherNestError):
    """A requested item does not exist in the vault."""

    default_message = "The requested item was not found."


class FormatError(CipherNestError):
    """A file or container format is invalid or unsupported."""

    default_message = "The file format is not supported or is damaged."


class DatabaseError(CipherNestError):
    """Safe database operation error."""

    default_message = "The vault database could not be accessed."


class DatabaseCorruptionError(DatabaseError):
    """SQLite integrity check failed."""

    default_message = "The vault database appears to be corrupted."


class DatabaseVersionError(DatabaseError):
    """Database uses a newer schema than this application supports."""

    default_message = "This vault was created by a newer CipherNest version."


class DatabaseBusyError(DatabaseError):
    """Database is locked by another process."""

    default_message = "The vault database is busy. Close other applications using it and retry."


class AttachmentError(CipherNestError):
    """Attachment operation failed safely."""

    default_message = "The attachment operation could not be completed."


class AttachmentTooLargeError(AttachmentError):
    """Attachment exceeds the configured size limit."""

    default_message = "The file is too large to attach (maximum 250 MiB)."


class BackupError(CipherNestError):
    """Backup creation, verification, or restore failed safely."""

    default_message = "The backup operation could not be completed."


class BackupAuthenticationError(BackupError):
    """Backup passphrase or integrity check failed."""

    default_message = "Could not open backup. Check the passphrase and that the file is intact."


class ImportExportError(CipherNestError):
    """Import or export failed safely."""

    default_message = "The import or export could not be completed."


class NetworkCheckError(CipherNestError):
    """Optional breach check failed (no secrets included)."""

    default_message = "Breach check is unavailable right now."


class PlatformError(CipherNestError):
    """A platform integration (autostart, session hooks) failed safely."""

    default_message = "This platform feature is not available."
