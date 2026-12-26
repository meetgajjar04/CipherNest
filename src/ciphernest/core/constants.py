"""Application-wide constants and versioned format parameters."""

from __future__ import annotations

from typing import Final

from ciphernest import __version__

APP_NAME: Final = "CipherNest"
APP_VERSION: Final = __version__
APP_ORG: Final = "CipherNest"
APP_TAGLINE: Final = "Your secrets, encrypted on your device."

# Data directory names
DB_FILENAME: Final = "vault.sqlite3"
ATTACHMENTS_DIRNAME: Final = "attachments"
BACKUPS_DIRNAME: Final = "backups"
LOGS_DIRNAME: Final = "logs"
LOCK_FILENAME: Final = "ciphernest.lock"
RESTORE_JOURNAL_FILENAME: Final = ".restore-journal.json"
ENV_DATA_DIR: Final = "CIPHERNEST_DATA_DIR"

# Versioned formats
VAULT_FORMAT_VERSION: Final = 1
WRAPPER_FORMAT_VERSION: Final = 1
RECORD_FORMAT_VERSION: Final = 1
SETTINGS_FORMAT_VERSION: Final = 1
BACKUP_FORMAT_VERSION: Final = 1
ATTACHMENT_FORMAT_VERSION: Final = 1

# Key material sizes
KEY_BYTES: Final = 32
NONCE_BYTES: Final = 12
SALT_BYTES: Final = 16
RECOVERY_BYTES: Final = 32
RECOVERY_CHARS: Final = 52
WRAPPED_KEY_BYTES: Final = 48

# Limits
MIN_MASTER_PASSWORD_LEN: Final = 12
MAX_MASTER_PASSWORD_LEN: Final = 1024
MIN_BACKUP_PASSPHRASE_LEN: Final = 12
MAX_BACKUP_PASSPHRASE_LEN: Final = 1024
MIN_PASSWORD_SCORE: Final = 3

MAX_RECORD_JSON_BYTES: Final = 8 * 1024 * 1024
MAX_TITLE_CHARS: Final = 200
MAX_FIELD_CHARS: Final = 65_536
MAX_NOTE_BODY_CHARS: Final = 1_000_000
MAX_TAGS: Final = 20
MAX_TAG_CHARS: Final = 32
MAX_CUSTOM_FIELDS: Final = 30
MAX_CUSTOM_LABEL_CHARS: Final = 64
MAX_ATTACHMENTS_PER_RECORD: Final = 50
MAX_ATTACHMENT_BYTES: Final = 250 * 1024 * 1024

ATTACHMENT_MAGIC: Final = b"CNATT\x01"
ATTACHMENT_CHUNK_SIZE: Final = 1024 * 1024
# magic(6) + chunk_size(4) + plaintext_size(8) + salt(32) + key_id(36)
ATTACHMENT_HEADER_SIZE: Final = 86
ATTACHMENT_SUFFIX: Final = ".cnatt"

BACKUP_MAGIC: Final = b"CNBAK001"
BACKUP_CHUNK_SIZE: Final = 1024 * 1024
BACKUP_SUFFIX: Final = ".cnbak"
AUTO_BACKUP_SUFFIX: Final = ".cnauto"
AUTO_BACKUP_PREFIX: Final = "CipherNest-Auto-"
MAX_BACKUP_KDF_JSON: Final = 4096
MAX_BACKUP_ARCHIVE_BYTES: Final = 8 * 1024 * 1024 * 1024
MAX_SQLITE_SNAPSHOT_BYTES: Final = 1024 * 1024 * 1024
MAX_BACKUP_MANIFEST_BYTES: Final = 1024 * 1024
MAX_BACKUP_FILES: Final = 10_000

MAX_QR_IMAGE_BYTES: Final = 5 * 1024 * 1024
MAX_QR_IMAGE_PIXELS: Final = 40_000_000
MAX_QR_IMAGE_SIDE: Final = 12_000

MAX_CSV_BYTES: Final = 5 * 1024 * 1024
MAX_CSV_ROWS: Final = 5000
MAX_CSV_FIELD_CHARS: Final = 65_536

# Security events
MAX_SECURITY_EVENTS: Final = 500

# Rate limiting (interactive only; not offline protection)
THROTTLE_FREE_ATTEMPTS: Final = 2
THROTTLE_MAX_DELAY_SECONDS: Final = 30

# Breach check (opt-in)
HIBP_RANGE_URL: Final = "https://api.pwnedpasswords.com/range/"
HIBP_TIMEOUT_SECONDS: Final = 10
HIBP_MAX_RESPONSE_BYTES: Final = 5 * 1024 * 1024

# Signed max values used in binary headers
MAX_VALID_IMAGE_PIXELS: Final = MAX_QR_IMAGE_PIXELS
