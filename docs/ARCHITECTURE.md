# CipherNest — Software Architecture

## 1. Architectural Style

CipherNest is a modular monolith desktop application with strict layer boundaries:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ UI layer (PySide6)                                                          │
│  ApplicationWindow  AuthScreen  UnlockedShell  pages/*  dialogs  components  │
│  themes  icons  format  TaskRunner                                           │
│  - rendering, input validation feedback, keyboard/accessibility             │
│  - never touches SQLite or cryptographic keys directly                      │
└───────────────────────────────┬─────────────────────────────────────────────┘
                                │ calls public service/controller APIs
┌───────────────────────────────▼─────────────────────────────────────────────┐
│ Application/controller layer (services/controller.py)                       │
│  - startup, DB lifecycle, UnlockedSession lifecycle, theme/prefs             │
│  - auth, backup, restore, auto-backup, lock orchestration                   │
└───────┬───────────────┬─────────────────┬─────────────────┬─────────────────┘
        │               │                 │                 │
┌───────▼──────┐ ┌──────▼───────┐ ┌───────▼───────┐ ┌───────▼────────────────┐
│ services/    │ │ security/    │ │ database/     │ │ platform/              │
│ auth, vault, │ │ kdf, aead,   │ │ database,     │ │ paths, permissions,    │
│ settings,    │ │ keys,        │ │ migrations,   │ │ session_monitor,       │
│ attachments, │ │ recovery,    │ │ repositories  │ │ single_instance,       │
│ backup,      │ │ generator,   │ │               │ │ autostart,             │
│ security_audit│ strength,   │ │               │ │ qt_clipboard           │
│ breach,      │ │ totp,        │ │               │ │                        │
│ import_export│ │ encoding     │ │               │ │                        │
│ clipboard,   │ └──────────────┘ └───────────────┘ └────────────────────────┘
│ session,     │
│ controller   │
└───────┬──────┘
        │ validated data objects
┌───────▼─────────────────────────────────────────────────────────────────────┐
│ models/ (Pydantic): VaultRecord, VaultSettings, TotpConfig, AttachmentInfo │
│ core/errors.py, core/constants.py, utils/* (logging, safety helpers)        │
└─────────────────────────────────────────────────────────────────────────────┘
```

Rules:

- **UI → Controller → Services → Repositories/Platform.** UI never imports `sqlite3`, key-derivation
  internals, or repositories.
- **Security primitives are centralized** in `security/`. Only `security/keys.py` and services dealing
  with wrappers/backups call AEAD/KDF APIs; every construction is documented in
  [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md).
- **Models are plain Pydantic objects** with strict field bounds; no database or Qt types leak into
  them.
- **Platform differences live in `platform/`.** Business logic asks for paths/permissions/session
  events rather than checking `sys.platform` inline.
- **Workers** run slow, secret-independent operations (KDF, backup encryption/decryption, restore,
  rotation, export/import) through `TaskRunner` in `ui/worker.py`, which returns results on the Qt main
  thread via signals. In tests `TaskRunner` can run inline (synchronous mode).

## 2. Module Map

| Path | Responsibility |
|------|----------------|
| `src/ciphernest/main.py` | CLI argument parsing, single-instance lock, logging initialization, Qt app bootstrap |
| `src/ciphernest/core/constants.py` | App identity, format versions, limits, current KDF parameters, purpose labels |
| `src/ciphernest/core/errors.py` | Safe exception hierarchy and user-facing safe messages |
| `src/ciphernest/security/kdf.py` | `KdfConfig`, current config factory, Argon2id derivation, validation |
| `src/ciphernest/security/aead.py` | AES-256-GCM helpers, HKDF helper, key wrap/unwrap envelope helpers |
| `src/ciphernest/security/recovery.py` | Recovery key generation, formatting, normalization, validation |
| `src/ciphernest/security/keys.py` | `KeyManager` with VEK/DEK unwrap/wrap, purpose subkeys, rotation support, lock |
| `src/ciphernest/security/generator.py` | Secure password/passphrase generation, EFF wordlist loader |
| `src/ciphernest/security/strength.py` | zxcvbn wrapper and master/backup password policy |
| `src/ciphernest/security/totp.py` | RFC 6238 TOTP, otpauth URI parse/build, Base32 helpers, QR image decode |
| `src/ciphernest/models/settings.py` | `VaultSettings` and defaults |
| `src/ciphernest/models/vault.py` | `VaultRecord`, `AttachmentInfo`, `CustomField`, field validators |
| `src/ciphernest/database/database.py` | Connection/PRAGMA setup, RLock, transaction context, integrity checks, close/checkpoint |
| `src/ciphernest/database/migrations.py` | Versioned forward-only schema migrations, schema-version detection |
| `src/ciphernest/database/repositories.py` | Typed SQL access: meta, wrappers, keys, records, attachments table, settings, app prefs/state, events |
| `src/ciphernest/services/auth.py` | Vault setup/unlock/lock prerequisite, password change, recovery regenerate/reset, re-auth, KDF upgrade, throttle |
| `src/ciphernest/services/vault.py` | Unlocked session record cache, CRUD/search/duplicates, attachments orchestration, DEK rotation |
| `src/ciphernest/services/settings.py` | Encrypted settings load/save + plain preferences/app state |
| `src/ciphernest/services/attachments.py` | Chunked `.cnatt` streaming encrypt/decrypt, safe storage paths, cleanup |
| `src/ciphernest/services/backup.py` | `.cnbak` container, `.cnauto` snapshots, manifest validation, restore/rollback, rotation |
| `src/ciphernest/services/security_audit.py` | Weak/reused/old/duplicate analysis, score, recommendations |
| `src/ciphernest/services/breach.py` | Opt-in HIBP k-anonymity client |
| `src/ciphernest/services/import_export.py` | Bounded CSV import, plaintext CSV/JSON export with escaping |
| `src/ciphernest/services/clipboard.py` | Guarded clipboard manager with backend protocol |
| `src/ciphernest/services/session.py` | Idle timeout tracker (clock-injectable) |
| `src/ciphernest/services/controller.py` | `ApplicationController`, `UnlockedSession`, lifecycle orchestration |
| `src/ciphernest/platform/paths.py` | AppPaths resolution (overrides, data/backups/logs/attachments/db) |
| `src/ciphernest/platform/permissions.py` | Private dir/file helpers, POSIX modes |
| `src/ciphernest/platform/session_monitor.py` | Windows native event filter / Linux D-Bus best-effort session events |
| `src/ciphernest/platform/autostart.py` | Windows HKCU Run / Linux XDG autostart |
| `src/ciphernest/platform/qt_clipboard.py` | Qt clipboard backend for `ClipboardManager` |
| `src/ciphernest/ui/app.py` | `ApplicationWindow`: root stack (`AuthScreen` ↔ `UnlockedShell`), lock, tray, theme rebuild, locked-state restore |
| `src/ciphernest/ui/auth.py` | `AuthScreen`: welcome, setup + recovery acknowledgement, unlock with password/recovery key, reset password, damaged-vault page |
| `src/ciphernest/ui/shell.py` | `UnlockedShell`: sidebar, top bar, page stack, shortcuts (`Ctrl+K`/`Ctrl+L`/`Ctrl+N`/`Esc`), idle and clipboard timers, auto-snapshot check, session-monitor wiring |
| `src/ciphernest/ui/pages/*.py` | `OverviewPage`, `ItemsPage` (all/favorites/logins/notes/attachments scopes), `RecordEditorDialog`/`QuickGenerateDialog`, `AuthenticatorPage`, `SecurityPage`, `GeneratorPage`, `SettingsPage` |
| `src/ciphernest/ui/components.py` | Reusable widgets (fields, toggles, cards, toasts, strength meter) |
| `src/ciphernest/ui/dialogs.py` | Credential, passphrase, confirmation, backup/restore, and export dialogs |
| `src/ciphernest/ui/worker.py` | `TaskRunner` for inline (tests) or single-thread thread-pool background tasks |
| `src/ciphernest/ui/format.py` | Safe display formatting (dates, event labels, metadata) |
| `src/ciphernest/ui/icons.py`, `ui/themes.py` | SVG icon loader and QSS theme templates |
| `src/ciphernest/utils/logging.py` | Rotating local log setup with no secret logging |
| `src/ciphernest/utils/timeutil.py` | UTC timestamp helpers, ISO parsing/formatting |

## 3. Application Lifecycle

```
main()
  ├─ parse --minimized / --version (data directory override: CIPHERNEST_DATA_DIR)
  ├─ AppPaths.resolve() → data_dir, attachments, backups, logs, lock, journal
  ├─ configure_logging(logs_dir) (file only, no secrets)
  ├─ QApplication + metadata/icon; SingleInstanceLock(paths.lock_path).acquire()
  ├─ ApplicationController(paths).start()
  │    ├─ paths.ensure_layout()
  │    ├─ BackupService.recover_interrupted_restore(data_dir)   # before DB open
  │    └─ Database.open(): PRAGMAs, integrity_check, migrations
  ├─ preferences.get_theme() → apply_theme() (preferences loaded after DB open)
  ├─ ApplicationWindow(controller, start_minimized=args.minimized and controller.has_vault())
  │    ├─ controller.is_unlocked? show shell : show AuthScreen
  │    ├─ system tray (when available) + guarded clipboard timer
  │    └─ start_hidden when minimized with tray + existing vault
  └─ app.exec()
       └─ finally: window.shutdown() / controller.shutdown() → lock + auto snapshot if due,
                   DB checkpoint/close; SingleInstanceLock.release()
```

At startup the database is opened and migrated, but no vault record is decrypted. The vault remains
locked until `controller.unlock()` succeeds. `has_vault()` reports any vault artifact that requires
unlock or restore; `has_complete_vault()` requires wrappers plus `vault_meta.active_dek_id`.

## 4. Controller and Session State

`ApplicationController` holds:

- `paths`, `db`, repositories, `AuthService`, `BackupService`, `ClipboardManager`-agnostic helpers;
- optional `session: UnlockedSession | None` after unlock/setup.

`UnlockedSession` holds:

- `key_manager: KeyManager`;
- `vault: VaultService` (decrypted cache, record operations, rotation);
- `settings_service: SettingsService` and cached `VaultSettings`.

`controller.unlock(secret, method)` → `AuthService.unlock` → creates `UnlockedSession`, loads/initializes
settings. `controller.lock(reason)` never raises: it creates a due auto snapshot (when allowed), closes
the session (clears caches and key buffers), clears the clipboard if it still holds a copied secret,
records `vault_locked`, and sets `session = None`. Operations require `controller.require_session()` and
raise `VaultLockedError` when locked. Restore, password reset, and shutdown call the same lock path.

## 5. Key Flows (summary; details in AUTHENTICATION_FLOW.md)

- **Setup**: validate password policy → derive KEK → random VEK, DEK, salts → wrap VEK twice
  (password + recovery) → wrap DEK under VEK → persist metadata/wrappers/DEK/settings atomically → log
  event. The setup UI holds the recovery key in memory and calls setup only after acknowledgement.
- **Unlock**: throttle check → select wrapper by method → normalize input → Argon2id → AES-GCM unwrap
  VEK → upgrade KDF wrapper if needed → load DEKs → build `KeyManager` → session.
- **Change password**: verify current password (unwrap VEK with current wrapper) → policy check new
  password → fresh salt/KEK → wrap same VEK → update password wrapper transactionally. Recovery wrapper
  and data unchanged.
- **Recovery reset**: normalize recovery key → unwrap VEK via recovery wrapper → validate new password
  → wrap VEK in new password wrapper with fresh salt → update transactionally.
- **Regenerate recovery**: verify password → new recovery key → new Argon2id wrapper over same VEK.
- **DEK rotation**: verify password → generate new DEK/key ID → wrap DEK under VEK → insert key, set
  active → re-encrypt every record with the new DEK (row-by-row transactions) → re-encrypt each
  attachment file with a fresh salt and the new key, atomically replacing it and updating
  `attachment_blobs.key_id` → delete old keys only after no record/attachment references remain.
  Settings are keyed from the VEK and are not rewritten. Interrupted rotations leave old keys in
  `vault_keys` so data remains decryptable.
- **Backup/restore**: see BACKUP_AND_RECOVERY.md.

## 6. UI Architecture

- **AuthScreen** (`ui/auth.py`) is shown when locked (the root `QStackedWidget` in `ApplicationWindow`
  holds it until unlock). Internal pages: welcome, create-vault setup (with recovery-key step and
  acknowledgement), unlock (password tab, recovery-key tab, reset-password form, and damaged-vault
  guidance with “Restore from backup…”). On success it emits `unlocked`; `ApplicationWindow` disposes
  the auth screen and creates `UnlockedShell`.
- **UnlockedShell** (`ui/shell.py`): 248 px sidebar with brand mark and navigation keys `overview`,
  `all`, `favorites`, `logins`, `notes`, `authenticator`, `security`, `generator`, `settings`, plus a
  Lock button; top bar with title, global search (`Ctrl+K`), and lock button (`Ctrl+L`, `Ctrl+N` for
  new item, `Esc` hides revealed secrets). Content is a `QStackedWidget` of pages: `OverviewPage`, five
  `ItemsPage` instances (scopes `all`, `favorites`, `logins`, `notes`, `attachments`), `AuthenticatorPage`,
  `SecurityPage`, `GeneratorPage`, and `SettingsPage`.
- `ItemsPage` has a record list (custom rows) and a detail panel with explicit reveal/copy actions,
  favorite/edit/delete, TOTP inline, custom fields, and attachment add/export/delete. `RecordEditorDialog`
  (in `ui/pages/editor.py`) handles create/edit per type; `PasswordField`/component helpers handle
  masking and guarded copy.
- Pages receive callbacks from `UnlockedShell`/`ApplicationWindow` (`on_changed`, `toast`,
  `copy_secret`, `copy_plain`, `open_record`, `on_settings_changed`) rather than a global event bus.
- **Locking** (`ApplicationWindow.lock`): `UnlockedShell.clear_sensitive_state()` clears lists, detail
  views, search text, TOTP entries and toast messages; `controller.lock(reason)` closes the session and
  clears clipboard; the shell widget is removed and deleted; `AuthScreen.refresh()` shows the unlock
  page with the lock reason. New shell content is built only after the next unlock.
- **Timers**: `UnlockedShell` owns a 1 s `QTimer` that drives `SessionTimeout` expiry (idle auto-lock),
  clipboard clearing (via `ApplicationWindow`), and the due auto-snapshot check. `SessionMonitor.os_event`
  (`"session_lock"` / `"suspend"`) routes to the same lock path (reasons `session_lock` / `suspend`) when
  the encrypted `lock_on_session_lock` / `lock_on_suspend` settings allow. `AuthenticatorPage` runs its own countdown
  tick while visible. Theme changes rebuild the window/shell through `apply_theme()`.

## 7. Data Flow Examples

### Adding a login

1. User completes `RecordEditorDialog`; UI validates basic input and builds a `VaultRecord`.
2. `VaultService.create_record(record)` assigns UUID/timestamps, sets `password_changed_at`, encrypts
   JSON with active DEK + random nonce + AAD, upserts in one SQLite transaction, updates in-memory
   cache, and logs a count-only event.
3. UI selects the new item in the detail panel. Only the title/subtitle are shown; password stays
   masked until Reveal/Copy.

### Adding an attachment

1. UI file picker selects a source file (validated size ≤ 250 MiB, regular file).
2. `VaultService.add_attachment(record_id, source)` → `AttachmentStore.encrypt_file` streams header +
   chunks into `.tmp-<uuid>` using the active DEK and new attachment UUID; atomic replace to
   `attachments/<uuid>.cnatt`.
3. In one DB transaction: update encrypted record payload (attachment descriptor) and insert
   `attachment_blobs` row (id, record_id, key_id, storage_name, ciphertext_size, created_at). On DB
   failure the new file is deleted. UI refreshes details.

### Search

UI passes the query to `VaultService.filter_records(query, scope)`; the service filters decrypted
cached records (case-insensitive across title, username, URL, tags, notes, field values, and custom
fields) in memory. No SQL `LIKE` over secrets exists.

## 8. Error Handling and Logging

- Services raise typed errors from `core/errors.py`. UI catches `CipherNestError` and shows its fixed
  message; unexpected exceptions are logged without locals/arguments and reported generically.
- Logging handler rotates `<data_dir>/logs/ciphernest.log` (1 MiB × 3, UTF-8). Log records use event
  names and non-sensitive counts only. No `print` of secrets; no debug logging of payloads.
- Database/IO errors during critical multi-step operations (restore, rotation) trigger cleanup or
  rollback paths and are logged with exception class and safe context.

## 9. Concurrency and Crash Safety

- SQLite WAL + `synchronous=FULL`; each multi-row change inside `BEGIN IMMEDIATE`; commit before
  returning to UI. If the app crashes mid-transaction, SQLite rolls back automatically.
- Attachment files use temp + fsync + `os.replace`; DB references updated only after the file is in
  place. Orphan `.cnatt` files (file exists but no DB reference) are never loaded and can be ignored.
- Restore stages and validates new data completely, moves current DB/attachments to a safety backup,
  moves staged data into place, reopens, and rolls back from the safety copy on any failure.
- Auto-backup rotation only removes old `.cnauto` files after a new snapshot is complete.

## 10. Structural Decisions

- **Single package with subpackages** rather than many distributions: simpler packaging and auditing;
  imports enforce logical boundaries.
- **Runtime assets inside `src/ciphernest/assets/`** (wordlist, SVG icons) so wheels/installers are
  self-contained; top-level `assets/` holds branding/packaging icons generated from the same SVG
  sources.
- **No ORM**: thin typed repositories over `sqlite3` keep every SQL statement visible and auditable.
- **One controller, explicit sessions**: avoids hidden global crypto state and makes lock behavior
  testable.
- **Worker bridge in UI only**: business services remain synchronous and straightforward to test.

See [adr/](adr/) for the decision records behind these choices.
