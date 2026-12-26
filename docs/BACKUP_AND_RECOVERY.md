# CipherNest — Backup and Recovery Design

## 1. Goals and Non-Goals

Goals: recover from file loss/corruption/device loss, preserve confidentiality and integrity of
backups, reject tampered archives, provide a tested restore path with rollback, and never surprise the
user with destructive replacement.

Non-goals: cloud synchronization, remote backup service, recovery of a forgotten backup passphrase, or
protecting plaintext exports.

## 2. Backup Types

| | Manual encrypted backup `.cnbak` | Automatic snapshot `.cnauto` |
|--|----------------------------------|------------------------------|
| Trigger | User, Settings → Backup & Restore → Create backup | Automatic when due: periodic check while unlocked (every 60 s) and on lock/quit if due; plus “Create snapshot now” |
| Passphrase | Independent backup passphrase (12–1024 chars, zxcvbn ≥ 3) | None beyond vault encryption |
| Contents | ZIP: consistent encrypted DB snapshot + encrypted `.cnatt` files + `manifest.json` | Same ZIP, not additionally encrypted |
| Encryption | Argon2id (256 MiB, t=3, p=1, random 16-byte salt) + chunked AES-256-GCM with header AAD, random nonce prefix + counter, final flag | Contents are already AES-256-GCM ciphertext; manifest hashes and ZIP structure are not a security boundary |
| Location | User-selected via save dialog (default folder: configured backup directory or `<data_dir>/backups`) | Configured backup directory (default `<data_dir>/backups`); user-selectable folder |
| Rotation | User manages files | Newest N snapshots kept (N = 1–50, default 7); only `CipherNest-Auto-*.cnauto` files considered |
| Best use | Off-device copies, before major changes | Convenient local recovery from accidental file loss/corruption |
| Stealing file reveals | Nothing without backup passphrase (offline guessing possible) | Nothing beyond what the database/attachments already reveal; same offline-guess surface as the vault |
| Tamper detection | Full GCM authentication before any archive is trusted | Manifest SHA-256 + archive allowlist + SQLite integrity + GCM record tags after unlock; tampering can cause restore/unlock failure (DoS) |

**Warning shown in UI and docs:** automatic snapshots do not add an independent passphrase. Store
them with the same care as the vault database. Manual `.cnbak` backups should be kept off-device with a
strong passphrase stored separately.

## 3. Snapshot Creation (shared)

`BackupService._build_archive(staging_dir, kind)`:

1. Create `staging_dir` as a private temporary directory under `<data_dir>/.staging-<uuid>/`.
2. Consistent DB snapshot: `sqlite3.Connection.backup()` from the live DB into
   `staging/vault.sqlite3` (works in WAL mode; includes committed state, no WAL needed).
3. Copy every attachment listed in `attachment_blobs`, each from the expected
   `attachments/<attachment_id>.cnatt` path into `staging/attachments/` under the same name, and
   recompute its size and SHA-256. The copy is a streamed byte copy of already-encrypted data (no
   plaintext). A missing, symlinked, unexpectedly named, or inconsistent attachment aborts the
   backup rather than producing an incomplete archive.
4. Build file list with size and SHA-256 (read back from staging), `vault_id` from `vault_meta`,
   `created_at` UTC, `app_version`, `kind`.
5. Write `staging/manifest.json` (UTF-8 JSON). Manifest format:

```json
{
  "format": "CipherNestBackup",
  "version": 1,
  "kind": "manual",
  "created_at": "2026-12-24T12:00:00+00:00",
  "app_version": "1.0.0",
  "vault_id": "<uuid or null>",
  "files": [
    {"path": "vault.sqlite3", "size": 123456, "sha256": "..."},
    {"path": "attachments/<uuid>.cnatt", "size": 789, "sha256": "..."}
  ]
}
```

6. Create ZIP (`vault.sqlite3`, `attachments/<uuid>.cnatt`, then `manifest.json`) via `zipfile.ZipFile`
   with `ZIP_DEFLATED`. DB/attachments are already ciphertext; compression gains little and is safe.
7. Clean staging in `finally`.

Manifest validation rules: `format == "CipherNestBackup"`, `version == 1`, `kind` allowed, `files` list
of 1–10,000 entries, each path is exactly `vault.sqlite3` or `attachments/<uuid>.cnatt` (lowercase
hex UUID + `.cnatt`), exactly one `vault.sqlite3`, unique paths, sizes within limits (`vault.sqlite3`
≤ 1 GiB, each attachment ≤ `86 + 250 MiB + 16 * ceil(250 MiB / 1 MiB)`), manifest ≤ 1 MiB. The archive
must contain exactly `manifest.json` plus the listed files. Directories, links, absolute paths, `..`,
backslashes, extra members, encrypted ZIP entries, and duplicate names are rejected. Members are read
by exact name via `ZipFile.open` (never `extractall`) into a staging directory whose paths are
constructed from validated IDs, with bounded streaming and SHA-256 verification. Manifest `vault_id`
must equal `vault_meta.vault_id` in the DB snapshot, and that DB must pass `PRAGMA integrity_check`,
schema version ≤ app-supported version, and have key wrappers/active key if non-empty.

## 4. Manual `.cnbak` Encryption and Verification

The ZIP archive is encrypted to `.cnbak` using the container in ENCRYPTION_DESIGN §10. Passphrase
policy is enforced before encryption (`validate_backup_passphrase`, 12–1024 chars, zxcvbn ≥ 3).

- **Create:** build archive in staging → write `.cnbak` to `<destination>.part` in the destination
  folder (open with restrictive permissions) → fsync → `os.replace` to final destination. Existing
  destination is only replaced on success; `.part` is removed on failure. Parent directory must exist.
  A missing `.cnbak` suffix is appended to the chosen filename.
  Same path restrictions apply if the user picks a file inside the data directory. Record
  `backup_created` (kind=manual) with no path/secret.
- **Verify / inspect:** decrypt container into a fresh staging directory (bounded header/size checks,
  Argon2id, all chunks authenticated) → validate archive → return `BackupInfo` → cleanup. Wrong
  passphrase and tamper produce the same generic `BackupError` message ("Could not open backup. Check
  the passphrase and that the file is intact.").
- **Restore:** see §6.

## 5. Automatic Snapshots

- Settings (encrypted): `auto_backup_enabled` (default true), `auto_backup_interval_hours` (1–168,
  default 24), `auto_backup_rotation` (1–50, default 7), `backup_directory` (absolute directory or
  `None` → `<data_dir>/backups`).
- `last_auto_backup_at` is stored in `app_state` (plaintext operational timestamp). The unlocked
  shell's 1-second tick submits `controller.maybe_auto_snapshot` every 60 ticks (skipped while a
  task is busy), and `controller.lock()` runs it before closing the session (including quit, via
  `shutdown()`); `maybe_create_auto_snapshot()` runs if enabled and
  `now - last_auto_backup_at >= interval`. On lock/quit it runs before the session is closed so the
  snapshot uses current committed state; it does not need plaintext keys. Failure is logged without
  secrets and never blocks locking. There is no separate check at unlock time.
- Creation: build ZIP into staging → write `<backup_dir>/CipherNest-Auto-YYYYMMDD-HHMMSS-ffffff.cnauto`
  via `.part` + fsync + atomic replace → update `last_auto_backup_at` → rotate.
- Rotation: list matching `CipherNest-Auto-*.cnauto` only, sorted newest first; delete entries beyond
  the newest N. Manual `.cnbak` files and unrelated files are never deleted. No recursive deletion.
- Destination validation: backup directory must be an existing directory (created `0700` if default);
  symlink/file substitution is rejected (`is_dir` check, `mkdir` with exist_ok). Auto snapshots are
  skipped if destination is not writable, with a non-fatal error/log.
- “Create snapshot now” in UI runs the same method irrespective of interval.

## 6. Restore Procedure and Rollback

Restore is available from Settings → Backup & Restore and from the Unlock page (“Restore from
backup…”), so it works when the master password is forgotten or the current vault is unreadable.

```
restore(backup_path, passphrase_or_none):
  1. Lock session (if unlocked) and clear clipboard/UI sensitive state.
  2. Close the live SQLite connection (checkpoint/close).
  3. Decrypt .cnbak to staging (or open .cnauto directly) and validate archive completely.
     - Manual .cnbak requires passphrase; .cnauto requires none.
     - Stage: .restore-stage-<hex>/payload/vault.sqlite3 + payload/attachments/
       (plus archive.zip for a decrypted manual backup).
  4. If validation fails: reopen original DB, return generic error; original data untouched.
  5. Prepare swap:
     - safety_dir = .restore-safety-<uuid>/ (current vault.sqlite3, -wal/-shm, attachments/)
       created before the journal is written
     - journal = .restore-journal.json {phase, stage_dir, safety_dir, created_at}
     - Move current DB-related files and attachments directory into safety_dir.
     - Move staged payload/vault.sqlite3 and payload/attachments/ into the data dir.
     - Reopen the database (migrations run if needed); then remove the journal.
  6. Reopen DB and apply migrations (should be none; newer schema is rejected at step 3).
  7. Clean stage/safety directories. Record backup_restored event.
  8. UI goes to Unlock page (or Welcome if restored DB has no vault). User unlocks with credentials
     valid for that backup.
  Any exception during 5/6 triggers rollback: remove partially placed new files, restore safety_dir
  contents to the data dir, remove journal, reopen original DB, report failure.
```

**Interrupted restore recovery at startup:** `BackupService.recover_interrupted_restore(paths)` runs
before the DB is opened. If `.restore-journal.json` exists, the safety directory is located from the
journal (validated to be inside the data directory); if it contains the original DB, any partially
placed DB/attachments are removed and the safety contents restored; staging/journal are removed.
Without a safety copy and with the original still in place (failure before the move phase), only
staging/journal are cleaned. This ensures a crash between moving original files and placing restored
ones rolls back to the original vault rather than leaving a half-restored state.

Restore never merges vaults and never imports plaintext; it replaces the current data directory's
vault files with the backup contents. The user is warned explicitly in the confirmation dialog that the
current vault will be replaced (a safety copy exists only during the operation and is removed after
success).

## 7. Key and Passphrase Recovery Matrix

| Situation | Recovery path |
|-----------|---------------|
| Forgot master password, have recovery key | Unlock page → recovery key → reset master password. |
| Forgot master password, have a `.cnbak` backup + its backup passphrase | Unlock page → Restore from backup → unlock restored vault with the master password/recovery key that was valid when the backup was made. |
| Forgot master password, only have `.cnauto` snapshot | Restore snapshot → unlock with the master password/recovery key valid when the snapshot was made. |
| Lost/corrupted DB, have recovery key or master password + backup | Restore backup; unlock with valid credentials. |
| Lost recovery key, know master password | Still unlock; immediately regenerate recovery key in Settings → Security and store it offline. |
| Lost both master password and recovery key | No recovery. Restore a backup and use credentials valid for that backup. |
| Forgot backup passphrase | `.cnbak` cannot be decrypted. Create new backups with a stored passphrase. |
| Recovery key regenerated | Old recovery key fails on the current vault; older backups still accept the old key they were created with. |
| Master password changed | Old password fails on the current vault; older backups still accept the old password. |

## 8. Testing Strategy (backup/recovery)

- Snapshot archive content (manifest fields, hashes, DB integrity, attachment ciphertext bytes) and
  restore round-trip for manual and automatic formats.
- Wrong backup passphrase, tampered header/ciphertext/truncation/extension, swapped chunks, KDF JSON
  tampering → generic failure and no output.
- Malicious ZIP: `../` names, absolute paths, backslashes, duplicate names, extra members, unexpected
  attachment IDs, oversized entries, manifest/DB hash mismatch, vault ID mismatch, corrupted SQLite DB
  → rejected before any change.
- Rotation keeps newest N auto snapshots, ignores manual/unrelated files, handles fewer files.
- Restore failure during swap rolls back original DB/attachments; simulated interrupted restore
  recovers original on startup.
- Security scan confirms `.cnbak`/`.cnauto` contain no plaintext secrets; logs contain no passphrases.
