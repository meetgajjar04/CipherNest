# ADR 0004 — Manual encrypted backups, automatic snapshots, and journaled restore

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [BACKUP_AND_RECOVERY.md](../BACKUP_AND_RECOVERY.md)

## Context

Users need portable offline backups that survive disk loss and can be restored onto a new
machine, plus automatic local safety copies that can be produced without another passphrase.
Restores replace the live vault on disk, so interruption (power loss, double instance, crash,
disk error) must not leave a half-swapped vault.

## Decision

1. **Manual encrypted backup (`.cnbak`)** — a ZIP container holding a consistent SQLite snapshot,
   every encrypted `.cnatt` referenced by `attachment_blobs`, and a JSON `manifest.json`
   (`file` path, size, and SHA-256 for each entry) is encrypted as a single file with an
   **independent backup passphrase** (12+ chars, zxcvbn score ≥ 3) using Argon2id (bounded header
   parameters) and chunked AES-256-GCM (`CNBAK001` header, 1 MiB chunks, per-file random nonce
   prefix, chunk index and final flag bound in AAD).
2. **Automatic snapshot (`.cnauto`)** — a plaintext ZIP of the same kind of validated content
   (SQLite snapshot, encrypted attachments, hashed manifest with `kind="auto"`), stored in the
   backup directory with a timestamped name and **no additional passphrase**, so it is only as
   strong as the vault at rest. Rotation keeps the newest N snapshots; due checks run on the
   shell's periodic tick and during lock (before the session closes), with timestamps tracked in
   `app_state`.
3. **Restore safety** — restoring (manual or auto) validates the archive fully in a staging
   directory (path allowlists, entry sizes/limits, hashes, vault ID consistency, schema) before
   replacing anything. The live DB is closed, staging/safety copies are renamed into place, and a
   journal (`.restore-journal.json`) records the swap phase. Failure during swap rolls back from
   the safety copy; a crash leaves the journal for `recover_interrupted_restore`, which runs at
   controller startup before the DB opens.
4. **Atomic writes** — backups, snapshots, exports, and decrypted attachments write to sibling
   temporary files (`.part`, `.tmp-...`) and are moved into place atomically.

## Reasons

- **Portable crypto** — chunked AES-GCM allows streaming large vaults/attachments with bounded
  memory and authenticated header metadata; the independent passphrase avoids reusing the
  master password across a portable file.
- **Two backup classes** — manual backups are the durable, portable artifact; auto snapshots are
  a zero-friction local undo/rollback safety net and are documented as not protecting against
  whole-disk or unlocked-endpoint compromise.
- **Fail-closed restore** — full validation in staging plus a journaled swap with a safety copy
  gives recoverability from mid-swap failures, which simple "unzip over data dir" restore
  cannot guarantee.
- **Bounded untrusted parsing** — archive headers and manifests are parsed only after size/type
  validation, no `ZipFile.extractall`, and path traversal/symlink entries are rejected.

## Consequences

- Restore requires locking the current session, temporarily closing the DB, and successfully
  unlocking with the restored vault's credential afterward.
- Automatic snapshots consume local disk over time and contain the encrypted vault; rotation
  limits retention, but they are not a substitute for off-machine backups.
- Manual backup passphrase recovery is impossible; documentation and dialogs state this
  explicitly.
- Restore/backup format changes are versioned by header/manifest and require new migration and
  compatibility handling.

## Alternatives rejected

- **Plain copy of the data directory** — not portable, may be inconsistent while SQLite writes,
  and gives no integrity verification.
- **Reusing the master password to encrypt backups** — couples credential lifecycles and makes
  backups dependent on the current password; a separate passphrase is independent.
- **In-place unzip restore** — hard to validate first and impossible to roll back reliably.
- **Cloud backup integration in 1.0** — contrary to local-first scope and adds account/network
  attack surface.
