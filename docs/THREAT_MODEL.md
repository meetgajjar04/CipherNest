# CipherNest — Threat Model

This threat model follows a STRIDE-based analysis combined with an asset-centric review. It describes
what CipherNest protects, against whom, under which assumptions, and what remains unprotected. The
companion documents are [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md),
[SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md), and
[SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md).

## 1. Scope and Security Objectives

In scope: the CipherNest desktop application, its local SQLite database, attachment files, manual and
automatic backups, import/export files, settings, logs, clipboard interactions, and OS integration.

Out of scope: the security of the operating system, firmware, hypervisor, physical hardware, the
correctness of the vetted cryptographic libraries, the privacy of the pwned-passwords service if the
user opts into breach checks, and cloud storage chosen by the user for backups.

Primary objectives, in priority order:

1. **Confidentiality at rest** — a stolen database, attachment, automatic snapshot, or encrypted backup
   must not reveal vault secrets without defeating Argon2id + AES-256-GCM.
2. **Integrity** — undetected modification, swapping, truncation, or reordering of encrypted records,
   attachments, settings, and backups must be infeasible.
3. **Recovery without a backdoor** — the recovery key can unwrap the vault root key, but the
   application stores no recovery secret or escrow mechanism.
4. **Locked-state safety** — once locked, application services refuse vault operations and discard
   plaintext references.
5. **Honest endpoint limits** — protections for the unlocked application on a compromised OS are
   mitigations, not guarantees.

## 2. Assets

| Asset | Sensitivity | Where it lives |
|-------|-------------|----------------|
| Master password | Critical | User memory → KDF input; never stored |
| Recovery key | Critical | User's offline record → KDF input; never stored |
| Root Vault Encryption Key (VEK) | Critical | RAM while unlocked; wrapped in `key_wrappers` |
| Data Encryption Keys (DEKs) | Critical | RAM while unlocked; wrapped in `vault_keys` |
| Record plaintext (titles, usernames, passwords, URLs, notes, card/identity data, TOTP secrets, tags, favorites, custom fields, attachment metadata) | Critical | RAM while unlocked; AES-256-GCM ciphertext in `records` |
| Attachment plaintext | Critical | User file → RAM stream → AES-256-GCM `.cnatt` |
| Vault settings (timeouts, backup path, breach opt-in) | Sensitive | RAM while unlocked; AES-256-GCM ciphertext in `vault_settings` |
| Plaintext exports | Critical | User-selected file while exported (explicit risk) |
| Manual encrypted backups `.cnbak` | High | User-selected destination, independent passphrase encryption |
| Automatic snapshots `.cnauto` | High | Backup directory, ZIP of encrypted DB/attachments + hashes |
| Audit events | Low | `security_events` table (no secrets) |
| Non-sensitive preferences | Low | `app_settings`, `app_state` |
| Application code and configuration | High (integrity) | Install directory, Python environment, frozen bundle |
| Clipboard contents | Critical while present | OS clipboard |
| Backups of plaintext exports | Critical | User-controlled copies (out of app control) |

## 3. Trust Boundaries and Attack Surfaces

```
┌───────────────────────────── User / OS session ─────────────────────────────┐
│  Keyboard / mouse / clipboard        Screen, notifications, tray            │
│        │                                    ▲                               │
│        ▼                                    │                               │
│  ┌────────────────────── CipherNest process (RAM, unlocked) ─────────────┐  │
│  │  PySide6 UI  ◀──▶  ApplicationController  ◀──▶  Services / KeyManager│  │
│  └───────┬───────────────────────┬────────────────────────┬──────────────┘  │
│          │ SQLite (ciphertext)   │ files (ciphertext)     │ logs/prefs      │
│          ▼                       ▼                        ▼                 │
│  vault.sqlite3 + WAL     attachments/*.cnatt        logs, app_settings      │
│                                                                             │
│  Backups (.cnbak/.cnauto)   Plaintext exports (user-selected, explicit)     │
└─────────────────────────────────────────────────────────────────────────────┘
             │ optional, opt-in only, first 5 chars of SHA-1
             ▼
   pwnedpasswords.com (HIBP k-anonymity range API)
```

Entry points and attack surfaces:

- Master password, recovery key, backup passphrase, new password inputs (keyboard, IME, clipboard paste).
- Vault mutation flows (create/edit/delete/import/rotation).
- Attachment import files and export destinations.
- QR image import (Qt `QImageReader`/`QImage` decoding surface, `zxing-cpp` QR decode).
- CSV import files (plaintext, untrusted, bounded).
- Backup files (`.cnbak`/`.cnauto`, untrusted, authenticated/validated).
- SQLite database and WAL/SHM files (attacker-controlled at rest).
- OS integration: tray, autostart registry/desktop file, session/power notifications.
- Clipboard and process memory (same-user malware).
- Optional HIBP HTTPS request/response.
- Software supply chain: PyPI dependencies, PyInstaller, Inno Setup/AppImage tooling, CI secrets.

## 4. Attacker Profiles and Capabilities

| Profile | Capabilities | In scope? |
|---------|--------------|-----------|
| A1 Data thief | Obtains copies of DB, WAL, attachments, backups; offline only. | Yes — primary |
| A2 Malicious file author | Supplies crafted CSV, QR images, backup archives, or vault DBs. | Yes |
| A3 Same-user malware (locked) | Can read/write user files, install keylogger, observe clipboard, may wait for unlock. | Partially (at-rest crypto holds; live endpoint not defensible) |
| A4 Same-user malware (unlocked) | Reads process memory, hooks UI, intercepts clipboard, injects input. | Mitigations only |
| A5 Administrator/root | Full OS control, kernel drivers, process memory, binary replacement, offline disk imaging. | Not defensible; at-rest crypto only |
| A6 Supply-chain attacker | Compromises dependency, build tool, or update channel. | Reduced via pinning, audits, lockfiles, review; not eliminated |
| A7 Network attacker | Observes or tampers optional HIBP requests. | Only if breach check enabled; TLS + k-anonymity; no vault data sent |
| A8 Physical observer | Watches screen/keyboard, steals unlocked device. | Screen masking, hidden-by-default passwords, auto-lock; not shoulder-surfing-proof |
| A9 Backup thief | Steals `.cnbak`, `.cnauto`, or plaintext exports. | Yes for encrypted formats; plaintext exports are user's explicit risk |

**Assumption:** endpoints are not simultaneously compromised while the user expects confidentiality
of the unlocked session. CipherNest protects data at rest; it cannot make an unlocked, malware-infected
machine trustworthy.

## 5. STRIDE Analysis

| STRIDE | Threat examples | Controls |
|--------|-----------------|----------|
| **Spoofing** | Fake unlock dialog, tampered vault header, replaced app binary, attacker-created vault DB with attacker-known password presented for restore | OS-level binary integrity is out of scope; header/wrapper AAD binds vault/wrapper/purpose/KDF config; backup manifest includes vault ID and structure; app never downloads updates. Restore may open an attacker-chosen valid vault, but the attacker learns nothing about prior secrets. |
| **Tampering** | Flip ciphertext bits, swap records, change key IDs, truncate attachment, modify backup chunks, alter KDF params, alter settings | AES-GCM tags + AAD (vault, record ID, key ID/version, purpose); attachment header + index + final flag in AAD; backup header + index + final flag in AAD; manifest hashes; strict KDF config validation; atomic writes. |
| **Repudiation** | No local accountability for actions; attacker edits logs/events | Local-only app has no trusted external log. `security_events` are informational, unauthenticated, prunable, and never used for security decisions. Documented limitation. |
| **Information disclosure** | Steal DB/WAL/backups, read logs, clipboard sniffing, swap file/core dump, QR/CSV leftovers, error messages, memory scraping | App-level AEAD before persistence; secrets absent from logs/errors; hidden-by-default fields; clipboard timeout + conditional clear; bounded temp files; no sensitive names/paths; best-effort memory clearing; documented Python/OS residual risk. |
| **Denial of service** | Corrupt DB/backup, fill disk, repeated failed unlocks, malicious attachment/CSV bomb | Integrity checks and generic failure; throttling delays (not lockout); size limits (attachments 250 MiB, CSV 5 MiB/5,000 rows, QR image 5 MiB, record JSON payload 8 MiB); existing backups retained; restore validates before replacement and rolls back. A same-user attacker can always delete files — availability is not guaranteed against them. |
| **Elevation of privilege** | Malicious attachment path traversal overwrites files; backup ZIP traversal; autostart command injection; CSV formula injection; QR parser exploit; DLL/plugin search hijack | UUID-only storage names; sanitized export names; ZIP read via member allowlist (never `extractall`); autostart uses quoted fixed executable path; plaintext CSV export escapes formula-like cells (prefix `'` for `= + - @`), import stores data only; bounded parsers; vetted libraries; packaging avoids untrusted plugin paths. OS-level RCE by dependency exploit remains a residual supply-chain risk. |

## 6. Attack Scenarios and Mitigations

Each scenario lists the attack, impact, controls, residual risk, and verification strategy.

### T1 — Theft of the SQLite database

- **Attack:** Attacker copies `vault.sqlite3` (and WAL) from disk or a backup.
- **Impact:** Potential disclosure of all vault items and offline password guessing.
- **Controls:** All sensitive fields are inside AES-256-GCM ciphertext. DB stores opaque UUIDs, key IDs,
  nonces, ciphertext sizes, wrapper metadata, and non-secret prefs. Master/recovery secrets pass through
  Argon2id (256 MiB, 3 iterations, 1 lane) with 128-bit random salts. WAL contains only encrypted rows
  as well (`temp_store=MEMORY`, no plaintext SQLite temp).
- **Residual risk:** Metadata (number of records, ciphertext sizes, update pattern, attachment count),
  offline password guessing if the master password is weak or the attacker has significant compute.
  SQLite page remnants of old ciphertext remain encrypted; `secure_delete=ON` reduces remnants.
- **Tests:** `tests/integration/test_auth_and_controller.py`, `tests/unit/test_security_primitives.py`; raw-byte marker assertions in `tests/integration/test_vault_operations.py` and `tests/gui/test_records_ui.py`.

### T2 — Theft of an encrypted attachment file

- **Attack:** Attacker copies `attachments/<uuid>.cnatt`.
- **Impact:** Disclosure of attachment content.
- **Controls:** Per-file HKDF key from a DEK, random 32-byte salt, AES-256-GCM per 1 MiB chunk, unique
  nonce per chunk, AAD binds header/index/final flag. Original name is only in the encrypted record.
- **Residual risk:** Filename hidden; ciphertext size approximates file size; offline guessing of
  DEK infeasible (256-bit).
- **Tests:** `tests/integration/test_vault_operations.py` (`TestAttachments`), raw-blob assertion in `tests/gui/test_records_ui.py`.

### T3 — Theft of an encrypted manual backup

- **Attack:** Attacker steals `.cnbak` and tries to read or modify it.
- **Impact:** Disclosure of vault snapshot; integrity tampering.
- **Controls:** ZIP payload (already ciphertext) is encrypted with a key derived from the backup
  passphrase via Argon2id with its own salt; chunked AES-GCM with unique nonces and final-chunk
  authentication. Passphrase is not stored. Wrong passphrase and any modification fail generically.
- **Residual risk:** Offline guessing of a weak backup passphrase (policy: ≥12 characters, zxcvbn ≥3);
  the backup passphrase cannot be recovered.
- **Tests:** `tests/integration/test_backup_restore.py` (`TestManualBackup`, `TestArchiveValidation`), `tests/gui/test_settings_backup_ui.py`.

### T4 — Offline brute-force attack

- **Attack:** Attacker guesses master password or recovery key against a stolen wrapper.
- **Impact:** Vault disclosure if guess succeeds.
- **Controls:** Argon2id memory-hard KDF; strong password policy (≥12 chars, zxcvbn ≥3); 256-bit
  recovery key (≈2²⁵⁶ space) also through Argon2id; password input limit 1,024 chars; versioned
  parameters are validated and cannot be silently reduced for new wrappers. KDF upgrades on unlock.
- **Residual risk:** Weak user-chosen master passwords remain guessable; GPU/ASIC attacks scale with
  attacker resources; password policy heuristics are imperfect. In-memory UI throttling does not
  protect a stolen DB; the UI/docs say so.
- **Tests:** `tests/integration/test_auth_and_controller.py` (`TestThrottle`, `TestKdfUpgrade`), `tests/unit/test_security_primitives.py` (`TestKdf`), `tests/unit/test_generator_strength.py` (`TestStrengthAndPolicy`).

### T5 — Modification of encrypted records or metadata

- **Attack:** Flip bytes, replace ciphertext between records, alter key ID/nonce, replay old row.
- **Impact:** Wrong data displayed, silent corruption, potential forgery.
- **Controls:** GCM authentication; AAD binds `format_version`, vault ID, record ID; payload ID must
  equal row ID; JSON parsed with size cap and strict Pydantic validation. Any failure raises integrity
  error; tampered record is not displayed as valid.
- **Residual risk:** Attacker can delete records, corrupt them (DoS), or roll back the whole database
  to an earlier stolen copy; there is no trusted monotonic freshness anchor locally.
- **Tests:** `tests/integration/test_vault_operations.py` (`TestRecordCrud`, `TestSearchAndFilters`), `tests/unit/test_security_primitives.py` (`TestAead.tampering_anywhere_fails_authentication`), `tests/unit/test_models_and_export.py`, and Hypothesis property suites in `tests/security/test_crypto_properties.py` (AEAD round-trip/tamper/wrong-AAD/wrong-key and key-wrapper context binding across generated inputs).

### T6 — Recovery of deleted credentials

- **Attack:** Attacker inspects DB pages/WAL/backups for deleted records.
- **Impact:** Disclosure of previously deleted secrets.
- **Controls:** Deleted records were stored only as ciphertext; `PRAGMA secure_delete=ON`; WAL
  checkpoint/truncate on close (locking the vault does not close or checkpoint the DB); automatic snapshots rotate and old copies are deleted (unless the
  user retains external copies).
- **Residual risk:** SSD wear-leveling, filesystem snapshots, volume shadow copies, and user backups
  can retain old ciphertext. If the attacker later obtains the master password, retained ciphertext
  from before the password change may still decrypt if the root VEK/password wrapper was valid then
  (changing the master password rewraps the same VEK; data-key rotation re-encrypts records but old
  ciphertext backups are not erased). This is documented.
- **Tests:** plaintext-marker assertions in `tests/gui/test_settings_backup_ui.py` and `tests/integration/test_vault_operations.py`, the end-to-end storage/log/backup plaintext scan in `tests/security/test_no_plaintext_leaks.py`, rotation tests in `tests/integration/test_vault_operations.py`, and `tests/gui/test_settings_backup_ui.py`.

### T7 — Access to application files and configuration

- **Attack:** Read app directory, logs, preferences, backups folder.
- **Impact:** Leakage of secrets or security-relevant behavior.
- **Controls:** Logs never include secrets or record plaintext; preferences contain only theme, tray,
  autostart flags and last-backup time; default backup folder lives inside the private data directory;
  file permissions 0600/0700 where supported.
- **Residual risk:** Attackers see usernames/paths and app version; Windows ACLs are inherited from the
  user profile; other processes under the same user can read files.
- **Tests:** settings roundtrip/validation in `tests/integration/test_vault_operations.py` and `tests/unit/test_models_and_export.py`; recent-events GUI test; private-file/permission tests in `tests/unit/test_logging_permissions.py`; and the data-directory/log/backup plaintext scan in `tests/security/test_no_plaintext_leaks.py`. Real Windows ACL enforcement beyond best-effort `os.chmod` is not claimed.

### T8 — Memory extraction

- **Attack:** Malware/debugger reads process memory while unlocked.
- **Impact:** Full vault compromise.
- **Controls:** Minimize plaintext lifetime: decrypt on unlock/view, keep no plaintext on disk, lock
  clears service caches, key manager overwrites mutable bytearrays on lock, UI fields cleared on lock,
  no secrets in logs. Argon2 runs in-process.
- **Residual risk:** Python strings are immutable; Qt widgets, clipboard caches, allocator copies, swap,
  hibernation, and crash dumps may retain copies. Complete zeroization cannot be guaranteed in Python.
  Same-user malware with debug rights can read VEK/DEK while unlocked.
- **Tests:** lock-clears-state tests in `tests/integration/test_auth_and_controller.py`, `tests/integration/test_vault_operations.py`, `tests/gui/test_shell_navigation.py`; documented limitation (not claimed as solved).

### T9 — Clipboard monitoring

- **Attack:** Background process polls clipboard for copied passwords/TOTP codes.
- **Impact:** Credential theft while present.
- **Controls:** Passwords hidden by default; copy only on explicit action; auto-clear after configurable
  timeout (default 30 s) only if clipboard still equals our copied value; lock clears immediately if
  still ours; non-secret copy cancels pending clear bookkeeping; UI toast communicates timeout.
- **Residual risk:** A clipboard sniffer can read within the timeout; Windows clipboard history /
  cloud clipboard may retain values; Qt clipboard is an OS-wide channel.
- **Tests:** `tests/unit/test_clipboard_session.py` (`TestClipboardManager`), `tests/gui/test_shell_navigation.py` (clipboard clear/lock/non-matching copy).

### T10 — Malware running as the same OS user

- **Attack:** While vault is unlocked, read memory, capture keys, inject keystrokes, replace UI, or
  tamper with files; while locked, attempt keylogging for the next unlock.
- **Impact:** Full compromise of vault contents during/after unlock.
- **Controls:** Auto-lock, OS lock hooks, hidden fields, guarded clipboard, generic errors, min log
  leakage reduce exposure window but do not stop this attacker.
- **Residual risk:** **Not defensible.** No local password manager can protect an unlocked vault from
  same-user malware. Documented explicitly in UI/README/SECURITY_LIMITATIONS.
- **Tests:** timer/clipboard/lock behavior in `tests/unit/test_clipboard_session.py` and `tests/gui/test_shell_navigation.py`; limitation statements in docs.

### T11 — Attacker obtains administrator/root

- **Attack:** Kernel-mode or admin malware, debugger, binary replacement, offline disk copy.
- **Impact:** Full control of running app and data; future inputs observable.
- **Controls:** Only at-rest encryption remains meaningful: DB, attachments, and manual backups stay
  encrypted without secrets. No service, driver, or admin privilege required by CipherNest; per-user
  install and data directories reduce the app's privilege footprint.
- **Residual risk:** Full compromise while unlocked; the at-rest security boundary still depends on
  master password/recovery key strength.
- **Tests:** not testable as a defense; documented.

### T12 — Keyboard input interception

- **Attack:** Keylogger, malicious IME, accessibility API abuse, screen capture.
- **Impact:** Capture of master password, recovery key, or secret fields.
- **Controls:** Password/recovery fields use masked input; no virtual keyboard or anti-screen-capture guarantee exists; auto-lock and reveal controls limit
  exposure.
- **Residual risk:** Software keyloggers/screen capture on a compromised OS defeat this.
- **Tests:** masked-field behavior is implemented in `ui/components.py`; GUI setup/unlock flows in
  `tests/gui/test_auth_flow.py` exercise password/recovery entry (there is no dedicated echo-mode test).

### T13 — Application executable replacement

- **Attack:** Replace `CipherNest.exe`/scripts, DLL search path hijack, tampered installer.
- **Impact:** Malicious app harvests passwords or exfiltrates vault while user trusts it.
- **Controls:** PyInstaller onedir bundles in one directory; no dynamic plugin loading; no update
  mechanism fetching code; signed release artifacts are a roadmap item, not yet claimed. Installer
  requires no elevation in per-user mode; user should verify hashes/signatures from releases.
- **Residual risk:** Unsigned 1.0.x builds can be replaced or Trojanized. Code signing and reproducible
  builds are recommended before public distribution.
- **Tests:** Windows bundle smoke build in `.github/workflows/ci.yml`; signing/reproducible builds are
  not implemented.

### T14 — Backup file tampering or malicious backup archive

- **Attack:** Modify `.cnbak`/`.cnauto`, inject ZIP entries with `../` paths, huge decompressed sizes,
  tampered DB, or fake manifest.
- **Impact:** Data corruption, arbitrary file overwrite, resource exhaustion.
- **Controls:** `.cnbak`: GCM authentication of every chunk, header in AAD, final-chunk flag, size check.
  `.cnauto`: ZIP read member-by-member via name allowlist (manifest, DB, `attachments/<uuid>.cnatt`),
  no `extractall`, reject absolute/`..` paths and unexpected members, restrict sizes, verify SHA-256
  manifest hashes and SQLite `integrity_check`, validate vault ID/schema before replacing data. Keep
  safety copy; roll back on failure. Auto ZIP central-directory is not cryptographically authenticated,
  so a modified auto snapshot may be rejected or fail after restore/unlock; it cannot yield plaintext.
- **Residual risk:** A modified `.cnauto` could cause denial of restore; attacker can discard/modify
  files. Auto snapshots do not provide independent passphrase protection and have no offline
  authenticity against an attacker who replaces wrapper + DB with an attacker-controlled vault
  (no old secrets are exposed; DoS only).
- **Tests:** `tests/integration/test_backup_restore.py` (`TestManualBackup`, `TestArchiveValidation`,
  `TestRestore`, `TestInterruptedRestoreRecovery`), `tests/gui/test_settings_backup_ui.py`.

### T15 — Exploitation through malicious imports

- **Attack:** Crafted CSV (huge fields, formula payloads, malformed UTF-8, control chars), QR image
  (decompression bomb/parser exploit), or attachment (huge file, traversal name).
- **Impact:** Code execution, file overwrite, DoS, log/CSV injection.
- **Controls:** CSV bounded to 5 MiB and 5,000 rows; `csv.field_size_limit` bound; strict header map;
  row values validated by Pydantic (lengths, NUL rejection); invalid rows skipped; CSV export prefixes
  formula starters with `'` to prevent spreadsheet formula injection; QR image ≤5 MiB, Qt `QImageReader` format allowlist
  (PNG/JPEG/BMP/WEBP sniffed from content) + pixel/side caps, zxing-cpp parses decoded pixels only,
  only `otpauth://totp/` accepted, secret validated Base32; attachments copied by streaming and stored under random UUID names; export
  filename sanitized. Dependencies audited with pip-audit.
- **Residual risk:** Memory-safety bugs in Qt image codecs/zxing-cpp/C libraries; zero-day parser exploits are
  not eliminated by bounds checks. Keep dependencies patched and minimize parsing surface.
- **Tests:** `tests/unit/test_models_and_export.py` (`TestImportCsv`, `TestExport`, `TestSanitizeFilename`),
  `tests/unit/test_totp.py` (`TestOtpauthUri`, `TestQr`), `tests/integration/test_backup_restore.py`
  (`TestArchiveValidation`).

## 7. Supply-Chain and Build Threats

- Dependencies are declared with bounded version ranges in `pyproject.toml`; a local `.venv` captures
  exact versions; `pip-audit` runs in CI and locally; Bandit/Ruff scan source; `detect-private-key`
  pre-commit hook blocks key commits.
- Risk: a compromised PyPI release or build tool could execute at install/build time or ship malicious
  code. Mitigations: minimal dependencies, DevSecOps review before upgrades, no runtime `pip install`,
  no auto-update. Signing and reproducible builds remain future work (see ROADMAP).
- Build artifacts (`dist/`, installer) are generated locally and excluded from Git; verify hashes of
  downloaded build tools.

## 8. Security Test Strategy Summary

| Area | Tests |
|------|-------|
| Crypto primitives & hierarchy | KDF config/upgrade, AEAD tamper, key wrapping, recovery, password change/reset, deterministic nonce uniqueness, rotation |
| Vault records | CRUD, AAD binding, swap/tamper, size limits, ID mismatch, locked rejection |
| Attachments | Roundtrip, chunk tamper, truncation, extension, header tamper, traversal, size limit, orphan/delete |
| Backups | `.cnbak` roundtrip/wrong passphrase/tamper/truncate, `.cnauto` rotation/verify/malicious archive/restore rollback |
| Inputs | CSV bounds/malformed/formula export, QR validation, path sanitization |
| No leakage | Raw DB/attachment scans, log capture, error-message checks, settings plaintext scan |
| Session | Timeout, idle activity, lock clears caches, clipboard conditional clear, throttle clock tests |
| Optional network | Disabled by default, k-anonymity prefix only, HTTPS, no auto-run |
| GUI | Setup, unlock, add/edit/delete, search, generator, settings, backup/restore, lock |

## 9. Residual Risk Register (Summary)

| Risk | Severity | Status |
|------|----------|--------|
| Same-user/admin malware while unlocked | Critical | Accepted; impossible to defend locally; documented |
| Keylogger/screen capture on compromised OS | Critical | Accepted; documented |
| Memory remanence in Python/Qt/swap/crash dumps | High | Partially mitigated; accepted |
| SSD/filesystem retention of ciphertext | Medium | Accepted; `secure_delete` + rotation only reduce |
| Offline guessing of weak master/backup passphrase | High | Reduced by Argon2id + policy; accepted |
| Database rollback to older copy | Medium | Accepted; no remote freshness anchor |
| Unsigned 1.0.x binaries | High | Signing/reproducible builds on roadmap; verify release hashes |
| Dependency/parser zero-day | Medium | Bounds, minimal deps, audits; accepted |
| Linux OS lock hooks vary by desktop | Low/Medium | Best effort; inactivity lock independent |
| Clipboard history/cloud clipboard | Medium | Timeout clears clipboard; OS history outside app control |
| Audit events tamperable | Low | Informational only; documented |
| Automatic snapshots lack independent passphrase | Low | Documented; manual `.cnbak` recommended for off-device backups |
