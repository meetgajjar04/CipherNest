# CipherNest — Authentication, Key Management, and Session Flows

Companion to [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md) and
[DATABASE_DESIGN.md](DATABASE_DESIGN.md). All flows are implemented in
`src/ciphernest/services/auth.py` and orchestrated by `src/ciphernest/services/controller.py`.

## 1. First-Run Setup

```mermaid
sequenceDiagram
    actor U as User
    participant UI as AuthScreen (setup step)
    participant C as ApplicationController
    participant A as AuthService
    participant DB as SQLite
    U->>UI: Enter master password + confirm
    UI->>UI: Local policy check (12–1024 chars, zxcvbn ≥ 3, match)
    UI->>UI: Generate recovery key (memory only), show step 2
    U->>UI: Store recovery key offline, confirm acknowledgement
    UI->>C: initialize_vault(password, recovery_key)
    C->>A: setup(password, recovery_key)
    A->>A: Argon2id(password, salt_p) → KEK_p; Argon2id(recovery, salt_r) → KEK_r
    A->>A: VEK = random(32); DEK = random(32); key_id = uuid4()
    A->>A: AES-GCM wrap VEK with KEK_p and KEK_r; wrap DEK with HKDF(VEK)
    A->>DB: BEGIN IMMEDIATE; insert meta, wrappers, DEK, settings; COMMIT
    A-->>C: KeyManager (VEK, DEK)
    C-->>UI: UnlockedSession
    UI->>UI: Seed default settings; show Overview
```

Key points:

- **No vault header is written until the user acknowledges the recovery key.** Closing the app during
  setup leaves no partial vault; a fresh setup starts over.
- Password policy (`src/ciphernest/security/strength.py`): 12–1024 characters, zxcvbn score ≥ 3,
  confirmation in the setup form; the recovery key cannot equal the master password.
- Recovery key is generated with `secrets.token_bytes(32)` and shown once. The UI allows copying it
  through the guarded clipboard and requires ticking an acknowledgement box; it is not emailed, logged,
  or stored in plaintext.
- Setup runs Argon2id twice (password + recovery wrappers), in a worker thread.
- Vault metadata: `vault_id = uuid4()`, `format_version=1`, `active_dek_id=key_id`, `created_at`.
- Default `VaultSettings` are written encrypted under the VEK-derived settings key, with auto-backup
  enabled (24 h interval, 7 snapshots), auto-lock 5 min, clipboard 30 s, lock-on-session-lock/suspend
  enabled, breach check disabled.
- After success, event `vault_created` is recorded and the shell opens.

## 2. Unlock with Master Password

```mermaid
sequenceDiagram
    actor U as User
    participant UI as AuthScreen (unlock step)
    participant A as AuthService
    participant DB as SQLite
    participant K as KeyManager
    U->>UI: Master password
    UI->>A: unlock(secret, "password") [worker]
    A->>A: Throttle check (in-memory)
    A->>DB: Read wrapper purpose=password, vault_id, active_dek_id
    A->>A: Argon2id(secret_utf8, salt, KdfConfig)
    A->>A: AES-GCM unwrap VEK (AAD binds vault/wrapper/purpose/KDF)
    alt tag invalid
        A->>A: Register failure; raise AuthenticationError("Incorrect master password")
    else valid password
        A->>A: If wrapper KDF != current: rewrap VEK with fresh salt/current KDF; update row
        A->>DB: Read wrapped DEKs from vault_keys
        A->>K: HKDF(VEK) → KWK; unwrap active DEK and any retained DEKs
        A->>A: Register success (reset throttle)
        A-->>UI: KeyManager
    end
```

- Failed attempts show a generic message; no distinction between "wrong password" and "tampered
  wrapper". The log records only `unlock_failure` (no secret).
- If the current attempt is inside the throttle window, `ThrottleError(retry_after)` is raised before
  any KDF work; the UI shows “Too many attempts. Try again in N s.”

## 3. Unlock with Recovery Key

Same as above with `method="recovery"`:

1. Normalize input (remove whitespace/hyphens, uppercase, length 52, Base32 validation, 32 bytes).
2. Read `recovery` wrapper; load its own KdfConfig/salt; derive KEK_r with Argon2id.
3. Unwrap VEK; upgrade wrapper KDF if needed using the normalized recovery key; load DEKs; open session.
4. Recovery failures count toward the same in-memory throttle.

## 4. Lock

Triggers: manual Lock button, inactivity timeout, OS session lock/suspend notification, tray Lock,
application quit, restore start.

```
ApplicationWindow.lock(reason)
  ├─ UnlockedShell.clear_sensitive_state()   # stop timers, clear item/auth/security pages, search, session monitor
  ├─ controller.lock(reason)
  │     ├─ if due: _auto_snapshot_safely() → maybe_create_auto_snapshot(session.settings)  # best effort, before closing
  │     ├─ session = None
  │     ├─ session.close(): vault.clear(), settings cleared, key_manager.lock()
  │     ├─ clipboard.lock()                 # clears only if clipboard still equals our copied secret
  │     ├─ record vault_locked event {reason}; log reason without secrets
  ├─ dispose/delete UnlockedShell
  └─ show AuthScreen and refresh it (unlock page)
```

- After lock, `controller.require_session()` raises `VaultLockedError`; UI never keeps decrypted record
  data outside the disposed shell.
- Lock does not close the DB (the DB is opened once at startup and closed on shutdown, or inside the
  backup service during a restore swap), so unlock is fast; the DB contains only ciphertext.
- Lock reasons are recorded in the `vault_locked` event metadata and in the local log: `manual`,
  `idle`, `session_lock`, `suspend`, `exit`, `restore`, `recovery_reset`. The unlock screen does not
  display the lock reason text; the Settings → Security recent-events list shows it (e.g.
  `Reason: idle`).

## 5. Change Master Password

Preconditions: unlocked session, user enters current password and new password twice.

1. `AuthService.change_password(current, new)`:
   - Throttle check applies to current password failures.
   - Verify `current` by deriving KEK_p and unwrapping VEK from the password wrapper. (Using the
     in-memory VEK alone is not enough; possession of the current password is re-proven.)
   - Validate new password policy; reject if new == current.
   - Generate fresh salt_p' (16 bytes), derive KEK_p' with the current KDF config, fresh nonce;
     wrap the **same VEK** with AAD for wrapper `password` and new KDF config.
   - Update password wrapper row (`kdf_json`, salt, nonce, wrapped_key, updated_at) in one transaction.
   - Record `password_changed` event.
2. The `KeyManager` and unlocked session remain valid. Recovery wrapper is untouched; old password no
   longer opens the current vault. Old database/backup copies still open with the old password
   (documented).

## 6. Regenerate Recovery Key

1. `AuthService.regenerate_recovery(current_password)` verifies `current_password` as above.
2. Generate new recovery raw key (32 random bytes), format for display.
3. Derive new KEK_r with a fresh salt/current KDF, wrap the same VEK, and replace the `recovery`
   wrapper row atomically. Record `recovery_regenerated`.
4. Return the new recovery key once to the UI for display/acknowledgement; it is never stored. The old
   recovery key fails immediately.

## 7. Reset Master Password with Recovery Key

Used from the Unlock page (“Use recovery key” → “Reset master password”):

1. User provides recovery key + new password + confirmation.
2. Normalize recovery key; read recovery wrapper; Argon2id; unwrap VEK. Failure raises generic
   `AuthenticationError` and counts toward throttle.
3. Validate new password policy.
4. Derive new KEK_p with fresh salt/current KDF; wrap VEK in a new password wrapper row; transactionally
   replace password wrapper. Record `recovery_reset`.
5. Unlock immediately with the resulting `KeyManager` (the recovery key just proved possession and the
   new password was set); UI opens the shell. Existing records, recovery wrapper, and DEKs remain
   valid.

## 8. Failed-Attempt Throttling

`AuthThrottle` (in-memory, injectable clock):

- Tracks consecutive failures across password/recovery unlock, recovery reset, and re-auth failures.
- Failures 1–2: immediate retry allowed. Failure 3: wait 1 s; failure 4: 2 s; 5: 4 s; 6: 8 s; 7: 16 s;
  ≥8: 30 s (capped). Wait is measured from the last failure time.
- Success resets the counter. State is process-local and lost on restart: it slows interactive guessing
  only and is **not** offline brute-force protection.
- UI shows the `ThrottleError` message ("Too many attempts. Try again in N second(s)."), keeps
  focus on the input, and re-selects the password field; there is no auto re-submit.

## 9. Vault Data-Key Rotation

```mermaid
sequenceDiagram
    actor U as User
    participant S as Settings > Security
    participant C as Controller
    participant V as VaultService
    U->>S: Rotate data encryption key + current password
    S->>C: rotate_data_key(password) [TaskRunner]
    C->>C: require_session(); AuthService.verify_password(password)
    C->>V: rotate_data_key()
    V->>V: new DEK/key_id; wrap under VEK; insert key + set active_dek_id (one transaction)
    V->>V: re-encrypt each record with new DEK (row-by-row transactions)
    V->>V: re-encrypt each attachment via temp file + atomic replace; update attachment_blobs.key_id
    V->>V: delete old DEK rows not referenced by any record/attachment; drop from KeyManager
    V-->>S: RotationSummary(records, attachments, keys_removed)
    S->>S: Refresh overview/security pages; show result
```

- Rotation does not create a pre-rotation snapshot; the existing auto/manual backup lifecycle is
  independent. Old DEKs remain wrapped under the VEK until migration completes; a crash at any point
  leaves every record/attachment decryptable. Re-running rotation migrates leftovers and removes old
  keys when unreferenced (FK `RESTRICT` prevents early deletion). The event is `data_key_rotated`.
- VEK, password wrapper, recovery wrapper, and encrypted settings are unchanged.

## 10. KDF Parameter Upgrade

- On every successful password or recovery unlock, compare the wrapper's stored `KdfConfig` with
  `current_kdf_config()`. If different (e.g., after an app update introduces v2 parameters), rewrap the
  VEK under the same secret with a fresh salt/nonce/current params and update the wrapper row.
- Upgrade happens after the VEK is authenticated, in its own transaction; failure of the update makes
  unlock fail with a safe database error rather than silently continuing with stale settings.
- New password wrappers (setup, change, recovery reset, recovery regeneration) always use current
  parameters. Wrappers are never downgraded.

## 11. Session Timeout and Activity

- `SessionTimeout(timeout_minutes, clock)` stores `last_activity`; `begin()` starts a fresh unlocked
  period, `touch()` updates it, `is_expired()` is true when `now - last_activity >= timeout`, and
  `set_timeout_minutes()` (1–120) changes the timeout without resetting activity. Tested with a fake clock.
- `UnlockedShell` installs itself as an application-level event filter. While unlocked and not closing,
  mouse-press, double-click, key-press, wheel, and touch-begin events call `touch()`. A 1-second
  `QTimer` checks `is_expired()`; when true, `UnlockedShell.request_lock("idle")` is emitted and
  `ApplicationWindow.lock("idle")` locks the vault.
- On shell creation (unlock/setup), `timeout.begin()` resets the activity timestamp and the timeout is
  initialized from `VaultSettings.auto_lock_minutes` (1–120, default 5). Settings changes call
  `set_timeout_minutes()` immediately while unlocked.
- Programmatic updates/background timers are not user activity.

## 12. OS Session Lock / Suspend

- `UnlockedShell` creates a `SessionMonitor` and connects its `os_event` signal to `_on_os_event`.
  `_on_os_event` checks the encrypted settings: `session_lock` requests lock only when
  `lock_on_session_lock` is true, and `suspend` only when `lock_on_suspend` is true (both default true).
  The request goes through `request_lock()` → `ApplicationWindow.lock()` → `controller.lock()`.
- The monitor is started once when the shell is first shown (`showEvent`) and stopped on lock/shutdown.
- If hooks are unavailable, startup logs only a non-secret warning and the app continues; inactivity
  auto-lock and manual lock still work.

## 13. Clipboard Handling

- `ClipboardManager(backend, clock=...)` wraps a backend protocol (`set_text`, `text`, `clear`). The
  timeout is supplied per secret copy and validated to 15–300 s (default 30 s from
  `VaultSettings.clipboard_timeout_seconds`).
- `copy_secret(value, timeout_seconds=30)`: writes the secret to the clipboard, remembers it with an
  expiry deadline, and returns. A 1-second Qt timer (`ApplicationWindow` and `UnlockedShell._tick`)
  calls `tick()`.
- `tick()`: once the deadline passes, it forgets the tracked secret and clears the clipboard only if
  the clipboard still equals the copied value. If the user copied something else, nothing is cleared.
- `copy_plain(value)` (usernames, URLs, TOTP issuer): writes non-secret text and forgets any tracked
  secret without clearing the clipboard later.
- `lock()`: if the clipboard still equals the tracked secret, it clears the clipboard; it always
  forgets the tracked secret.
- TOTP codes are copied through `copy_secret` with the same timeout. Core behavior is covered in
  `tests/unit/test_clipboard_session.py`; GUI tests use a fake clipboard backend.

## 14. What Is Never Done

- No master password, recovery key, KEK, VEK, DEK, TOTP secret, record plaintext, backup passphrase, or
  plaintext export content is logged, persisted outside its encrypted form, or sent over the network.
- No "remember me", password hint, OS keychain, or automatic unlock in 1.0.
- No recovery backdoor, escrow key, or server-side reset.
- No silent fallback to weaker KDF parameters or unauthenticated decryption.
