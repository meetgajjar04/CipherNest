# CipherNest — Testing Strategy

This document describes the automated test suite that exists in `tests/` and how it is run locally
and in CI. It reflects the current repository, not a planned architecture.

## 1. Principles

- Tests are evidence: a feature is considered done only when its automated tests pass.
- Security-relevant tests target attacker capabilities from [THREAT_MODEL.md](THREAT_MODEL.md):
  reading raw storage, tampering, truncation, swapping ciphertext, malicious archives/CSV/QR,
  locked-state access, clipboard/session timing, and accidental leakage through logs/errors.
- Deterministic unit and integration tests use an injected fast KDF config (8 MiB / 8192 KiB,
  t=1, p=1) and fake clocks/clipboard. The production KDF config (256 MiB, t=3, p=1) is asserted
  separately and not exercised through the slow Argon2 path in most tests.
- GUI tests run headless with `QT_QPA_PLATFORM=offscreen` via pytest-qt and never make real network
  calls. They drive a real `ApplicationWindow` with `TaskRunner(synchronous_runner=True)`, so
  background submissions execute inline on the test thread instead of on a `QThreadPool`.
- There are **no Hypothesis property-based tests** in the repository. `hypothesis` is declared as a
  dev dependency but no test uses `@given`; the generator/encryption/TOTP vectors are deterministic
  examples and RFC vectors.

## 2. Test Layout

There are 15 test modules (250 test functions, 320 collected cases including parametrized vectors;
by layer: unit 160, integration 88, GUI 72 collected cases):

```
tests/
├── conftest.py                     # offscreen env, fast KDF fixture, temp paths, fakes, controller fixtures
├── unit/                           # pure models/crypto/generator/audit/clipboard - 6 modules
│   ├── test_security_primitives.py # KDF config, AEAD/HKDF, recovery key format, KeyManager hierarchy
│   ├── test_audit_breach.py        # local Security Center analysis + HIBP k-anonymity client
│   ├── test_clipboard_session.py   # ClipboardManager and SessionTimeout
│   ├── test_generator_strength.py  # EFF wordlist, password/passphrase generators, zxcvbn policies
│   ├── test_models_and_export.py   # VaultRecord, filename sanitization, settings, CSV/JSON import/export
│   └── test_totp.py                # Base32, RFC 6238 vectors, otpauth URI, QR SVG/PNG decode
├── integration/                    # real SQLite + controller/vault services - 3 modules
│   ├── test_auth_and_controller.py # setup, unlock, lock, throttle, password/recovery flows, KDF upgrade
│   ├── test_backup_restore.py      # .cnbak, .cnauto snapshots/rotation, restore/rollback, archive validation
│   └── test_vault_operations.py    # record CRUD/search, attachments, rotation, settings, breach, exports
└── gui/                            # headless ApplicationWindow flows - 6 modules
    ├── test_auth_flow.py           # welcome/setup/recovery acknowledgement, unlock, reset, damaged vault
    ├── test_main.py                # entry point, single-instance lock, logging cleanup, --minimized
    ├── test_pages_ui.py            # generator, authenticator, overview, security center pages
    ├── test_records_ui.py          # editor dialog, item CRUD/favorites/attachments via items page
    ├── test_settings_backup_ui.py  # settings tabs, password/backup/export dialogs, locked restore
    └── test_shell_navigation.py    # sidebar/search shortcuts, lock/clipboard/idle/OS hooks, shutdown
```

There is no separate `tests/security/` directory; security regression checks are distributed across
the three layers (see section 4).

## 3. Requirements-to-Tests Mapping

| Area | Key tests |
|------|-----------|
| KDF config validation/current params, KDF mismatch/tamper, KDF upgrade on unlock | `tests/unit/test_security_primitives.py` (`TestKdf`), `tests/integration/test_auth_and_controller.py` (`TestKdfUpgrade`) |
| AES-GCM roundtrip, wrong key, AAD/tamper, malformed input, HKDF separation, VEK/DEK wrapping, locking | `tests/unit/test_security_primitives.py` (`TestAead`, `TestKeyHierarchy`) |
| Recovery key format/normalization/invalid checks | `tests/unit/test_security_primitives.py` (`TestRecoveryKey`), GUI setup/reset flows |
| Setup, unlock password/recovery, wrong credentials, throttle, change password, regenerate recovery, reset via recovery, re-auth | `tests/integration/test_auth_and_controller.py`, `tests/gui/test_auth_flow.py` |
| Record CRUD, validation, search/favorites/tags/custom fields/TOTP, duplicates, persistence, locked access | `tests/unit/test_models_and_export.py`, `tests/integration/test_vault_operations.py`, `tests/gui/test_records_ui.py` |
| Generator constraints, exclusion/custom chars, invalid constraints, passphrase wordlist/options, zxcvbn policies | `tests/unit/test_generator_strength.py` |
| TOTP RFC 6238 vectors (SHA1/256/512), otpauth parsing/building, invalid/malicious URIs, QR SVG render + PNG decode, invalid/oversized/non-QR images | `tests/unit/test_totp.py` |
| Attachment streaming roundtrip, empty/multi-chunk, header validation, tamper, wrong ID/key, size limit, add/export/delete via records | `tests/integration/test_vault_operations.py` (`TestAttachments`), `tests/gui/test_records_ui.py` |
| Encrypted `.cnbak` roundtrip/wrong passphrase/tamper/bad KDF header, verify, auto snapshot creation/rotation/due logic, malicious ZIP/manifest/traversal, restore/rollback, interrupted-restore recovery | `tests/integration/test_backup_restore.py`, `tests/gui/test_settings_backup_ui.py` |
| Data-key rotation re-encrypting records and attachments, password requirement | `tests/integration/test_vault_operations.py` (`TestRotation`), `tests/gui/test_settings_backup_ui.py` |
| Security audit weak/reused/old/duplicate/score/recommendations | `tests/unit/test_audit_breach.py` (`TestSecurityAudit`), `tests/gui/test_pages_ui.py` |
| HIBP k-anonymity prefix-only protocol, parser validation, no network before opt-in | `tests/unit/test_audit_breach.py` (`TestBreachHashProtocol`, `TestBreachChecker`), `tests/integration/test_vault_operations.py` (`breach_check_requires_opt_in`), `tests/gui/test_pages_ui.py` |
| CSV import bounds/malformed/BOM/aliases, formula escaping on CSV export, JSON export, atomic writes, re-auth | `tests/unit/test_models_and_export.py` (`TestImportCsv`, `TestExport`), `tests/integration/test_vault_operations.py` (`TestBreachAndExport`), `tests/gui/test_settings_backup_ui.py` |
| Encrypted settings defaults/roundtrip/bounds, plain preferences | `tests/integration/test_vault_operations.py` (`TestSettingsAndPrefs`), `tests/unit/test_models_and_export.py`, `tests/gui/test_shell_navigation.py` |
| Clipboard timeout/conditional clear/non-secret copy/lock; SessionTimeout expiry/touch | `tests/unit/test_clipboard_session.py`, `tests/gui/test_shell_navigation.py` |
| Entry point, single-instance lock, `--version`/`--minimized`, startup failure handling | `tests/gui/test_main.py` |
| GUI shell navigation, search shortcuts, lock/idle/OS session hooks, shutdown, autostart default | `tests/gui/test_shell_navigation.py` |

## 4. Security-Relevant Test Coverage (Distributed)

1. **Plaintext-at-rest checks**: tests assert that raw on-disk storage does not contain marker
   plaintext where they inspect it: attachment blobs in `tests/gui/test_records_ui.py`
   (`assert b"alpha beta gamma" not in stored[0].read_bytes()`), manual backup archive bytes in
   `tests/gui/test_settings_backup_ui.py` (`marker-user` not in exported `.cnbak`). There is no
   dedicated exhaustive scanner that walks every WAL/SHM page for every field type; encrypted-only
   persistence is additionally enforced by schema design and repositories that only store ciphertext.
2. **Tamper/truncate/swap**:
   - AEAD: flipping bytes anywhere in nonce/ciphertext/tag or changing AAD fails authentication
     (`TestAead.tampering_anywhere_fails_authentication`); malformed lengths fail closed.
   - Key hierarchy: tampered wrapped DEK rejected (`TestKeyHierarchy.key_manager_rejects_tampered_dek`).
   - Attachments: invalid headers/chunk sizes/wrong IDs/size limits rejected
     (`TestAttachments`, `attachment_header_validation`).
   - Backups: tampered ciphertext fails authentication (`tampered_backup_fails_authentication`),
     malicious KDF header parameters rejected before derivation, archive extra/traversal/symlink/
     duplicate/extra-member/hash/manifest mismatches rejected (`TestArchiveValidation`).
   - Records: ID/AAD mismatch and deletes/updates on missing rows raise
     (`TestRecordCrud`, `TestSearchAndFilters`).
3. **Malicious inputs**: CSV rows with wrong column counts/malformed quotes/empty passwords skipped
   or rejected, formula-starter cells escaped with `'`; QR inputs: wrong scheme, HOTP, missing
   secret, invalid Base32, extra/duplicate parameters, invalid/oversized/non-QR images rejected;
   filenames with traversal/reserved/control/long names sanitized for export; backup archives with
   `..`, absolute paths, backslashes, symlinks, duplicate/extra members, oversized/over-count zip
   entries rejected without `extractall`.
4. **Locked-state access**: `controller.lock()` clears session; service access after lock or on a
   locked controller raises `VaultLockedError` (`test_import_into_locked_controller_fails`,
   `TestSetupAndUnlock.lock_clears_session_and_unlock_restores_data`); UI lock clears lists/details
   and reveals (`manual_lock_clears_ui_state_clipboard_and_reveals`).
5. **Network isolation**: breach checking is disabled by default and rejected before opt-in
   (`breach_check_requires_opt_in`, `security_center_breach_check_disabled_by_default`); tests use a
   fake `BreachChecker`/fake response; protocol tests assert only the 5-character SHA-1 prefix is
   sent over HTTPS with a generic error on network failure. There is no socket-level global
   monkeypatch suite proving every unrelated flow is offline; offline behavior is structurally
   enforced (only `services/breach.py` performs HTTP and is called only on explicit opt-in).
6. **Clipboard/session**: fake clipboard verifies secret clears after timeout only when unchanged,
   lock clears immediately, copying something else or a plain value cancels tracking;
   `SessionTimeout` with a fake clock verifies expiry, touch, `begin()`, invalid minutes.
7. **Logs/errors**: wrong password/recovery error messages are generic
   (`unlock_failure` records method only, not the secret); GUI tests cover network error display
   and encryption failure handling. There is no dedicated caplog sweep across every code path.

## 5. Fakes and Fixtures

`tests/conftest.py`:

- Sets `QT_QPA_PLATFORM=offscreen` and silences Qt QPA logging.
- `fast_kdf_config` / `fast_kdf_factory`: `KdfConfig(memory_kib=8192, iterations=1, parallelism=1, ...)`.
- `FakeClock` / `clock`, `FakeClipboardBackend` / `clipboard_backend`, `clipboard_manager`.
- `data_dir` (`tmp_path / "CipherNestTestData"`), `paths` (`AppPaths.resolve(data_dir)`).
- `controller_factory`, `controller`, `recovery_key`, `unlocked_controller`.
- Constants `TEST_PASSWORD = "V3lt!Metro#Sunbeam91"`, `TEST_BACKUP_PASSPHRASE = "Quartz!Harbor78#Lantern"`.

`tests/gui/conftest.py`:

- `themed_app`: applies the dark theme to pytest-qt's `qapp`.
- `window_factory(controller, start_minimized=False, enable_tray=False)`: builds a real
  `ApplicationWindow` with `enable_tray=False`, `synchronous_runner=True`, shows it, and shuts down
  every window on teardown. Tests that need tray behavior pass `enable_tray=True` explicitly.
- `locked_window`, `fresh_window`, `unlocked_window` built from the real `ApplicationController`.

Task execution in GUI tests is synchronous because `ApplicationWindow(..., synchronous_runner=True)`
runs `TaskRunner.submit` callbacks inline. Native dialogs are not shown: tests monkeypatch module-level
file-dialog shims (`ciphernest.ui.dialogs.QFileDialog`, `ciphernest.ui.pages.settings.QFileDialog`,
`ciphernest.ui.pages.items.QFileDialog`) and dialog result helpers/classes such as
`RecordEditorDialog.exec`, `ConfirmDialog.ask`, `PassphraseDialog.exec`, and
`RestoreConfirmDialog.ask` rather than patching PySide6 Qt classes.

## 6. GUI Test Scenarios

- First-run setup: Welcome → Create → inline validation errors → valid password → recovery key shown
  → acknowledge → overview visible; Back from recovery discards the key.
- Unlock with wrong then correct password; unlock with a recovery key ignoring formatting; reset
  password with recovery key then unlock; damaged-vault page offers restore only.
- Shell: sidebar navigation and active state, item scopes/favorites/search, opening a record,
  search shortcut and Escape hiding reveals, manual lock clearing state/clipboard, clipboard not
  cleared when the user copied something else, idle auto-lock via shell tick, OS lock/suspend hooks
  honored and disable-able, activity touches session timeout, closing window shuts down controller.
- Records: editor validation, type switching, TOTP/custom fields/tags, create/edit/delete with
  confirmation, favorite toggle, attachment add/export/delete through the pickers, attachments scope.
- Pages: generator password/passphrase options and copy/regenerate; authenticator empty/add/copy
  and clearing on lock; overview stats; Security Center audit filters and breach check opt-in,
  disabled-by-default, and network-error display.
- Settings/backup: tab navigation and defaults, theme rebuild + preferences, security settings
  persistence, recent events, change password, regenerate recovery, rotate data key (records +
  attachments), create `.cnbak`, export CSV/JSON with warnings and wrong-password handling, snapshot
  now + folder choice, verify backup, CSV import, locked restore (manual) replacing the vault and
  requiring unlock, and cancellation of restore at each step.

## 7. Commands

```powershell
# from project root on Windows (use .venv/bin/python on Linux)
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest tests -q
.\.venv\Scripts\python.exe -m pytest tests/unit -q
.\.venv\Scripts\python.exe -m pytest tests/integration -q
.\.venv\Scripts\python.exe -m pytest tests/gui -q
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing --cov-report=html
.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src/ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src -q
.\.venv\Scripts\pip-audit.exe --skip-editable
```

On Linux replace `.\.venv\Scripts\` with `.venv/bin/`. Test configuration sets
`QT_QPA_PLATFORM=offscreen`; `pytest-timeout` guards against hangs. Pytest markers `gui`, `security`,
and `slow` are registered in `pyproject.toml`.

## 8. CI and Gates

- `.github/workflows/ci.yml`:
  - `quality` job on `windows-latest` and `ubuntu-latest`, Python 3.12: install `-e ".[dev]"`,
    `ruff check src tests scripts`, `ruff format --check src tests scripts`,
    `python -m mypy src/ciphernest`, `bandit -c pyproject.toml -r src`, and
    `python -m pytest tests -q --cov=ciphernest --cov-report=term-missing`.
  - `audit` job on `ubuntu-latest`: `pip-audit`.
  - `package-windows` job (needs `quality`): regenerates assets and fails on
    `git diff --exit-code -- assets src/ciphernest/assets packaging/linux/icons`, builds the PyInstaller
    onedir bundle from `packaging/windows/CipherNest.spec`, smoke-runs
    `dist\CipherNest\CipherNest.exe --version`, and uploads the bundle artifact.
- `.github/workflows/release.yml`: release automation for Windows installer/portable and Linux
  artifacts on `v*` tags (see [WINDOWS_BUILD.md](WINDOWS_BUILD.md) and [LINUX_BUILD.md](LINUX_BUILD.md)).
  Those release artifacts have not been built on this Windows development machine (Inno Setup is not
  installed; AppImage/Flatpak require Linux).
- Coverage is reported (`--cov=ciphernest`, branch coverage, `skip_covered=true`; omitted:
  `ui/themes.py`, `ui/icons.py`, `main.py`). There is no enforced coverage threshold; a failing
  test, lint error, type error, Bandit finding, or dependency vulnerability fails CI. In the
  recorded 1.0.0 verification run, all 320 cases passed in 908.35 s with 83% total branch coverage;
  per-module gaps are listed in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## 9. Manual Verification Checklist (Release)

- [ ] Start app from source and from the built Windows bundle; no Python required for the bundle.
- [ ] Create vault, confirm recovery key acknowledgement, reopen and unlock; close app mid-setup
      creates no usable vault.
- [ ] Lock/unlock manually and via auto-lock; Windows lock screen and suspend trigger lock when
      enabled in Settings.
- [ ] Add/edit/delete each record type, search, favorites, tags, attachments add/export/delete.
- [ ] Generate password/passphrase, copy with clipboard timeout; scan TOTP QR from an image file.
- [ ] Security Center detects weak/reused/old/duplicate logins; breach check stays off until enabled.
- [ ] Create `.cnbak`, verify, tamper a copy and confirm rejection, restore into a fresh data dir.
- [ ] Auto snapshot created when due, rotation keeps configured count, manual `.cnbak` not rotated.
- [ ] CSV import and warned CSV/JSON exports; JSON export requires password; formula cells escaped.
- [ ] Change password, regenerate recovery, reset via recovery, rotate data key incl. attachments.
- [ ] Theme switch, tray minimize-to-tray, autostart toggle writes/removes expected OS entry.
- [ ] Uninstaller leaves vault data intact; reinstall reopens existing vault.
- [ ] Built artifacts on target platforms (Windows installer, Linux AppImage/Flatpak) verified on
      their target OS when release builds are produced.
