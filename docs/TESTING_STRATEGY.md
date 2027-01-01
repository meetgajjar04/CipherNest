# CipherNest — Testing Strategy

This document describes the automated test suite that exists in `tests/` and how it is run locally
and in CI. It reflects the current repository, not a planned architecture. Recorded full-run
results, timings, coverage figures, and per-module uncovered areas live in
[PROJECT_STATUS.md](PROJECT_STATUS.md) §2.

## 1. Principles

- Tests are evidence: a feature is considered done only when its automated tests pass.
- Security-relevant tests target attacker capabilities from [THREAT_MODEL.md](THREAT_MODEL.md):
  reading raw storage, tampering, truncation, swapping ciphertext, malicious archives/CSV/QR,
  locked-state access, clipboard/session timing, and accidental leakage through logs/errors.
- Deterministic unit and integration tests use an injected fast KDF config (8 MiB / 8192 KiB,
  t=1, p=1) and fake clocks/clipboard. The production KDF config (256 MiB, t=3, p=1) is asserted
  separately and exercised directly by a few end-to-end security tests; most tests do not pay its
  full Argon2 cost.
- GUI tests run headless with `QT_QPA_PLATFORM=offscreen` via pytest-qt and never make real network
  calls. They drive a real `ApplicationWindow` with `TaskRunner(synchronous_runner=True)`, so
  background submissions execute inline on the test thread instead of on a `QThreadPool`. The real
  threaded `TaskRunner` path is covered separately by `tests/unit/test_worker.py`.
- Hypothesis property-based tests in `tests/security/test_crypto_properties.py` generate inputs
  with `@given` (`max_examples=60`, `deadline=None`) for cryptographic, encoding, TOTP, and
  generator invariants alongside the deterministic examples and RFC vectors.

## 2. Test Layout

There are **25 test modules**, **329 test functions**, and **420 collected cases** (parametrization
adds cases): **unit 236**, **integration 88**, **GUI 72**, **security 24**.

```
tests/
├── conftest.py                          # offscreen env, fast KDF fixtures, temp paths, fakes, controller fixtures
├── unit/                                # 13 modules, 236 cases
│   ├── test_security_primitives.py      # KDF config, AEAD/HKDF, recovery key format, KeyManager hierarchy
│   ├── test_audit_breach.py             # local Security Center analysis + HIBP k-anonymity client
│   ├── test_clipboard_session.py        # ClipboardManager and SessionTimeout
│   ├── test_generator_strength.py       # EFF wordlist, password/passphrase generators, zxcvbn policies
│   ├── test_models_and_export.py        # VaultRecord, filename sanitization, settings, CSV/JSON import/export
│   ├── test_totp.py                     # Base32, RFC 6238 vectors, otpauth URI, QR SVG/PNG decode
│   ├── test_attachments.py              # header codec/limits, streaming encrypt/export, tamper, reencrypt/copy/remove
│   ├── test_database_lifecycle.py       # open/close, PRAGMAs, migrations/rollback, transactions, backup, corruption
│   ├── test_platform_layer.py           # autostart (Windows registry/XDG), Qt clipboard, native filter, session monitor/D-Bus, paths
│   ├── test_ui_format.py                # byte/time/date/relative formatting, record type maps, event formatting
│   ├── test_worker.py                   # TaskRunner synchronous + real QThreadPool execution and callbacks
│   ├── test_logging_permissions.py      # rotating log setup, private dir/file helpers, chmod error suppression
│   └── test_version_consistency.py      # pyproject/package/installer/version_info/scripts/workflows version consistency
├── integration/                         # 3 modules, 88 cases
│   ├── test_auth_and_controller.py      # setup, unlock, lock, throttle, password/recovery flows, KDF upgrade
│   ├── test_backup_restore.py           # .cnbak, .cnauto snapshots/rotation, restore/rollback, archive validation
│   └── test_vault_operations.py         # record CRUD/search, attachments, rotation, settings, breach, exports
├── gui/                                 # 6 modules, 72 cases
│   ├── test_auth_flow.py                # welcome/setup/recovery acknowledgement, unlock, reset, damaged vault
│   ├── test_main.py                     # entry point, single-instance lock, logging cleanup, --minimized
│   ├── test_pages_ui.py                 # generator, authenticator, overview, security center pages
│   ├── test_records_ui.py               # editor dialog, item CRUD/favorites/attachments via items page
│   ├── test_settings_backup_ui.py       # settings tabs, password/backup/export dialogs, locked restore
│   └── test_shell_navigation.py         # sidebar/search shortcuts, lock/clipboard/idle/OS hooks, shutdown
└── security/                            # 3 modules, 24 cases (all marked `security`)
    ├── test_crypto_properties.py        # Hypothesis @given suites for crypto/encoding/TOTP/generator invariants
    ├── test_no_plaintext_leaks.py       # end-to-end scan of data dir, WAL/SHM, logs, manual/auto backups
    └── test_offline_defaults.py         # socket/DNS/urllib blocking across a full lifecycle + opt-in HIBP request audit
```

## 3. Requirements-to-Tests Mapping

| Area | Key tests |
|------|-----------|
| KDF config validation/current params, KDF mismatch/tamper, KDF upgrade on unlock | `tests/unit/test_security_primitives.py` (`TestKdf`), `tests/security/test_crypto_properties.py` (KDF value bounds, HKDF properties), `tests/integration/test_auth_and_controller.py` (`TestKdfUpgrade`) |
| AES-GCM roundtrip, wrong key, AAD/tamper, malformed input, HKDF separation, VEK/DEK wrapping, locking | `tests/unit/test_security_primitives.py` (`TestAead`, `TestKeyHierarchy`), `tests/security/test_crypto_properties.py` (`TestAeadProperties`, `TestKeyWrappingProperties`) |
| Recovery key format/normalization/invalid checks | `tests/unit/test_security_primitives.py` (`TestRecoveryKey`), `tests/security/test_crypto_properties.py` (`TestEncodingProperties`), GUI setup/reset flows |
| Setup, unlock password/recovery, wrong credentials, throttle, change password, regenerate recovery, reset via recovery, re-auth | `tests/integration/test_auth_and_controller.py`, `tests/gui/test_auth_flow.py` |
| Record CRUD, validation, search/favorites/tags/custom fields/TOTP, duplicates, persistence, locked access | `tests/unit/test_models_and_export.py`, `tests/integration/test_vault_operations.py`, `tests/gui/test_records_ui.py` |
| Generator constraints, exclusion/custom chars, invalid constraints, passphrase wordlist/options, zxcvbn policies | `tests/unit/test_generator_strength.py`, `tests/security/test_crypto_properties.py` (`TestTotpAndGeneratorProperties`) |
| TOTP RFC 6238 vectors (SHA1/256/512), otpauth parsing/building, invalid/malicious URIs, QR SVG render + PNG decode, invalid/oversized/non-QR images | `tests/unit/test_totp.py`, `tests/security/test_crypto_properties.py` (TOTP shape/determinism/window/URI round-trip across generated inputs) |
| Attachment streaming roundtrip, empty/multi-chunk, header validation, tamper, wrong ID/key/context, size limit, source-changed rollback, atomic export, rotation no-op/auth, add/export/delete via records | `tests/unit/test_attachments.py`, `tests/integration/test_vault_operations.py` (`TestAttachments`), `tests/gui/test_records_ui.py` |
| Encrypted `.cnbak` roundtrip/wrong passphrase/tamper/bad KDF header, verify, auto snapshot creation/rotation/due logic, malicious ZIP/manifest/traversal, restore/rollback, interrupted-restore recovery | `tests/integration/test_backup_restore.py`, `tests/gui/test_settings_backup_ui.py` |
| Data-key rotation re-encrypting records and attachments, password requirement | `tests/integration/test_vault_operations.py` (`TestRotation`), `tests/gui/test_settings_backup_ui.py` |
| Security audit weak/reused/old/duplicate/score/recommendations | `tests/unit/test_audit_breach.py` (`TestSecurityAudit`), `tests/gui/test_pages_ui.py` |
| HIBP k-anonymity prefix-only protocol, parser validation, no network before opt-in, only 5-char SHA-1 prefixes in URLs/headers, raw sockets blocked during opt-in check | `tests/unit/test_audit_breach.py` (`TestBreachHashProtocol`, `TestBreachChecker`), `tests/integration/test_vault_operations.py` (`breach_check_requires_opt_in`), `tests/security/test_offline_defaults.py` (`TestOptInRequestAudit`), `tests/gui/test_pages_ui.py` |
| CSV import bounds/malformed/BOM/aliases, formula escaping on CSV export, JSON export, atomic writes, re-auth | `tests/unit/test_models_and_export.py` (`TestImportCsv`, `TestExport`), `tests/integration/test_vault_operations.py` (`TestBreachAndExport`), `tests/gui/test_settings_backup_ui.py` |
| Encrypted settings defaults/roundtrip/bounds, plain preferences | `tests/integration/test_vault_operations.py` (`TestSettingsAndPrefs`), `tests/unit/test_models_and_export.py`, `tests/gui/test_shell_navigation.py` |
| Clipboard timeout/conditional clear/non-secret copy/lock; SessionTimeout expiry/touch | `tests/unit/test_clipboard_session.py`, `tests/gui/test_shell_navigation.py` |
| Database lifecycle: PRAGMAs, schema version/migrations/rollback, inconsistent history/newer version rejection, transactions/commit failures, checkpoint modes, integrity check, backup_to, sqlite error translation, corruption | `tests/unit/test_database_lifecycle.py` |
| Platform adapters: Windows HKCU autostart, Linux XDG desktop entries/percent escaping, Qt clipboard backend, Windows native session/power filter, Linux D-Bus signals, `AppPaths` override/layout | `tests/unit/test_platform_layer.py` |
| Worker threading: `error_message`, synchronous and real `QThreadPool` execution, UI-thread callback delivery, missing callbacks, `wait_for_done` | `tests/unit/test_worker.py` |
| Logging/permissions: private rotating handler setup/reconfigure, logger helper, private dir/file mode/idempotence, suppressed chmod errors | `tests/unit/test_logging_permissions.py` |
| UI formatting helpers and release-version consistency across metadata/packaging/workflows | `tests/unit/test_ui_format.py`, `tests/unit/test_version_consistency.py` |
| Plaintext non-disclosure across every record type, custom fields, settings, attachment, rotation, failed unlock, explicit export, logs, manual `.cnbak`, auto `.cnauto` members/names | `tests/security/test_no_plaintext_leaks.py`; marker assertions in `tests/gui/test_records_ui.py`, `tests/gui/test_settings_backup_ui.py` |
| Offline by default across the full local lifecycle (setup, records, settings, snapshot, backup, verify, breach-off refusal, lock/unlock, security summary, restore) | `tests/security/test_offline_defaults.py` (`TestOfflineByDefault`) |
| Entry point, single-instance lock, `--version`/`--minimized`, startup failure handling | `tests/gui/test_main.py` |
| GUI shell navigation, search shortcuts, lock/idle/OS session hooks, shutdown, autostart default | `tests/gui/test_shell_navigation.py` |

## 4. Security-Relevant Test Coverage

1. **Plaintext-at-rest scanning:** `tests/security/test_no_plaintext_leaks.py` creates logins, notes,
   cards, identities, TOTP records, custom fields, tags, notes, and an attachment; updates encrypted
   settings; rotates the data key; creates a manual `.cnbak`, an automatic `.cnauto` snapshot, and
   an explicit attachment export; then fails an unlock attempt and exercises lock/unlock. It scans
   every file in the data directory (SQLite DB, WAL/SHM sidecars, lock/meta files, logs), the
   configured backup directory, the raw `.cnbak` bytes, and every member name/content of the
   `.cnauto` ZIP for UTF-8 and UTF-16LE markers, the master password,
   backup passphrase, recovery key, and unformatted recovery key. This supplements narrower
   marker assertions in `tests/gui/test_records_ui.py` and `tests/gui/test_settings_backup_ui.py`.
2. **Tamper/truncate/swap:**
   - AEAD: deterministic tests flip bytes anywhere in nonce/ciphertext/tag or change AAD; Hypothesis
     properties assert round-trip/tag-length expansion, rejection of a bit flip at any position in
     generated ciphertexts, and rejection of wrong AAD/key.
   - Key hierarchy: tampered wrapped DEK rejected; Hypothesis properties assert VEK/DEK wrap
     round-trips and rejection under wrong vault ID, wrapper ID/purpose, key ID, KDF config, or KEK.
   - Attachments: invalid headers/chunk sizes/wrong IDs/wrong vault/wrong key/truncation/append/size
     limits/source-changed-mid-stream/tampered rotation source rejected (`tests/unit/test_attachments.py`,
     `TestAttachments`).
   - Backups: tampered ciphertext fails authentication, malicious KDF header parameters rejected
     before derivation, archive extra/traversal/symlink/duplicate/extra-member/hash/manifest
     mismatches rejected (`TestArchiveValidation`).
   - Records: ID/AAD mismatch and deletes/updates on missing rows raise
     (`TestRecordCrud`, `TestSearchAndFilters`).
3. **Malicious inputs:** CSV rows with wrong column counts/malformed quotes/empty passwords skipped
   or rejected, formula-starter cells escaped with `'`; QR inputs: wrong scheme, HOTP, missing
   secret, invalid Base32, extra/duplicate parameters, invalid/oversized/non-QR images rejected;
   filenames with traversal/reserved/control/long names sanitized for export; backup archives with
   `..`, absolute paths, backslashes, symlinks, duplicate/extra members, oversized/over-count zip
   entries rejected without `extractall`.
4. **Locked-state access:** `controller.lock()` clears session; service access after lock or on a
   locked controller raises `VaultLockedError` (`test_import_into_locked_controller_fails`,
   `TestSetupAndUnlock.lock_clears_session_and_unlock_restores_data`); UI lock clears lists/details
   and reveals (`manual_lock_clears_ui_state_clipboard_and_reveals`).
5. **Network isolation:** breach checking is disabled by default and rejected before opt-in
   (`breach_check_requires_opt_in`, `security_center_breach_check_disabled_by_default`,
   `run_breach_check` raising `ValidationError`). `TestOfflineByDefault` monkeypatches
   `socket.socket.connect/connect_ex/sendto`, `socket.create_connection`, `socket.getaddrinfo`, and
   `urllib.request.urlopen` to record and reject any call, runs a full local vault lifecycle
   (setup, records, settings, auto snapshot, manual backup, verify, breach-off refusal, lock/unlock,
   security summary, restore, shutdown), and asserts zero attempts. `TestOptInRequestAudit` checks
   that the real `BreachChecker` makes one HTTPS GET to
   `https://api.pwnedpasswords.com/range/<5-char-prefix>` with `Add-Padding: true`,
   `Accept: text/plain`, `User-Agent: CipherNest/1.0.1`, no body, and no full password, full SHA-1
   digest, or 35-character suffix in URL/body/headers; the controller opt-in path is exercised with
   a fake `urlopen` and the socket blockers active. Automated tests never call the live HIBP
   service; a manual probe is recorded in [PROJECT_STATUS.md](PROJECT_STATUS.md).
6. **Clipboard/session:** fake clipboard verifies secret clears after timeout only when unchanged,
   lock clears immediately, copying something else or a plain value cancels tracking;
   `SessionTimeout` with a fake clock verifies expiry, touch, `begin()`, invalid minutes. The real
   Qt clipboard backend is covered with an offscreen `QGuiApplication` clip in
   `tests/unit/test_platform_layer.py`.
7. **Logs/errors:** wrong password/recovery error messages are generic (`unlock_failure` records
   method only, not the secret); GUI tests cover network error display and encryption failure
   handling. `tests/security/test_no_plaintext_leaks.py` installs the real rotating file logger
   (`configure_logging`) during the end-to-end flow and scans the resulting log files for secret
   markers; `tests/unit/test_logging_permissions.py` verifies logger configuration/rotation and
   private-file helpers.
8. **Platform hooks and autostart:** `tests/unit/test_platform_layer.py` covers Windows/Linux
   autostart round-trips and failure handling with fakes, the Windows native filter mapping
   (including a null-pointer message guard), `SessionMonitor` registration/unregistration and
   non-fatal failures, Linux D-Bus signal wiring/disconnect/missing bus with a fake bus, and
   `AppPaths`. These are adapter-level tests; real OS delivery and login-time autostart remain
   manual checks.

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

New standalone unit/security modules that intentionally do not import `tests.conftest` define their
own constants/markers. `tests/security/test_no_plaintext_leaks.py` wraps `configure_logging` in a
context manager that removes/closes the temporary handlers and restores the previous logger state.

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
.\.venv\Scripts\python.exe -m pytest tests/security -q
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing --cov-report=html
.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src/ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src -q
.\.venv\Scripts\pip-audit.exe --skip-editable
```

On Linux replace `.\.venv\Scripts\` with `.venv/bin/`. Test configuration sets
`QT_QPA_PLATFORM=offscreen`; `pytest-timeout` guards against hangs. Pytest markers `gui`, `security`,
and `slow` are registered in `pyproject.toml`. `[tool.coverage.report]` sets `fail_under = 80`, so a
coverage-enabled run exits non-zero if total branch coverage drops below 80%.

## 8. CI and Gates

- `.github/workflows/ci.yml`:
  - `quality` job on `windows-latest` and `ubuntu-latest`, Python 3.12: install `-e ".[dev]"`,
    `ruff check src tests scripts`, `ruff format --check src tests scripts`,
    `python -m mypy src/ciphernest`, `bandit -c pyproject.toml -r src`, and
    `python -m pytest tests -q --cov=ciphernest --cov-report=term-missing` (enforcing
    `fail_under = 80`).
  - `audit` job on `ubuntu-latest`: `pip-audit --skip-editable`.
  - `package-windows` job (needs `quality`): reads the project version, regenerates assets and fails
    on `git diff --exit-code -- assets/icons assets/branding/ciphernest-icon.svg
    assets/branding/ciphernest-logo.svg src/ciphernest/assets` (deterministic SVG/text outputs only;
    raster PNG/ICO previews may differ slightly across machines), builds the PyInstaller onedir
    bundle from `packaging/windows/CipherNest.spec`, checks `dist\CipherNest\CipherNest.exe
    --version` exits 0 and prints `CipherNest <version>`, and uploads the bundle artifact.
- `.github/workflows/release.yml`: release automation for Windows installer/portable/checksum and
  Linux AppImage/tarball/checksum artifacts on `v*` tags or manual dispatch (see
  [WINDOWS_BUILD.md](WINDOWS_BUILD.md) and [LINUX_BUILD.md](LINUX_BUILD.md)).
- Locally, both workflow files pass `actionlint` 1.7.12 and PyYAML parsing; the Linux build scripts
  and `AppRun` pass `shellcheck` 0.10.0 with `-x -S warning`. **Both workflows also ran on GitHub:**
  CI run `52328743461` (commit `403814c`) passed Quality on Ubuntu and Windows, Dependency audit,
  and Windows bundle smoke build; CI run `52333685835` covered the `v1.0.0` tag commit `38e4348`,
  and release run `52333749432` (tag `v1.0.0`) passed the Windows installer and Linux
  bundle/AppImage jobs and published six assets. For 1.0.1, CI run `52768935642` on commit
  `184a739` passed all jobs and release run `52768941334` (tag `v1.0.1`) published six updated
  assets. The Linux artifacts completed a headless frozen `--version` smoke test in CI; Flatpak is
  not built in CI and no real Linux desktop run exists. Full run/job timestamps, asset hashes, and
  download verification are in [PROJECT_STATUS.md](PROJECT_STATUS.md) §4.6.
- Coverage is reported with `branch = true`, `skip_covered = true`, and omissions `ui/themes.py`,
  `ui/icons.py`, `main.py`. The recorded 1.0.1 verification run and per-module gaps are listed in
  [PROJECT_STATUS.md](PROJECT_STATUS.md). A failing test, coverage below 80%, lint error, type error,
  Bandit finding, or dependency vulnerability fails the gate.
- Windows artifacts were built and smoke-tested locally during 1.0.0: PyInstaller bundle (258 files,
  129,613,294 bytes), Inno Setup 6.7.4 installer (`CipherNest-1.0.0-Setup.exe`, 37,376,537 bytes),
  portable zip (53,198,671 bytes), and SHA-256 checksums. Silent install, installed `--version`/GUI
  launch/close, silent uninstall (preserving user data), and extracted portable-zip smoke tests all
  exited 0. Details and hashes are in [WINDOWS_BUILD.md](WINDOWS_BUILD.md).
- The 1.0.1 release run `52768941334` rebuilt the Windows assets independently (installer
  35,946,664 bytes, portable zip 53,869,257 bytes, checksums; different hashes) and built the Linux
  AppImage (80,996,856 bytes) and tarball (87,859,852 bytes). All six assets were downloaded; the
  four binaries matched their attached checksum files and GitHub digests. The downloaded Windows
  portable zip and installer passed the same `--version`/GUI/silent install/uninstall smoke checks
  (portable extraction 333 entries, uninstall `DisplayVersion=1.0.1`, uninstall preserves isolated
  data); the downloaded Linux binaries were not run on this Windows host. Linux desktop, tray,
  D-Bus, XDG-autostart, and scaling behavior remain manually unverified; Flatpak remains unbuilt.
- A local 1.0.1 rebuild with the opt-in uninstaller data-removal option (committed as
  `downloads/windows/CipherNest-1.0.1-Setup.exe`) was verified on 2027-01-01: silent uninstall with and
  without `/DELETEALLDATA`, default `%LOCALAPPDATA%\CipherNest` deletion with temporary
  backup/restore, shared and unverified data-folder handling, autostart value removal, interactive
  checkbox default off, Cancel abort, checked deletion, and locked-file failure warning via Win32 UI
  automation. Details are in [WINDOWS_BUILD.md](WINDOWS_BUILD.md) §10.
- UI layout regressions are covered by `tests/unit/test_themes.py` (no `999px` radii, transparent
  stacked widgets, packaged SVG glyph existence/XML validity, checkbox and arrow subcontrol rules)
  and `tests/gui/test_layout_regressions.py` (outer page margins, compact step chips, auth-card
  surface pixel check, compact type badge, `ElidedLabel` elision/tooltips, toast timer lifetime).
  Visual inspection still relies on captured screenshots and a throwaway 46-view geometry audit at
  1120×720, 1320×840, and 1860×1000, dark/light, and 125%/150% scaling; there is no committed
  pixel-diff baseline or real multi-monitor/OS-font-scaling test.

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
- [ ] Uninstaller keeps vault data when the delete-all box is left unchecked (or silent uninstall
      omits `/DELETEALLDATA`) and reinstall reopens the existing vault; selecting the warning
      dialog's checkbox (or passing `/DELETEALLDATA`) removes the vault and other CipherNest data,
      with a failure warning if files are locked; unrelated files in a shared override folder are
      preserved; the autostart entry is removed in every case.
- [ ] Built artifacts on target platforms (Windows installer, Linux AppImage/Flatpak) verified on
      their target OS when release builds are produced.
