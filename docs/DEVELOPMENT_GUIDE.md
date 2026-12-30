# CipherNest — Development Guide

This guide is for working on the CipherNest codebase. For contribution rules and review
expectations see [CONTRIBUTING.md](../CONTRIBUTING.md); for the design see
[ARCHITECTURE.md](ARCHITECTURE.md), [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md), and
[DATABASE_DESIGN.md](DATABASE_DESIGN.md).

## 1. Environment

Requirements: Python 3.12+, Git, and a desktop session (Windows 11 or Linux) for interactive use.
Tests run headless.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

On Linux/macOS the equivalent is:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Extras:

- `dev` — runtime dependencies plus pytest, pytest-qt, pytest-cov, pytest-timeout, hypothesis,
  ruff, mypy, bandit, pip-audit, pre-commit, PyInstaller.
- `build` — runtime dependencies plus PyInstaller only (used by CI packaging jobs).

Optional: `pre-commit install` installs the hooks from `.pre-commit-config.yaml` (run from inside
the activated `.venv`; local hooks use `python -m ...`).

## 2. Running the app

```powershell
.\.venv\Scripts\python.exe -m ciphernest.main
# or
.\.venv\Scripts\python.exe run_ciphernest.py
# or (after editable install)
.\.venv\Scripts\ciphernest.exe
```

CLI flags:

- `--version` — print `CipherNest 1.0.1` and exit (does not require a display).
- `--minimized` — start hidden in the system tray when a vault already exists and a tray is
  available; intended for autostart. With no vault, the window is shown normally.

There is **no `--data-dir` flag**. To run against an isolated/throwaway vault directory (recommended
while developing), set the environment variable:

```powershell
$env:CIPHERNEST_DATA_DIR = "C:\Users\me\AppData\Local\Temp\ciphernest-dev"
.\.venv\Scripts\python.exe -m ciphernest.main
```

Data directory layout (`AppPaths` in `platform/paths.py`):

| Entry | Purpose |
|-------|---------|
| `vault.sqlite3` (+ `-wal`, `-shm` while open) | Encrypted vault database |
| `attachments/<uuid>.cnatt` | Encrypted attachment blobs |
| `backups/` | Default directory for `.cnauto` snapshots |
| `logs/ciphernest.log` | Rotating local log (1 MiB × 3); event names and non-secret counts only |
| `ciphernest.lock` | Single-instance `QLockFile` |
| `.restore-journal.json` | Present only during/after an interrupted restore swap |
| `.*-<uuid>/` | Short-lived staging/verify/restore temp directories (cleaned on startup) |

Default data directories: `%LOCALAPPDATA%\CipherNest` on Windows, `~/.local/share/CipherNest` on
Linux (via `platformdirs.user_data_dir("CipherNest", appauthor=False)`).

## 3. Repository layout

```
src/ciphernest/
  main.py                 entry point (Qt bootstrap, single-instance lock, theme, window)
  core/                   constants.py, errors.py
  models/                 Pydantic models: vault.py, settings.py, totp.py
  security/               kdf.py, aead.py, keys.py, recovery.py, generator.py, strength.py, totp.py
  database/               database.py, migrations.py, repositories.py
  services/               auth, vault, settings, attachments, backup, security_audit, breach,
                          import_export, clipboard, session, controller
  platform/               paths, permissions, session_monitor, autostart, single_instance, qt_clipboard
  ui/                     app.py, auth.py, shell.py, components.py, dialogs.py, format.py, icons.py,
                          themes.py, worker.py, pages/{overview,items,editor,authenticator,security,
                          generator,settings}.py
  utils/                  logging.py, timeutil.py
  assets/                 eff_large_wordlist.txt (+ license), generated icons/branding SVGs
tests/
  conftest.py             shared fixtures (fast KDF, clocks, temp data dir, controller)
  unit/                   security primitives, generator/strength, audit/breach, clipboard/session,
                          TOTP, models/import/export
  integration/            auth/controller, vault operations, backup/restore
  gui/                    auth flow, shell navigation, pages, records, settings/backup UI, main
scripts/                  generate_assets.py, capture_screenshots.py
docs/                     design documents, adr/, screenshots/
packaging/                windows/ (PyInstaller spec, installer.iss, version_info.txt)
                          linux/ (PyInstaller spec, AppImage script, Flatpak manifest, desktop files)
assets/                   generated branding PNG/SVG/ICO and hicolor PNGs (top-level/packaging)
```

## 4. Architecture in practice

- **Layering:** UI → `ApplicationController`/services → `security`/`database`/`platform` →
  `models`/`core`/`utils`. UI never opens SQLite or calls crypto operations directly; it calls
  controller/service methods and renders returned models or safe errors.
- **One session:** `ApplicationController` owns `Database`, services, preferences, and an optional
  `UnlockedSession` (`key_manager`, `vault: VaultService`, `settings_service`, cached `settings`).
  Locking clears the session, caches, and clipboard; `controller.require_session()` raises
  `VaultLockedError` when locked.
- **UI threading:** slow operations (KDF, rotation, backup/verify/restore, snapshots, export) are
  submitted through `TaskRunner` (`ui/worker.py`). The default runner uses a single-worker
  `QThreadPool`; tests construct `ApplicationWindow(..., synchronous_runner=True)` so work runs
  inline. Keep UI-thread-only work out of worker callables.
- **Errors:** raise subclasses of `CipherNestError` with fixed, safe messages. UI code passes
  exceptions to `ui/worker.py::error_message()`, which returns the message for `CipherNestError`
  and logs only the type name for anything else.
- **Transactions:** `Database.transaction()` issues `BEGIN IMMEDIATE` and does not support nested
  transactions (nested use raises `DatabaseError`). Keep one transaction per logical write and do
  file I/O around, not inside, long transactions where documented.
- **Event log:** `SecurityEventRepository.append(event_type, metadata)` writes informational
  events (max 500 retained). Event types and metadata are listed in
  [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md).

## 5. Common changes

### Add a database migration

1. Append a new immutable `Migration(version=N, name=..., statements=(...))` to `MIGRATIONS` in
   `src/ciphernest/database/migrations.py` and update `LATEST_SCHEMA_VERSION`.
2. Never edit an existing migration (released schema history is forward-only).
3. Add repository helpers in `repositories.py`, update `docs/DATABASE_DESIGN.md`, and test the
   migration on an older database where practical.

### Store a new encrypted field or setting

- Add the field to the appropriate Pydantic model (`models/vault.py`, `models/settings.py`, or
  `models/totp.py`) with bounds/validators. Record payloads are encrypted whole by `VaultService`;
  settings are encrypted by `SettingsService`.
- If the change affects encrypted JSON shape or validation, add migration/compat handling and note
  it in `ENCRYPTION_DESIGN.md`; record format version constants live in `core/constants.py`.
- Bump no format version for changes that stay backward-compatible with existing decryption; do
  bump when the on-disk format or key derivation changes, and document the upgrade path.

### Add a UI surface

- Build a page widget under `src/ciphernest/ui/pages/` (or a dialog in `ui/dialogs.py`), wire it in
  `UnlockedShell`/`ApplicationWindow`, and pass callbacks instead of importing the controller
  globally where existing pages do so.
- Use widgets/helpers from `ui/components.py` and token values from `ui/themes.py` (via
  `current_tokens()`), and add icons to `ui/icons.py` (the single source of truth), then regenerate
  assets.
- Add GUI tests using `tests/gui/conftest.py` fixtures; patch dialog shims (for example
  `ciphernest.ui.dialogs.QFileDialog`, `ConfirmDialog.ask`, `TaskRunner` via
  `synchronous_runner=True`) instead of patching Qt classes.

### Regenerate assets and screenshots

```powershell
.\.venv\Scripts\python.exe scripts\generate_assets.py
.\.venv\Scripts\python.exe scripts\capture_screenshots.py
```

`generate_assets.py` renders branding PNG/SVG/ICO, Linux hicolor icons, and the package copy
`src/ciphernest/assets/branding/ciphernest-icon.svg` from the icon source. The SVG/text outputs are
byte-deterministic; rasterized PNG/ICO previews can differ slightly across machines (Qt
antialiasing/font fallback). CI runs the generator and fails if the deterministic SVG/text outputs
differ. `capture_screenshots.py` builds a throwaway demo
vault under a temporary directory (fabricated data only) and writes screenshots to
`docs/screenshots/`; it does not touch a real vault.

## 6. Testing

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest tests -q
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing
.\.venv\Scripts\python.exe -m pytest tests/unit/test_security_primitives.py -q
```

Useful fixtures (`tests/conftest.py`):

- `fast_kdf_config` / `fast_kdf_factory` — Argon2id with 8 MiB, t=1, p=1 for tests; production code
  always uses `current_kdf_config()` (256 MiB, t=3, p=1). Explicit KDF-parameter tests use their own
  configs.
- `data_dir`, `paths` — isolated `tmp_path` data directory and `AppPaths`.
- `controller_factory`, `controller`, `unlocked_controller`, `recovery_key` — controller lifecycle
  helpers; tests call `controller.shutdown()` via fixtures.
- `FakeClock`/`clock`, `FakeClipboardBackend`/`clipboard_backend`, `clipboard_manager` — deterministic
  time and clipboard behavior.
- GUI (`tests/gui/conftest.py`): `themed_app`, `window_factory(controller, *, start_minimized=False,
  enable_tray=False)` builds `ApplicationWindow` with `enable_tray=False, synchronous_runner=True`;
  `locked_window`, `fresh_window`, `unlocked_window` cover the main states.

See [TESTING_STRATEGY.md](TESTING_STRATEGY.md) for module-by-module coverage, GUI scenarios, and
security coverage details. Note that the full suite is slow (roughly 15–19 minutes depending on
machine load; the recorded Windows run took 18:35) because real Argon2id/chunked crypto/backup and
GUI flows are exercised.

## 7. Quality gates

```powershell
.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src\ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src
.\.venv\Scripts\pip-audit.exe --skip-editable
```

`pip-audit` is configured under `[tool.pip-audit]` in `pyproject.toml`. `--skip-editable` avoids
auditing the local editable `ciphernest` project itself (it has no PyPI release to resolve); CI's
`audit` job pins the same tool and audits the installed dependency set.

Coverage is configured with `branch = true` and `fail_under = 80` under `[tool.coverage.report]`;
running `pytest --cov=ciphernest` exits non-zero if total branch coverage drops below 80%.
`tests/security/` contains Hypothesis property tests (`@given`), the plaintext non-disclosure scan,
and the offline-default network audit; run them directly with `pytest tests/security -q`.

## 8. Packaging

See [WINDOWS_BUILD.md](WINDOWS_BUILD.md) and [LINUX_BUILD.md](LINUX_BUILD.md). Packaging output is
git-ignored (`build/`, `dist/`); do not commit binaries.

## 9. Troubleshooting

| Symptom | Likely cause / fix |
|---------|--------------------|
| `qt.qpa.plugin: Could not load the Qt platform plugin` in tests or scripts | Set `QT_QPA_PLATFORM=offscreen` (already set in `tests/conftest.py`; scripts set it themselves) |
| Tests or unlock feel slow | Expected: current Argon2id uses 256 MiB / t=3 (~0.7 s per derivation). Use the fast KDF fixture in tests instead of weakening production parameters |
| "CipherNest is already running for this data directory" | A second instance holds `ciphernest.lock`. Close the running app, or use a different `CIPHERNEST_DATA_DIR` |
| Config changes have no effect | Editable installs: reinstall `pip install -e ".[dev]"` after adding dependencies or entry points |
| Linux GUI cannot load Qt libraries | Install the runtime libraries listed in [LINUX_BUILD.md](LINUX_BUILD.md) / CI |
| Need to inspect startup behavior | Check `<data_dir>/logs/ciphernest.log`; logs contain event names and counts, never secrets |
| Vault state looks wrong after a dev experiment | Use a fresh `CIPHERNEST_DATA_DIR`; do not edit real user data. To simulate a failed restore, see `docs/BACKUP_AND_RECOVERY.md` |
