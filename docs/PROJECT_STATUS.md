# CipherNest — Project Status

Snapshot date: **2026-12-26** · Version: **1.0.0**

This is the evidence-backed status of the repository. "Verified" means a command was run on the
development machine and its observed result is recorded below. Design intent is documented in
[REQUIREMENTS.md](REQUIREMENTS.md) and [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); known
limits are documented in [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).

## 1. At a Glance

| Area | Status | Evidence / notes |
|------|--------|------------------|
| Application source (backend, services, PySide6 UI, platform layer) | **Delivered** | `src/ciphernest/`; features listed in §5 |
| Automated tests | **Pass** | 320 passed in 908.35 s (15:08), exit 0; 15 modules across unit/integration/GUI (§2) |
| Coverage (branch, `--cov=ciphernest`) | **83% total; no enforced threshold** | 9,610 statements, 1,370 missed, 2,002 branches, 433 partial; notable gaps in §2.4 |
| Ruff lint + format check | **Pass** | `All checks passed!`; `81 files already formatted` |
| mypy | **Pass** | `Success: no issues found in 60 source files` |
| Bandit | **Pass** | exit 0, no findings; informational `# nosec` comment warnings only |
| Dependency audit (`pip-audit`) | **Pass** | `No known vulnerabilities found` with plain `pip-audit` and with `--skip-editable` |
| Pre-commit config validation | **Pass** | `pre-commit validate-config` exit 0 |
| Generated assets | **Current/deterministic** | `scripts/generate_assets.py` exit 0; all 132 generated files unchanged (SHA-256 before/after identical) |
| Screenshots | **Captured** | 13 PNGs in `docs/screenshots/` from an isolated demo vault (`scripts/capture_screenshots.py`) |
| Windows PyInstaller bundle | **Built + smoke-tested** | Clean 72 s rebuild exit 0; 335 files / 132,050,829 bytes; `--version` exit 0; GUI launched and closed cleanly (§4.1) |
| Windows Inno Setup installer | **Defined, not compiled** | Inno Setup 6 not installed on the dev host; `packaging/windows/installer.iss` was reviewed but not compiled locally; `release.yml` compiles it on GitHub Actions |
| Windows portable zip | **Defined in release workflow, not created locally** | `Compress-Archive` step exists only in `.github/workflows/release.yml` |
| Linux PyInstaller bundle / AppImage / tarball | **Defined, not built** | Must be built on Linux; `packaging/linux/` scripts/spec + `release.yml` Linux job; not run on this Windows host |
| Flatpak manifest and script | **Defined, unverified** | `packaging/linux/flatpak/` + `build_flatpak.sh`; not built or smoke-tested anywhere in this delivery |
| GitHub Actions workflows | **Authored, not run remotely** | `.github/workflows/ci.yml`, `release.yml`; local repository has no GitHub run history |
| Documentation, ADRs, policies, changelog | **Delivered** | `docs/`, `docs/adr/`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` |
| Git history | **Local commits** | See `git log`; no remote configured/pushed |

## 2. Automated Tests and Coverage

### 2.1 Recorded full run

Command (from the repository root, `QT_QPA_PLATFORM=offscreen`):

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing
```

Result: **`320 passed in 908.35s (0:15:08)`**, exit code 0. This was the final product-code state
(the later changes were documentation, packaging metadata, CI/pre-commit definitions, and the
package-data pattern; no Python source under `src/` or `tests/` changed after this run except the
About-label edit made before the run started).

- 15 test modules, 250 test functions, **320 collected cases** (parametrization adds 70 cases).
- By layer: **unit 160**, **integration 88**, **GUI 72** collected cases.
- Full suite duration is ~15–16 minutes because real Argon2id (current and test configs), chunked
  attachment/backup encryption, restore/rollback, and GUI flows are exercised. Individual GUI and
  integration tests mostly use the injected fast KDF config (`8 MiB, t=1, p=1`); the production
  KDF parameters (256 MiB, t=3, p=1) are asserted separately.
- Pytest markers configured: `gui`, `security`, `slow`; `pytest-qt` drives real `ApplicationWindow`
  instances headlessly with `TaskRunner(synchronous_runner=True)`.

### 2.2 Collected cases per module

| Module | Layer | Cases |
|--------|-------|------:|
| `tests/unit/test_security_primitives.py` | unit | 31 |
| `tests/unit/test_models_and_export.py` | unit | 34 |
| `tests/unit/test_totp.py` | unit | 33 |
| `tests/unit/test_generator_strength.py` | unit | 28 |
| `tests/unit/test_audit_breach.py` | unit | 19 |
| `tests/unit/test_clipboard_session.py` | unit | 15 |
| `tests/integration/test_backup_restore.py` | integration | 42 |
| `tests/integration/test_vault_operations.py` | integration | 28 |
| `tests/integration/test_auth_and_controller.py` | integration | 18 |
| `tests/gui/test_records_ui.py` | GUI | 17 |
| `tests/gui/test_settings_backup_ui.py` | GUI | 14 |
| `tests/gui/test_shell_navigation.py` | GUI | 14 |
| `tests/gui/test_pages_ui.py` | GUI | 12 |
| `tests/gui/test_auth_flow.py` | GUI | 10 |
| `tests/gui/test_main.py` | GUI | 5 |
| **Total** | | **320** |

### 2.3 Coverage summary

`--cov=ciphernest` with branch coverage; `skip_covered=true` hides 15 fully covered files;
`ui/themes.py`, `ui/icons.py`, and `main.py` are omitted by configuration in `pyproject.toml`.
Overall: **83%** (9,610 statements, 1,370 missed; 2,002 branches, 433 partial).

| Module(s) with lowest reported coverage | Cover | Notes / uncovered areas (from the missing-lines report) |
|------------------------------------------|------:|---------------------------------------------------------|
| `platform/autostart.py` | 0% | Entire OS autostart registration/removal module is unexecuted by tests |
| `platform/qt_clipboard.py` | 33% | Real Qt clipboard backend not exercised; clipboard logic is tested through a fake backend |
| `ui/format.py` | 53% | Several formatting helpers unexercised |
| `platform/session_monitor.py` | 58% | Windows `WTS` filter / Linux D-Bus integration code largely unexecuted; hook handling is tested via simulated events |
| `database/database.py` | 62% | Several error/recovery branches (corruption, busy, rollback) not hit |
| `ui/app.py` | 69% | Tray/menu and several startup/close branches not exercised (GUI tests use `enable_tray=False`) |
| `services/attachments.py` | 72% | Portions of attachment error/validation branches not hit |
| `ui/worker.py` | 72% | Real threaded QThreadPool execution path is not driven by tests (`synchronous_runner=True`) |
| `services/backup.py` | 79% | Restore failure/rollback branches (lines ~1150–1240) and archive edge branches partially uncovered |
| `ui/dialogs.py` | 79% | Some dialog branches not exercised |
| `ui/pages/settings.py` | 80% | Portions of settings/backup handlers not exercised |
| `ui/pages/editor.py` | 80% | Portions of editor validation/QR flow not exercised |
| `ui/pages/items.py` | 81% | Several detail-panel and delete/cancel branches not exercised |
| `security/keys.py` | 83% | Several defensive/error branches not exercised |
| `services/import_export.py` | 84% | Parts of CSV/JSON export error branches not exercised |
| `services/settings.py` | 84% | Several load/save error branches not exercised |
| `security/totp.py` | 84% | Portions of QR/URI error branches not exercised |
| `ui/auth.py` (92%), `services/auth.py` (90%), `services/vault.py` (89%), `services/controller.py` (88%), `database/repositories.py` (88%), `security/kdf.py` (88%) | — | Remaining core modules have smaller uncovered branch/error paths |

Modules at or near full coverage include the models (`VaultRecord` 98%, `VaultSettings` 95%),
`security/aead.py` 94%, `security/generator.py` 95%, `services/breach.py` 95%,
`services/security_audit.py` 99% (the last three via unit tests; 15 files are at 100%).
Coverage is reported for transparency; there is no enforced threshold.

### 2.4 Test gaps (not covered by automation)

- **No Hypothesis property-based or fuzz tests.** `hypothesis` is a declared dev dependency, but
  no test uses `@given`; there is no `tests/security/` directory (security regressions are
  distributed across the unit, integration, and GUI suites).
- **No exhaustive plaintext scan.** Plaintext-marker assertions exist for attachment bytes
  (`tests/gui/test_records_ui.py`) and manual `.cnbak` archive bytes
  (`tests/gui/test_settings_backup_ui.py`) plus generic credential/tamper tests, but no test walks
  every WAL/SHM/journal/log file for every field type.
- **No socket-level offline proof.** Breach-check protocol tests verify prefix-only HTTPS requests
  and opt-in gating; there is no global socket monkeypatch suite proving unrelated flows never
  open a socket (offline behavior is structurally confined to `services/breach.py`).
- **No live HIBP calls** in tests; HTTP is faked/monkeypatched.
- **GUI worker path:** `TaskRunner(synchronous_runner=True)` runs submissions inline; the real
  `QThreadPool` hand-off is not exercised end-to-end.
- **Tray:** GUI tests construct windows with `enable_tray=False`; real tray icon/menu behavior is
  not automated.
- **OS integration:** Windows session-lock/suspend delivery, Linux D-Bus ScreenSaver/logind hooks,
  and real autostart registry/XDG registration are not tested against the real OS; hook handling
  is tested with simulated events, and `platform/autostart.py` has 0% coverage.
- **No dedicated file-permission test module, contrast/DPI accessibility audit, or 5,000-record
  performance benchmark.**
- **Packaging and CI:** no automated test builds/installs the Inno Setup installer or Linux
  packages locally, and GitHub Actions workflows have not run from this local repository.

## 3. Quality, Security, and Dependency Gates

| Command | Observed result |
|---------|-----------------|
| `.\.venv\Scripts\ruff.exe check src tests scripts` | `All checks passed!` (exit 0) |
| `.\.venv\Scripts\ruff.exe format --check src tests scripts` | `81 files already formatted` (exit 0) |
| `.\.venv\Scripts\python.exe -m mypy src\ciphernest` | `Success: no issues found in 60 source files` (exit 0) |
| `.\.venv\Scripts\bandit.exe -c pyproject.toml -r src -q` | exit 0; no findings; emits informational warnings about `# nosec` comments in reviewed UI text (not failures) |
| `.\.venv\Scripts\pip-audit.exe` | `No known vulnerabilities found`; `ciphernest` (editable/local) is listed as not on PyPI and skipped (exit 0) |
| `.\.venv\Scripts\pip-audit.exe --skip-editable` | `No known vulnerabilities found`; editable `ciphernest` skipped (exit 0) |
| `.\.venv\Scripts\pre-commit.exe validate-config .pre-commit-config.yaml` | exit 0 |
| `.\.venv\Scripts\python.exe scripts\generate_assets.py` | exit 0; 132 files in `assets/`, `src/ciphernest/assets/`, `packaging/linux/icons/` hash-identical before/after |

`pip-audit` depends on live vulnerability data and the environment's pinned dependency set at the
time it runs; re-run it for each release. Bandit warnings above are comments such as
`# nosec B105` explaining non-secret UI labels; no test failed.

## 4. Platform and Packaging Status

### 4.1 Windows PyInstaller bundle — built and smoke-tested

- Build command (equivalent to CI `package-windows` and `release.yml`):
  `.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\windows\CipherNest.spec`
- Result: **exit 0**, log ended `Build complete!`; bundle at `dist\CipherNest\` with **335 files,
  132,050,829 bytes** (`CipherNest.exe` 8,208,831 bytes). The final rebuild took ~72 s.
- `--version` smoke test: `Start-Process ... -ArgumentList "--version" -Wait` → **exit 0**, stdout
  `CipherNest 1.0.0`, empty stderr (no display/Qt required).
- GUI launch smoke test against an isolated `CIPHERNEST_DATA_DIR` under
  `%TEMP%\opencode\ciphernest-exe-smoke`:
  - process stayed alive, top-level window title `CipherNest` appeared, process reported responding;
  - data directory initialized with `attachments/`, `backups/`, `logs/`, `ciphernest.lock`,
    `vault.sqlite3` (+ `-wal`/`-shm`), `logs/ciphernest.log`;
  - log recorded `CipherNest controller started.` and, after `CloseMainWindow()`,
    `CipherNest controller stopped.`;
  - process exited cleanly with **exit code 0**; no CipherNest process remained; smoke directory
    removed afterward.
- The bundle was built with PyInstaller 6.22.3 on Python 3.12.4, Windows 11 Pro x64. It is
  unsigned; SmartScreen/Unknown Publisher warnings are expected.

### 4.2 Windows installer — defined, not compiled

- `packaging/windows/installer.iss` (Inno Setup 6, per-user `PrivilegesRequired=lowest`, x64,
  Start-menu entry, optional desktop shortcut, launch option, LZMA2/ultra64) is present and was
  reviewed against the PyInstaller output layout.
- **Not compiled locally** because Inno Setup 6 (`ISCC.exe`) is not installed on the development
  machine. `dist\installer\CipherNest-1.0.0-Setup.exe` does not exist.
- `.github/workflows/release.yml` installs Inno Setup via `choco install innosetup -y` if needed,
  compiles `installer.iss`, builds the portable zip
  (`dist\CipherNest-1.0.0-windows-x64-portable.zip`), and publishes release assets on `v*` tags.
  That workflow has not been run from this local repository.

### 4.3 Linux bundle, AppImage, tarball, Flatpak — defined, not built

- Linux build definitions exist: `packaging/linux/CipherNest.spec`, `build_appimage.sh`,
  `build_flatpak.sh`, `AppRun`, desktop/metainfo files, hicolor icons, and the Flatpak manifest
  `packaging/linux/flatpak/org.ciphernest.CipherNest.yml`.
- **None were built or smoke-tested** in this delivery because the verification host is Windows.
  No Linux artifacts exist in `dist/`.
- `.github/workflows/release.yml` (Linux job on `ubuntu-22.04`) installs Qt runtime libraries and
  `appimagetool`, runs `build_appimage.sh`, creates the portable tarball, checks that the frozen
  executable is executable and the AppImage exists, and uploads/attaches artifacts. Flatpak is not
  part of that workflow.
- Linux runtime behavior (Qt libraries, D-Bus ScreenSaver/logind hooks, XDG autostart, tray host
  support, private file modes) is untested on Linux here; see [LINUX_BUILD.md](LINUX_BUILD.md)
  and [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md) §11.

### 4.4 Packaging metadata and CI definitions

- `pyproject.toml`: setuptools src-layout, console script `ciphernest = "ciphernest.main:main"`,
  runtime dependencies (PySide6-Essentials, argon2-cffi, cryptography, pydantic, platformdirs,
  zxing-cpp, qrcode, zxcvbn), `dev` and `build` extras, tool configs for pytest/coverage/Ruff/
  mypy/Bandit/pip-audit. Package data includes `assets/*.txt`, `assets/icons/*.svg`,
  `assets/branding/*.svg`, and `py.typed`.
- `.github/workflows/ci.yml`: `quality` (Windows + Ubuntu: Ruff, mypy, Bandit, pytest with
  coverage), `audit` (`pip-audit`), `package-windows` (asset diff check, PyInstaller bundle,
  `--version` smoke check, artifact upload).
- `.github/workflows/release.yml`: `windows` installer/portable/release-asset job and `linux`
  AppImage/tarball/release-asset job triggered by `v*` tags or manual dispatch.
- `.pre-commit-config.yaml`: whitespace/EOF/YAML/TOML/JSON checks, large-file and private-key
  detection, Ruff lint/format, local mypy (`python -m mypy src/ciphernest`), and a pre-push unit
  test hook (`python -m pytest -q tests/unit`). Config validated with `pre-commit validate-config`.
- Workflows were not executed on GitHub from this local repository; treat first-run CI results as
  the remaining verification step for CI definitions.

## 5. Feature Implementation Status

Every functional requirement area in [REQUIREMENTS.md](REQUIREMENTS.md) is mapped to modules and
tests in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md). Summary by area:

| Area | Status | Notes |
|------|--------|-------|
| First-run setup with recovery-key acknowledgement, password policy | **Implemented + tested** | Integration + GUI; no vault data written before acknowledgement (unit/integration/GUI flow tests) |
| Master-password unlock, recovery-key unlock, throttling, generic errors | **Implemented + tested** | Throttle is in-memory only by design (ADR 0007) |
| Password change, recovery regeneration, recovery-key reset, KDF upgrade on unlock | **Implemented + tested** | Integration tests cover credential lifecycle; GUI dialog tests |
| Data-key rotation re-encrypting records + attachments | **Implemented + tested** | Integration + GUI; password re-auth required; old keys pruned when unreferenced |
| Manual lock, idle auto-lock, session timeout, clipboard auto-clear | **Implemented + tested** | Unit + GUI; clipboard clear checks equality, fake clipboard backend in tests |
| OS session-lock / suspend hooks | **Implemented; simulated-event tests only** | Windows WTS/power hooks and Linux D-Bus paths are best-effort; real OS delivery and Linux paths unverified (`session_monitor.py` 58% coverage) |
| Vault records: login, note, card, identity, TOTP, custom | **Implemented + tested** | Pydantic validation, unit/integration/GUI CRUD; encrypted payloads |
| Favorites, tags, custom fields, TOTP embedded in items, duplicate hints | **Implemented + tested** | Unit + integration + GUI |
| In-memory search and scope/type filters | **Implemented + tested** | Integration + GUI; filters run on decrypted cached records |
| Password/passphrase generator + strength feedback | **Implemented + tested** | Unit + GUI; uses `secrets`; bundled EFF wordlist |
| Security Center local audit (weak/reused/old/duplicate, score, recommendations) | **Implemented + tested** | Unit + GUI |
| Optional HIBP k-anonymity breach check (off by default) | **Implemented + tested with fakes** | Prefix-only HTTPS protocol tests + GUI opt-in tests; real HIBP not contacted in tests |
| Authenticator/TOTP codes, countdown, guarded copy, QR display + QR image import | **Implemented + tested** | RFC 6238 vectors, `otpauth://` validation, QR SVG render + PNG decode, malformed/oversized inputs |
| Encrypted chunked attachments (add/export/delete, limits, traversal defenses) | **Implemented + tested** | Integration + GUI; 72% module coverage, some error branches untested; no orphan cleanup by design |
| Manual encrypted backups (`.cnbak`), verify, restore | **Implemented + tested** | Integration (42 cases in backup/restore module) + GUI; some restore failure branches uncovered (79%) |
| Automatic snapshots (`.cnauto`), due check, rotation, snapshot on lock | **Implemented + tested** | Integration + GUI; auto timestamp state tested with injected clocks |
| Restore validation, staging, rollback, interrupted-restore crash recovery | **Implemented + tested** | Integration tests include tampered archives, traversal/symlink/extra members, interrupted journal recovery, rollback; GUI locked restore/cancel flow |
| CSV import and re-authenticated warned plaintext CSV/JSON exports | **Implemented + tested** | Unit + integration + GUI; formula escaping, bounds, atomic writes |
| Encrypted vault settings + plaintext UI preferences | **Implemented + tested** | Integration + unit + GUI |
| Themes (dark/light/system), tray, autostart, single-instance lock | **Partial verification** | Theme rebuild/preferences and single-instance behavior tested; tray menus not automated (`enable_tray=False`); autostart OS registration untested (`autostart.py` 0%) |
| Security event log (500 newest) | **Implemented + tested** | Event types/metadata documented in [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) |

## 6. Not Implemented or Out of Scope for 1.0.0

These items are **not** present or **not verified** and must not be described as complete:

- OS keychain / device-bound quick unlock, hardware security key (FIDO2 hmac-secret) unlock,
  passkeys/FIDO2 credential support, browser extension/autofill, multiple vaults, sync/cloud,
  mobile companion apps, automatic updates, code signing, reproducible builds, third-party
  security audit, and a bug bounty. See [ROADMAP.md](ROADMAP.md) for planned releases.
- A `--data-dir` CLI flag (does not exist). Use the `CIPHERNEST_DATA_DIR` environment variable to
  point at another data directory. The closed CLI is `--version` and `--minimized`.
- Hypothesis property-based/fuzz suites and any tests beyond the 15 modules listed in §2.
- Exhaustive plaintext scanning of every WAL/journal/log path, global socket-offline enforcement
  tests, a dedicated log/permission test module, real-OS session/tray/autostart automation, and
  contrast/DPI accessibility audits.
- Compiled Windows installer (Inno Setup unavailable on this host), portable zip produced locally,
  built or smoke-tested Linux bundle/AppImage/tarball, and a built Flatpak.
- Automatic cleanup of orphan `.cnatt` files (deleting a record/attachment removes known blobs;
  orphaned files are ignored by design and not garbage-collected).
- Live HIBP tests (all breach tests use fakes/monkeypatched responses) and real network testing of
  the opt-in breach check.

## 7. Security Posture and Limitations (Short Form)

- CipherNest protects vault data **at rest** using Argon2id (256 MiB, t=3, p=1 for new wrappers),
  AES-256-GCM with contextual AAD, HKDF-SHA256 subkeys, wrapped VEK/DEK hierarchy, independently
  encrypted attachments, and encrypted `.cnbak` backups. All secrets stay local; no accounts,
  telemetry, analytics, update checks, or cloud calls exist. Only the opt-in HIBP breach check
  makes an outbound HTTPS request (5-hex-character SHA-1 prefix only) after explicit enablement
  and explicit user action.
- **Unlocked-vault threat boundary:** CipherNest cannot protect an unlocked vault from malware,
  keyloggers, debuggers, memory scraping, screen capture, another process running as the same
  user, or an administrator/root attacker. Locking clears sessions, decrypted caches, revealed UI
  state, and the clipboard guard, and zeroizes key byte buffers only on a **best-effort** basis;
  Python/Qt cannot guarantee that every in-memory copy of a secret is erased.
- **Offline guessing:** anyone who steals the vault or a manual backup can attempt offline
  password guessing. Argon2id raises the cost; no software can prevent unlimited offline guessing.
  The interactive throttle is in-memory only and resets on restart.
- **Metadata:** the database and manifests expose counts, random UUIDs, ciphertext sizes, key IDs,
  attachment ownership/creation times, KDF parameters, wrapper update times, non-secret
  preferences/state, and informational security-event names/timestamps. Titles, usernames, URLs,
  passwords, notes, tags, favorites, TOTP secrets, card/identity values, attachment filenames,
  timestamps, and custom fields are inside encrypted payloads. See
  [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md) §8.
- **No tamper-proof automatic snapshots:** `.cnauto` snapshots carry no independent passphrase
  (same offline attack surface as the vault); manifest hashes can be modified by an attacker and
  are checked at restore. Manual `.cnbak` backups use a separate passphrase that cannot be
  recovered if lost.
- **Plaintext by explicit user action:** exports (CSV/JSON) and exported attachments are written
  in plaintext after re-authentication/warning; OS clipboard content and screenshot/screen-capture
  tools are outside the app's control.
- **Supply chain / release:** unsigned artifacts, no independent audit, no SBOM/signing policy in
  1.0.0; `pip-audit` reflects the environment at run time.
- **Platform:** no security claims are made about the untested Linux runtime/build paths beyond the
  shared Python code exercised on Windows.

Full details and mitigations: [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md),
[THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md),
[SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md), and [SECURITY.md](../SECURITY.md).

## 8. Documentation and Repository Completeness

- Design and security docs: [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md),
  [REQUIREMENTS.md](REQUIREMENTS.md), [ARCHITECTURE.md](ARCHITECTURE.md),
  [ENCRYPTION_DESIGN.md](ENCRYPTION_DESIGN.md), [AUTHENTICATION_FLOW.md](AUTHENTICATION_FLOW.md),
  [DATABASE_DESIGN.md](DATABASE_DESIGN.md), [BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md),
  [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md),
  [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md),
  [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md), [UI_UX_SPECIFICATION.md](UI_UX_SPECIFICATION.md),
  [TESTING_STRATEGY.md](TESTING_STRATEGY.md), [ROADMAP.md](ROADMAP.md),
  [DEVELOPMENT_GUIDE.md](DEVELOPMENT_GUIDE.md), [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md),
  [WINDOWS_BUILD.md](WINDOWS_BUILD.md), [LINUX_BUILD.md](LINUX_BUILD.md).
- Repository-level files: [README.md](../README.md), [SECURITY.md](../SECURITY.md),
  [CONTRIBUTING.md](../CONTRIBUTING.md), [CHANGELOG.md](../CHANGELOG.md), [LICENSE](../LICENSE).
- Decision records: [docs/adr/](adr/) (index + 8 ADRs).
- Screenshots: 13 PNG files under [docs/screenshots/](screenshots/), generated by
  `scripts/capture_screenshots.py` against a throwaway demo vault with fabricated data.
- Generated assets: 132 files across `assets/` (branding PNG/SVG/ICO), `src/ciphernest/assets/`
  (icons, branding SVG, EFF wordlist + license), and `packaging/linux/icons/` (hicolor PNGs).
- Git: local commits on the working branch; build outputs (`build/`, `dist/`), `.venv/`, caches,
  and any vault/backup/export files are ignored.

## 9. How to Reproduce the Checks

From the repository root on Windows (use `.venv/bin/` equivalents on Linux; see
[DEVELOPMENT_GUIDE.md](DEVELOPMENT_GUIDE.md)):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing

.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src\ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src -q
.\.venv\Scripts\pip-audit.exe --skip-editable

.\.venv\Scripts\python.exe scripts\generate_assets.py
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\windows\CipherNest.spec
$p = Start-Process -FilePath "dist\CipherNest\CipherNest.exe" -ArgumentList "--version" -PassThru -Wait
"exit=$($p.ExitCode)"   # expected: 0 (stdout: CipherNest 1.0.0)

# GUI smoke test against a throwaway data directory (use a real desktop session, not offscreen):
Remove-Item Env:QT_QPA_PLATFORM -ErrorAction SilentlyContinue
$env:CIPHERNEST_DATA_DIR = "$env:TEMP\ciphernest-smoke"
Start-Process -FilePath "dist\CipherNest\CipherNest.exe"
# Confirm the window appears, then close it normally; verify exit and then remove the temp folder.
```

For the manual release checklist (including OS integration and artifacts that are not automated),
see [TESTING_STRATEGY.md](TESTING_STRATEGY.md) §9. For build commands and known constraints, see
[WINDOWS_BUILD.md](WINDOWS_BUILD.md) and [LINUX_BUILD.md](LINUX_BUILD.md).
