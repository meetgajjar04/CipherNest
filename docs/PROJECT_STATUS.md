# CipherNest — Project Status

Snapshot date: **2026-12-30** · Version: **1.0.1**

This is the evidence-backed status of the repository. "Verified" means a command was run on the
development machine and its observed result is recorded below. Design intent is documented in
[REQUIREMENTS.md](REQUIREMENTS.md) and [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); known
limits are documented in [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).

## 1. At a Glance

| Area | Status | Evidence / notes |
|------|--------|------------------|
| Application source (backend, services, PySide6 UI, platform layer) | **Delivered** | `src/ciphernest/`; features listed in §5 |
| Automated tests | **Pass** | 432 passed in 74.18 s (0:01:14), exit 0 (offscreen, `QT_QPA_PLATFORM=offscreen`); 27 modules across unit/integration/GUI/security (§2) |
| Coverage (branch, `--cov=ciphernest`) | **Pass — 86.70% total, 80% enforced minimum** | 9,647 statements, 1,061 missed, 2,010 branches, 371 partial; 20 files at 100%; lowest modules in §2.3, manual/automation gaps in §2.4 |
| Ruff lint + format check | **Pass** | `All checks passed!`; `93 files already formatted` (exit 0) |
| mypy | **Pass** | `Success: no issues found in 60 source files` (exit 0) |
| Bandit | **Pass** | exit 0, no findings; informational `# nosec` comment warnings only |
| Dependency audit (`pip-audit`) | **Pass** | `No known vulnerabilities found` with plain `pip-audit` and with `--skip-editable` (local editable `ciphernest` 1.0.1 skipped) |
| Pre-commit hooks | **Pass** | `pre-commit validate-config` exit 0; `pre-commit run --all-files` all hooks passed; pre-push unit + security hook passed |
| Workflow / Linux script static checks | **Pass** | `actionlint` exit 0 on both workflows; `shellcheck -x -S warning` exit 0 on Linux build scripts and `AppRun`; PyYAML parse OK |
| Generated assets | **Current on the dev host; SVG/text verified cross-machine** | `scripts/generate_assets.py` exit 0; all 132 files hash-identical before/after locally. On the GitHub Windows runner, rasterized PNG/ICO previews (16/256/512 px and logo lockups) regenerated with slightly different bytes, so CI checks only the byte-deterministic SVG/text outputs (see §2.4 and `WINDOWS_BUILD.md` §3) |
| Screenshots | **Captured (regenerated for 1.0.1)** | 13 PNGs in `docs/screenshots/` from an isolated demo vault (`scripts/capture_screenshots.py`); regenerated after the UI fixes at 1440×900 |
| Windows PyInstaller bundle | **Built + smoke-tested locally and in GitHub CI** | Local: clean rebuild exit 0; 258 files / 129,613,294 bytes; `CipherNest.exe` 6,797,344 bytes; `--version` exit 0; GUI launched and closed cleanly (§4.1). CI bundle smoke job passed in runs `52328743461`, `52333685835`, and `52768935642` |
| Windows Inno Setup installer | **Built + smoke-tested locally and by release workflow (unsigned)** | Local 1.0.0 build: Inno Setup 6.7.4 compile exit 0; 37,376,537 bytes; silent per-user install, installed `--version`/GUI, silent uninstall passed (§4.2). Published 1.0.1 asset from release run `52768941334`: 35,946,664 bytes, SHA-256 `7cc879e4…e05e9b`; downloaded copy verified/smoke-tested (§4.6) |
| Windows portable zip | **Built + smoke-tested locally and by release workflow** | Local 1.0.0 build: 53,198,671 bytes, 262 zip entries; extracted `--version` and GUI smoke exit 0 (§4.3). Published 1.0.1 asset from release run `52768941334`: 53,869,257 bytes, SHA-256 `6e585536…58811d`; downloaded copy verified/smoke-tested (§4.6) |
| Linux PyInstaller bundle / AppImage / tarball | **Built by release workflow + headless `--version` smoke; desktop runtime unverified** | Release run `52768941334` on `ubuntu-22.04` (tag `v1.0.1`): AppImage `CipherNest-1.0.1-x86_64.AppImage` 80,996,856 bytes, SHA-256 `c96abdd4…5a2613`; tarball `CipherNest-1.0.1-linux-x86_64.tar.gz` 87,859,852 bytes, SHA-256 `7a5d2e57…39761b`; frozen `--version` headless smoke passed in CI; no Linux desktop run attempted (§4.6) |
| Flatpak manifest and script | **Defined, unverified** | `packaging/linux/flatpak/` + `build_flatpak.sh`; not built or smoke-tested, not wired into CI |
| GitHub Actions workflows | **Run on GitHub — CI and release passed** | CI `52768935642` on `main` commit `184a739`: Quality Windows + Ubuntu, Dependency audit, Windows bundle smoke build all `success`. Release `52768941334` on tag `v1.0.1`: Windows installer + Linux bundle/AppImage jobs `success`; 6 assets attached to public release (§4.6) |
| Documentation, ADRs, policies, changelog | **Delivered** | `docs/`, `docs/adr/`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` |
| Git history | **Public GitHub repository + releases** | `https://github.com/meetgajjar04/CipherNest`, branch `main`; tag `v1.0.1` at `184a739` (1.0.1 UI layout fix release, published 2026-12-30T14:23:46Z); tag `v1.0.0` at `38e4348` (published 2026-12-28T16:13:12Z) |

**Release readiness verdict:** CipherNest 1.0.1 is published as a **public Beta**: automated
tests/quality gates pass on Windows and Ubuntu (GitHub CI), the release workflow builds and
publishes Windows and Linux artifacts, and the downloaded Windows release assets were hash-verified
and smoke-tested on Windows 11. The 1.0.1 patch is a UI layout/control-rendering fix release over
1.0.0 (page margins, rounded chips, visible checkbox and combo/spin arrows, compact type badge,
ellipsized item rows, transparent stacked widgets on the auth card, toast timer cleanup) with
regression tests and regenerated screenshots; no cryptographic or vault-format changes were made.
CipherNest is still **not claimed as Production/Stable**: release artifacts are unsigned, Linux
artifacts have only a CI build + headless `--version` check (no real Linux desktop run), Flatpak is
unbuilt, real-OS integrations and accessibility/performance targets lack real-OS/benchmark
verification, no clean-VM install or independent security audit exists, and there is no
reproducible-build attestation. `pyproject.toml` therefore declares
`Development Status :: 4 - Beta` until those external gates are closed.

## 2. Automated Tests and Coverage

### 2.1 Recorded full run

Command (from the repository root, `QT_QPA_PLATFORM=offscreen`):

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing
```

Result: 432 passed in 74.18 s (0:01:14), exit code 0 (including the `fail_under = 80` coverage gate).
This is the 1.0.1 product-code state (UI layout/control fixes, `ElidedLabel`, toast timer ownership,
and the GUI fixture's deferred-delete flush). Earlier 1.0.0 runs took 15–19 minutes because closed
GUI windows were only queued for deletion and accumulated across tests, slowing every later
application-wide `setStyleSheet`; the fixture teardown now flushes `QEvent.Type.DeferredDelete`
after each test, which removed that overhead. The GitHub-hosted `Quality` jobs (which run the same
pytest command with coverage on `ubuntu-latest` and `windows-latest`, plus Ruff, format check,
mypy, and Bandit) passed in CI run `52768935642` on `main` commit `184a739` (see §4.6).

- **27 test modules**, **341 test functions**, **432 collected cases** (parametrization adds cases).
- By layer: **unit 242**, **integration 88**, **GUI 78**, **security 24** collected cases.
- On the offscreen platform the full suite completes in about 75 seconds; it still exercises the
  real Argon2id (current and test configs), chunked attachment/backup encryption, restore/rollback,
  and GUI flows. Most tests use the injected fast KDF config (`8 MiB, t=1, p=1`); the production
  KDF parameters (256 MiB, t=3, p=1) are asserted separately, and the end-to-end leak/offline tests
  also use production KDF wrappers.
- Pytest markers configured: `gui`, `security`, `slow`; `pytest-qt` drives real `ApplicationWindow`
  instances headlessly with `TaskRunner(synchronous_runner=True)`. The real threaded `TaskRunner`
  path is covered separately in `tests/unit/test_worker.py`.
- `tests/security/test_crypto_properties.py` runs Hypothesis `@given` properties (`max_examples=60`,
  `deadline=None`) for AEAD/HKDF/canonical-JSON/key-wrapping/recovery-key/Base32/TOTP/generator
  invariants. `tests/security/test_no_plaintext_leaks.py` scans every generated artifact for
  plaintext. `tests/security/test_offline_defaults.py` blocks sockets/DNS/urllib for a full local
  lifecycle and audits the opt-in HIBP request.

### 2.2 Collected cases per module

| Module | Layer | Cases |
|--------|-------|------:|
| `tests/unit/test_security_primitives.py` | unit | 31 |
| `tests/unit/test_models_and_export.py` | unit | 34 |
| `tests/unit/test_totp.py` | unit | 33 |
| `tests/unit/test_generator_strength.py` | unit | 28 |
| `tests/unit/test_audit_breach.py` | unit | 19 |
| `tests/unit/test_clipboard_session.py` | unit | 15 |
| `tests/unit/test_attachments.py` | unit | 12 |
| `tests/unit/test_database_lifecycle.py` | unit | 14 |
| `tests/unit/test_platform_layer.py` | unit | 12 |
| `tests/unit/test_ui_format.py` | unit | 29 |
| `tests/unit/test_worker.py` | unit | 5 |
| `tests/unit/test_logging_permissions.py` | unit | 3 |
| `tests/unit/test_version_consistency.py` | unit | 1 |
| `tests/unit/test_themes.py` | unit | 6 |
| `tests/integration/test_backup_restore.py` | integration | 42 |
| `tests/integration/test_vault_operations.py` | integration | 28 |
| `tests/integration/test_auth_and_controller.py` | integration | 18 |
| `tests/gui/test_auth_flow.py` | GUI | 10 |
| `tests/gui/test_main.py` | GUI | 5 |
| `tests/gui/test_pages_ui.py` | GUI | 12 |
| `tests/gui/test_records_ui.py` | GUI | 17 |
| `tests/gui/test_settings_backup_ui.py` | GUI | 14 |
| `tests/gui/test_shell_navigation.py` | GUI | 14 |
| `tests/gui/test_layout_regressions.py` | GUI | 6 |
| `tests/security/test_crypto_properties.py` | security | 20 |
| `tests/security/test_no_plaintext_leaks.py` | security | 1 |
| `tests/security/test_offline_defaults.py` | security | 3 |
| **Total** | | **432** |

### 2.3 Coverage summary

`--cov=ciphernest` with branch coverage; `skip_covered=true` hides fully covered files in the
missing-line report; `ui/themes.py`, `ui/icons.py`, and `main.py` are omitted by configuration in
`pyproject.toml`. Overall: **86.70%** (9,647 statements, 1,061 missed, 2,010 branches, 371 partial; 20 files at 100%).

| Module | Coverage | Stmts | Missed | Branches | Partial |
|--------|---------:|------:|-------:|---------:|--------:|
| `src/ciphernest/ui/app.py` | 69% | 305 | 83 | 84 | 22 |
| `src/ciphernest/utils/timeutil.py` | 76% | 19 | 4 | 2 | 1 |
| `src/ciphernest/services/backup.py` | 79% | 874 | 160 | 280 | 75 |
| `src/ciphernest/ui/dialogs.py` | 79% | 545 | 92 | 102 | 28 |
| `src/ciphernest/ui/pages/editor.py` | 80% | 521 | 96 | 72 | 11 |
| `src/ciphernest/ui/pages/settings.py` | 80% | 522 | 89 | 74 | 16 |
| `src/ciphernest/ui/pages/items.py` | 82% | 829 | 116 | 188 | 36 |
| `src/ciphernest/services/import_export.py` | 84% | 201 | 31 | 66 | 9 |
| `src/ciphernest/services/settings.py` | 84% | 87 | 10 | 14 | 6 |
| `src/ciphernest/security/totp.py` | 84% | 184 | 23 | 68 | 15 |

The table lists the 10 modules below 85%; 29 other reported modules are at 85% or higher, and 20 files are at 100% and hidden by `skip_covered = true`. The lowest module is `ui/app.py` (69%), whose uncovered lines are mostly tray/window-lifecycle branches that offscreen tests do not exercise. Run `coverage report -m --no-skip-covered` for every file.

Coverage now has a hard gate: `[tool.coverage.report] fail_under = 80` in `pyproject.toml`, so a
coverage-enabled pytest run exits non-zero below 80%.

### 2.4 Test gaps (not covered by automation)

- **Real-OS integration:** Windows session-lock/suspend delivery (the native filter mapping,
  `SessionMonitor` registration, Linux D-Bus signal wiring, and autostart registry/XDG round-trips
  are unit-tested with synthetic messages/fakes), real login-time autostart, Linux D-Bus/XDG runtime
  behavior, and real Windows ACL enforcement beyond best-effort `os.chmod`. GUI tests simulate lock
  hooks with `enable_tray=False`.
- **Tray:** GUI tests construct windows with `enable_tray=False`; real tray icon/menu interaction is
  not automated.
- **GUI worker path:** GUI tests run submissions inline with `TaskRunner(synchronous_runner=True)`;
  the real `QThreadPool` hand-off and UI-thread callbacks are tested in `tests/unit/test_worker.py`
  but not end-to-end through every GUI dialog.
- **Clean-VM verification:** local and downloaded CI-built installers were smoke-tested in
  isolated temp directories on this development host, not in a fresh Windows VM or on another
  machine.
- **No contrast/DPI accessibility audit or 5,000-record performance benchmark.**
- **GUI visual verification limited to captured views:** the 1.0.1 fixes were verified on the dev
  host with offscreen and Windows-platform screenshot captures at 1120×720, 1320×840, 1860×1000,
  1440×900 (docs), dark/light themes, and 125%/150% Qt scaling, plus a throwaway 46-view geometry
  audit (0 flagged overlaps/clipping) and the headless regression tests in
  `tests/unit/test_themes.py` and `tests/gui/test_layout_regressions.py`. Real multi-monitor
  mixed-DPI setups, OS-level font scaling, and screen-reader/contrast audits were not exercised.
- **Linux packages and runtime:** the GitHub release workflow built the Linux PyInstaller bundle,
  AppImage, and tarball on `ubuntu-22.04` and ran a headless frozen `--version` check (release runs
  `52333749432` for 1.0.0 and `52768941334` for 1.0.1), and the Ubuntu quality job runs the
  automated test suite. No Linux desktop session was exercised, Flatpak is not built or wired into
  CI, and the downloaded Linux binaries were not executed on this Windows host.
- **Hosted CI history:** quality/audit/bundle jobs ran on GitHub for `main`; see §4.6 for run IDs
  and job results. The first CI run failed on cross-platform issues (Windows-only `ctypes.wintypes`
  test import and `ctypes.windll` mypy lookup); fixed in commits `c0abc16` and `f7e90e5`. The
  second run's quality jobs passed but the Windows bundle smoke job failed on cross-machine raster
  asset differences; fixed in `403814c` by verifying deterministic SVG/text assets only.
- **No live HIBP calls in automated tests** (all HTTP is faked). A manual live probe on 2026-12-26
  called `BreachChecker(timeout=15.0).count_for_password("password")` and returned `52,373,976`
  (exit 0), exercising only the 5-character SHA-1 prefix request against the real service.
- **Fuzzing scope:** Hypothesis property suites cover crypto/encoding/key-wrap/TOTP/generator
  invariants; there is no general mutation fuzzer for backup/attachment container parsers.
- **Release trust:** artifacts are unsigned; no code-signing verification, clean-VM test,
  independent security audit, reproducible-build attestation, or auto-update exists.

## 3. Quality, Security, and Dependency Gates

| Command | Observed result |
|---------|-----------------|
| `.\.venv\Scripts\ruff.exe check src tests scripts` | `All checks passed!` (exit 0) |
| `.\.venv\Scripts\ruff.exe format --check src tests scripts` | `93 files already formatted` (exit 0) |
| `.\.venv\Scripts\python.exe -m mypy src\ciphernest` | `Success: no issues found in 60 source files` (exit 0) |
| `.\.venv\Scripts\bandit.exe -c pyproject.toml -r src -q` | exit 0; no findings; informational warnings about `# nosec` comments in reviewed UI text only |
| `.\.venv\Scripts\pip-audit.exe` | `No known vulnerabilities found`; local `ciphernest` 1.0.1 is not on PyPI and could not be audited (exit 0) |
| `.\.venv\Scripts\pip-audit.exe --skip-editable` | `No known vulnerabilities found`; editable `ciphernest` skipped (exit 0) |
| `.\.venv\Scripts\pre-commit.exe validate-config .pre-commit-config.yaml` | exit 0 |
| `.\.venv\Scripts\pre-commit.exe run --all-files --show-diff-on-failure` | exit 0 on 1.0.1 (and on 1.0.0); every hook passed (trailing whitespace, EOF, YAML, TOML, JSON, merge conflicts, large files, private key, Ruff, Ruff format, mypy; `check json` skipped no files) |
| `.\.venv\Scripts\pre-commit.exe run pytest-unit-security --hook-stage pre-push --all-files` | exit 0; pre-push unit + security hook passed |
| `.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing` (1.0.1, `QT_QPA_PLATFORM=offscreen`) | 432 passed in 74.18 s (0:01:14), exit 0 including coverage gate |
| `.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing` (1.0.0, on-screen) | 420 passed in 1115.26 s (0:18:35), exit 0 including coverage gate |
| `.\.venv\Scripts\python.exe scripts\generate_assets.py` | exit 0; 132 files in `assets/`, `src/ciphernest/assets/`, `packaging/linux/icons/` hash-identical before/after on the dev host; on GitHub's Windows runner raster PNG/ICO bytes differed, so workflows verify only the deterministic SVG/text paths |
| `actionlint .github/workflows/ci.yml .github/workflows/release.yml` | exit 0 (actionlint 1.7.12) |
| `shellcheck -x -S warning packaging/linux/build_appimage.sh packaging/linux/build_flatpak.sh` and `shellcheck -s sh packaging/linux/AppRun` | exit 0 (shellcheck 0.10.0) |
| PyYAML `safe_load` on both workflow files | exit 0 (`yaml_parse_ok`) |
| GitHub Actions CI run `52328743461` (push `403814c`, 2026-12-28) | **success** — Dependency audit (24 s), Quality (ubuntu-latest), Quality (windows-latest, 20m43s), Windows bundle smoke build; run `https://github.com/meetgajjar04/CipherNest/actions/runs/52328743461` |
| GitHub Actions CI run `52333685835` (push `38e4348`, 2026-12-28) | **success** — Dependency audit (21 s), Quality (ubuntu-latest, 13m54s), Quality (windows-latest, 16m11s), Windows bundle smoke build (1m42s); all four jobs succeeded; `https://github.com/meetgajjar04/CipherNest/actions/runs/52333685835` |
| GitHub Actions Release run `52333749432` (tag `v1.0.0`, 2026-12-28) | **success** — Windows installer and Linux bundle/AppImage jobs both succeeded; 6 release assets published (§4.6) |
| GitHub Actions CI run `52768935642` (push `184a739`, 2026-12-30) | **success** — Dependency audit (28 s), Quality ubuntu-latest (~68 s), Quality windows-latest (~3m09s), Windows bundle smoke build (1m50s); run `https://github.com/meetgajjar04/CipherNest/actions/runs/52768935642` |
| GitHub Actions Release run `52768941334` (tag `v1.0.1`, 2026-12-30) | **success** — Windows installer (~2m43s) and Linux bundle and AppImage (~1m59s) jobs both succeeded; 6 release assets published (§4.6) |

`pip-audit` depends on live vulnerability data and the environment's installed dependency set at
the time it runs; re-run it for each release. Bandit warnings above are comments such as
`# nosec B105` explaining non-secret UI labels; no test failed. `actionlint` and `shellcheck` were
downloaded to the approved temporary tools directory for local static validation; they are not
project dependencies.

## 4. Platform and Packaging Status

### 4.1 Windows PyInstaller bundle — built and smoke-tested

- Build command (equivalent to CI `package-windows` and `release.yml`):
  `.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\windows\CipherNest.spec`
- Result: **exit 0**, log ended `Build complete!`; bundle at `dist\CipherNest\` with **258 files,
  129,613,294 bytes** (`CipherNest.exe` 6,797,344 bytes).
- `packaging/windows/CipherNest.spec` excludes `tkinter`, `unittest`, `pydoc`, `pydoc_data`, and the
  dev/test-only packages that PyInstaller otherwise discovers through pydantic's optional plugin
  imports (`mypy`, `mypy_extensions`, `librt`, `tomli`, `pydantic.mypy`, `pydantic.v1`, `hypothesis`,
  its pytest plugins, `pytest`, `_pytest`, `pluggy`, `iniconfig`, `sortedcontainers`). This trimmed
  the bundle from 335 files / 132,050,829 bytes to 258 files / 129,613,294 bytes; the resulting
  `_internal` contains only runtime packages (`_argon2_cffi_bindings`, `argon2_cffi` dist-info,
  `ciphernest`, `cryptography` + dist-info, `pydantic_core`, `pydantic` dist-info, `PySide6`,
  `shiboken6`).
- `--version` smoke test (stdout redirected to file): **exit 0**, stdout `CipherNest 1.0.0`, empty
  error output (no display/Qt required).
- GUI launch smoke test against an isolated `CIPHERNEST_DATA_DIR` under a throwaway temp directory:
  - process stayed alive, top-level window title `CipherNest` appeared;
  - data directory initialized with `attachments/`, `backups/`, `logs/`, `vault.sqlite3`, and
    `logs\ciphernest.log`;
  - log recorded `CipherNest controller started.` and, after `CloseMainWindow()`,
    `CipherNest controller stopped.`;
  - process exited cleanly with **exit code 0**; no CipherNest process remained; smoke directory
    removed afterward.
- Built with PyInstaller 6.22.3 on Python 3.12.4, Windows 11 Pro x64. It is **unsigned**;
  SmartScreen/Unknown Publisher warnings are expected.
- **GitHub CI:** the `Windows bundle smoke build` job (`package-windows`, needs `quality`) built the
  bundle from the same spec and passed the `--version` check in CI runs `52328743461` and
  `52333685835`, uploading `CipherNest-windows-bundle` artifacts. The release workflow (`windows`
  job) ran the same build and published the installer and portable zip in run `52333749432` (§4.6).

### 4.2 Windows installer — built and smoke-tested (unsigned)

- Inno Setup 6.7.4 was installed per-user at
  `%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe`.
- Compile command: `& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" "packaging\windows\installer.iss"`
  → **exit 0**, log ended `Successful compile (39.718 sec). Resulting Setup program filename is:
  ...dist\installer\CipherNest-1.0.0-Setup.exe`.
- Output: `dist\installer\CipherNest-1.0.0-Setup.exe`, **37,376,537 bytes**.
- `packaging/windows/installer.iss` properties: Inno Setup 6, per-user `PrivilegesRequired=lowest`,
  x64-compatible only, default directory `{autopf}\CipherNest`, MIT `LICENSE`, optional unchecked
  desktop shortcut, Start-menu entry, optional post-install launch (`skipifsilent`), LZMA2/ultra64,
  `MinVersion=10.0`, `CloseApplications=yes`, `RestartApplications=no`. **No `AppMutex`**: the
  application's single-instance guard is a per-data-directory `QLockFile` (`ciphernest.lock`), not a
  global mutex, so Restart Manager handles closing the installed copy during upgrades while
  isolated data directories remain independently usable.
- Silent smoke test in a throwaway temp directory (isolated `CIPHERNEST_DATA_DIR`):
  - `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /NOICONS /DIR=<temp>` → **exit 0**;
    **260 installed files, 134,098,565 bytes**; uninstaller present; uninstall registry key created
    (`DisplayName=CipherNest`, `DisplayVersion=1.0.0`); Start-menu shortcut created by the installer
    (as observed even with `/NOICONS`).
  - Installed `CipherNest.exe --version` → **exit 0**, output `CipherNest 1.0.0`.
  - Installed GUI launched with isolated data dir: window title `CipherNest`, stayed alive, data
    directory initialized (`attachments/`, `backups/`, `logs/`, `vault.sqlite3`,
    `logs\ciphernest.log`), closed via `CloseMainWindow()` with **exit 0**.
  - Silent uninstall (`unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`) → **exit 0**; install
    directory, uninstall registry key, and Start-menu shortcut removed; isolated user data
    preserved; no leftover `CipherNest` process; temp smoke directory removed.
- **Uninstaller data removal:** `packaging/windows/installer.iss` shows an interactive warning
  dialog with an unchecked-by-default "Delete all CipherNest files and database" checkbox, deletes
  data only on explicit selection (or `/DELETEALLDATA` for silent uninstall), and removes the
  `CipherNest` HKCU Run autostart value. A local unsigned `CipherNest-1.0.1-Setup.exe` rebuild
  (37,376,923 bytes, SHA-256
  `dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88`, `NotSigned`), committed as
  `downloads/windows/CipherNest-1.0.1-Setup.exe`, passed silent, interactive, cancel,
  unverified-folder, shared-folder, default-folder, and locked-file smoke tests (see
  [WINDOWS_BUILD.md](WINDOWS_BUILD.md) §10). The GitHub Release v1.0.1 installer assets predate
  this change and preserve data on uninstall.
- `.github/workflows/release.yml` automates the same compile on `windows-latest` (locating `ISCC.exe`
  in Program Files (x86), Program Files, or the per-user Programs directory and installing Inno
  Setup via Chocolatey only if missing). It ran successfully in release run `52333749432`; the
  published installer is `CipherNest-1.0.0-Setup.exe`, 35,946,570 bytes, SHA-256
  `e69b96b9867a1f8a183ca3d0468693e9edfdc8aa7b7e0752887159e5ba4c6082`. The downloaded release asset
  was verified and smoke-tested on 2026-12-28 (§4.6). Artifacts are unsigned
  (`Get-AuthenticodeSignature` reports `NotSigned`).

### 4.3 Windows portable zip — built and smoke-tested

- `Compress-Archive -Path "dist\CipherNest\*" -DestinationPath "dist\CipherNest-1.0.0-windows-x64-portable.zip"`
  produced **53,198,671 bytes**, 262 ZIP entries (including directory entries), with `CipherNest.exe`
  at the archive root.
- Extracted with `Expand-Archive` to a throwaway temp directory: extracted `CipherNest.exe --version`
  → **exit 0**, `CipherNest 1.0.0`; GUI launched with isolated `CIPHERNEST_DATA_DIR` showed window
  title `CipherNest`, stayed alive, and exited **0** on `CloseMainWindow()`; no leftover process.
- `dist\SHA256SUMS-windows-x64.txt` was written for the local build:

```text
7c41b487717f391a3941066f20391e96d91b9845381e93130c548239cd1cf6c0  CipherNest-1.0.0-Setup.exe
c4d01c8bc624b01d089e91f83ad6976223cc3e44718d9da579614d6c1b0578b4  CipherNest-1.0.0-windows-x64-portable.zip
eb55cfeb41e5e191dda108f30cc520be2f5b8e72e114bcc021ab74bebd4e5b50  CipherNest.exe
```

These hashes identify the local unsigned development build. The GitHub release workflow rebuilt the
installer, portable zip, and checksum file independently in run `52333749432`, producing different
hashes (published files in §4.6). The downloaded release portable zip was extracted and
smoke-tested: 326 extracted files/directories, `CipherNest.exe --version` printed `CipherNest 1.0.0`
(exit 0), and the GUI launched against an isolated `CIPHERNEST_DATA_DIR`, showed the window title
`CipherNest`, and exited 0 on `CloseMainWindow()` with no leftover process.

### 4.4 Linux bundle, AppImage, tarball — built by release workflow; Flatpak unbuilt

- Linux build definitions exist: `packaging/linux/CipherNest.spec`, `build_appimage.sh`,
  `build_flatpak.sh`, `AppRun`, desktop/metainfo files, hicolor icons, and the Flatpak manifest
  `packaging/linux/flatpak/org.ciphernest.CipherNest.yml`.
- **GitHub release workflow run `52333749432` (2026-12-28, `ubuntu-22.04`, tag `v1.0.0`) succeeded**
  for the `Linux bundle and AppImage` job (16:10:53–16:13:36 UTC). It validated the version/tag,
  installed the Qt runtime libraries, `.[build]`, and `appimagetool`, ran
  `VERSION=$APP_VERSION PYTHON=python bash packaging/linux/build_appimage.sh`, packaged the
  tarball, asserted the frozen `dist/linux/ciphernest/ciphernest --version` printed
  `CipherNest 1.0.0`, wrote the Linux `SHA256SUMS-*.txt` file, uploaded the `CipherNest-linux`
  artifact, and attached the AppImage, tarball, and checksum file to the GitHub release.
- Published release assets (downloaded and SHA-256-verified against the attached checksum file on
  2026-12-28; GitHub asset digests also match):

| Asset | Size (bytes) | SHA-256 |
|-------|-------------:|---------|
| `CipherNest-1.0.0-x86_64.AppImage` | 80,992,760 | `ea436131dea55f78c5981b20142a8df2fc6e65bb42b08ff6eb5b7865015d8533` |
| `CipherNest-1.0.0-linux-x86_64.tar.gz` | 87,859,682 | `9f855396cc3237502e56509a1d557be5196f2779b5dc7430d8003f06aa77411f` |

- **Failed first release attempt:** run `52333026032` failed in this job because
  `build_appimage.sh` rejected the PATH command name `PYTHON=python` ("Python interpreter not found
  at python"). Fixed in commit `38e4348` by resolving `PYTHON` with `command -v` (or `-x` for a
  path); the partial release and tag were deleted, the tag was re-created on `38e4348`, and rerun
  `52333749432` succeeded. `shellcheck -x -S warning`, `shellcheck -s sh AppRun`, and `bash -n`
  pass locally.
- **Not verified at runtime:** the Linux host used for development is Windows, so the Linux GUI,
  AppImage FUSE/extraction startup, tray host, D-Bus ScreenSaver/logind hooks, XDG autostart,
  private file modes, and display scaling were not exercised on a Linux desktop. The downloaded
  Linux binaries were not run on this Windows host (only the CI runner executed the frozen
  `--version` check). The Python adapters are unit-tested with fakes in
  `tests/unit/test_platform_layer.py`; see [LINUX_BUILD.md](LINUX_BUILD.md) and
  [SECURITY_LIMITATIONS.md](SECURITY_LIMITATIONS.md) §11.
- **Flatpak:** manifest and `build_flatpak.sh` remain defined-but-unbuilt and are not wired into
  CI. Static fixes from local validation: `build_appimage.sh` exports `ARCH` (shellcheck
  SC2097/SC2098), and `build_flatpak.sh` no longer defines an unused `REQUIREMENTS` variable (SC2034).

### 4.5 Packaging metadata and CI definitions

- `pyproject.toml`: setuptools src-layout, console script `ciphernest = "ciphernest.main:main"`,
  runtime dependencies (PySide6-Essentials, argon2-cffi, cryptography, pydantic, platformdirs,
  zxing-cpp, qrcode, zxcvbn), `dev` and `build` extras, tool configs for pytest/coverage/Ruff/
  mypy/Bandit/pip-audit. Classifier is `Development Status :: 4 - Beta`;
  `[tool.coverage.report] fail_under = 80`. Package data includes `assets/*.txt`,
  `assets/icons/*.svg`, `assets/branding/*.svg`, and `py.typed`.
- `.github/workflows/ci.yml`: `quality` (Windows + Ubuntu: Ruff, mypy, Bandit, pytest with
  branch-coverage gate), `audit` (`pip-audit`), `package-windows` (asset check limited to
  deterministic SVG/text outputs, PyInstaller bundle, `--version` exit-code + stdout version check,
  artifact upload).
- `.github/workflows/release.yml`: `windows` job (version/tag consistency,
  bundle + `--version` smoke, Inno Setup discovery/compile, portable zip, `SHA256SUMS-*.txt` platform
  checksum file, artifact upload, release attachment on `v*` tags) and `linux` job (version/tag
  consistency, AppImage + tarball + layout checks + `SHA256SUMS-*.txt`, artifact upload, release
  attachment on `v*` tags), triggered by `v*` tags or manual dispatch.
- `.pre-commit-config.yaml`: whitespace/EOF/YAML/TOML/JSON checks, large-file and private-key
  detection, Ruff lint/format, local mypy (`python -m mypy src/ciphernest`), and a pre-push hook
  running `python -m pytest -q tests/unit tests/security`. Config validated and all hooks passed
  locally.
- Both workflows pass `actionlint 1.7.12`, `shellcheck`, and PyYAML parsing locally, and have now
  **run on GitHub**; see §4.6 for run IDs and outcomes.

### 4.6 GitHub-hosted CI and v1.0.0 / v1.0.1 release evidence

Repository: `https://github.com/meetgajjar04/CipherNest` (public; branch `main`). Tag `v1.0.0` is at
commit `38e4348` (2026-12-28); tag `v1.0.1` is at commit `184a739` (2026-12-30). All runs below were
observed via the GitHub API/`gh run view`.

| Workflow run | Ref | Result | Jobs |
|--------------|-----|--------|------|
| CI `52328743461` | `main` @ `403814c` | **success** (23m18s) | Dependency audit `success`; Quality (ubuntu-latest) `success` (15:43:02–15:57:13 UTC); Quality (windows-latest) `success` (15:42:57–16:03:40 UTC); Windows bundle smoke build `success` (16:03:44–16:06:11 UTC) |
| CI `52333685835` | `main` @ `38e4348` | **success** (17m58s) | Dependency audit `success` (16:10:33–16:10:54 UTC); Quality (ubuntu-latest) `success` (16:10:33–16:24:27 UTC); Quality (windows-latest) `success` (16:10:28–16:26:39 UTC); Windows bundle smoke build `success` (16:26:41–16:28:23 UTC) |
| Release `52333749432` | tag `v1.0.0` @ `38e4348` | **success** | Windows installer `success` (16:10:48–16:13:16 UTC); Linux bundle and AppImage `success` (16:10:53–16:13:36 UTC) |
| CI `52768935642` | `main` @ `184a739` | **success** (5m03s) | Dependency audit `success` (14:21:51–14:22:19 UTC); Quality (ubuntu-latest) `success` (14:21:49–14:22:57 UTC); Quality (windows-latest) `success` (14:21:46–14:24:55 UTC); Windows bundle smoke build `success` (14:24:56–14:26:46 UTC) |
| Release `52768941334` | tag `v1.0.1` @ `184a739` | **success** (2m46s) | Windows installer `success` (14:21:47–14:24:30 UTC); Linux bundle and AppImage `success` (14:21:52–14:23:51 UTC); all six assets uploaded |
| CI `52770759833` | `main` @ `4f050e0` | **success** (5m07s) | Dependency audit `success` (14:32:18–14:32:47 UTC); Quality (ubuntu-latest) `success` (14:32:11–14:33:59 UTC); Quality (windows-latest) `success` (14:32:06–14:35:07 UTC); Windows bundle smoke build `success` (14:35:09–14:37:09 UTC) |

Earlier failed runs (for transparency): CI `52324075886` (Ubuntu quality failed on cross-platform
`ctypes.wintypes`/`ctypes.windll`), CI `52324568306` (Ubuntu/Windows quality + audit passed, Windows
bundle smoke failed because rasterized PNG/ICO previews regenerated by `generate_assets.py` differed
byte-wise on the GitHub runner), and Release `52333026032` (Windows installer job succeeded and
attached three assets to a release, Linux job failed because `build_appimage.sh` rejected
`PYTHON=python`; the partial release and tag were deleted and the tag recreated on the fixed commit).

**Published GitHub Release:** `https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.0`
(title `CipherNest 1.0.0 (Beta)`, `draft=false`, `prerelease=false`, published
`2026-12-28T16:13:12Z`, body last updated `2026-12-29T15:58:16Z` after the workflow's
auto-generated commit-list notes were replaced with download/checksum/verification/limitations
notes, including the final CI run result). Assets
observed via the GitHub API and downloaded into a temp directory for verification:

| Asset | Size (bytes) | SHA-256 (attached checksum file and GitHub digest) |
|-------|-------------:|----------------------------------------------------|
| `CipherNest-1.0.0-Setup.exe` | 35,946,570 | `e69b96b9867a1f8a183ca3d0468693e9edfdc8aa7b7e0752887159e5ba4c6082` |
| `CipherNest-1.0.0-windows-x64-portable.zip` | 53,866,568 | `260a969df45e47098f8084ffe04efa499dbefac9bd4f6f9effe3d60fd908978f` |
| SHA256SUMS-windows-x64.txt | 203 | `7dd4987e17319cb358b10009d7b4a2e9466f061b28dbf5874b44fe223ea91c27` |
| `CipherNest-1.0.0-x86_64.AppImage` | 80,992,760 | `ea436131dea55f78c5981b20142a8df2fc6e65bb42b08ff6eb5b7865015d8533` |
| `CipherNest-1.0.0-linux-x86_64.tar.gz` | 87,859,682 | `9f855396cc3237502e56509a1d557be5196f2779b5dc7430d8003f06aa77411f` |
| SHA256SUMS-linux-x86_64.txt | 202 | `a1ada51171676cf2f8cf841f2b8ba7e982a0b5c219e95bb43ad90569e8c2fbe7` |

Post-release verification performed on the downloaded assets (Windows 11 host, 2026-12-28):

- `gh release download v1.0.0` fetched all six assets; local `Get-FileHash -Algorithm SHA256`
  matched both checksum files for all four binary artifacts; each binary's hash matched the
  GitHub-reported `sha256:` digest.
- `Get-AuthenticodeSignature` on `CipherNest-1.0.0-Setup.exe` returned `NotSigned`.
- Portable zip extracted with `Expand-Archive` (326 extracted files/directories): `CipherNest.exe
  --version` → exit 0, stdout `CipherNest 1.0.0`, empty stderr. Launched the extracted GUI with a
  fresh `CIPHERNEST_DATA_DIR`: window title `CipherNest` appeared, `CloseMainWindow()` exited 0,
  `logs\ciphernest.log` recorded controller started/stopped, `vault.sqlite3` created, no leftover
  `CipherNest` process.
- Installer silent per-user install (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER
  /NOICONS /DIR=<temp>`) → exit 0, 300 installed files; installed `CipherNest.exe --version` → exit
  0, stdout `CipherNest 1.0.0`; silent uninstall (`unins000.exe /VERYSILENT /SUPPRESSMSGBOXES
  /NORESTART`) → exit 0 and the install directory was removed.
- Linux assets were downloaded and checksum-verified only; they were built and headless
  `--version`-smoke-tested on `ubuntu-22.04` in CI, not run on a Linux desktop.

Artifacts remain **unsigned**; the release is labeled Beta, and `Development Status :: 4 - Beta`
stays in `pyproject.toml`.

#### 1.0.1 UI layout fix release (2026-12-30)

Tag `v1.0.1` (commit `184a739`) triggered CI run `52768935642` and Release run `52768941334`; both
completed with `success`. The tag fixed the visual defects reported after 1.0.0; see
[CHANGELOG.md](../CHANGELOG.md) for the full list. Cryptographic formats, vault schema, and KDF
parameters are unchanged from 1.0.0.

**Published GitHub Release:** `https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1`
(title `CipherNest 1.0.1 (Beta)`, `draft=false`, `prerelease=false`, marked Latest, published
`2026-12-30T14:23:46Z`; custom download/checksum/verification/limitations notes replace the
auto-generated commit list). Assets observed via the GitHub API and downloaded into a temp
directory on 2026-12-30:

| Asset | Size (bytes) | SHA-256 (attached checksum file and GitHub digest) |
|-------|-------------:|----------------------------------------------------|
| `CipherNest-1.0.1-Setup.exe` | 35,946,664 | `7cc879e45ae0c48291b8da62b293a36098f116a2e031d87b9f781a2866e05e9b` |
| `CipherNest-1.0.1-windows-x64-portable.zip` | 53,869,257 | `6e585536c96104a0cc3d41f83c541918036ad066e491df4eb81031d52058811d` |
| SHA256SUMS-windows-x64.txt | 203 | `fcf10e9cd606b3d674072f10da81f8293af563a935474019844b53ddb012e906` |
| `CipherNest-1.0.1-x86_64.AppImage` | 80,996,856 | `c96abdd485a470ad9b0239f3cc56ff32db2a1c49e737bcd37fb51c5b285a2613` |
| `CipherNest-1.0.1-linux-x86_64.tar.gz` | 87,859,852 | `7a5d2e570e04e2ddb5b543e4c51daeb0f822db9bed7b885e0efa9be7bb39761b` |
| SHA256SUMS-linux-x86_64.txt | 202 | `6522219d150dd99c084328c4d9d8c906691925b34e870666468233a7e355bfc1` |

Post-release verification performed on the downloaded assets (Windows 11 host, 2026-12-30):

- `gh release download v1.0.1` fetched all six assets; local `Get-FileHash -Algorithm SHA256`
  matched both checksum files for all four binary artifacts, and GitHub reported the same
  `sha256:` digests.
- `Get-AuthenticodeSignature` on `CipherNest-1.0.1-Setup.exe` returned `NotSigned`.
- Portable zip extracted (333 extracted files/directories): `CipherNest.exe --version` → exit 0,
  stdout `CipherNest 1.0.1`, empty stderr. Launched the extracted GUI with a fresh
  `CIPHERNEST_DATA_DIR`: window title `CipherNest` appeared, `CloseMainWindow()` exited 0 with no
  leftover process, and the data directory contained `vault.sqlite3`, `attachments`, `backups`, and
  `logs`.
- Installer silent per-user install (`/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER
  /NOICONS /DIR=<temp>`) → exit 0, 306 installed files (136,362,603 bytes); the HKCU uninstall entry
  reported `DisplayVersion=1.0.1` and the temp install location. Installed `CipherNest.exe
  --version` → exit 0, stdout `CipherNest 1.0.1`; installed GUI launch/close exited 0. Silent
  uninstall (`unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`) → exit 0 and removed both the
  install directory and uninstall registry entry, while the isolated data directory was preserved.
- Linux assets were downloaded and checksum-verified only; they were built and headless
  `--version`-smoke-tested on `ubuntu-22.04` in CI, not run on a Linux desktop.
- The CI-built 1.0.1 assets for Linux are copied into the repository for direct download under
  `downloads/linux/` (AppImage, tarball, checksum file, README); SHA-256 hashes were re-checked
  after copying and match the table above. `downloads/windows/` instead holds a fresh local
  unsigned rebuild from `main` after commit `0816dd0` (product code identical to tag `v1.0.1`):
  `CipherNest-1.0.1-Setup.exe` 37,376,923 bytes, SHA-256
  `dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88` (rebuilt on 2027-01-01 with
  the opt-in uninstaller data-removal option described in §4.2; smoke tests in
  [WINDOWS_BUILD.md](WINDOWS_BUILD.md) §10); `CipherNest-1.0.1-windows-x64-portable.zip` 53,203,299
  bytes, SHA-256 `a908a84ddb6a6a6bb0b2c0bd59a894f59f2bf8e1c4548e46941b82571a591f25`; and
  `downloads/windows/SHA256SUMS-windows-x64.txt` (201 bytes as committed with LF endings; 203 bytes
  in the local CRLF build output), SHA-256 of the committed file
  `b29dd945163d15f0c4f616c6e9d411e7bba5867d1262322bcb5ad0943451db60` (local CRLF copy
  `28801d75197de8ba574b49246e011e08eaf593209d029d14588227795c1821a4`). The portable zip is
  unchanged from the earlier local rebuild and was smoke-tested there (checksum match, extraction +
  `--version`/GUI, silent uninstall preserving data); the rebuilt installer passed the checksum and
  uninstall tests listed in [WINDOWS_BUILD.md](WINDOWS_BUILD.md) §10. Both remain `NotSigned`, and
  their hashes differ from the workflow-built 1.0.1 release attachments listed above. The
  `downloads/` READMEs explain verification and the unsigned/experimental status; GitHub Releases
  remains the canonical tagged release (its v1.0.1 installer assets predate the uninstaller
  data-removal option and preserve data on uninstall).

Artifacts remain **unsigned**; the release is labeled Beta, and `Development Status :: 4 - Beta`
stays in `pyproject.toml`.

## 5. Feature Implementation Status

Every functional requirement area in [REQUIREMENTS.md](REQUIREMENTS.md) is mapped to modules and
tests in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md). Summary by area:

| Area | Status | Notes |
|------|--------|-------|
| First-run setup with recovery-key acknowledgement, password policy | **Implemented + tested** | Integration + GUI; no vault data written before acknowledgement (unit/integration/GUI flow tests) |
| Master-password unlock, recovery-key unlock, throttling, generic errors | **Implemented + tested** | Throttle is in-memory only by design (ADR 0007) |
| Password change, recovery regeneration, recovery-key reset, KDF upgrade on unlock | **Implemented + tested** | Integration tests cover credential lifecycle; GUI dialog tests |
| Data-key rotation re-encrypting records + attachments | **Implemented + tested** | Integration + GUI + unit rotation tests; password re-auth required; old keys pruned when unreferenced |
| Manual lock, idle auto-lock, session timeout, clipboard auto-clear | **Implemented + tested** | Unit + GUI; clipboard clear checks equality, fake clipboard in GUI tests, offscreen Qt clipboard backend unit-tested |
| OS session-lock / suspend hooks | **Implemented; adapter/simulated tests only** | Windows WTS/power native filter mapping, monitor registration, and Linux D-Bus signal wiring unit-tested with fakes; GUI hook handling simulated; real OS delivery and Linux runtime unverified |
| Vault records: login, note, card, identity, TOTP, custom | **Implemented + tested** | Pydantic validation, unit/integration/GUI CRUD; encrypted payloads |
| Favorites, tags, custom fields, TOTP embedded in items, duplicate hints | **Implemented + tested** | Unit + integration + GUI |
| In-memory search and scope/type filters | **Implemented + tested** | Integration + GUI; filters run on decrypted cached records |
| Password/passphrase generator + strength feedback | **Implemented + tested** | Unit + Hypothesis property tests + GUI; uses `secrets`; bundled EFF wordlist |
| Security Center local audit (weak/reused/old/duplicate, score, recommendations) | **Implemented + tested** | Unit + GUI |
| Optional HIBP k-anonymity breach check (off by default) | **Implemented + tested with fakes; live probe passed** | Prefix-only HTTPS protocol/property tests + socket-blocked opt-in tests + GUI opt-in tests; manual live probe returned a count; automated suite never contacts HIBP |
| Authenticator/TOTP codes, countdown, guarded copy, QR display + QR image import | **Implemented + tested** | RFC 6238 vectors + Hypothesis TOTP properties, `otpauth://` validation, QR SVG render + PNG decode, malformed/oversized inputs |
| Encrypted chunked attachments (add/export/delete, limits, traversal defenses) | **Implemented + tested** | Unit `test_attachments.py` (header, chunking, tamper, rollback, rotation, copy/remove), integration, GUI; no orphan cleanup by design |
| Manual encrypted backups (`.cnbak`), verify, restore | **Implemented + tested** | Integration (42 backup/restore cases) + GUI + E2E plaintext scan; some restore failure branches remain uncovered |
| Automatic snapshots (`.cnauto`), due check, rotation, snapshot on lock | **Implemented + tested** | Integration + GUI; auto timestamp state tested with injected clocks |
| Restore validation, staging, rollback, interrupted-restore crash recovery | **Implemented + tested** | Integration tests include tampered archives, traversal/symlink/extra members, interrupted journal recovery, rollback; GUI locked restore/cancel flow |
| CSV import and re-authenticated warned plaintext CSV/JSON exports | **Implemented + tested** | Unit + integration + GUI; formula escaping, bounds, atomic writes |
| Encrypted vault settings + plaintext UI preferences | **Implemented + tested** | Integration + unit + GUI |
| Database lifecycle, PRAGMAs, forward-only migrations, transactions, corruption handling | **Implemented + tested** | `tests/unit/test_database_lifecycle.py` covers open/close, schema version, migration rollback, inconsistent history, newer-schema rejection, transaction/COMMIT failure paths, checkpoint modes, integrity check, backup, corruption |
| Themes (dark/light/system), tray, autostart, single-instance lock | **Partial verification** | Theme rebuild/preferences and single-instance tested; tray menus not automated (`enable_tray=False`); autostart registry/XDG logic unit-tested with fakes, real login-time autostart untested |
| Reusable background worker (`TaskRunner`) | **Implemented + tested** | GUI flows inline (`synchronous_runner=True`); `tests/unit/test_worker.py` exercises real `QThreadPool` off-UI-thread work and UI-thread callbacks |
| Logging and private file permissions | **Implemented + tested (best-effort FS modes)** | `tests/unit/test_logging_permissions.py` covers rotating private log handler and private dir/file helpers; full data-dir/log scan in `tests/security/test_no_plaintext_leaks.py`; Windows ACL hardening not claimed |
| Security event log (500 newest) | **Implemented + tested** | Event types/metadata documented in [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) |

## 6. Not Implemented or Out of Scope for 1.0.x

These items are **not** present or **not verified** and must not be described as complete:

- OS keychain / device-bound quick unlock, hardware security key (FIDO2 hmac-secret) unlock,
  passkeys/FIDO2 credential support, browser extension/autofill, multiple vaults, sync/cloud,
  mobile companion apps, automatic updates, code signing, reproducible builds, third-party
  security audit, and a bug bounty. See [ROADMAP.md](ROADMAP.md) for planned releases.
- A `--data-dir` CLI flag (does not exist). Use the `CIPHERNEST_DATA_DIR` environment variable to
  point at another data directory. The closed CLI is `--version` and `--minimized`.
- Flatpak build/smoke test and publication (manifest/script provided but not wired into CI); real
  Linux desktop verification of the CI-built AppImage/tarball (GUI, tray, D-Bus hooks, XDG
  autostart, file modes, scaling); clean-VM installer/upgrade verification. The Linux PyInstaller
  bundle, AppImage, tarball, and hosted CI/release runs are no longer unbuilt/unrun: they completed
  in release runs `52333749432` and `52768941334` with a headless frozen `--version` smoke test only.
- Real-OS automation of tray menus, login-time autostart, session-lock/suspend notification
  delivery, Linux D-Bus/XDG runtime behavior, real Windows ACL hardening, contrast/DPI accessibility
  audits, and a 5,000-record performance benchmark.
- A general mutation fuzzer for backup/attachment container parsers (Hypothesis property suites
  cover crypto/encoding/key-wrapping/TOTP/generator invariants, not arbitrary parser mutations).
- Automated live HIBP tests (all tests use fakes; one manual live probe is recorded in §2.4).
- Automatic cleanup of orphan `.cnatt` files (deleting a record/attachment removes known blobs;
  orphaned files are ignored by design and not garbage-collected).
- Code-signed release artifacts (the published Windows installer/executable remain unsigned;
  `Get-AuthenticodeSignature` reports `NotSigned`, so SmartScreen / Unknown Publisher warnings
  apply).
- Independent third-party security audit and reproducible-build attestation (the v1.0.0 and v1.0.1
  releases were published by the GitHub Actions release workflow, but builds are not
  reproducible/attested).
- Real multi-monitor/mixed-DPI, OS font-scaling, screen-reader, and formal contrast audits for the
  UI; visual checks used captured screenshots and headless geometry audits on the dev host.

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
- **Permissions:** `platform/permissions.py` applies `0700`/`0600` via best-effort `os.chmod`
  (errors suppressed). Windows security relies on inherited user-profile ACLs; no ACL hardening is
  implemented or claimed.
- **Supply chain / release:** unsigned artifacts, no independent audit, no SBOM/signing policy in
  1.0.0; `pip-audit` reflects the environment at run time.
- **Platform:** Linux artifacts are built and headless `--version`-smoke-tested in CI, and the
  shared Python test suite runs on Ubuntu. No Linux desktop runtime security claims are made beyond
  those checks and adapter-level fake tests; tray/D-Bus/XDG-autostart/file-mode/scaling behavior on
  real Linux desktops remains unverified, and Flatpak is unbuilt.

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
- Generated assets: 132 generated files across `assets/` (branding PNG/SVG/ICO), `src/ciphernest/assets/`
  (icons, branding SVG, EFF wordlist + license), and `packaging/linux/icons/` (hicolor PNGs), plus six
  hand-authored deterministic SVG widget glyphs in `src/ciphernest/assets/widgets/` (checkbox checks
  and combo/spin chevrons, dark and light) packaged as package data.
  SVG/text outputs are byte-deterministic and verified in CI; raster PNG/ICO previews matched on the
  dev host but differed slightly on the GitHub Windows runner (not used by the CI asset check).
- Tests: 27 modules / 341 test functions / 432 collected cases under `tests/unit`,
  `tests/integration`, `tests/gui`, and `tests/security`.
- Git/release: public repository `https://github.com/meetgajjar04/CipherNest`, `main` branch, tags
  `v1.0.1` (annotated, commit `184a739`, published 2026-12-30) and `v1.0.0` (commit `38e4348`,
  published 2026-12-28), each with six release assets and custom Beta/download/checksum/limitations
  notes (§4.6). Version-pinned 1.0.1 Windows and Linux assets plus per-platform READMEs and checksum
  files are also committed under `downloads/windows/` and `downloads/linux/` for direct repository
  download. Build outputs (`build/`, `dist/`), `.venv/`, caches, `.coverage`, `.hypothesis/`, and
  any vault/backup/export files are ignored; `downloads/` is intentionally tracked and excluded
  from pre-commit's large-file and private-key scans.

## 9. How to Reproduce the Checks

From the repository root on Windows (use `.venv/bin/` equivalents on Linux; see
[DEVELOPMENT_GUIDE.md](DEVELOPMENT_GUIDE.md)):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing
.\.venv\Scripts\python.exe -m pytest tests/security -q

.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src\ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src
.\.venv\Scripts\pip-audit.exe --skip-editable
.\.venv\Scripts\pre-commit.exe validate-config .pre-commit-config.yaml
.\.venv\Scripts\pre-commit.exe run --all-files

.\.venv\Scripts\python.exe scripts\generate_assets.py
git diff --exit-code -- assets/icons assets/branding/ciphernest-icon.svg assets/branding/ciphernest-logo.svg src/ciphernest/assets

# Windows bundle + version smoke (stdout redirected because the exe is windowed)
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\windows\CipherNest.spec
$out = Join-Path $env:TEMP "cn-version.txt"
$p = Start-Process -FilePath "dist\CipherNest\CipherNest.exe" -ArgumentList "--version" `
  -RedirectStandardOutput $out -PassThru -Wait -NoNewWindow
"exit=$($p.ExitCode) output=$((Get-Content -Raw $out).Trim())"   # expected: exit=0 output=CipherNest 1.0.1

# Installer + portable zip
$iscc = @(
  "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
  "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $iscc) { throw "ISCC.exe not found; install Inno Setup 6" }
& $iscc "packaging\windows\installer.iss"
Compress-Archive -Path "dist\CipherNest\*" -DestinationPath "dist\CipherNest-1.0.1-windows-x64-portable.zip"
Get-FileHash -Algorithm SHA256 -LiteralPath `
  "dist\installer\CipherNest-1.0.1-Setup.exe", `
  "dist\CipherNest-1.0.1-windows-x64-portable.zip", `
  "dist\CipherNest\CipherNest.exe"

# GUI smoke test against a throwaway data directory (use a real desktop session, not offscreen):
Remove-Item Env:QT_QPA_PLATFORM -ErrorAction SilentlyContinue
$env:CIPHERNEST_DATA_DIR = "$env:TEMP\ciphernest-smoke"
Start-Process -FilePath "dist\CipherNest\CipherNest.exe"
# Confirm the window appears, then close it normally; verify exit and then remove the temp folder.
```

For the manual release checklist (including OS integration and artifacts that are not automated),
see [TESTING_STRATEGY.md](TESTING_STRATEGY.md) §9. For build commands, installer smoke details,
checksums, and known constraints, see [WINDOWS_BUILD.md](WINDOWS_BUILD.md) and
[LINUX_BUILD.md](LINUX_BUILD.md).
