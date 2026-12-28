# Contributing to CipherNest

Thanks for your interest. CipherNest is a security-sensitive desktop application, so contributions
are reviewed with an emphasis on correctness, explicit failure modes, and honest documentation.

## Ground rules

- **Be respectful and constructive.** Assume good faith; critique code, not people.
- **Never post real secrets.** Use fabricated test data and throwaway data directories only. Do not
  attach real vaults, databases, attachments, backups, logs with secrets, or exports.
- **Report vulnerabilities privately**, following [SECURITY.md](SECURITY.md), not in issues or pull
  requests.
- **Do not claim more than is verified.** Documentation and PR descriptions must distinguish what
  was run and observed from what is planned or unverified.

## Development setup

Requirements: Python 3.12+, Git, a Windows 11 or Linux desktop for interactive use (tests run
headless).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\pre-commit.exe install
```

On Linux/macOS use `source .venv/bin/activate`, `pip install -e ".[dev]"`, and `pre-commit install`.
See [docs/DEVELOPMENT_GUIDE.md](docs/DEVELOPMENT_GUIDE.md) for a detailed tour, and
[docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md) for the test approach.

## Quality gates

All gates must pass before a pull request is merged. CI runs them on Windows and Linux.

```powershell
.\.venv\Scripts\ruff.exe check src tests scripts
.\.venv\Scripts\ruff.exe format --check src tests scripts
.\.venv\Scripts\python.exe -m mypy src\ciphernest
.\.venv\Scripts\bandit.exe -c pyproject.toml -r src
.\.venv\Scripts\pip-audit.exe --skip-editable
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest tests -q --cov=ciphernest --cov-report=term-missing
```

- The full suite takes roughly 15–20 minutes because it intentionally exercises real Argon2id,
  chunked attachment/backup encryption, and GUI flows; most non-KDF tests inject a fast KDF config
  fixture (`fast_kdf_factory`).
- Run focused tests while developing, for example
  `.\.venv\Scripts\python.exe -m pytest tests/unit/test_security_primitives.py -q`.
- Never weaken a test's security assertions to make it pass; adjust the test only when the expected
  behavior is genuinely wrong, and explain why in the PR.

## Pre-commit hooks

`.pre-commit-config.yaml` runs whitespace/EOF/YAML/TOML/JSON checks, large-file and private-key
detection, Ruff lint/format, mypy on `src/ciphernest`, and (at pre-push) the unit and security
test suites. Hooks marked `language: system` use `python` from your activated virtual
environment, so install and run `pre-commit` from inside `.venv`.

## What to change, and where

| Change type | Primary locations |
|-------------|-------------------|
| Crypto, KDF, key hierarchy, recovery, generator, TOTP | `src/ciphernest/security/` |
| Data formats and validation | `src/ciphernest/models/`, `core/constants.py` |
| Database schema, migrations, repositories | `src/ciphernest/database/` (and `docs/DATABASE_DESIGN.md`) |
| Vault, auth, backups, attachments, import/export, audit, breach | `src/ciphernest/services/` |
| OS-specific behavior (paths, permissions, autostart, session events) | `src/ciphernest/platform/` |
| UI, dialogs, themes, workers | `src/ciphernest/ui/` |
| Tests | `tests/unit/`, `tests/integration/`, `tests/gui/`, `tests/security/` |
| Packaging, CI, release | `packaging/`, `.github/workflows/` |
| Generated assets and screenshots | `scripts/generate_assets.py`, `scripts/capture_screenshots.py` |

Architecture boundaries are described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). In short:
UI → controller/services → security/database/platform → models/core/utils. The UI must not touch
SQLite or cryptographic keys directly, and business logic must not branch on `sys.platform` outside
`platform/`.

## Security rules for code changes

- Use `secrets` (or `os.urandom` where appropriate) for all security-relevant randomness. Never use
  `random` for keys, salts, nonces, IDs that protect secrets, recovery keys, passwords, or tokens.
- Do not hardcode keys, passwords, or passphrases anywhere in product code. Test fixtures may use
  clearly fabricated values.
- Do not log secrets, decrypted payloads, passwords, recovery keys, backup passphrases, TOTP
  secrets/codes, clipboard contents, or plaintext exports. Log event names, counts, and safe error
  types only.
- Raise subclasses of `CipherNestError` with fixed, user-safe messages. Do not include user input,
  decrypted data, or cryptographic detail in exception messages shown to users.
- Bind every ciphertext to its context with AAD as specified in
  [docs/ENCRYPTION_DESIGN.md](docs/ENCRYPTION_DESIGN.md). Do not introduce a new encryption call
  without a documented format version, nonce policy, and AAD.
- Validate and bound all untrusted input before parsing or decrypting (archive members, manifests,
  CSV, QR images, binary headers). Never use `ZipFile.extractall` on untrusted archives.
- Database migrations are forward-only. Once a migration version is released, append a new one
  rather than editing it. Keep `LATEST_SCHEMA_VERSION` in sync with the migration list.
- Plaintext may only touch disk in a user-selected export/attachment destination. Use a sibling
  temporary file with restrictive permissions, fsync, and atomic replacement or cleanup.
- New or changed security-relevant behavior needs tests that fail without the change, including
  negative/tamper cases where applicable.

## Tests and documentation

- Add deterministic tests for new behavior. Use the fixtures in `tests/conftest.py`
  (`data_dir`, `paths`, `controller_factory`, `fast_kdf_factory`, `FakeClock`, etc.) instead of
  touching the real user data directory.
- GUI tests use `tests/gui/conftest.py` fixtures and run with `QT_QPA_PLATFORM=offscreen`. Patch
  module-level dialog helpers/shim classes (for example `ciphernest.ui.dialogs.QFileDialog`,
  `ConfirmDialog.ask`, `TaskRunner` via `synchronous_runner=True`), not PySide6 Qt class attributes.
- Hypothesis property-based tests live in `tests/security/test_crypto_properties.py` (`@given`
  suites for crypto/encoding/TOTP/generator invariants). Add property tests for new invariants, or
  deterministic negative/tamper tests. Keep [docs/TESTING_STRATEGY.md](docs/TESTING_STRATEGY.md)
  accurate.
- Update the relevant docs when behavior, formats, limits, or known limitations change:
  `ENCRYPTION_DESIGN.md`, `AUTHENTICATION_FLOW.md`, `DATABASE_DESIGN.md`,
  `BACKUP_AND_RECOVERY.md`, `SECURITY_ARCHITECTURE.md`, `SECURITY_REQUIREMENTS.md`,
  `THREAT_MODEL.md`, `SECURITY_LIMITATIONS.md`, `UI_UX_SPECIFICATION.md`, `TESTING_STRATEGY.md`,
  `IMPLEMENTATION_PLAN.md`, and `PROJECT_STATUS.md`.

## Generated assets

Branding/icon assets and Linux hicolor icons are generated from `src/ciphernest/ui/icons.py`:

```powershell
.\.venv\Scripts\python.exe scripts\generate_assets.py
```

CI verifies that `assets/`, `src/ciphernest/assets/`, and `packaging/linux/icons/` are unchanged
after regeneration. Do not hand-edit generated files; change the source or generator and re-run it.
Screenshots in `docs/screenshots/` are rendered from a real demo vault with
`scripts/capture_screenshots.py` (isolated temporary data directory, fabricated demo data).

## Commits and pull requests

- Keep commits focused and explain **why** as well as **what**. Suggested prefixes: `feat:`, `fix:`,
  `security:`, `test:`, `docs:`, `build:`, `ci:`, `refactor:`.
- Do not commit `.venv/`, `build/`, `dist/`, vault data, backups, attachments, exports, or secrets;
  `.gitignore` covers these patterns.
- In the PR description, list the commands you ran and their results. If something could not be
  verified on your machine (for example Linux packaging from Windows), say so explicitly.
- By contributing, you agree that your contributions are licensed under the MIT License
  ([LICENSE](LICENSE)).

## Reviewing security-sensitive changes

Reviewers should check: key/nonce generation, AAD and context binding, error-message leakage,
resource bounds, atomic file operations, transaction boundaries and rollback, lock/zeroization
behavior, test coverage of failure paths, and documentation accuracy. Changes touching
`security/` or backup/restore formats should include a short design note in the PR.
