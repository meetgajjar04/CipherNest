# CipherNest — Roadmap

CipherNest follows semantic versioning. Dates are intentionally omitted; releases ship when the
milestone criteria and test gates are met.

## Release 1.0.0 — Local-First Desktop Password Manager (current scope)

### MVP foundation (delivered as part of 1.0.0)

- [x] Project scaffold, pyproject, local virtual environment, Git, pre-commit, CI definitions.
- [x] Argon2id KDF, AES-256-GCM AEAD, HKDF subkeys, root VEK + wrapped DEK hierarchy.
- [x] Recovery key generation and wrapper, master password change, recovery reset.
- [x] SQLite schema, migrations, WAL, transactions, encrypted records repository.
- [x] Setup, unlock, manual/auto lock, throttling, clipboard guard, session timeout logic.
- [x] Vault CRUD for logins/notes with favorites, tags, custom fields, search.
- [x] Password and passphrase generator with strength feedback.
- [x] Dark/light desktop UI shell, QSS themes, welcome/setup/unlock/overview/items/generator/settings.
- [x] Core unit, integration, and GUI tests plus a `tests/security/` suite (Hypothesis property tests, end-to-end plaintext scan, socket-level offline audit).

### Version 1.0 features

- [x] Cards, identities, custom records; type filters; attachments screen/filter.
- [x] Security Center: weak/reused/old/duplicate detection, score, recommendations.
- [x] Authenticator: RFC 6238 TOTP, QR image import, QR display, login-embedded TOTP.
- [x] Chunked encrypted attachments (add, export, delete) and path-traversal defenses.
- [x] Manual encrypted backups (`.cnbak`), automatic snapshots (`.cnauto`), verify, restore, rotation.
- [x] CSV import and re-authenticated plaintext CSV/JSON export with warnings.
- [x] Optional HIBP k-anonymity breach check (disabled by default).
- [x] DEK rotation with crash-safe retention of old keys.
- [x] System tray, start on login, lock on OS lock/suspend hooks (Windows; best-effort Linux).
- [x] Encrypted vault settings + plain non-sensitive preferences.
- [x] Windows PyInstaller onedir bundle built and smoke-tested locally; Inno Setup per-user installer (6.7.4) compiled and silent install/launch/uninstall smoke-tested locally; portable zip built and smoke-tested locally. Linux AppImage/Flatpak packaging files/scripts are written and statically checked but were not built on the Windows development host.
- [x] Full documentation, ADRs, screenshots from the running application, and project status documentation.

### 1.0.0 exit criteria

- All automated tests pass (unit, integration, GUI, security) and the 80% branch-coverage gate
  holds.
- Ruff, mypy, Bandit, and pip-audit pass with no unresolved critical/high findings.
- Windows PyInstaller bundle, Inno Setup installer (silent install/launch/uninstall), and portable
  zip build and pass smoke tests. Linux artifacts (PyInstaller bundle/AppImage/tarball/Flatpak)
  remain unbuilt until a Linux runner builds them; CI/release workflow definitions cover the
  reproducible build path when run on GitHub.
- The `tests/security/` suite scans data files, WAL/SHM sidecars, logs, and backups for plaintext
  markers and blocks sockets/DNS during a full local lifecycle; generic-error tests pass.
- Documentation status matches reality; no unimplemented feature is described as complete.
- Remaining external release gates (not satisfied on the Windows dev host): Linux artifact builds
  and smoke tests on Linux, green GitHub Actions runs, code-signed artifacts, clean-VM install
  verification, independent security audit, and reproducible-build attestation. Project metadata
  therefore stays at `Development Status :: 4 - Beta` until these are closed.

## Release 1.1 — Hardening and polish (planned)

- External usability testing and accessibility audit; high-contrast theme.
- Optional auto-lock on screen blank/idle at OS level where available.
- Encrypted backup scheduling reminders and integrity self-test reminder.
- Faster large-vault loading (pagination/progressive decrypt) if benchmarks require.
- Additional import formats (Bitwarden/Chrome CSV adapters) behind explicit format selection.
- Expanded property tests and fuzzing of container/backup parsers.
- Linux packaging validation across Ubuntu/Fedora and Flatpak publication automation.
- Reproducible builds and signed release artifacts.

## Release 2.0 — Convenience without weakening the model (planned, requires design review)

- Optional device-bound quick unlock using Windows Credential Manager / Linux Secret Service with
  explicit per-device opt-in, clear risk disclosure, and a documented decision record.
  It must remain disabled by default and must never replace the master password or recovery key.
- Multiple local vaults with a vault switcher (separate vault IDs, wrappers, backups).
- Browser extension/autofill via a narrowly scoped native-messaging protocol with origin binding.
- Encrypted local sync between devices (user-provided folder/WebDAV) with conflict handling and
  independent review; still no CipherNest-operated cloud service.
- Backup format v2 with optional key-file second factor for backups.
- Automatic encrypted backup verification and repair suggestions.

## Future enhancements (exploration only)

- FIDO2/passkey credential storage and WebAuthn integration.
- Hardware security key (FIDO2 hmac-secret) unlock and key wrapping.
- Mobile companion apps sharing an open vault format.
- Team/family sharing with public-key envelopes and audited access.
- Post-quantum hybrid key exchange for optional sync and signatures for release artifacts.
- Third-party security audit, penetration test, and public bug bounty.

## Non-goals

- A CipherNest-hosted cloud service or subscription account system.
- Recovering secrets without the master password, recovery key, or a valid backup.
- Claiming immunity from endpoint compromise while the vault is unlocked.
