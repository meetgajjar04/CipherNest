# Security Policy

CipherNest is a local-first, offline-by-default password manager. We take reports about its
cryptography, key handling, storage formats, and UI secret handling seriously. Please follow this
policy so reports can be handled privately and safely.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.0.x | Yes — security fixes are prepared for the latest 1.0.x release |
| < 1.0 | No (pre-release development only) |

Only the latest release on the default branch is supported. There is no auto-update: fixes are
distributed as new release artifacts, and users should verify checksums before upgrading.

## Reporting a vulnerability

**Do not open a public issue, discussion, or pull request for a suspected vulnerability.**

- Preferred: submit a private report through GitHub Security Advisories for the repository
  (`Security` tab → "Report a vulnerability"; the advisory URL is declared as the project's
  `Security` URL in `pyproject.toml`).
- If private reporting is unavailable, open a minimal public issue asking for a private channel
  **without any vulnerability details, vault files, logs, or credentials** and wait for a reply.

Please include:

- CipherNest version/commit and how it was installed (source checkout, PyInstaller bundle, package);
- operating system and version, and the Python/Qt versions if running from source;
- affected component (for example KDF/wrappers, record encryption, attachments, backup/restore,
  clipboard, breach check, CSV/QR parsing, UI);
- clear reproduction steps, expected vs. observed behavior, and the impact you believe it has;
- minimal, **fabricated** test data or a synthetic vault generated in a throwaway data directory.

Never send real master passwords, recovery keys, backup passphrases, decrypted records, real
vault databases, attachments, or exports. If you must show log output, redact paths and anything
you did not generate yourself.

## What to expect

- We aim to acknowledge a report within a few business days and confirm whether it is in scope.
- We will investigate, ask for clarification if needed, and agree on a disclosure timeline with
  you. Please give us a reasonable opportunity to ship a fix before public disclosure.
- With your permission we will credit you in the release notes and changelog. Let us know if you
  prefer to remain anonymous.
- This is a community-maintained project; no bug bounty or monetary reward is promised.

## In scope

- Cryptographic design and implementation errors in `security/` and `services/` (key derivation,
  wrapping, AAD binding, nonce use, key rotation, recovery key handling, KDF upgrade).
- Plaintext secret disclosure through the database, attachments, backups, logs, error messages,
  toasts, window title, or temporary files in application storage.
- Authentication, lock, auto-lock, clipboard-clear, session/timeout, or throttling bypasses that
  contradict the documented behavior.
- Backup/restore or archive parsing flaws: tamper acceptance, path traversal, resource exhaustion
  beyond documented limits, rollback/journal failure that loses or exposes data.
- Attachment container, CSV import, QR image/URI, and export path handling flaws.
- Unauthorized network access, telemetry, or bypass of the opt-in breach-check setting.
- Autostart, single-instance-lock, or file-permission issues that could be exploited by another
  local user account.

## Out of scope

The following are documented limitations or accepted behavior, not vulnerabilities (see
[`SECURITY_LIMITATIONS.md`](docs/SECURITY_LIMITATIONS.md) and [`THREAT_MODEL.md`](docs/THREAT_MODEL.md)):

- Attacks that require the vault to be **unlocked** on an already compromised endpoint: malware or
  another process running as the same user, keyloggers, screen capture, debuggers, memory scraping,
  clipboard snooping, or an administrator/root attacker. Python cannot guarantee full memory
  zeroization; clearing keys and caches on lock is best-effort.
- Weak master passwords, weak backup passphrases, forgotten credentials, or loss of every backup
  and recovery key.
- Offline brute-force/guessing of a stolen vault (Argon2id raises the cost but does not prevent
  guessing) and the absence of an offline attempt counter.
- Plaintext exports and decrypted attachments that the user deliberately writes after
  re-authentication.
- `CIPHERNEST_DATA_DIR` overrides chosen by the local user, or an attacker who
  can already write to the user's data directory.
- Metadata visible in an encrypted vault (random IDs, ciphertext sizes, timestamps, key epoch,
  non-secret preferences, informational event types) as described in the limitations document.
- Missing code signing, reproducible builds, or a third-party security audit (known 1.0 gaps).
- Vulnerabilities in third-party dependencies without a CipherNest-specific exploit path. Report
  those upstream; if CipherNest uses the dependency in a way that makes it exploitable, tell us.
- Social engineering, physical coercion, and attacks against the Have I Been Pwned service.

## Safe harbor

We will not pursue legal action for good-faith research that follows this policy, avoids privacy
violations and data destruction, uses only your own test vaults/data, and gives us reasonable time
to fix the issue before disclosure.

## Security documentation

- [Threat model](docs/THREAT_MODEL.md)
- [Security requirements](docs/SECURITY_REQUIREMENTS.md)
- [Security architecture](docs/SECURITY_ARCHITECTURE.md)
- [Encryption design](docs/ENCRYPTION_DESIGN.md)
- [Backup and recovery design](docs/BACKUP_AND_RECOVERY.md)
- [Security limitations](docs/SECURITY_LIMITATIONS.md)
- [Project status](docs/PROJECT_STATUS.md)
