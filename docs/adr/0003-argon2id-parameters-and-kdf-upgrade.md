# ADR 0003 — Argon2id v1 parameters with upgrade-on-unlock

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [ENCRYPTION_DESIGN.md](../ENCRYPTION_DESIGN.md), [AUTHENTICATION_FLOW.md](../AUTHENTICATION_FLOW.md)

## Context

Master-password and recovery-key wrappers rely on a memory-hard password KDF. Parameters must
balance resistance to offline guessing of a stolen vault against memory/time cost on typical
desktops and the ability to raise cost in future releases without breaking existing vaults.

## Decision

- **KDF v1:** Argon2id (`argon2.low_level.Type.ID`), version 19, 32-byte output, 16-byte random
  salt, memory cost **256 MiB** (`262144` KiB), time cost **3**, parallelism **1**. Measured
  roughly **0.70 s** per derivation on the build machine.
- KDF configuration is stored per wrapper as canonical JSON in `kdf_json` and bound into wrapper
  AAD.
- **Upgrade on unlock:** when a wrapper is successfully unwrapped with non-current parameters,
  CipherNest re-derives a KEK with `current_kdf_config()` and a fresh salt, rewraps the VEK, and
  updates the wrapper row. Recovery reset also upgrades the password wrapper to current
  parameters.
- Production code only ever uses `current_kdf_config()`. Lower-cost configurations exist for
  tests (for example 8 MiB, t=1) and explicit KDF tests; they are not selectable by users.
- Restored backup KDF headers are validated against strict limits **before** derivation (memory
  capped so a malicious header cannot demand unbounded memory, bounded iterations/parallelism,
  bounded JSON size).

## Reasons

- Argon2id is the memory-hard, side-channel/GPU-resistant Password Hashing Competition winner and
  a current OWASP recommendation; memory cost is the main defense against parallel offline
  guessing.
- 256 MiB / t=3 is tractable (under a second) for interactive unlock on typical desktops while
  raising attacker cost far above PBKDF2-class KDFs.
- Storing parameters per wrapper enables transparent upgrades instead of format breaks or forced
  migration prompts.
- Binding the KDF config into wrapper AAD prevents a tampering attacker from swapping parameters
  to ease decryption attempts undetected.

## Consequences

- Startup/unlock requires significant memory transiently; low-memory systems may notice. The
  parameters are documented and can be raised in a future version via the upgrade mechanism.
- Because KDF config is public metadata, an attacker knows the cost parameters; that is inherent
  to password hashing.
- A successful unlock can rewrite the wrapper (KDF upgrade) in addition to unlocking, which is
  covered by integration tests (`TestKdfUpgrade`).
- Limit checks on archive headers must be kept aligned with the current production config.

## Alternatives rejected

- **PBKDF2-HMAC-SHA256** — weaker against GPU/ASIC attacks at comparable user cost.
- **Argon2i/Argon2d** — Argon2i has lower memory hardness; Argon2d has side-channel concerns in
  interactive use; Argon2id mixes both.
- **Hard-coded parameters with format break on change** — would strand existing vaults or require
  a migration dance; per-wrapper parameters plus upgrade-on-unlock is simpler and safe.
- **User-configurable KDF parameters** — invites users to weaken security and complicates
  support; parameters are chosen by the maintainers.
