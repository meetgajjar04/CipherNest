# ADR 0007 — In-memory unlock throttling without an offline attempt counter

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [AUTHENTICATION_FLOW.md](../AUTHENTICATION_FLOW.md), [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md)

## Context

Failed unlock attempts should not be freely brute-forceable through the UI, yet an attacker who
possesses `vault.sqlite3` can copy it and guess offline without CipherNest's involvement. The
design must decide where throttling lives and be honest about what it prevents.

## Decision

- `AuthThrottle` tracks consecutive failed attempts **in memory only** in the running process.
  It allows two free attempts; from the third failure onward it imposes incremental delays
  (1, 2, 4, 8, 16, then capped at 30 seconds), raising `ThrottleError` with the wait time. A
  successful unlock or process reset (for example `AuthThrottle.reset()` on credential changes)
  clears the counter.
- Delays are enforced in `AuthService.unlock` (and the recovery/reset credential paths through
  the service's throttle checks) before credential verification; the clock is injectable for
  tests.
- Unlock failures record a non-secret `unlock_failure` event with the method only, and show a
  generic "Incorrect master password or damaged vault." (or recovery equivalent) message.
- There is **no persistent lockout counter** in the vault: it would not stop an offline copy and
  would add a denial-of-service vector (an attacker or bug locking out the legitimate owner).
- Documentation states clearly that throttling slows interactive guessing in the app; it does not
  prevent offline brute force, for which Argon2id parameters are the defense.

## Reasons

- Honest threat model: an offline counter in a user-writable file is trivially reset by an
  attacker with the file, so it provides little real protection.
- Avoids permanent lockout/DoS from failed attempts or a crashed process.
- Deterministic clock injection makes backoff logic straightforward to test.

## Consequences

- Restarting the application clears backoff; this is documented behavior.
- An attacker interacting only through the UI is rate-limited but can still run a few attempts
  per process; Argon2id cost (~0.7 s) adds to the per-attempt cost.
- Integration tests cover incremental delays and the 30-second cap.

## Alternatives rejected

- **Persistent attempt counter in the vault** — easily reset by copy/restore or file edit and
  risks lockout; rejected as security theater.
- **OS-level/network licensing or account lockout** — incompatible with offline local-first
  design.
