# ADR 0005 — Offline by default; one opt-in HTTPS breach check

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md)

## Context

CipherNest is a local-first password manager with no accounts, telemetry, or cloud service.
One optional feature — checking whether passwords appear in known breaches via Have I Been Pwned
(HIBP) — inherently requires network access. We need a policy for network use and a privacy
design for that check.

## Decision

- The application is **offline by default**. No telemetry, update check, account sync, or
  analytics exists. Product code responsible for outbound requests is isolated to
  `services/breach.py`.
- The breach check is **disabled by default** in encrypted `VaultSettings`
  (`breach_check_enabled=False`). Enabling it requires an explicit confirmation dialog in
  Security Center; it only runs on explicit user action (`Check for breaches`).
- When enabled and run, only the **first 5 hex characters of each SHA-1(password)** are sent in
  k-anonymity range requests over HTTPS to the HIBP range API. Full password hashes, passwords,
  usernames, and item metadata are never sent; results are matched locally and cleared on
  recheck, navigation away, or lock.
- The network call is made off the UI thread and errors are surfaced as a safe fixed message
  without leaking item data.
- All other functionality (vault, generator, audit, authenticator, attachments, backups,
  import/export) performs no network I/O and works with networking disabled.

## Reasons

- Local-first privacy promise should be the default in both behavior and code structure.
- k-anonymity range queries are the established privacy-preserving way to use HIBP without
  sending secrets or full hashes.
- Explicit opt-in plus explicit run makes network side effects unsurprising and user-controlled.

## Consequences

- A breach check requires internet access and a trusted TLS stack (OS/Python TLS validation).
  Enterprise/air-gapped users can simply never enable it.
- HIBP availability and terms are third-party dependencies; failures degrade to a user-safe
  error message only.
- Security review/tests must verify that no secret or full hash leaves the device and that the
  check cannot run while disabled.

## Alternatives rejected

- **Always-on breach monitoring** — violates offline-by-default, adds background network traffic
  and surprise.
- **Sending full hashes or passwords** — unacceptable privacy exposure.
- **Bundling a static breach list** — huge, stale, and still sensitive to ship; the opt-in range
  API gives fresher results with minimal disclosure.
