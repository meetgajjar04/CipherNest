# ADR 0008 — Best-effort lock cleanup and explicit unlocked-endpoint threat boundary

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [THREAT_MODEL.md](../THREAT_MODEL.md), [SECURITY_LIMITATIONS.md](../SECURITY_LIMITATIONS.md), [SECURITY_ARCHITECTURE.md](../SECURITY_ARCHITECTURE.md)

## Context

CipherNest is written in Python with PySide6. When locking a vault, the application should drop
decrypted data from its own state and clear sensitive clipboard contents. However, Python's
memory management, string immutability, and Qt's internal buffers mean that an application
cannot guarantee every copy of a secret is erased from RAM. Also, while unlocked, an attacker
running code as the same user can read memory/keystrokes regardless of application behavior.

We must decide what lock actually does and how we communicate the boundary.

## Decision

- **On lock** (`controller.lock(reason)`): create a due auto-snapshot when applicable, then
  close the `UnlockedSession`: clear decrypted record/settings caches, close the clipboard
  guard (optionally clearing if the clipboard still holds our copied value), zeroize key byte
  buffers held by the key manager on a best-effort basis, discard the session, and drop the
  decrypted UI state (revealed fields hidden, item lists/page data cleared). Lock never raises
  to the UI.
- **Trigger paths:** manual (`Ctrl+L`, tray/menu), idle `SessionTimeout`, OS session lock and
  suspend events when enabled in encrypted settings, restore completion, and application exit.
- **Secrets are not logged**, generic errors are shown, and clipboard auto-clear uses a
  user-configurable timeout with equality checking so the app does not wipe unrelated clipboard
  content.
- **Threat boundary statement:** CipherNest protects data at rest (closed/locked vault, backups,
  attachments, exports at rest). It does not claim to protect an unlocked vault from same-user
  malware, keyloggers, debuggers, memory scraping, screen capture, or an administrator/root
  attacker, and does not claim full zeroization of all in-memory copies of secrets.
- Clipboard clearing, lock hooks, and key zeroization are implemented as best-effort mitigations
  and documented accordingly; there are no UI claims of full memory wipe.

## Reasons

- Promising more than Python/Qt can deliver would be misleading and dangerous for a security
  product.
- Clearing sessions, caches, UI reveals, and clipboard covers the meaningful, verifiable part of
  locking; key buffer zeroization reduces (but does not eliminate) lingering copies.
- Honest documentation lets users apply appropriate physical/endpoint security.

## Consequences

- Secrets may remain in process memory until freed/overwritten by Python or the OS; crash dumps,
  swap/hibernation, and debuggers are out of scope.
- Locking is synchronous from the UI's perspective and tested across manual, idle, OS-event,
  and restore paths.
- Future improvements (for example native memory handling or device-bound unlock) require
  explicit design review and new ADRs.

## Alternatives rejected

- **Claiming full memory zeroization** — not achievable with high-level Python/Qt; rejected as
  dishonest.
- **Attempting to block same-user malware with anti-debugging tricks** — fragile, invasive, and
  ineffective against a user-level attacker; rejected.
- **Requiring administrator privileges for the app** — increases attack surface and violates
  per-user install goals; rejected.
