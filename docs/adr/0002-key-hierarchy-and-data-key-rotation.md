# ADR 0002 — VEK/DEK key hierarchy with contextual HKDF subkeys and online key rotation

- **Status:** Accepted
- **Date:** 2026-12-26
- **Related:** [ENCRYPTION_DESIGN.md](../ENCRYPTION_DESIGN.md), [SECURITY_ARCHITECTURE.md](../SECURITY_ARCHITECTURE.md)

## Context

The vault needs (a) master-password and recovery-key credentials that can change independently,
(b) separate encryption keys for records, attachments, and settings, and (c) a way to rotate the
key that protects user *data* without re-encrypting everything under a new password, and without
losing data if the process crashes mid-rotation.

## Decision

Use a two-tier key hierarchy:

1. **Root VEK** — a random 32-byte vault encryption key generated at setup.
2. **Key wrappers** — the VEK is wrapped with AES-256-GCM under a KEK derived by Argon2id from
   either the master password (`password` wrapper) or the recovery key (`recovery` wrapper).
   Both wrappers wrap the same VEK; either credential unlocks the vault. Changing the password
   rewrites only the `password` wrapper; regenerating recovery rewrites only the `recovery`
   wrapper.
3. **DEKs** — the unlocked VEK derives a key-wrapping key via HKDF-SHA256
   (`CipherNest/v1/key-wrap`); each random 32-byte data encryption key (DEK) is stored wrapped in
   `vault_keys`. One DEK is active at a time.
4. **Subkeys** — the active DEK derives purpose keys via HKDF-SHA256 with fixed domain-separated
   info strings: `CipherNest/v1/records`, `CipherNest/v1/settings`, `CipherNest/v1/attachments`
   (the attachment-key derivation additionally binds the 32-byte file salt, vault ID, attachment
   ID, and key ID).
5. **AAD binding** — every AES-256-GCM operation authenticates canonical context: wrapper AAD
   binds format, KDF config, purpose, vault ID, and wrapper ID; record AAD binds vault ID, record
   ID, and key ID; settings AAD binds vault ID; attachment chunks bind the 86-byte file header
   plus chunk index and final flag.
6. **Rotation** — rotating the data key generates a new DEK, wraps and registers it, switches the
   active key, and re-encrypts every record and attachment under the new key. Old keys remain
   until their reference count reaches zero and are then removed from the key manager and
   database.

## Reasons

- **Independent credential lifecycle.** Password change, recovery regeneration, and data-key
  rotation are separate operations with separate blast radii. A forgotten password can be reset
  with the recovery key without touching data keys.
- **Separation of duties per object.** Records, settings, and each attachment use distinct
  derived keys; a compromise or nonce issue in one purpose does not cross to another.
- **Nonce-respecting rotation.** Attachments get per-attachment derived keys, so fresh random
  12-byte nonces per chunk stay safe even for very large files.
- **Crash tolerance.** A newly rotated DEK is persisted as active before re-encryption begins;
  records/attachments track their key ID and old keys are removed only once unreferenced, so an
  interrupted rotation can still decrypt remaining old-key data with the persisted old key.
- **Auditable context binding.** Contextual AAD makes ciphertext swapping across records, vaults,
  attachment chunks, or KDF configurations fail authentication.

## Consequences

- Wrappers carry `kdf_json` in plaintext and bind it in AAD, so KDF upgrades require a wrapper
  rewrap (implemented as upgrade-on-successful-unlock).
- Rotation is O(records + attachments) and rewrites the whole vault; it is an explicit,
  password-confirmed, non-cancellable maintenance action.
- The VEK remains stable across DEK rotation; anyone who retains an old wrapped-VEK copy and a
  credential could still unwrap the VEK, but old DEKs are removed so old ciphertext alone is not
  enough.
- Settings are re-encrypted after rotation because their key derives from the active DEK.

## Alternatives rejected

- **Single key for all data** — simpler, but rotation would rewrap credentials and there would
  be no per-purpose separation; attachment key/nonce policy would be harder to scale.
- **Deriving the VEK directly from the password** — changing the password would require
  re-encrypting the whole vault and a recovery-key change would be coupled to data keys.
- **Offline/background rotation** — adds concurrency and state-machine complexity without a
  user-facing need; explicit online rotation with a locked safety flow is easier to verify.
