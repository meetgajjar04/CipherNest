# CipherNest — Encryption Design

This document specifies every cryptographic construction used by CipherNest 1.0.0. Primitives are
provided by PyCA `cryptography` and `argon2-cffi`; no cryptographic algorithm is implemented by the
project except the RFC 6238 TOTP calculation (a standard MAC-based construction over `hmac`/`hashlib`,
validated against RFC test vectors) and container framing.

## 1. Primitives

| Purpose | Algorithm | Parameters |
|---------|-----------|------------|
| Password / recovery / backup passphrase KDF | Argon2id (`argon2.low_level.hash_secret_raw`, `Type.ID`, version 19) | v1: memory 262,144 KiB, time 3, parallelism 1, 32-byte output, 16-byte random salt |
| Authenticated encryption | AES-256-GCM (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) | 256-bit key, 96-bit nonce, 128-bit tag |
| Subkey derivation | HKDF-SHA256 (`cryptography` HKDF, 32-byte output) | purpose-specific `info`, contextual `salt` |
| Randomness | `secrets.token_bytes` / `os.urandom` | never `random` for security values |
| TOTP | RFC 6238 HMAC-SHA1/SHA-256/SHA-512 | 30 s default, 6 digits default (6–8 supported) |

KDF v1 benchmark on the build machine (Python 3.12.4, Windows 11 x64): 64 MiB/t=3/p=4 ≈ 0.07 s;
64 MiB/t=2/p=1 ≈ 0.10 s; 128 MiB/t=3/p=1 ≈ 0.30 s; **256 MiB/t=3/p=1 ≈ 0.70 s** (two-run mean).
256 MiB/t=3/p=1 was chosen for a ~0.7 s target: strong memory hardness with acceptable interactive
latency. The UI runs KDF work in a worker thread.

## 2. Versioned KDF Configuration

Stored as canonical JSON in each key wrapper and in each `.cnbak` header:

```json
{"algorithm":"argon2id","hash_len":32,"iterations":3,"memory_kib":262144,"parallelism":1,"salt_len":16,"version":1}
```

- `KdfConfig` validates algorithm (`argon2id`), integer bounds (memory 8 MiB–4 GiB, iterations 1–20,
  parallelism 1–16, hash_len 32, salt_len 16), and `version == 1`.
- Production code only creates wrappers/backups with `current_kdf_config()` (v1 parameters above).
- On successful unlock, if a wrapper's stored config differs from the current config, the same VEK (or
  recovery key path) is re-wrapped with the current config and a fresh salt/nonce, then the wrapper row
  is updated. KDF upgrades never reduce work; future config versions register as higher versions.
- An attacker changing parameters in the database cannot cause a weaker unlock of the original VEK:
  the wrapper's AAD includes the KDF config, and any parameter change yields a different KEK and GCM
  unwrap failure. Parameter downgrade protection for newly created wrappers is a code-level invariant
  (`new_kdf_config` is always the current policy; tests inject a fast config only explicitly).

## 3. Key Hierarchy

```
Master Password ──Argon2id(salt_p, KDF_p)──▶ KEK_p (ephemeral)
                                                │ AES-256-GCM, AAD(wrapper)
                                                ▼
Recovery Key ─────Argon2id(salt_r, KDF_r)──▶ KEK_r ──wraps──▶ VEK (32 random bytes, root)
                                                               │
                      ┌────────────────────────────────────────┼─────────────────────┐
                      │ HKDF(salt=vault_id, info="key-wrap")   │ HKDF(info="settings")│
                      ▼                                        ▼                     │
              KWK (wrap key) ──wraps DEK(s)──▶ DEK (32 random bytes)     Settings key ──▶ vault_settings ciphertext
                                                       │
                          ┌────────────────────────────┴─────────────────────────┐
                          │ HKDF(salt=vault_id, info="records")                  │ HKDF(salt=file_salt, info="attachments|…")
                          ▼                                                      ▼
                  Record AES-256-GCM key                                  per-file attachment key
```

- **VEK (Vault Encryption Key)** is stable for the life of the vault. Changing the master password,
  regenerating the recovery key, or resetting via recovery only rewraps the VEK; data is not
  re-encrypted. Both password and recovery wrappers protect the same VEK.
- **DEK (Data Encryption Key)** is a random 256-bit key used to derive record keys and attachment keys.
  It is wrapped in `vault_keys` by the key-wrapping key derived from VEK. The active DEK ID is stored in
  `vault_meta.active_dek_id`. During rotation, old and new DEKs coexist until migration completes.
- **Why an extra DEK layer?** Rotating the VEK would require re-wrapping it under the recovery key,
  whose KEK cannot be derived without the recovery key. Keeping a stable VEK and rotating DEKs allows
  data-key rotation with only the master password, keeps the recovery key valid, and supports
  crash-safe staged re-encryption. This is a standard envelope-encryption hierarchy.
- **HKDF context**: `salt = vault_id` for vault-level subkeys; `info` strings are fixed ASCII labels
  `CipherNest/v1/<purpose>`. Attachment keys use the random per-file salt and include vault ID,
  attachment ID, and key ID in `info`, binding the key to that file.
- **Key IDs** are random UUIDv4 strings, distinct from key material. They are not secret.

## 4. Key Wrappers (Password and Recovery)

Table `key_wrappers` row: `wrapper_id` (`password` or `recovery`), `purpose` (same value), `kdf_json`,
`salt` (16 random bytes), `nonce` (12 random bytes), `wrapped_key` (48 bytes = 32-byte VEK + 16-byte
tag), `created_at`, `updated_at`.

```
KEK = Argon2id(secret_bytes, salt, KdfConfig)
AAD = UTF-8(canonical_json({
        "format": 1,
        "kdf": KdfConfig,
        "purpose": "password" | "recovery",
        "vault_id": "<uuid>",
        "wrapper_id": "password" | "recovery"
      }))                       # sorted keys, compact separators
wrapped_key = AESGCM(KEK).encrypt(random_12_byte_nonce, VEK, AAD)
```

- Password secret bytes: the exact Unicode string encoded as UTF-8 (length 12–1024 characters). No
  case-folding or whitespace stripping; passwords are taken literally.
- Recovery secret bytes: canonical recovery key string (52 Base32 characters, uppercase, no separators)
  after normalization. See §5.
- Unwrap: derive KEK → `AESGCM(KEK).decrypt(nonce, wrapped_key, AAD)` → 32-byte VEK. Authentication
  failure is reported as generic invalid credentials.
- Each wrapper has its own salt and nonce. Changing password, regenerating recovery, or KDF upgrade
  always uses a fresh random salt and nonce.
- `format_version` (vault meta) = 1. Unknown wrapper formats are rejected.

## 5. Recovery Key

- Generate `raw = secrets.token_bytes(32)` (256 bits).
- Encode with RFC 4648 Base32 (`A–Z`, `2–7`), no padding: 52 characters; display as 13 groups of 4
  separated by hyphens for readability (e.g. `ABCD-EFGH-...`).
- Normalization for input: remove ASCII whitespace and hyphens, uppercase. Must be exactly 52
  characters and valid Base32; decode must produce exactly 32 bytes. Invalid input raises a generic
  invalid-recovery-key error.
- Wrapping uses the same Argon2id + AES-GCM construction as the password wrapper, with purpose and
  wrapper ID `recovery`. The raw key is never stored; only the wrapper ciphertext is.
- Recovery key security: 256 bits of entropy; guessing infeasible. Anyone possessing both the vault
  and the recovery key can decrypt the vault, so it must be stored offline, separately from backups.
- Regeneration invalidates the old recovery key only for the current vault; old backups keep their
  original wrapper rows.

## 6. DEK Wrapping

```
KWK = HKDF-SHA256(ikm=VEK, salt=uuid_bytes(vault_id), info=b"CipherNest/v1/key-wrap", length=32)
AAD_dek = UTF-8(canonical_json({
           "format": 1, "key_id": "<uuid4>", "purpose": "dek", "vault_id": "<uuid>"}))
wrapped = AESGCM(KWK).encrypt(random_12_byte_nonce, DEK, AAD_dek)   # 48 bytes stored in vault_keys
```

Unwrap verifies GCM tag with AAD; unknown/removed key ID is an integrity error. During rotation, the old
DEK remains in `vault_keys`; once no `records.key_id` or `attachment_blobs.key_id` references it, it can
be deleted.

## 7. Record Encryption

Plaintext payload: canonical UTF-8 JSON of `VaultRecord` (`sort_keys=True`, compact separators,
`ensure_ascii=False`). It contains all sensitive fields: title, username, password, URL, notes, TOTP
config/secret, card/identity values, body, tags, favorite flag, custom fields, attachment descriptors,
timestamps, and ID. No sensitive metadata is left in SQL columns.

```
record_key = HKDF-SHA256(ikm=DEK(key_id), salt=uuid_bytes(vault_id), info=b"CipherNest/v1/records", length=32)
nonce      = secrets.token_bytes(12)                      # fresh for every encryption
AAD        = ASCII("CipherNest|record|1|<vault_id>|<record_id>|<key_id>")
ciphertext = AESGCM(record_key).encrypt(nonce, payload_json, AAD)
```

Stored row (`records`): `id` (UUID), `key_id`, `format_version=1`, `nonce`, `ciphertext`.

Decrypt checks: nonce length 12, ciphertext size ≤ `MAX_RECORD_JSON_BYTES + 16` (8 MiB + 16),
`format_version == 1`, key ID known, GCM tag valid with the exact AAD, plaintext JSON within the
8 MiB limit, Pydantic validation, and `payload.id == record_id`. Any mismatch raises
`IntegrityError`/`AuthenticationError` and the record is not shown as valid. Swap/replay of a row to another ID fails AAD; replay of an older ciphertext *under the same ID
and key* is not detectable without a local freshness anchor (documented rollback limitation).

## 8. Vault Settings Encryption

```
settings_key = HKDF-SHA256(VEK, salt=uuid_bytes(vault_id), info=b"CipherNest/v1/settings", length=32)
nonce        = secrets.token_bytes(12)
AAD          = ASCII("CipherNest|vault-settings|1|<vault_id>")
ciphertext   = AESGCM(settings_key).encrypt(nonce, canonical_json(VaultSettings), AAD)
```

Stored in `vault_settings` (single row id=1, format_version=1, nonce, ciphertext). Settings are keyed
from the stable VEK, so DEK rotation does not require rewriting them. Setup writes the default
`VaultSettings` row in the same transaction as the wrappers; `SettingsService.load()` also writes
defaults if the row is absent on a later unlock.

## 9. Attachment Container `.cnatt`

Binary layout (big-endian):

| Offset | Size | Field |
|--------|------|-------|
| 0 | 6 | magic `CNATT\x01` |
| 6 | 4 | chunk size (1,048,576) |
| 10 | 8 | plaintext size (bytes) |
| 18 | 32 | random per-file salt |
| 50 | 36 | key ID (UUID ASCII) |
| 86 | … | chunks: each plaintext chunk + 16-byte GCM tag |

```
file_key  = HKDF-SHA256(ikm=DEK(key_id), salt=file_salt,
                        info=ASCII("CipherNest/v1/attachments|<vault_id>|<attachment_id>|<key_id>"),
                        length=32)
chunks    = max(1, ceil(plaintext_size / chunk_size))
nonce_i   = b"\x00\x00\x00\x00" + be64(i)           # 12 bytes, unique per file key
AAD_i     = header_bytes + ASCII("|chunk|<i>|final|<0|1>")
ct_i      = AESGCM(file_key).encrypt(nonce_i, chunk_i, AAD_i)
```

- Every file has a new random 32-byte salt → unique file key, and counter nonces never repeat under
  that key. Header bytes are included in every chunk AAD, binding magic/version/chunk size/plaintext
  size/salt/key ID.
- Expected file size = `86 + plaintext_size + 16 * chunks`. Decrypt validates magic, version, chunk
  size, key ID, plaintext size ≤ 250 MiB, expected ciphertext size, and every chunk tag before writing
  that chunk to a hidden `.<name>.part-<hex>` sibling of the user's destination, which is atomically
  renamed into place only after the final chunk authenticates; any failure deletes the partial output.
  Plaintext therefore exists on disk only at an explicit export destination (and briefly in its
  hidden sibling while the export is running).
- Truncation removes chunks → size mismatch or missing final chunk tag; extension adds bytes → size
  mismatch; reordering/swapping chunks → index/final flag in AAD and nonce mismatch; header edits →
  AAD/tag failure; wrong DEK → key derivation differs → tag failure. Empty file is one 16-byte tag-only
  chunk with final flag 1.
- Encryption reads the source in 1 MiB chunks, writes `.tmp-<uuid>` ciphertext in the attachments
  directory, fsyncs and atomically renames to `<attachment_uuid>.cnatt`. Plaintext is never written
  to a disk temp file by CipherNest during attachment import or rotation.

## 10. Manual Encrypted Backup `.cnbak`

Outer container (big-endian):

| Offset | Size | Field |
|--------|------|-------|
| 0 | 8 | magic `CNBAK001` |
| 8 | 4 | chunk size (1,048,576) |
| 12 | 8 | plaintext archive size |
| 20 | 16 | random KDF salt |
| 36 | 4 | random nonce prefix |
| 40 | 2 | KDF JSON length (≤ 4096) |
| 42 | n | KDF config JSON |
| 42+n | … | chunks: ciphertext+tag |

```
backup_key = Argon2id(backup_passphrase_utf8, salt, KdfConfig_from_header)
nonce_i    = prefix(4 bytes) + be64(i)
AAD_i      = header_bytes + ASCII("|chunk|<i>|final|<0|1>")
chunks     = max(1, ceil(plaintext_size / chunk_size))
```

- A new random 16-byte salt per backup means a fresh `backup_key` even if the same passphrase is
  reused; the random 4-byte prefix plus counter guarantees unique nonces within that key. Salt/header
  are authenticated via the chunk AAD.
- Decrypt validates all bounds (KDF JSON, chunk size, plaintext size limit ≤ 8 GiB, expected file size)
  before allocating output, derives the key, authenticates every chunk, and only then exposes the
  decrypted ZIP archive to restore validation. Truncation/extension/tamper/wrong passphrase fail
  authentication with a generic error.
- The plaintext ZIP is created in a private staging directory and contains only already-encrypted
  database/attachments plus a manifest (`format`, `version`, `created_at`, `app_version`, `vault_id`,
  `kind`, and per-file `path`,`size`,`sha256`). It never contains decrypted vault fields. The staging
  ZIP is removed in `finally`.
- Backup passphrase policy: 12–1024 characters, zxcvbn score ≥ 3. It is independent of the master
  password, never stored, and not recoverable.

## 11. Automatic Snapshots `.cnauto`

A `.cnauto` file is the plaintext ZIP described above (`kind="auto"`) created from a consistent SQLite
snapshot + current `.cnatt` files + hashed manifest. No extra encryption layer is applied because the
contents are already encrypted; it is protected exactly by the vault's password/recovery wrappers and
data-key encryption. Restore validation is identical to manual backups. See
[BACKUP_AND_RECOVERY.md](BACKUP_AND_RECOVERY.md) for lifecycle and limits.

## 12. Data-Key Rotation

1. Re-authenticate the master password (unwrap VEK and compare active wrapper).
2. Generate new `key_id = uuid4()` and `DEK_new = secrets.token_bytes(32)`; wrap under VEK; insert
   `vault_keys` row and update `vault_meta.active_dek_id` in one transaction.
3. For each record: decrypt with its stored `key_id` (old or new DEK) → re-encrypt with new DEK under
   new random nonce and AAD including new key ID → update row (`key_id`, nonce, ciphertext) in a
   transaction. On crash, some rows use old DEK, some new; both keys exist and unlock can read all.
4. For each attachment row/file: stream-decrypt each chunk with the old file key and re-encrypt it in
   memory under the new DEK/key ID with a fresh file salt, writing only ciphertext to a
   `.tmp-<uuid>` sibling; fsync and atomically replace the `.cnatt` file, then update
   `attachment_blobs.key_id` and `ciphertext_size` in a transaction. No plaintext is written to
   disk. The attachment descriptor stays stable (key ID and salt are read from the file header).
   A crash leaves either the old or the new complete file (atomic replace), and both DEKs remain
   available. Re-running rotation skips files whose header already carries the new key ID.
5. Settings require no change (VEK-keyed).
6. Delete every non-active DEK row only when no `records.key_id`/`attachment_blobs.key_id` references
   it. Foreign keys (`ON DELETE RESTRICT`) enforce this.
7. If rotation is interrupted, the next unlock still works because all needed DEKs are wrapped in
   `vault_keys`; the user can run rotation again, which migrates remaining rows and cleans old keys.

On rotation completion the VEK, password wrapper, and recovery wrapper are unchanged.

## 13. Locking and Key Material Lifetime

- Key material is held in `bytearray` in `KeyManager`; `lock()` overwrites buffers with zeros,
  clears the DEK cache and VEK, and marks the manager locked. Accessors raise `VaultLockedError`.
- `VaultService.clear()` drops the decrypted record cache and any search state; UI clears widgets and
  model contents. Clipboard manager clears a still-owned copied secret.
- KEKs are ephemeral locals inside auth methods and are not stored in `KeyManager`.
- Python/Qt memory copies cannot be guaranteed erased; see SECURITY_LIMITATIONS §4.

## 14. Security Rationale and Edge Cases

- **No nonce reuse:** wrappers/settings/records use fresh 96-bit random nonces under keys with limited
  lifetime; attachment/backup chunk nonces are deterministic counters under per-file/per-backup keys
  with random salt/prefix. Random 96-bit collision risk per key is negligible (≤ 2⁻⁹⁶ per pair; a
  vault would need ~2⁴⁸ records under one key for a significant birthday bound).
- **AAD everywhere:** prevents cross-context substitution (password vs recovery wrapper, record swap,
  settings swap between vaults, attachment chunk reorder/truncation, backup chunk manipulation).
- **Minimal parsing before authentication:** encrypted payloads are not JSON-parsed/validated until
  GCM authentication succeeds, except bounded size checks; archive headers are bounded before KDF.
- **Envelope layers are standard:** Argon2id → AES-GCM key wrapping → HKDF → AES-GCM data encryption.
  No novel primitive or mode.
- **Versioning:** magic strings/KDF version/format columns permit future v2 formats; unknown versions
  are rejected rather than guessed. Old vaults can be upgraded explicitly by future releases.
- **No cryptographic erasure of old ciphertext:** rotation rewraps/encrypts current data; old
  DB/backups still decrypt with the VEK/password/recovery of their time. Documented.
