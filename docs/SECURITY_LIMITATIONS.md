# CipherNest — Security Limitations

CipherNest is designed to protect vault data **at rest** when a database, attachment, or backup falls
into the wrong hands. It is not a defense against a compromised endpoint while the vault is unlocked.
This document states the limits plainly so users and reviewers can make informed decisions.

## 1. Three Distinct Security Situations

| Situation | What CipherNest provides | What it cannot provide |
|-----------|--------------------------|------------------------|
| **Encrypted data at rest** (app closed or vault locked; disk/DB/backups stolen) | Strong confidentiality and integrity through Argon2id + AES-256-GCM; recovery key wraps the same root key; tamper/truncation is detected. | Protection from a weak master password, unlimited offline guessing, metadata analysis, or physical destruction of all copies/backups. |
| **Unlocked application on a trustworthy OS** | Secrets decrypted only in memory; hidden-by-default fields; guarded clipboard; auto-lock; OS session lock/suspend hooks; no plaintext at rest; no network by default. | Perfect memory hygiene, protection from shoulder surfing, or protection from OS clipboard history / cloud clipboard. |
| **Compromised OS, same-user malware, admin/root, keyloggers, debuggers** | At-rest encryption still protects data copied while the vault is locked or closed (subject to password strength). Auto-lock/clipboard timeouts shrink exposure. | **Nothing can make an unlocked vault safe from malware controlling the OS.** Passwords typed can be keylogged, memory can be read, UI can be captured, and the app binary can be replaced. |

## 2. Endpoint Compromise While Unlocked

If malware runs as the same user, it can:

- read process memory (including the VEK, DEKs, and decrypted records);
- intercept keyboard input or paste operations (master password, recovery key, secret fields);
- take screenshots or use accessibility APIs to read displayed values;
- poll the clipboard before the timeout clears it;
- modify the running application or its files;
- wait for the vault to unlock and copy the database after decrypting through the UI.

Mitigations that reduce (not eliminate) exposure: master password/recovery never stored; fields masked
by default; explicit reveal; clipboard auto-clear; idle auto-lock; lock on OS session lock/suspend;
minimal plaintext lifetime; no secrets in logs. **Do not treat an unlocked CipherNest window as safe on
a machine you believe is infected.**

## 3. Administrator/Root and Kernel-Level Attackers

An administrator/root attacker can read any process memory, install kernel drivers, replace the
executable, disable protections, and image the disk. CipherNest does not require or request admin
privileges for ordinary use, which limits its own footprint, but it cannot defend against this
attacker. If an admin attacker only obtains an old disk image/database copy, at-rest encryption still
applies subject to master-password strength.

## 4. Memory Erasure Is Best-Effort in Python

Python strings and Qt widget internals are immutable/allocated by the runtime. CipherNest:

- stores key material in mutable `bytearray` objects where practical and overwrites them on lock;
- clears service caches and record dicts on lock;
- clears UI models/fields when switching to the lock screen;
- avoids writing secrets to logs or temp files.

It **cannot guarantee** that copies do not remain in allocator arenas, garbage-collected objects,
Qt's internal caches, swap files, hibernation images, crash dumps, or clipboard history. Memory
zeroization claims would be misleading. Full-disk encryption and disabling swap/hibernation or crash
dumps for highly sensitive environments are OS-level controls outside this app.

## 5. Offline Brute-Force and Weak Secrets

Argon2id (256 MiB, t=3, p=1) makes each guess expensive, but:

- it cannot make a weak master password strong;
- an attacker with GPUs/ASICs can try many guesses; the cost scales with their resources;
- the UI password policy (≥12 characters, zxcvbn score ≥3) is a heuristic, not a proof of strength;
- a stolen vault can be attacked offline without triggering the app's **in-memory** rate limiting.

The in-memory attempt throttle only slows interactive guessing in the running app. It is not stored
and provides no offline protection. CipherNest does not claim otherwise.

The 256-bit recovery key is not guessable by brute force; its security depends on the user storing it
offline and not exposing it. The recovery key unwraps the same root key and is a full equivalent
credential — anyone who has it and the vault can decrypt the vault.

## 6. Data Loss and Unrecoverable Situations

- **Forgotten master password** → recover with the recovery key or reset a new master password. Without
  the recovery key, data cannot be decrypted unless an old wrapper/password remains valid in an old copy.
- **Lost recovery key and forgotten password** → vault data is permanently unrecoverable. There is no
  backdoor, escrow, support override, or key recovery service.
- **Lost/corrupted vault and no backup** → unrecoverable.
- **Corrupted backup** → rejected; other backups may work. Backups should be verified periodically.
- **Forgotten backup passphrase** → `.cnbak` cannot be decrypted; there is no recovery mechanism for
  the backup passphrase. The vault master password and recovery key do not decrypt `.cnbak` directly.
- **Master password changed** → old password no longer unwraps the current vault. Copies of the old
  database/backups made *before* the change still open with the old password; changing the password
  does not retroactively re-encrypt old copies.
- **Recovery key regenerated** → old recovery key stops working for the current vault; old backups
  retain the wrappers they were created with.
- **Data-key rotation** → re-encrypts current data under a new DEK; old snapshots/backups retain old
  DEKs wrapped by the VEK, so the vault password/recovery key can open them. Rotation is not a remote
  wipe.
- **Restoring on another computer** → works with the master password or recovery key from that backup.
  Device-bound unlock is not implemented in 1.0.

## 7. Deleted Data and Storage Remnants

- CipherNest stores only ciphertext of records/attachments. Deleting a record removes its rows and
  attachment files; SQLite `secure_delete=ON` and WAL checkpointing reduce residues.
- SSDs with wear leveling, copy-on-write filesystems, filesystem snapshots, Volume Shadow Copies,
  backups, and sync clients may retain copies. Because those copies are ciphertext, confidentiality
  still relies on the encryption; however, anyone who later obtains a valid password/recovery key or a
  copy of the root VEK can decrypt retained ciphertext.
- **Changing the master password rewraps the same root VEK** (fast, recovery stays valid). A retained
  old database copy plus the old password can still decrypt that old copy. To make old ciphertext
  copies undecryptable, you would need a new root key and no old wrappers, which would break recovery
  continuity; CipherNest does not offer retroactive shredding of copies it does not control.
- UI attachments are written to user-chosen export locations in plaintext by explicit user action;
  the app cannot delete copies made by other software.

## 8. Metadata Leakage

Even with encrypted payloads, an attacker with the database/backups learns approximate information:

- number of records, record IDs (random UUIDs), per-record ciphertext sizes, and which DEK epoch
  encrypted each row;
- number of attachments, their ciphertext sizes (≈ plaintext size + 86-byte header + 16 bytes per
  MiB chunk), and which record UUID owns them (foreign key relation);
- backup existence, creation timestamps, filenames, and sizes;
- KDF algorithm/parameters and random salts, wrapper update times, schema version, app version;
- informational security event types/timestamps and counts (e.g., unlock failures, backup created);
- plaintext preferences (theme, tray/autostart flags, last auto-backup timestamp).

Titles, usernames, URLs, passwords, notes, tags, favorite flags, TOTP secrets, card/identity values,
attachment filenames, and backup contents are not exposed in plaintext. Search is performed in memory
after decrypting records, not in SQL.

## 9. Automatic Snapshots vs. Manual Encrypted Backups

- `.cnauto` automatic snapshots are ZIP archives containing a consistent **already encrypted** DB
  snapshot and encrypted attachment files plus a SHA-256 manifest. They are convenient for recovering
  from file loss/corruption on the same device but:
  - add **no independent passphrase** — anyone who steals them gets the same offline attack surface as
    the database;
  - are not individually authenticated as a whole; integrity relies on each record's GCM tag, manifest
    hashes (which an attacker can also modify), and validation at restore/unlock. Tampering can cause
    restore/unlock failure or denial of service, but cannot expose plaintext;
  - do not protect against an attacker who replaces the snapshot with an attacker-controlled vault;
  - are written to the backup directory, which may make them accessible to anyone who can read that
    directory (use private permissions/full-disk encryption).
- `.cnbak` manual encrypted backups add Argon2id + chunked AES-GCM with a separate backup passphrase.
  Use them for off-device backups. The backup passphrase must be strong and stored separately from the
  backup; losing it makes the backup unrecoverable.

## 10. Optional Breach Check Privacy

When (and only when) the user enables the setting and explicitly runs a check:

- CipherNest sends the first five hex characters of SHA-1(password) to `api.pwnedpasswords.com` over
  HTTPS with `Add-Padding: true`.
- The remaining hash and password never leave the machine.
- The external service (and anyone observing traffic) can see the client's IP address and the 5-char
  prefix; HIBP k-anonymity is designed so the prefix matches many hashes, but it is not zero knowledge.
- Network availability, TLS trust, and the accuracy of HIBP data are outside CipherNest's control.
- Breach results are advisory and not persisted. The feature is off by default and never runs in the
  background.

## 11. Linux Platform Caveats

- Lock-on-session-lock and suspend handling use desktop D-Bus services
  (`org.freedesktop.ScreenSaver`, `org.freedesktop.login1.PrepareForSleep`) when present. Some desktop
  environments, Wayland compositors, or minimal window managers may not expose them; in that case only
  inactivity auto-lock and manual lock apply. Linux hooks are implemented best-effort and are not
  validated across every distribution/desktop.
- File permission bits are enforced on POSIX, but ACLs, backup tools, and home-directory permissions
  remain the user's responsibility.
- Tray support depends on a StatusNotifier/AppIndicator host.
- Linux packages (AppImage script, Flatpak manifest, desktop entry) are provided; the 1.0.0 build
  was produced and smoke-tested on Windows only. Build/run instructions for Linux are in
  [LINUX_BUILD.md](LINUX_BUILD.md); validate the produced AppImage on your target distribution.

## 12. Other Limits

- **No code signing / reproducible build** in 1.0.0; verify hashes of release artifacts.
- **No independent third-party security audit** has been completed. Automated tests reduce but do not
  eliminate implementation risk.
- **No plausible deniability**: the database clearly looks like a vault database, and the app's
  presence is visible.
- **No secure deletion guarantees** on flash/COW storage or external backups.
- **No protection from a malicious dependency or compiler** in the supply chain; audits and review
  reduce risk only.
- **Clipboard and OS integrations**: Windows clipboard history/cloud clipboard may retain copied
  secrets; password fields on screen may be captured by screen recorders.
- **Plaintext exports** (CSV/JSON) intentionally bypass encryption at the user's request after
  re-authentication; any copy of the exported file is unprotected. CipherNest warns explicitly and
  never performs exports automatically.
- **Database rollback**: an attacker can replace the current database with an older copy; GCM detects
  tampering within a copy, not arbitrary freshness across copies.

## 13. What Would Improve These Limits

- Full-disk encryption, OS hardening, endpoint detection, and not using the vault on untrusted machines.
- Strong, unique master password stored only in the user's memory and a secure offline recovery key.
- Regular verified `.cnbak` backups stored offline with a separate strong passphrase.
- Code signing, reproducible builds, and an independent security audit.
- Optional hardware-backed key storage or FIDO2 unlock (future roadmap).
- Linux desktop validation across target distributions and Flatpak/AppImage signing (roadmap).

If you discover a vulnerability, follow [SECURITY.md](../SECURITY.md). Do not include real vault
data or secrets in reports.
