# Architecture Decision Records

Each record captures one decision that shapes CipherNest's design. Records are immutable in
substance: when a decision changes, add a new record and mark the old one as superseded.

| ADR | Decision | Status |
|-----|----------|--------|
| [0001](0001-application-level-encryption-over-sqlcipher.md) | Application-level AES-256-GCM encryption on plain SQLite instead of SQLCipher | Accepted |
| [0002](0002-key-hierarchy-and-data-key-rotation.md) | VEK/DEK key hierarchy with contextual HKDF subkeys and online DEK rotation | Accepted |
| [0003](0003-argon2id-parameters-and-kdf-upgrade.md) | Argon2id v1 parameters (256 MiB, t=3, p=1) with upgrade-on-unlock | Accepted |
| [0004](0004-encrypted-backups-auto-snapshots-and-restore-journal.md) | `.cnbak` manual backups, `.cnauto` snapshots, and journaled restore with rollback | Accepted |
| [0005](0005-local-first-network-policy-and-opt-in-breach-check.md) | Offline by default; single opt-in HTTPS request for breach check | Accepted |
| [0006](0006-qt-image-reader-and-zxing-cpp-for-qr.md) | Qt image reader + zxing-cpp for local QR decoding; no Pillow | Accepted |
| [0007](0007-in-memory-throttling-without-offline-counter.md) | In-memory unlock throttling with no offline attempt counter | Accepted |
| [0008](0008-lock-cleanup-and-threat-boundary.md) | Best-effort lock cleanup and explicit unlocked-endpoint threat boundary | Accepted |
