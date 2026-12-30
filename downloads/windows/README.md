# CipherNest for Windows — direct repository downloads

This folder holds a **fresh local unsigned 1.0.1 (Beta) build** made from `main` commit `0816dd0`
(same product code as tag `v1.0.1`). They are committed here so the files can be browsed and
downloaded directly from the repository. Because this is a separate build, the hashes below
**differ from the workflow-built assets attached to the
[CipherNest 1.0.1 (Beta) GitHub Release](https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1)**;
those release attachments remain available and canonical for the tagged release.

| File | Size (bytes) | SHA-256 |
|------|-------------:|---------|
| `CipherNest-1.0.1-Setup.exe` | 37,373,349 | `74ebd9b97027c76f649b466c5f92f84c16887f2a4e79eb20723a3baac85e7b8e` |
| `CipherNest-1.0.1-windows-x64-portable.zip` | 53,203,299 | `a908a84ddb6a6a6bb0b2c0bd59a894f59f2bf8e1c4548e46941b82571a591f25` |
| `SHA256SUMS-windows-x64.txt` | 201 | `fc3276e0dc48c0d45bc6a3caf8a10b1d69322126e978bdb135a4b2fe24c66b95` |

The checksum file's listed size/hash are for the raw file on GitHub (LF line endings). A Windows
Git checkout may give the same text file CRLF endings, which only changes that text file's own hash —
the two artifact hashes inside it are unaffected and are the ones that matter for verification.

## Use

- **Installer:** `CipherNest-1.0.1-Setup.exe` — per-user install for Windows 10/11 x64
  (no administrator rights needed). It reports `NotSigned`, so SmartScreen / "Unknown Publisher"
  warnings are expected.
- **Portable:** `CipherNest-1.0.1-windows-x64-portable.zip` — extract any folder and run
  `CipherNest.exe`.
- Uninstalling leaves vault data in `%LOCALAPPDATA%\CipherNest` (or `CIPHERNEST_DATA_DIR`).

Verify before running (in PowerShell, from this folder):

```powershell
Get-FileHash -Algorithm SHA256 .\CipherNest-1.0.1-Setup.exe
Get-FileHash -Algorithm SHA256 .\CipherNest-1.0.1-windows-x64-portable.zip
Get-Content .\SHA256SUMS-windows-x64.txt
```

Both hashes must match the checksum file. This is an **unsigned beta**: it protects vault data at
rest but cannot protect an unlocked vault from malware, keyloggers, or an administrator on a
compromised machine. Local build verification: both artifacts hash-matched the checksum file;
portable zip extraction (293 entries), `--version` (`CipherNest 1.0.1`, exit 0), and GUI
launch/close exited 0; silent per-user install exited 0 (266 files, HKCU `DisplayVersion=1.0.1`),
installed `--version`/GUI passed, and silent uninstall exited 0 while preserving isolated vault
data. See [docs/WINDOWS_BUILD.md](../../docs/WINDOWS_BUILD.md) and
[docs/SECURITY_LIMITATIONS.md](../../docs/SECURITY_LIMITATIONS.md).
