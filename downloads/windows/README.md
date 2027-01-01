# CipherNest for Windows — direct repository downloads

This folder holds a **fresh local unsigned 1.0.1 (Beta) build** made from `main` after commit
`0816dd0` (same product code as tag `v1.0.1`; the installer was rebuilt on 2027-01-01 with the
opt-in uninstaller data-removal option described below). They are committed here so the files can
be browsed and downloaded directly from the repository. Because this is a separate build, the hashes
below **differ from the workflow-built assets attached to the
[CipherNest 1.0.1 (Beta) GitHub Release](https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1)**;
those release attachments remain available and canonical for the tagged release (their uninstaller
predates the data-removal option).

| File | Size (bytes) | SHA-256 |
|------|-------------:|---------|
| `CipherNest-1.0.1-Setup.exe` | 37,376,923 | `dc311603658dd5594ce4e00a95042050baec8caf085c576b5a68f81dd99b3c88` |
| `CipherNest-1.0.1-windows-x64-portable.zip` | 53,203,299 | `a908a84ddb6a6a6bb0b2c0bd59a894f59f2bf8e1c4548e46941b82571a591f25` |
| `SHA256SUMS-windows-x64.txt` | 201 | `b29dd945163d15f0c4f616c6e9d411e7bba5867d1262322bcb5ad0943451db60` |

The checksum file's listed size/hash are for the raw file on GitHub (LF line endings). A Windows
Git checkout may give the same text file CRLF endings, which only changes that text file's own hash
(CRLF SHA-256 `28801d75197de8ba574b49246e011e08eaf593209d029d14588227795c1821a4`) — the two
artifact hashes inside it are unaffected and are the ones that matter for verification.

## Use

- **Installer:** `CipherNest-1.0.1-Setup.exe` — per-user install for Windows 10/11 x64
  (no administrator rights needed). It reports `NotSigned`, so SmartScreen / "Unknown Publisher"
  warnings are expected.
- **Portable:** `CipherNest-1.0.1-windows-x64-portable.zip` — extract any folder and run
  `CipherNest.exe`.
- Uninstalling keeps vault data by default and shows an "Uninstall CipherNest" warning dialog with an
  **unchecked-by-default** "Delete all CipherNest files and database" option; data is deleted only
  when you explicitly select it. Silent uninstall keeps data unless `/DELETEALLDATA` is passed.
  Backups or exports saved outside the data folder are not deleted. See
  [docs/WINDOWS_BUILD.md](../../docs/WINDOWS_BUILD.md) §10.

Verify before running (in PowerShell, from this folder):

```powershell
Get-FileHash -Algorithm SHA256 .\CipherNest-1.0.1-Setup.exe
Get-FileHash -Algorithm SHA256 .\CipherNest-1.0.1-windows-x64-portable.zip
Get-Content .\SHA256SUMS-windows-x64.txt
```

Both hashes must match the checksum file. This is an **unsigned beta**: it protects vault data at
rest but cannot protect an unlocked vault from malware, keyloggers, or an administrator on a
compromised machine. Local build verification: both artifacts hash-matched the checksum file; the
portable zip extracted (293 entries) and passed `--version` (`CipherNest 1.0.1`, exit 0) and GUI
launch/close (exit 0); the rebuilt installer passed silent per-user install, installed GUI
launch/close (exit 0), and the silent/interactive uninstall tests with and without data deletion
(see [docs/WINDOWS_BUILD.md](../../docs/WINDOWS_BUILD.md) §10). See also
[docs/SECURITY_LIMITATIONS.md](../../docs/SECURITY_LIMITATIONS.md).
