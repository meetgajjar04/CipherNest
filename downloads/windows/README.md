# CipherNest for Windows — direct repository downloads

This folder holds copies of the Windows assets published in the
[CipherNest 1.0.1 (Beta) GitHub Release](https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1).
They are committed here so the files can be browsed and downloaded directly from the repository.
**GitHub Releases remains the canonical source for the latest version.**

| File | Size (bytes) | SHA-256 |
|------|-------------:|---------|
| `CipherNest-1.0.1-Setup.exe` | 35,946,664 | `7cc879e45ae0c48291b8da62b293a36098f116a2e031d87b9f781a2866e05e9b` |
| `CipherNest-1.0.1-windows-x64-portable.zip` | 53,869,257 | `6e585536c96104a0cc3d41f83c541918036ad066e491df4eb81031d52058811d` |
| `SHA256SUMS-windows-x64.txt` | 203 | `fcf10e9cd606b3d674072f10da81f8293af563a935474019844b53ddb012e906` |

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
compromised machine. See [docs/WINDOWS_BUILD.md](../../docs/WINDOWS_BUILD.md) and
[docs/SECURITY_LIMITATIONS.md](../../docs/SECURITY_LIMITATIONS.md).
