# CipherNest for Linux — direct repository downloads (experimental)

This folder holds copies of the Linux assets published in the
[CipherNest 1.0.1 (Beta) GitHub Release](https://github.com/meetgajjar04/CipherNest/releases/tag/v1.0.1).
They are committed here so the files can be browsed and downloaded directly from the repository.
**GitHub Releases remains the canonical source for the latest version.**

| File | Size (bytes) | SHA-256 |
|------|-------------:|---------|
| `CipherNest-1.0.1-x86_64.AppImage` | 80,996,856 | `c96abdd485a470ad9b0239f3cc56ff32db2a1c49e737bcd37fb51c5b285a2613` |
| `CipherNest-1.0.1-linux-x86_64.tar.gz` | 87,859,852 | `7a5d2e570e04e2ddb5b543e4c51daeb0f822db9bed7b885e0efa9be7bb39761b` |
| `SHA256SUMS-linux-x86_64.txt` | 202 | `6522219d150dd99c084328c4d9d8c906691925b34e870666468233a7e355bfc1` |

## Use

Verify before running (each hash must match `SHA256SUMS-linux-x86_64.txt`):

```bash
sha256sum -c SHA256SUMS-linux-x86_64.txt
chmod +x CipherNest-1.0.1-x86_64.AppImage
./CipherNest-1.0.1-x86_64.AppImage --version   # expected: CipherNest 1.0.1
```

Or extract the tarball and run `ciphernest/ciphernest` (or the launcher inside the bundle).

These are **experimental, unsigned Linux artifacts**. They were built on `ubuntu-22.04` in CI and
passed a headless frozen `--version` smoke test only. A real Linux desktop run (GUI, tray, D-Bus
lock hooks, XDG autostart, file modes, display scaling) has not been verified, and Flatpak is not
built. AppImage execution requires FUSE or `--appimage-extract-and-run` on systems without FUSE.
See [docs/LINUX_BUILD.md](../../docs/LINUX_BUILD.md) and
[docs/SECURITY_LIMITATIONS.md](../../docs/SECURITY_LIMITATIONS.md).
