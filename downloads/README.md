# CipherNest downloads

This folder keeps version-pinned copies of the 1.0.1 (Beta) builds so they can be browsed and
downloaded directly from the repository:

| Platform | Folder | Contents |
|----------|--------|----------|
| Windows 10/11 x64 | [`windows/`](windows/) | Fresh local unsigned 1.0.1 build: `CipherNest-1.0.1-Setup.exe` (rebuilt with the opt-in uninstaller data-removal option), portable zip, checksums |
| Linux x86_64 (experimental) | [`linux/`](linux/) | CI release 1.0.1 assets: AppImage, tarball, checksums |

The Windows copies in `downloads/windows/` come from a local rebuild of `main` after commit
`0816dd0` (product code identical to tag `v1.0.1`; the installer was rebuilt with the uninstaller
data-removal option), so their hashes differ from the workflow-built assets on the release page
(whose 1.0.1 installer predates that option). The Linux copies in `downloads/linux/` are the
workflow-built release assets.
Start with [GitHub Releases](https://github.com/meetgajjar04/CipherNest/releases/latest) for the
tagged release and release notes. All copies are unsigned Beta builds and must be hash-verified;
see [windows/README.md](windows/README.md) and [linux/README.md](linux/README.md) for verification
commands and usage.
