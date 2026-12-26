# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Windows CipherNest desktop bundle (one-folder, windowed)."""

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parents[1]  # noqa: F821
ASSETS = ROOT / "src" / "ciphernest" / "assets"
BRANDING = ROOT / "assets" / "branding"

a = Analysis(
    [str(ROOT / "run_ciphernest.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=[(str(ASSETS), "ciphernest/assets")],
    hiddenimports=collect_submodules("zxcvbn"),
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest", "pydoc_data"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="CipherNest",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(BRANDING / "ciphernest.ico"),
    version=str(ROOT / "packaging" / "windows" / "version_info.txt"),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="CipherNest",
)
