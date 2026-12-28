"""Release-version consistency checks across metadata and packaging inputs."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from ciphernest import __version__
from ciphernest.core.constants import APP_VERSION

ROOT = Path(__file__).resolve().parents[2]


def test_release_version_is_consistent_everywhere() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version: str = project["version"]
    assert project["name"] == "ciphernest"
    assert __version__ == APP_VERSION == version
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
    assert match is not None, f"expected three-part semantic version, got {version!r}"
    major, minor, patch = (int(part) for part in match.groups())

    installer = (ROOT / "packaging" / "windows" / "installer.iss").read_text(encoding="utf-8")
    assert f'#define MyAppVersion "{version}"' in installer
    assert "AppMutex=" not in installer

    version_info = (ROOT / "packaging" / "windows" / "version_info.txt").read_text(encoding="utf-8")
    tuple_literal = f"({major}, {minor}, {patch}, 0)"
    assert f"filevers={tuple_literal}" in version_info
    assert f"prodvers={tuple_literal}" in version_info
    assert f'StringStruct("FileVersion", "{version}")' in version_info
    assert f'StringStruct("ProductVersion", "{version}")' in version_info

    for script_name in ("build_appimage.sh", "build_flatpak.sh"):
        script = (ROOT / "packaging" / "linux" / script_name).read_text(encoding="utf-8")
        assert f'VERSION="${{VERSION:-{version}}}"' in script

    for workflow_name in ("ci.yml", "release.yml"):
        workflow = (ROOT / ".github" / "workflows" / workflow_name).read_text(encoding="utf-8")
        assert "packaging\\windows\\CipherNest.spec" in workflow
        assert "pyproject.toml" in workflow
