"""Theme stylesheet invariants for packaged widget glyphs and native controls."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from ciphernest.ui.themes import build_stylesheet, tokens_for

_WIDGET_ASSETS = Path(__file__).resolve().parents[2] / "src" / "ciphernest" / "assets" / "widgets"
_URL_PATTERN = re.compile(r"url\(([^)]+)\)")


@pytest.mark.parametrize("mode", ["dark", "light"])
def test_stylesheet_keeps_stacks_transparent_and_radii_bounded(mode: str) -> None:
    qss = build_stylesheet(tokens_for(mode))
    assert "999px" not in qss
    assert "QStackedWidget {\n    background: transparent;\n}" in qss
    # The window background must not be grouped with the stacked widget selector.
    assert "#AppRoot, QStackedWidget" not in qss


@pytest.mark.parametrize("mode", ["dark", "light"])
def test_stylesheet_widget_glyphs_exist_and_are_valid_svg(mode: str) -> None:
    qss = build_stylesheet(tokens_for(mode))
    urls = [match.strip().strip("'\"") for match in _URL_PATTERN.findall(qss)]
    assert urls, "stylesheet should reference packaged widget glyphs"
    for url in urls:
        asset = Path(url)
        assert asset.is_file(), f"missing widget asset: {asset}"
        assert asset.parent == _WIDGET_ASSETS
        root = ET.parse(asset).getroot()  # noqa: S314 - repository-owned SVG assets
        assert root.tag.endswith("svg")
        assert root.get("viewBox")
    assert f"checkbox-check-{mode}.svg" in qss
    assert f"chevron-down-{mode}.svg" in qss
    assert f"chevron-up-{mode}.svg" in qss


@pytest.mark.parametrize("mode", ["dark", "light"])
def test_stylesheet_styles_checkbox_and_arrow_subcontrols(mode: str) -> None:
    qss = build_stylesheet(tokens_for(mode))
    for selector in (
        "QCheckBox::indicator {",
        "QCheckBox::indicator:checked {",
        "QCheckBox::indicator:disabled {",
        "QComboBox::down-arrow {",
        "QSpinBox::up-arrow {",
        "QSpinBox::down-arrow {",
    ):
        assert selector in qss
