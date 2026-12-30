"""Regression tests for layout, elision, and stylesheet issues found in demo captures."""

from __future__ import annotations

import datetime
import uuid
from typing import Any

import pytest
from PySide6.QtCore import QEvent, QPoint
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QWidget,
)

from ciphernest.models.vault import VaultRecord
from ciphernest.ui.components import ElidedLabel, ToastManager
from ciphernest.ui.pages.items import ItemRow
from ciphernest.ui.themes import tokens_for

pytestmark = pytest.mark.gui


def _record(title: str, **overrides: object) -> VaultRecord:
    now = datetime.datetime.now(datetime.UTC)
    data: dict[str, object] = {
        "id": str(uuid.uuid4()),
        "type": "login",
        "title": title,
        "created_at": now,
        "updated_at": now,
    }
    data.update(overrides)
    return VaultRecord(**data)  # type: ignore[arg-type]


def test_shell_pages_keep_outer_margins_clear_of_sidebar_and_edges(
    unlocked_window: Any,
) -> None:
    window = unlocked_window
    qapp = QApplication.instance()
    assert qapp is not None
    window.resize(1120, 720)
    qapp.processEvents()
    shell = window.shell
    expected = {
        "overview": ((28, 10, 18, 24), True),
        "generator": ((28, 10, 18, 24), True),
        "security": ((28, 10, 18, 24), True),
        "all": ((28, 8, 28, 18), False),
        "authenticator": ((28, 8, 28, 18), False),
        "settings": ((28, 8, 18, 18), False),
    }
    attributes = {
        "overview": "overview",
        "generator": "generator",
        "security": "security",
        "all": "items_all",
        "authenticator": "authenticator",
        "settings": "settings",
    }
    for key, ((left, top, right, bottom), scrolls) in expected.items():
        shell.nav_button(key).click()
        qapp.processEvents()
        page = getattr(shell, attributes[key])
        if scrolls:
            scroll = page.findChild(QScrollArea)
            assert scroll is not None
            host = scroll.widget()
            assert host is not None
            layout = host.layout()
        else:
            layout = page.layout()
        assert layout is not None, key
        margins = layout.contentsMargins()
        assert (margins.left(), margins.top(), margins.right(), margins.bottom()) == (
            left,
            top,
            right,
            bottom,
        ), key


def test_auth_step_chips_keep_compact_pill_geometry(fresh_window: Any) -> None:
    auth = fresh_window.auth_screen
    assert auth is not None
    chips = auth.findChildren(QLabel, "StepChip")
    assert len(chips) == 4
    for chip in chips:
        assert chip.sizePolicy().horizontalPolicy() == QSizePolicy.Policy.Fixed
        assert chip.sizePolicy().verticalPolicy() == QSizePolicy.Policy.Fixed
        row = chip.parentWidget()
        assert row is not None
        assert row.sizePolicy().verticalPolicy() == QSizePolicy.Policy.Fixed


def test_auth_stack_shows_card_surface_instead_of_window_background(
    fresh_window: Any,
) -> None:
    qapp = QApplication.instance()
    assert qapp is not None
    fresh_window.resize(1120, 720)
    qapp.processEvents()
    auth = fresh_window.auth_screen
    assert auth is not None
    card = auth.findChild(QFrame, "AuthCard")
    assert card is not None
    stack = auth.stack
    assert stack.isVisible()
    corner = stack.mapTo(card, QPoint(max(0, stack.width() - 5), max(0, stack.height() - 5)))
    image = card.grab().toImage()
    color = image.pixelColor(corner)
    assert color.name().lower() == tokens_for("dark")["surface"].lower()


def test_item_detail_badge_is_compact_and_rows_elide_long_text(
    unlocked_window: Any,
) -> None:
    qapp = QApplication.instance()
    assert qapp is not None
    window = unlocked_window
    window.resize(1120, 720)
    qapp.processEvents()
    vault = window.controller.require_session().vault
    long_title = "Primary Console Administrator Account With An Unusually Long Descriptive Name"
    record = vault.create_record(
        _record(
            long_title,
            username="alex.admin@example.com",
            password="Secret-Pass-123!",
            url="https://console.cloud.example.com/very/long/path",
            tags=["work", "infrastructure"],
        )
    )
    shell = window.shell
    shell.nav_button("all").click()
    qapp.processEvents()
    shell.open_record(record.id)
    qapp.processEvents()
    page = shell.items_all
    badges = [label for label in page.detail_host.findChildren(QLabel) if label.text() == "LOGIN"]
    assert len(badges) == 1
    badge = badges[0]
    assert badge.sizePolicy().horizontalPolicy() == QSizePolicy.Policy.Fixed
    assert badge.width() <= badge.sizeHint().width() + 4
    assert badge.width() < page.detail_host.width() // 2
    assert badge.mapTo(page.detail_host, QPoint(0, 0)).x() <= 30

    rows = page.list_host.findChildren(ItemRow)
    assert len(rows) == 1
    row = rows[0]
    elided = row.findChildren(ElidedLabel)
    title_label = next(label for label in elided if label.full_text() == long_title)
    assert title_label.toolTip() == long_title
    assert title_label.text().endswith("…")
    assert title_label.text() != long_title
    subtitle_label = next(label for label in elided if label is not title_label)
    assert subtitle_label.toolTip() == subtitle_label.full_text()
    assert len(subtitle_label.full_text()) > 20


def test_elided_label_preserves_full_text_and_updates_on_resize(qapp: Any) -> None:
    text = "A deliberately long single-line label that must be ellipsized at narrow widths"
    label = ElidedLabel(text, "body")
    label.resize(110, 24)
    label.show()
    qapp.processEvents()
    assert label.full_text() == text
    assert label.text() != text
    assert label.text().endswith("…")
    label.resize(1200, 24)
    qapp.processEvents()
    assert label.text() == text


def test_toast_timers_do_not_fire_after_host_is_destroyed(qapp: Any) -> None:
    host = QWidget()
    host.resize(420, 320)
    manager = ToastManager(host)
    host.show()
    qapp.processEvents()
    manager.show("Copied", "info", msec=10)
    assert len(manager._toasts) == 1
    QTest.qWait(40)
    assert manager._toasts == []
    host.close()
    host.deleteLater()
    qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qapp.processEvents()

    doomed = QWidget()
    doomed.resize(420, 320)
    doomed_manager = ToastManager(doomed)
    doomed.show()
    qapp.processEvents()
    doomed_manager.show("Copied", "info", msec=20)
    doomed.close()
    doomed.deleteLater()
    qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qapp.processEvents()
    # The pending timer lived on the destroyed host; waiting must not raise.
    QTest.qWait(50)
