"""Shared pytest fixtures: headless Qt, fast Argon2id parameters, fake clocks."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.*=false")

from ciphernest.platform.paths import AppPaths
from ciphernest.security.kdf import KdfConfig
from ciphernest.security.recovery import generate_recovery_key
from ciphernest.services.clipboard import ClipboardManager
from ciphernest.services.controller import ApplicationController

#: Strong master password satisfying zxcvbn >= 3 (used only in tests).
TEST_PASSWORD = "V3lt!Metro#Sunbeam91"
TEST_BACKUP_PASSPHRASE = "Quartz!Harbor78#Lantern"


class FakeClock:
    """Deterministic monotonic clock for throttle/session/clipboard tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeClipboardBackend:
    """In-memory clipboard implementing the ClipboardBackend protocol."""

    def __init__(self) -> None:
        self.value = ""

    def set_text(self, text: str) -> None:
        self.value = text

    def text(self) -> str:
        return self.value

    def clear(self) -> None:
        self.value = ""


@pytest.fixture
def fast_kdf_config() -> KdfConfig:
    return KdfConfig(memory_kib=8192, iterations=1, parallelism=1)


@pytest.fixture
def fast_kdf_factory(fast_kdf_config: KdfConfig) -> Callable[[], KdfConfig]:
    return lambda: fast_kdf_config


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def clipboard_backend() -> FakeClipboardBackend:
    return FakeClipboardBackend()


@pytest.fixture
def clipboard_manager(
    clipboard_backend: FakeClipboardBackend, clock: FakeClock
) -> ClipboardManager:
    return ClipboardManager(clipboard_backend, clock=clock)


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    return tmp_path / "CipherNestTestData"


@pytest.fixture
def paths(data_dir: Path) -> AppPaths:
    return AppPaths.resolve(data_dir)


@pytest.fixture
def controller_factory(
    paths: AppPaths,
    fast_kdf_factory: Callable[[], KdfConfig],
    clock: FakeClock,
    clipboard_manager: ClipboardManager,
) -> Iterator[Callable[..., ApplicationController]]:
    created: list[ApplicationController] = []

    def make(**kwargs: Any) -> ApplicationController:
        kwargs.setdefault("kdf_config_factory", fast_kdf_factory)
        kwargs.setdefault("clock", clock)
        kwargs.setdefault("clipboard", clipboard_manager)
        controller = ApplicationController(paths, **kwargs)
        created.append(controller)
        return controller

    yield make
    for controller in created:
        with suppress(Exception):
            controller.shutdown()


@pytest.fixture
def controller(controller_factory: Callable[..., ApplicationController]) -> ApplicationController:
    instance = controller_factory()
    instance.start()
    return instance


@pytest.fixture
def recovery_key() -> str:
    return generate_recovery_key()


@pytest.fixture
def unlocked_controller(
    controller: ApplicationController, recovery_key: str
) -> ApplicationController:
    controller.setup_vault(TEST_PASSWORD, TEST_PASSWORD, recovery_key)
    return controller
