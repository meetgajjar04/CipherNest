"""Local rotating logging and best-effort private permission helper tests."""

from __future__ import annotations

import logging
import os
import stat
from logging.handlers import RotatingFileHandler
from pathlib import Path

import pytest

from ciphernest.platform import permissions
from ciphernest.utils.logging import LOGGER_NAME, configure_logging, get_logger


class TestLoggingConfiguration:
    def test_configure_logging_writes_private_rotating_log(self, tmp_path: Path) -> None:
        logger = logging.getLogger(LOGGER_NAME)
        original_handlers = list(logger.handlers)
        original_level = logger.level
        original_propagate = logger.propagate
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
        try:
            log_dir = tmp_path / "logs"
            configured = configure_logging(log_dir)
            assert configured is logger
            assert logger.level == logging.INFO
            assert logger.propagate is False
            assert len(logger.handlers) == 1
            handler = logger.handlers[0]
            assert isinstance(handler, RotatingFileHandler)
            assert handler.maxBytes == 1024 * 1024
            assert handler.backupCount == 3
            assert handler.encoding == "utf-8"

            marker = "test-log-message-without-secrets"
            configured.info(marker)
            handler.flush()
            log_path = log_dir / "ciphernest.log"
            assert marker in log_path.read_text(encoding="utf-8")

            # Reconfiguring updates the level without stacking duplicate handlers.
            again = configure_logging(log_dir, level=logging.DEBUG)
            assert again.level == logging.DEBUG
            assert len(logger.handlers) == 1
            assert again.handlers[0] is handler

            assert get_logger() is logger
            assert get_logger("child.component").name == f"{LOGGER_NAME}.child.component"

            if os.name == "posix":
                assert stat.S_IMODE(log_path.stat().st_mode) == permissions.PRIVATE_FILE_MODE
        finally:
            for handler in list(logger.handlers):
                logger.removeHandler(handler)
                if handler not in original_handlers:
                    handler.close()
            for handler in original_handlers:
                logger.addHandler(handler)
            logger.setLevel(original_level)
            logger.propagate = original_propagate


class TestPermissionHelpers:
    def test_create_private_directory_and_file_idempotently(self, tmp_path: Path) -> None:
        directory = tmp_path / "private" / "nested"
        created = permissions.ensure_private_dir(directory)
        assert created == directory
        assert directory.is_dir()

        file_path = directory / "secret.bin"
        assert permissions.ensure_private_file(file_path) == file_path
        assert file_path.is_file()
        file_path.write_bytes(b"keep existing contents")
        permissions.ensure_private_file(file_path)
        assert file_path.read_bytes() == b"keep existing contents"

        permissions.restrict_file(file_path)
        permissions.restrict_file(tmp_path / "missing-file")  # best effort, never raises
        if os.name == "posix":
            assert stat.S_IMODE(directory.stat().st_mode) == permissions.PRIVATE_DIR_MODE
            assert stat.S_IMODE(file_path.stat().st_mode) == permissions.PRIVATE_FILE_MODE

    def test_chmod_errors_are_suppressed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail_chmod(_path: object, _mode: int) -> None:
            raise OSError("permissions not supported")

        permissions.ensure_private_dir(tmp_path / "dir")
        permissions.ensure_private_file(tmp_path / "file")
        monkeypatch.setattr(os, "chmod", fail_chmod)
        permissions.ensure_private_dir(tmp_path / "dir-2")
        permissions.ensure_private_file(tmp_path / "file-2", mode=0o600)
        permissions.restrict_file(tmp_path / "file-2", mode=0o600)
        assert (tmp_path / "dir-2").is_dir()
        assert (tmp_path / "file-2").is_file()
