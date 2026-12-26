"""Rotating local logging with a conservative, secret-free format."""

from __future__ import annotations

import contextlib
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from ciphernest.platform.permissions import ensure_private_dir, ensure_private_file

LOGGER_NAME = "ciphernest"


def configure_logging(log_dir: Path, *, level: int = logging.INFO) -> logging.Logger:
    """Configure the application logger to write to a private rotating local file.

    Log calls in CipherNest must only include event names and non-sensitive counts.
    Never pass vault payloads, secrets, keys, passphrases, or user-entered values.
    """
    ensure_private_dir(log_dir)
    log_path = log_dir / "ciphernest.log"
    ensure_private_file(log_path)
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    if not any(isinstance(h, RotatingFileHandler) for h in logger.handlers):
        handler = RotatingFileHandler(
            log_path, maxBytes=1 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(handler)
        with contextlib.suppress(OSError):
            ensure_private_file(log_path)
    return logger


def get_logger(name: str = LOGGER_NAME) -> logging.Logger:
    """Return a namespaced child logger."""
    if name == LOGGER_NAME:
        return logging.getLogger(LOGGER_NAME)
    return logging.getLogger(f"{LOGGER_NAME}.{name}")
