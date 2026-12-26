"""Background task runner so KDF, backup, restore, and rotation never block the UI."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot

from ciphernest.core.errors import CipherNestError
from ciphernest.utils.logging import get_logger

_logger = get_logger("ui.tasks")

GENERIC_ERROR = "Something went wrong. Please try again."


def error_message(exc: BaseException) -> str:
    """Return a user-safe error message (never raw details for unexpected errors)."""
    if isinstance(exc, CipherNestError):
        text = str(exc).strip()
        if text:
            return text
    _logger.warning("Unexpected task failure: %s", type(exc).__name__)
    return GENERIC_ERROR


class _TaskSignals(QObject):
    succeeded = Signal(object)
    failed = Signal(object)
    done = Signal()


class _Task(QRunnable):
    def __init__(self, fn: Callable[[], Any]) -> None:
        super().__init__()
        self._fn = fn
        self.signals = _TaskSignals()

    def run(self) -> None:
        try:
            result = self._fn()
        except Exception as exc:  # reported safely to the UI thread
            self.signals.failed.emit(exc)
        else:
            self.signals.succeeded.emit(result)
        finally:
            self.signals.done.emit()


class TaskRunner(QObject):
    """Runs one background callable at a time and delivers results on the UI thread."""

    busy_changed = Signal(bool)

    def __init__(
        self,
        parent: QObject | None = None,
        *,
        synchronous: bool = False,
        pool: QThreadPool | None = None,
    ) -> None:
        super().__init__(parent)
        self._synchronous = synchronous
        self._pool = pool or QThreadPool(self)
        if pool is None:
            self._pool.setMaxThreadCount(1)
        self._busy = False
        self._active_task: _Task | None = None

    @property
    def is_busy(self) -> bool:
        return self._busy

    def submit(
        self,
        fn: Callable[[], Any],
        *,
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[BaseException], None] | None = None,
        on_done: Callable[[], None] | None = None,
    ) -> bool:
        """Start ``fn`` in the background. Returns False if another task is still running."""
        if self._busy:
            return False
        self._busy = True
        self.busy_changed.emit(True)
        if self._synchronous:
            try:
                try:
                    result = fn()
                except Exception as exc:
                    if on_error is not None:
                        on_error(exc)
                else:
                    if on_success is not None:
                        on_success(result)
            finally:
                self._finish()
                if on_done is not None:
                    on_done()
            return True

        task = _Task(fn)
        self._active_task = task
        task.signals.succeeded.connect(lambda result: on_success(result) if on_success else None)
        task.signals.failed.connect(lambda exc: on_error(exc) if on_error else None)

        def finish() -> None:
            self._finish()
            if on_done is not None:
                on_done()

        task.signals.done.connect(finish)
        self._pool.start(task)
        return True

    @Slot()
    def _finish(self) -> None:
        self._active_task = None
        if self._busy:
            self._busy = False
            self.busy_changed.emit(False)

    def wait_for_done(self, timeout_ms: int = 30_000) -> bool:
        """Block until the worker pool is idle (used by shutdown/tests)."""
        if self._synchronous:
            return True
        finished = self._pool.waitForDone(timeout_ms)
        return bool(finished)
