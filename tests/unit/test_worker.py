"""Background task runner tests for synchronous and real thread-pool delivery."""

from __future__ import annotations

import threading

import pytest

from ciphernest.core.errors import ValidationError
from ciphernest.ui.worker import GENERIC_ERROR, TaskRunner, error_message


class TestErrorMessage:
    def test_domain_errors_use_their_safe_message(self) -> None:
        assert error_message(ValidationError("  Safe detail.  ")) == "Safe detail."
        assert error_message(ValidationError("   ")) == GENERIC_ERROR
        assert error_message(RuntimeError("internal secret")) == GENERIC_ERROR


class TestSynchronousRunner:
    def test_success_error_done_and_busy_signals(self) -> None:
        runner = TaskRunner(synchronous=True)
        busy: list[bool] = []
        runner.busy_changed.connect(busy.append)
        succeeded: list[int] = []
        errors: list[BaseException] = []
        done: list[bool] = []
        nested_attempts: list[bool] = []

        def on_success(value: int) -> None:
            succeeded.append(value)
            # A task is still active until the synchronous call returns.
            nested_attempts.append(runner.submit(lambda: 0))

        assert runner.submit(lambda: 7, on_success=on_success, on_error=errors.append) is True
        assert succeeded == [7]
        assert errors == []
        assert nested_attempts == [False]
        assert busy == [True, False]
        assert runner.is_busy is False
        assert runner.wait_for_done() is True

        assert runner.submit(
            lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            on_success=lambda _value: pytest.fail("success callback must not run"),
            on_error=errors.append,
            on_done=lambda: done.append(True),
        )
        assert len(errors) == 1 and isinstance(errors[0], RuntimeError)
        assert done == [True]
        assert busy == [True, False, True, False]
        assert runner.is_busy is False

    def test_no_callbacks_and_success_after_failure(self) -> None:
        runner = TaskRunner(synchronous=True)
        assert runner.submit(lambda: 1) is True
        assert runner.is_busy is False
        assert (
            runner.submit(lambda: 2, on_error=lambda _exc: pytest.fail("no error expected")) is True
        )
        assert runner.is_busy is False


class TestAsynchronousRunner:
    def test_background_work_delivers_callbacks_on_the_ui_thread(self, qtbot: object) -> None:
        runner = TaskRunner()
        ui_thread = threading.get_ident()
        started = threading.Event()
        release = threading.Event()
        worker_threads: list[int] = []
        callback_threads: list[int] = []
        succeeded: list[str] = []
        busy: list[bool] = []
        done: list[bool] = []
        runner.busy_changed.connect(busy.append)

        def work() -> str:
            worker_threads.append(threading.get_ident())
            started.set()
            if not release.wait(5):
                raise TimeoutError("test did not release the worker")
            return "finished"

        def on_success(value: str) -> None:
            callback_threads.append(threading.get_ident())
            succeeded.append(value)

        try:
            assert (
                runner.submit(
                    work,
                    on_success=on_success,
                    on_error=lambda _exc: pytest.fail("work must succeed"),
                    on_done=lambda: done.append(True),
                )
                is True
            )
            assert started.wait(5)
            assert runner.is_busy is True
            assert runner.submit(lambda: "busy-rejected") is False
            release.set()
            qtbot.waitUntil(lambda: bool(done), timeout=5000)  # type: ignore[attr-defined]
        finally:
            release.set()
            assert runner.wait_for_done(5000) is True

        assert succeeded == ["finished"]
        assert done == [True]
        assert busy == [True, False]
        assert runner.is_busy is False
        assert len(worker_threads) == 1
        assert worker_threads[0] != ui_thread
        assert callback_threads == [ui_thread]

    def test_background_failure_and_missing_callbacks(self, qtbot: object) -> None:
        runner = TaskRunner()
        done: list[str] = []
        errors: list[BaseException] = []

        def fail() -> None:
            raise ValidationError("Background failure")

        try:
            assert runner.submit(
                fail,
                on_success=lambda _value: pytest.fail("success callback must not run"),
                on_error=errors.append,
                on_done=lambda: done.append("failure"),
            )
            qtbot.waitUntil(lambda: bool(done), timeout=5000)  # type: ignore[attr-defined]
            assert len(errors) == 1
            assert str(errors[0]) == "Background failure"
            assert runner.is_busy is False

            # Both callbacks omitted: signals are still consumed and the runner becomes idle.
            assert runner.submit(lambda: "ignored", on_done=lambda: done.append("success-no-cb"))
            qtbot.waitUntil(lambda: len(done) == 2, timeout=5000)  # type: ignore[attr-defined]
            assert runner.is_busy is False

            assert runner.submit(
                fail,
                on_success=None,
                on_error=None,
                on_done=lambda: done.append("failure-no-cb"),
            )
            qtbot.waitUntil(lambda: len(done) == 3, timeout=5000)  # type: ignore[attr-defined]
            assert runner.is_busy is False
        finally:
            assert runner.wait_for_done(5000) is True

        assert done == ["failure", "success-no-cb", "failure-no-cb"]
