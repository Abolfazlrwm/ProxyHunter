"""Background jobs: run core coroutines on a worker thread without freezing the UI.

Each :class:`Job` owns a private asyncio event loop on a :class:`~PySide6.QtCore.QThread`.
Results, progress and errors are delivered to the GUI thread through queued Qt signals.
:meth:`Job.cancel` cancels the running asyncio task (the core pipeline then stores the
results gathered so far and records the run as ``cancelled``).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from PySide6.QtCore import QObject, QThread, Signal

from proxyhunter.core.redaction import describe_exception
from proxyhunter.desktop.backup import BackupCancelled
from proxyhunter.desktop.errors import user_message

log = logging.getLogger("proxyhunter.desktop.jobs")

ProgressCallback = Callable[[Any], None]
JobFactory = Callable[[ProgressCallback], Awaitable[Any]]


class Job(QThread):
    """A cancellable background operation.

    ``interruptible`` jobs are cancelled by cancelling their asyncio task (async core
    operations stop at their next await). Jobs that run blocking code on a worker thread
    cannot be interrupted safely: for them :meth:`cancel` only sets :attr:`cancel_requested`,
    which the work checks at its safe points, and the job keeps the task manager busy until
    the work has really stopped.
    """

    progress = Signal(object)
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(
        self,
        title: str,
        factory: JobFactory,
        parent: QObject | None = None,
        *,
        interruptible: bool = True,
    ) -> None:
        super().__init__(parent)
        self.title = title
        self._factory = factory
        self.interruptible = interruptible
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[Any] | None = None
        self._cancel_requested = False
        self.outcome: str | None = None  # succeeded | failed | cancelled

    @classmethod
    def from_callable(cls, title: str, function: Callable[[], Any], parent: QObject | None = None) -> Job:
        """Wrap a blocking function (run on a worker thread; never interrupted midway)."""

        async def runner(_progress: ProgressCallback) -> Any:
            return await asyncio.to_thread(function)

        return cls(title, runner, parent, interruptible=False)

    @property
    def cancel_requested(self) -> bool:
        return self._cancel_requested

    def cancel(self) -> None:
        """Request cancellation (safe to call from the GUI thread at any time)."""
        self._cancel_requested = True
        if not self.interruptible:
            return  # the work stops at its next safe point (see cancel_requested)
        loop, task = self._loop, self._task
        if loop is not None and task is not None and not loop.is_closed():
            loop.call_soon_threadsafe(task.cancel)

    def _emit_progress(self, value: Any) -> None:
        self.progress.emit(value)

    async def _main(self) -> Any:
        return await self._factory(self._emit_progress)

    def run(self) -> None:  # executed on the worker thread
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        emit: Callable[[], None]
        try:
            self._task = loop.create_task(self._main())
            if self._cancel_requested:
                self._task.cancel()
            result = loop.run_until_complete(self._task)
        except (asyncio.CancelledError, BackupCancelled):
            self.outcome = "cancelled"
            log.info("job.cancelled title=%s", self.title)
            emit = self.cancelled.emit
        except Exception as exc:
            self.outcome = "failed"
            log.error("job.failed title=%s error=%s", self.title, describe_exception(exc), exc_info=exc)
            message = user_message(exc)
            emit = lambda: self.failed.emit(message)  # noqa: E731
        else:
            self.outcome = "succeeded"
            emit = lambda: self.succeeded.emit(result)  # noqa: E731
        finally:
            try:
                pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
                # Waits for worker threads (asyncio.to_thread) that a cancellation cannot interrupt.
                loop.run_until_complete(loop.shutdown_default_executor())
            finally:
                asyncio.set_event_loop(None)
                loop.close()
                self._loop = None
        # Reported only now: "cancelled" (or any outcome) must never appear while work still runs.
        emit()


class JobManager(QObject):
    """Runs at most one job at a time (the SQLite store has a single writer)."""

    busy_changed = Signal(bool)
    job_started = Signal(object)
    job_finished = Signal(object)

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.current: Job | None = None

    @property
    def busy(self) -> bool:
        return self.current is not None

    def start(self, job: Job) -> bool:
        if self.current is not None:
            return False
        self.current = job
        job.finished.connect(lambda: self._on_finished(job))
        self.busy_changed.emit(True)
        self.job_started.emit(job)
        job.start()
        return True

    def _on_finished(self, job: Job) -> None:
        if self.current is job:
            self.current = None
        self.busy_changed.emit(False)
        self.job_finished.emit(job)
        job.deleteLater()

    def cancel(self) -> None:
        if self.current is not None:
            self.current.cancel()

    def wait(self, timeout_ms: int) -> bool:
        """Block until the current job thread ends (used during shutdown)."""
        job = self.current
        return True if job is None else job.wait(timeout_ms)
