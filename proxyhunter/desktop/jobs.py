"""Background jobs: run core coroutines on a worker thread without freezing the UI.

Each :class:`Job` owns a private asyncio event loop on a :class:`~PySide6.QtCore.QThread`.
Results, progress and errors are delivered to the GUI thread through queued Qt signals.
:meth:`Job.cancel` cancels the running asyncio task (the core pipeline then stores the
results gathered so far and records the run as ``cancelled``).
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from collections.abc import Awaitable, Callable
from typing import Any

from PySide6.QtCore import QObject, QThread, Signal

from proxyhunter.core.exceptions import ProxyHunterError
from proxyhunter.core.redaction import describe_exception, redact

log = logging.getLogger("proxyhunter.desktop.jobs")

ProgressCallback = Callable[[Any], None]
JobFactory = Callable[[ProgressCallback], Awaitable[Any]]


DISK_FULL = (
    "The disk is full. Free some space on the drive that holds the ProxyHunter data folder, then try "
    "again. The task stopped; work saved before this point is kept."
)
DATABASE_LOCKED = (
    "The database is busy - another program (for example antivirus or a backup tool) is using it. "
    "Wait a moment and try again."
)
DATABASE_READ_ONLY = (
    "The database cannot be written. Check that the data folder is not read-only and that your account "
    "may write to it, or choose another database folder in Settings."
)
DATABASE_DAMAGED = (
    "The database file appears to be damaged. Restart ProxyHunter to move it aside and start fresh, or "
    "restore a backup (Settings - Restore from backup)."
)


def _is_storage_error(exc: BaseException) -> bool:
    """sqlite3/SQLAlchemy database errors and OS errors - never free-form validation messages."""
    if isinstance(exc, (sqlite3.Error, OSError)):
        return True
    database_errors = ("DBAPIError", "OperationalError", "DatabaseError")
    return any(cls.__name__ in database_errors for cls in type(exc).__mro__)


def storage_problem(exc: BaseException) -> str | None:
    """Actionable text for disk and database failures anywhere in the exception chain."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, OSError) and getattr(current, "errno", None) == 28:  # ENOSPC
            return DISK_FULL
        if not _is_storage_error(current):
            current = current.__cause__ or current.__context__
            continue
        text = " ".join(str(part) for part in (current, getattr(current, "orig", "") or "")).lower()
        if "disk is full" in text or "no space left" in text or "not enough space" in text:
            return DISK_FULL
        if "database is locked" in text or "database table is locked" in text or "database is busy" in text:
            return DATABASE_LOCKED
        if "readonly database" in text or "read-only" in text or "unable to open database" in text:
            return DATABASE_READ_ONLY
        if "malformed" in text or "file is not a database" in text:
            return DATABASE_DAMAGED
        current = current.__cause__ or current.__context__ or getattr(current, "orig", None)
    return None


def user_message(exc: BaseException) -> str:
    """A short, credential-free message suitable for a dialog."""
    storage = storage_problem(exc)
    if storage is not None:
        return storage
    if isinstance(exc, (ProxyHunterError, ValueError)) and str(exc).strip():
        return redact(str(exc).strip())[:500]
    if isinstance(exc, OSError):
        return f"System error: {redact(exc.strerror or type(exc).__name__)}"
    return f"Unexpected error ({type(exc).__name__}). Details were written to the log file."


class Job(QThread):
    """A cancellable background operation."""

    progress = Signal(object)
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, title: str, factory: JobFactory, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.title = title
        self._factory = factory
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task[Any] | None = None
        self._cancel_requested = False
        self.outcome: str | None = None  # succeeded | failed | cancelled

    @classmethod
    def from_callable(cls, title: str, function: Callable[[], Any], parent: QObject | None = None) -> Job:
        """Wrap a blocking function (run in the job's thread pool)."""

        async def runner(_progress: ProgressCallback) -> Any:
            return await asyncio.to_thread(function)

        return cls(title, runner, parent)

    @property
    def cancel_requested(self) -> bool:
        return self._cancel_requested

    def cancel(self) -> None:
        """Request cancellation (safe to call from the GUI thread at any time)."""
        self._cancel_requested = True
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
        try:
            self._task = loop.create_task(self._main())
            if self._cancel_requested:
                self._task.cancel()
            result = loop.run_until_complete(self._task)
        except asyncio.CancelledError:
            self.outcome = "cancelled"
            log.info("job.cancelled title=%s", self.title)
            self.cancelled.emit()
        except Exception as exc:
            self.outcome = "failed"
            log.error("job.failed title=%s error=%s", self.title, describe_exception(exc), exc_info=exc)
            self.failed.emit(user_message(exc))
        else:
            self.outcome = "succeeded"
            self.succeeded.emit(result)
        finally:
            try:
                pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
                loop.run_until_complete(loop.shutdown_default_executor())
            finally:
                asyncio.set_event_loop(None)
                loop.close()
                self._loop = None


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
