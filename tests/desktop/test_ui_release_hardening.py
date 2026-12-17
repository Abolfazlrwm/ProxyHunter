"""Qt regressions found by the Desktop 0.2.0 release-readiness audit (pytest-qt, offscreen)."""

from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("PySide6", reason="PySide6 is not installed (pip install -e .[desktop])")
pytest.importorskip("pytestqt", reason="pytest-qt is not installed")

from proxyhunter.desktop.paths import AppPaths  # noqa: E402
from proxyhunter.desktop.service import DesktopService  # noqa: E402

# ------------------------------------------------------------ jobs and shutdown (Qt)


def test_cancelled_is_reported_only_after_worker_threads_stopped(qtbot: Any) -> None:
    from proxyhunter.desktop.jobs import Job

    state = {"thread_done": False, "done_when_reported": None}
    started = threading.Event()

    def blocking() -> None:
        started.set()
        time.sleep(0.6)  # cannot be interrupted by cancelling the asyncio task
        state["thread_done"] = True

    async def factory(_progress: Any) -> None:
        await asyncio.to_thread(blocking)

    job = Job("Import", factory)
    job.cancelled.connect(lambda: state.update(done_when_reported=state["thread_done"]))
    with qtbot.waitSignal(job.finished, timeout=10000):
        job.start()
        assert started.wait(5)
        job.cancel()
    qtbot.waitUntil(lambda: state["done_when_reported"] is not None, timeout=5000)
    assert job.outcome == "cancelled" and state["done_when_reported"] is True


def test_quitting_waits_for_a_restore_or_backup_to_finish(
    qtbot: Any, imported: DesktopService, store: Any, app_paths: AppPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxyhunter.desktop.jobs import Job, JobManager
    from proxyhunter.desktop.ui import main_window as main_window_module
    from proxyhunter.desktop.ui.main_window import MainWindow

    prompts: list[str] = []
    monkeypatch.setattr(
        main_window_module, "confirm", lambda _p, _t, text, **_k: prompts.append(text) or True
    )
    real_wait = JobManager.wait
    # Simulate the shutdown timeout elapsing long before the work ends.
    monkeypatch.setattr(JobManager, "wait", lambda self, timeout_ms: real_wait(self, min(timeout_ms, 20)))
    window = MainWindow(imported, store, app_paths)
    window.show()
    started, finished = threading.Event(), threading.Event()

    def slow_backup() -> None:
        started.set()
        time.sleep(0.8)
        finished.set()

    job = Job.from_callable("Backup", slow_backup, window)
    window._run(job, lambda _result: None, "Backup")
    assert started.wait(5)  # the work is under way (not merely the thread)
    window.close()
    assert job.outcome == "succeeded" and finished.is_set() and job.isFinished()  # never abandoned halfway
    assert "finishes" in prompts[0]


def test_diagnostics_show_a_busy_cursor_while_collecting(qtbot: Any, imported: DesktopService) -> None:
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication

    from proxyhunter.desktop.diagnostics import collect_diagnostics
    from proxyhunter.desktop.ui.diagnostics import DiagnosticsDialog

    cursors: list[Any] = []

    def collect() -> Any:
        cursor = QGuiApplication.overrideCursor()
        cursors.append(cursor.shape() if cursor else None)
        return collect_diagnostics(imported, logs_dir=imported.paths.logs_dir)

    dialog = DiagnosticsDialog(collect, lambda: None, imported.export_dir)
    qtbot.addWidget(dialog)
    assert cursors == [Qt.CursorShape.WaitCursor]
    assert QGuiApplication.overrideCursor() is None  # restored afterwards


def test_diagnostics_save_refuses_existing_files(
    imported: DesktopService, tmp_path: Path, qtbot: Any
) -> None:
    from proxyhunter.desktop.diagnostics import collect_diagnostics
    from proxyhunter.desktop.ui.diagnostics import DiagnosticsDialog

    target = tmp_path / "important.txt"
    target.write_text("keep me", encoding="utf-8")
    dialog = DiagnosticsDialog(
        lambda: collect_diagnostics(imported, logs_dir=imported.paths.logs_dir), lambda: None, tmp_path
    )
    qtbot.addWidget(dialog)
    assert dialog.save(str(target)) is None
    assert target.read_text(encoding="utf-8") == "keep me"
    assert "already exists" in dialog.banner.text()
    assert dialog.save(str(tmp_path / "new.txt")) is not None
