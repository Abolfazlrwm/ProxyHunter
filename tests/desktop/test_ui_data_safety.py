"""UI regressions for the 0.2.0 data-safety fixes (pytest-qt, offscreen)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("PySide6", reason="PySide6 is not installed (pip install -e .[desktop])")
pytest.importorskip("pytestqt", reason="pytest-qt is not installed")

from proxyhunter.core.pipeline import CollectSummary  # noqa: E402
from proxyhunter.desktop import service as service_module  # noqa: E402
from proxyhunter.desktop.paths import AppPaths  # noqa: E402
from proxyhunter.desktop.preferences import PreferencesStore  # noqa: E402
from proxyhunter.desktop.service import DesktopService  # noqa: E402
from proxyhunter.desktop.ui import main_window as main_window_module  # noqa: E402
from proxyhunter.desktop.ui.main_window import MainWindow, collection_outcome  # noqa: E402


@pytest.fixture
def dialogs(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    log: dict[str, list[str]] = {"error": [], "info": []}
    monkeypatch.setattr(main_window_module, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(main_window_module, "show_error", lambda _p, _t, text: log["error"].append(text))
    monkeypatch.setattr(main_window_module, "show_info", lambda _p, _t, text: log["info"].append(text))
    return log


@pytest.fixture
def window(
    qtbot: Any,
    imported: DesktopService,
    store: PreferencesStore,
    app_paths: AppPaths,
    dialogs: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> MainWindow:
    win = MainWindow(imported, store, app_paths)
    qtbot.addWidget(win)
    win.show()
    toasts: list[tuple[str, str]] = []
    monkeypatch.setattr(win, "notify", lambda text, kind="info": toasts.append((text, kind)))
    win.toasts = toasts  # type: ignore[attr-defined]
    return win


def test_truncated_collection_is_a_warning_not_a_success() -> None:
    summary = CollectSummary(sources=3, discovered=20_000, truncated=["big-source"])
    text, kind = collection_outcome(summary)
    assert kind == "warning" and "size limit" in text and "big-source" in text


def test_truncated_import_warns_the_user(
    qtbot: Any, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service_module, "MAX_IMPORT_CONFIGS", 2)
    monkeypatch.setattr(main_window_module, "MAX_IMPORT_CONFIGS", 2)
    path = tmp_path / "three.txt"
    path.write_text(
        "".join(f"trojan://pw{i}@cut{i}.example.net:443?security=tls#c\n" for i in range(3)),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        main_window_module.QFileDialog, "getOpenFileName", lambda *args, **kwargs: (str(path), "")
    )
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.collect.import_button.click()
    text, kind = window.toasts[-1]  # type: ignore[attr-defined]
    assert kind == "warning" and "Import stopped at the limit of 2 configurations per file" in text
    assert "2 configurations from three.txt were stored" in text
    assert "Size limit reached" in window.collect.summary.text()


def test_complete_import_reports_success(
    qtbot: Any, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "one.txt"
    path.write_text("trojan://pw@whole.example.net:443?security=tls#w\n", encoding="utf-8")
    monkeypatch.setattr(
        main_window_module.QFileDialog, "getOpenFileName", lambda *args, **kwargs: (str(path), "")
    )
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.collect.import_button.click()
    assert window.toasts[-1] == ("Imported 1 configurations from one.txt.", "success")  # type: ignore[attr-defined]


def test_restore_from_the_live_database_is_refused_in_the_ui(
    window: MainWindow, dialogs: dict[str, list[str]]
) -> None:
    assert window.restore_database(window.service.database_path) is False
    assert dialogs["error"] and "currently in use" in dialogs["error"][-1]
    assert window.service.dashboard().total == 9


def test_backup_to_a_device_name_is_refused_in_the_ui(
    qtbot: Any, window: MainWindow, dialogs: dict[str, list[str]], tmp_path: Path
) -> None:
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.backup_database(tmp_path / "NUL")
    assert dialogs["error"] and "reserved Windows device name" in dialogs["error"][-1]


def test_parser_work_limit_is_not_described_as_the_configuration_limit() -> None:
    from proxyhunter.core.utils import utcnow
    from proxyhunter.desktop.ui.main_window import import_truncation_message
    from proxyhunter.sources.collector import SourceRunResult

    summary = CollectSummary(sources=1, discovered=1_200, truncated=["import-x"])
    parser_cut = SourceRunResult(
        name="import-x", type="file", started_at=utcnow(), ok=True, configs=1_200, truncated=True
    )
    text = import_truncation_message("list.txt", summary, parser_cut)
    assert "safety limit on parsing work" in text and "not the 200,000-configuration limit" in text
    limit_cut = SourceRunResult(
        name="import-x", type="file", started_at=utcnow(), ok=True, configs=200_000, truncated=True
    )
    text = import_truncation_message(
        "list.txt", CollectSummary(discovered=199_990, truncated=["x"]), limit_cut
    )
    assert text.startswith("Import stopped at the limit of 200,000 configurations per file")


def test_collection_failures_do_not_hide_truncation() -> None:
    summary = CollectSummary(sources=5, failed_sources=2, discovered=40_000, truncated=["big-a", "big-b"])
    text, kind = collection_outcome(summary)
    assert kind == "warning" and "2 of 5 source(s) failed" in text
    assert "2 source(s) exceeded the size limit" in text and "big-a" in text


def test_restore_runs_in_the_background_and_cancels_only_before_the_swap(
    qtbot: Any, window: MainWindow, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    backup = window.service.backup_database(tmp_path / "nine.db").path
    release = threading.Event()
    seen: dict[str, Any] = {}
    real_restore = window.service.restore_database

    def slow_restore(source: Path, *, should_cancel: Any = None, progress: Any = None) -> Any:
        seen["thread"] = threading.current_thread().name
        release.wait(10)  # the copy and integrity checks take a while
        return real_restore(source, should_cancel=should_cancel, progress=progress)

    monkeypatch.setattr(window.service, "restore_database", slow_restore)
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.restore_database(backup)  # check job
    qtbot.waitUntil(lambda: window.jobs.busy and "thread" in seen, timeout=10000)
    assert seen["thread"] != threading.main_thread().name
    window.repaint()  # the GUI thread is free while the restore works
    job = window.jobs.current
    assert job is not None and job.title == "Restore" and not job.interruptible
    window.cancel_job()  # requested before the swap: honoured at the next safe point
    assert window.jobs.busy  # not "cancelled" while the worker is still running
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        release.set()
    assert job.outcome == "cancelled"
    assert window.service.dashboard().total == 9
    assert not list(window.service.database_path.parent.glob("*.restore-*"))


def test_no_success_toast_when_the_restored_data_is_incomplete(
    qtbot: Any,
    window: MainWindow,
    dialogs: dict[str, list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from proxyhunter.desktop.service import DesktopService

    backup = window.service.backup_database(tmp_path / "nine.db").path
    monkeypatch.setattr(DesktopService, "_count_proxies", lambda self: 3)  # rows went missing
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.restore_database(backup)
    qtbot.waitUntil(lambda: not window.jobs.busy and bool(dialogs["error"]), timeout=20000)
    assert not [text for text, kind in window.toasts if kind == "success"]  # type: ignore[attr-defined]
    assert "previous database was put back" in dialogs["error"][-1]
    monkeypatch.undo()
    assert window.service.dashboard().total == 9


def test_unresolved_restore_at_start_asks_before_starting_empty(
    app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxyhunter.desktop import app as app_module
    from proxyhunter.desktop.backup import journal_path
    from proxyhunter.desktop.preferences import Preferences
    from proxyhunter.desktop.ui import dialogs as dialogs_module

    database = app_paths.default_data_dir / "proxyhunter.db"
    journal_path(database).write_text('{"phase": "swapping", "live_existed": true}', encoding="utf-8")
    answers: list[str] = []
    monkeypatch.setattr(dialogs_module, "confirm", lambda _p, _t, text, **_k: answers.append(text) or False)
    monkeypatch.setattr(dialogs_module, "show_error", lambda *_a, **_k: None)
    assert app_module.open_service_with_recovery(app_paths, Preferences()) is None  # declined: no start
    assert "could not be finished safely" in answers[0] and not database.exists()
    monkeypatch.setattr(dialogs_module, "confirm", lambda *_a, **_k: True)
    service = app_module.open_service_with_recovery(app_paths, Preferences())
    try:
        assert service is not None and service.dashboard().total == 0
        assert list(database.parent.glob("*.restore-journal.json.unresolved-*"))  # kept, not deleted
    finally:
        service.close()
