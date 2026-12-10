"""Regression tests for defects found in the ProxyHunter Desktop 0.1.0 QA audit."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.pipeline import CollectSummary, TestSummary
from proxyhunter.core.utils import utcnow
from proxyhunter.database.models import SourceRecord
from proxyhunter.desktop.paths import AppPaths, documents_dir
from proxyhunter.desktop.preferences import Preferences, PreferencesStore
from proxyhunter.desktop.service import DesktopService, database_file_for, quarantine_database


def _sources(tmp_path: Path, *, good: bool = True) -> Path:
    good_file = tmp_path / "good.txt"
    good_file.write_text("trojan://p@a.example.net:443?security=tls#a\n", encoding="utf-8")
    lines = ["sources:"]
    if good:
        lines.append(f"  - name: good\n    type: file\n    path: '{good_file.as_posix()}'")
    lines.append(f"  - name: broken\n    type: file\n    path: '{(tmp_path / 'missing.txt').as_posix()}'")
    path = tmp_path / "sources.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _pause(service: DesktopService, name: str) -> None:
    with service.database.session() as session:
        record = session.query(SourceRecord).filter_by(name=name).one()
        record.consecutive_failures = 5
        record.last_fetch_at = utcnow()


# ------------------------------------------------------------------ service level


def test_progress_total_excludes_sources_paused_by_cooldown(app_paths: AppPaths, tmp_path: Path) -> None:
    service = DesktopService(app_paths, Preferences(), sources_file=_sources(tmp_path))
    try:
        _pause(service, "broken")
        fetch, paused = service.collection_plan()
        assert fetch == ["good"] and list(paused) == ["broken"]
        events: list[Any] = []
        summary = asyncio.run(service.collect(on_source=events.append))
        assert [(event.name, event.finished, event.total) for event in events] == [("good", 1, 1)]
        assert summary.cooling_down.keys() == {"broken"}
    finally:
        service.close()


def test_all_sources_paused_gives_a_clear_error(app_paths: AppPaths, tmp_path: Path) -> None:
    service = DesktopService(app_paths, Preferences(), sources_file=_sources(tmp_path, good=False))
    try:
        _pause(service, "broken")
        with pytest.raises(ConfigurationError, match="paused after repeated failures"):
            asyncio.run(service.collect())
    finally:
        service.close()


def test_import_without_share_links_is_reported(service: DesktopService, tmp_path: Path) -> None:
    empty = tmp_path / "notes.txt"
    empty.write_text("just some text, no links here\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="No supported share links were found in notes.txt"):
        asyncio.run(service.import_file(empty))


def test_runs_left_running_by_a_crash_are_marked_interrupted(app_paths: AppPaths, tmp_path: Path) -> None:
    first = DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    first.repository.start_run("collect")  # the process "crashes" before finish_run
    first.close()
    second = DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    try:
        assert second.interrupted_runs == 1
        run = second.dashboard().recent_runs[0]
        assert run["status"] == "interrupted" and run["finished_at"] is not None
    finally:
        second.close()


def test_clear_data_keeps_a_backup_of_the_previous_database(imported: DesktopService) -> None:
    backup = imported.clear_data()
    assert imported.dashboard().total == 0
    assert backup is not None and backup.name == "proxyhunter.db.before-clear.bak"
    with closing(sqlite3.connect(backup)) as connection, connection:
        assert connection.execute("select count(*) from proxies").fetchone()[0] == 9


def test_corrupt_database_is_moved_aside_not_deleted(app_paths: AppPaths, tmp_path: Path) -> None:
    database = database_file_for(app_paths, Preferences())
    database.write_bytes(b"not a sqlite database" * 64)
    with pytest.raises(Exception, match="database"):
        DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    moved = quarantine_database(database)
    assert moved.exists() and moved.read_bytes().startswith(b"not a sqlite") and not database.exists()
    service = DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    try:
        assert service.dashboard().total == 0
    finally:
        service.close()


def test_documents_folder_exists() -> None:
    assert documents_dir().is_dir()


# ----------------------------------------------------------------------- UI level

pytest.importorskip("PySide6", reason="PySide6 is not installed (pip install -e .[desktop])")
pytest.importorskip("pytestqt", reason="pytest-qt is not installed")

from PySide6.QtCore import Qt  # noqa: E402

from proxyhunter.desktop import app as app_module  # noqa: E402
from proxyhunter.desktop.ui import main_window as main_window_module  # noqa: E402
from proxyhunter.desktop.ui.main_window import MainWindow, collection_outcome  # noqa: E402


@pytest.fixture
def quiet_dialogs(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    log: dict[str, list[str]] = {"error": [], "info": []}
    monkeypatch.setattr(main_window_module, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(main_window_module, "show_error", lambda _p, _t, text: log["error"].append(text))
    monkeypatch.setattr(main_window_module, "show_info", lambda _p, _t, text: log["info"].append(text))
    return log


@pytest.fixture
def win(
    qtbot: Any, imported: DesktopService, store: PreferencesStore, app_paths: AppPaths, quiet_dialogs: Any
):
    window = MainWindow(imported, store, app_paths)
    qtbot.addWidget(window)
    window.show()
    return window


@pytest.mark.parametrize(
    ("sources", "failed", "discovered", "kind"),
    [(12, 12, 0, "error"), (12, 3, 500, "warning"), (5, 0, 0, "info"), (5, 0, 42, "success")],
)
def test_collection_toast_severity_matches_the_result(
    sources: int, failed: int, discovered: int, kind: str
) -> None:
    summary = CollectSummary(sources=sources, failed_sources=failed, discovered=discovered)
    assert collection_outcome(summary)[1] == kind


def test_no_success_toast_when_every_source_fails(
    qtbot: Any, app_paths: AppPaths, store: PreferencesStore, tmp_path: Path, quiet_dialogs: Any
) -> None:
    service = DesktopService(app_paths, Preferences(), sources_file=_sources(tmp_path, good=False))
    window = MainWindow(service, store, app_paths)
    qtbot.addWidget(window)
    window.show()
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.start_collection()
    assert window.toast.kind == "error"
    assert "none of the 1 source(s) could be fetched" in window.toast.label.text()


def test_second_task_does_not_clobber_the_running_one(qtbot: Any, win: MainWindow, monkeypatch: Any) -> None:
    started: list[bool] = []

    async def slow(on_source: Any = None) -> None:
        started.append(True)
        await asyncio.sleep(3600)

    monkeypatch.setattr(win.service, "collect", slow)
    win.start_collection()
    qtbot.waitUntil(lambda: bool(started), timeout=5000)
    win.collect.add_activity("progress of the running job")
    progress = (win.collect.progress.value(), win.collect.progress.maximum())
    for entry_point in (win.start_collection, win.import_file, win.start_validation, win.start_export):
        entry_point()
    assert win.collect.activity.count() == 1
    assert (win.collect.progress.value(), win.collect.progress.maximum()) == progress
    assert win.toast.kind == "warning" and "still running" in win.toast.label.text()
    with qtbot.waitSignal(win.jobs.job_finished, timeout=10000):
        win.cancel_job()


def test_keyboard_navigation_updates_details(qtbot: Any, win: MainWindow) -> None:
    win.go_to("Proxies")
    table = win.proxies.table
    table.setFocus()
    table.selectRow(0)
    first = win.proxies.details.toPlainText()
    qtbot.keyClick(table, Qt.Key.Key_Down)
    second = win.proxies.details.toPlainText()
    assert first.startswith("Endpoint:") and second.startswith("Endpoint:") and first != second


def test_status_breakdown_includes_untestable(win: MainWindow) -> None:
    assert "Untestable" in [item.label for item in win.dashboard.status_bar.slices]


def test_sort_indicator_and_clear_filters(qtbot: Any, win: MainWindow) -> None:
    header = win.proxies.table.horizontalHeader()
    assert header.isSortIndicatorShown() and header.sortIndicatorSection() == 6  # score
    win.proxies.sort.setCurrentIndex(win.proxies.sort.findData("latency"))
    assert header.sortIndicatorSection() == 5
    win.proxies.direction.setCurrentIndex(1)
    assert header.sortIndicatorOrder() == Qt.SortOrder.AscendingOrder
    win.proxies.search.setText("t1")
    qtbot.waitUntil(lambda: win.proxies.model.rowCount() == 1, timeout=3000)
    win.proxies.clear_button.click()
    assert win.proxies.search.text() == "" and header.sortIndicatorSection() == 6
    assert win.proxies.model.rowCount() == 9


def test_last_validation_is_restored_after_restart(
    qtbot: Any, imported: DesktopService, store: PreferencesStore, app_paths: AppPaths, quiet_dialogs: Any
) -> None:
    run_id = imported.repository.start_run("test")
    summary = TestSummary(
        selected=3,
        tested=3,
        working=1,
        reachable=1,
        offline=1,
        verification_levels={"protocol": 1, "tls": 1},
        duration_s=2.0,
    )
    imported.repository.finish_run(run_id, "success", asdict(summary))
    window = MainWindow(imported, store, app_paths)
    qtbot.addWidget(window)
    assert window.validation.result.text().startswith("Last validation: Tested 3")
    assert window.validation.levels.item(6, 2).text() == "1 passed"


def test_zero_verified_validation_is_not_a_success_toast(
    qtbot: Any, win: MainWindow, monkeypatch: Any
) -> None:
    preferences = win.service.preferences.model_copy(deep=True)
    preferences.validation.authorized_endpoints = ["example.org"]
    preferences.validation.test_url = "https://check.example.net/"
    preferences.validation.authorization_confirmed = True
    win._persist(preferences)

    async def nothing_works(plan: Any, on_progress: Any = None) -> TestSummary:
        return TestSummary(selected=4, tested=4, offline=4, failures={"timeout": 4})

    monkeypatch.setattr(win.service, "validate", nothing_works)
    with qtbot.waitSignal(win.jobs.job_finished, timeout=10000):
        win.start_validation()
    assert win.toast.kind == "info" and "none of 4" in win.toast.label.text()


def test_window_geometry_and_page_persist(
    qtbot: Any, imported: DesktopService, store: PreferencesStore, app_paths: AppPaths, quiet_dialogs: Any
) -> None:
    window = MainWindow(imported, store, app_paths)
    window.show()
    window.resize(1000, 640)
    window.go_to("Export")
    window.close()
    saved = store.load().interface
    assert saved.window_geometry and saved.last_page == 4
    service = DesktopService(app_paths, store.load(), sources_file=imported.sources_file)
    try:
        again = MainWindow(service, store, app_paths)
        qtbot.addWidget(again)
        assert again.restore_window_state() is True
        assert again.stack.currentWidget() is again.export
    finally:
        service.close()


def test_startup_recovers_from_a_corrupt_database(app_paths: AppPaths, monkeypatch: Any) -> None:
    from proxyhunter.desktop.ui import dialogs

    database = database_file_for(app_paths, Preferences())
    database.write_bytes(b"garbage" * 200)
    monkeypatch.setattr(dialogs, "show_error", lambda *a, **k: None)
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: False)
    assert app_module.open_service_with_recovery(app_paths, Preferences()) is None
    assert database.exists()  # declining keeps everything as it was
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    service = app_module.open_service_with_recovery(app_paths, Preferences())
    try:
        assert service is not None and service.dashboard().total == 0
        assert [path.name.split(".corrupt-")[0] for path in database.parent.glob("*.corrupt-*")] == [
            "proxyhunter.db"
        ]
    finally:
        service.close()


def test_layout_fits_small_windows(qtbot: Any, win: MainWindow) -> None:
    win.resize(900, 560)
    for card in (win.dashboard.total, win.dashboard.verified, win.dashboard.failed):
        assert card.minimumHeight() >= 98  # numbers are never clipped; the page scrolls instead
    assert win.dashboard.scroll_area.widgetResizable()
    assert win.proxies.search.minimumWidth() >= 220
    from PySide6.QtWidgets import QScrollArea

    scroll = win.settings.findChild(QScrollArea)
    assert scroll is not None and scroll.horizontalScrollBarPolicy() == Qt.ScrollBarPolicy.ScrollBarAlwaysOff
    for box in (win.settings.lab_mode, win.settings.honor_insecure, win.settings.telegram_dc):
        assert len(box.text()) <= 45  # long explanations live in wrapped hints, not in checkbox labels
