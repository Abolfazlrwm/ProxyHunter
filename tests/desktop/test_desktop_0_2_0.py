"""Tests for ProxyHunter Desktop 0.2.0: backup/restore, diagnostics, source health, selection export,
single-instance activation and the import size regression."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.desktop.backup import BackupError, inspect_database_file
from proxyhunter.desktop.diagnostics import as_dict, collect_diagnostics, render_report
from proxyhunter.desktop.exporter import ExportFormat
from proxyhunter.desktop.paths import AppPaths
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.service import MAX_IMPORT_BYTES, DesktopService, ProxyFilter

from .conftest import TROJAN_SECRET

# ------------------------------------------------------------------ backup / restore


def test_backup_is_consistent_and_verified(imported: DesktopService, tmp_path: Path) -> None:
    info = imported.backup_database(tmp_path / "b" / "backup.db")
    assert info.path.exists() and info.proxies == 9 and info.schema_version is not None
    assert inspect_database_file(info.path).proxies == 9
    assert not list((tmp_path / "b").glob(".proxyhunter-backup-*"))  # no temporary files left
    assert sorted(p.name for p in (tmp_path / "b").iterdir()) == ["backup.db"]  # one self-contained file
    with closing(sqlite3.connect(info.path)) as connection, connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete"


def test_backup_refuses_to_overwrite_the_live_database(imported: DesktopService) -> None:
    with pytest.raises(BackupError, match="different file name"):
        imported.backup_database(imported.database_path)


@pytest.mark.parametrize("kind", ["missing", "not_sqlite", "foreign_sqlite", "damaged", "newer_schema"])
def test_invalid_backups_are_rejected(imported: DesktopService, tmp_path: Path, kind: str) -> None:
    path = tmp_path / f"{kind}.db"
    if kind == "not_sqlite":
        path.write_bytes(b"PK\x03\x04 definitely a zip")
    elif kind == "foreign_sqlite":
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("create table notes (id integer)")
    elif kind == "damaged":
        good = imported.backup_database(tmp_path / "good.db").path
        data = bytearray(good.read_bytes())
        data[4096:8192] = b"\x00" * 4096  # wipe a page
        path.write_bytes(bytes(data))
    elif kind == "newer_schema":
        good = imported.backup_database(tmp_path / "good.db").path
        path.write_bytes(good.read_bytes())
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("update meta set value = '999' where key = 'schema_version'")
    with pytest.raises(BackupError):
        inspect_database_file(path)


def test_restore_replaces_data_and_keeps_a_safety_copy(imported: DesktopService, tmp_path: Path) -> None:
    backup = imported.backup_database(tmp_path / "nine.db").path
    imported.clear_data()
    assert imported.dashboard().total == 0
    info, safety = imported.restore_database(backup)
    assert info.proxies == 9 and imported.dashboard().total == 9
    assert safety is not None and safety.name == "proxyhunter.db.before-restore.bak"
    with closing(sqlite3.connect(safety)) as connection, connection:
        assert (
            connection.execute("select count(*) from proxies").fetchone()[0] == 0
        )  # the replaced (empty) one


def test_invalid_restore_leaves_the_database_untouched(imported: DesktopService, tmp_path: Path) -> None:
    bogus = tmp_path / "bogus.db"
    bogus.write_text("nope", encoding="utf-8")
    with pytest.raises(BackupError):
        imported.restore_database(bogus)
    assert imported.dashboard().total == 9


def test_restore_rolls_back_if_the_restored_database_cannot_be_opened(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxyhunter.desktop import service as service_module

    backup = imported.backup_database(tmp_path / "nine.db").path
    imported.clear_data()  # current database: empty
    real = service_module.Database
    calls = {"n": 0}

    def flaky(settings: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated failure while opening the restored database")
        return real(settings)

    monkeypatch.setattr(service_module, "Database", flaky)
    with pytest.raises(BackupError, match="simulated failure.*previous database was put back"):
        imported.restore_database(backup)
    assert imported.dashboard().total == 0  # the previous database is back in place
    assert not (imported.database_path.parent / "proxyhunter.db.restore-journal.json").exists()


# ----------------------------------------------------------------------- diagnostics


def test_diagnostics_are_real_and_sanitized(imported: DesktopService, app_paths: AppPaths) -> None:
    preferences = imported.preferences.model_copy(deep=True)
    preferences.validation.authorized_endpoints = ["secret-scope.example.org"]
    preferences.validation.test_url = "https://check.example.net/private-path"
    preferences.validation.authorization_confirmed = True
    imported.apply_preferences(preferences)
    diagnostics = collect_diagnostics(
        imported, logs_dir=app_paths.logs_dir, preferences_file=app_paths.preferences_file
    )
    report = render_report(diagnostics)
    data = as_dict(diagnostics)
    assert data["sections"]["Database"]["Integrity check"] == "ok"
    assert "9 stored" in data["sections"]["Database"]["Configurations"]
    assert (
        "authorized scope: 0 address range(s), 1 domain(s)"
        in data["sections"]["Validation"]["Active testing"]
    )
    for forbidden in (
        TROJAN_SECRET,
        "secret-scope",
        "private-path",
        "trojan://",
        "vless://",
        str(Path.home()),
    ):
        assert forbidden not in report, forbidden
    assert "~" in report and diagnostics.status in ("ok", "warning")


def test_diagnostics_flag_a_failing_source(app_paths: AppPaths, tmp_path: Path) -> None:
    sources = tmp_path / "s.yaml"
    sources.write_text(
        f"sources:\n  - name: broken\n    type: file\n    path: '{(tmp_path / 'missing.txt').as_posix()}'\n",
        encoding="utf-8",
    )
    service = DesktopService(app_paths, Preferences(), sources_file=sources)
    try:
        summary = asyncio.run(service.collect())
        assert summary.failed_sources == 1
        diagnostics = collect_diagnostics(service, logs_dir=app_paths.logs_dir)
        assert any(check.label == "Failing: broken" for _title, check in diagnostics.problems)
        data = service.dashboard()
        assert data.sources_enabled == 1 and data.sources_ok == 0
        assert [name for name, _failures, _error in data.failing_sources] == ["broken"]
    finally:
        service.close()


# ------------------------------------------------------------- import and export


def test_files_between_10_and_20_mib_import(service: DesktopService, tmp_path: Path) -> None:
    """Regression: the core default (10 MiB) rejected files the desktop advertised (20 MiB)."""
    assert service.settings.http.max_response_bytes == MAX_IMPORT_BYTES
    path = tmp_path / "big.txt"
    line = "trojan://pw@big.example.net:443?security=tls#x\n"
    filler = "# padding line without links " + "x" * 200 + "\n"
    with path.open("w", encoding="utf-8") as handle:
        handle.write(line)
        while handle.tell() < 12 * 1024 * 1024:
            handle.write(filler)
    summary = asyncio.run(service.import_file(path))
    assert summary.discovered == 1


def test_unreadable_import_gives_an_actionable_message(
    service: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxyhunter.core.exceptions import SourceError
    from proxyhunter.sources import local

    async def locked(self: Any, ctx: Any) -> Any:
        raise SourceError("sharing violation")

    monkeypatch.setattr(local.FileSource, "fetch", locked)
    path = tmp_path / "list.txt"
    path.write_text("trojan://p@a.example.net:443?security=tls#x\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="could not be read. Check that the file still exists"):
        asyncio.run(service.import_file(path))


def test_export_views_writes_only_the_selection(imported: DesktopService, tmp_path: Path) -> None:
    views = (
        imported.query(ProxyFilter(search="t1.example"))[0]
        + imported.query(ProxyFilter(search="t2.example"))[0]
    )
    result = imported.export_views(views, ExportFormat.METADATA_JSON, tmp_path / "sel.json")
    document = json.loads((tmp_path / "sel.json").read_text(encoding="utf-8"))
    assert result.items == 2 and sorted(item["host"] for item in document["items"]) == [
        "t1.example.net",
        "t2.example.net",
    ]
    assert document["selection"] == "2 selected configuration(s)"


# ---------------------------------------------------------------------------- UI

pytest.importorskip("PySide6", reason="PySide6 is not installed (pip install -e .[desktop])")
pytest.importorskip("pytestqt", reason="pytest-qt is not installed")

from PySide6.QtCore import QItemSelectionModel  # noqa: E402

from proxyhunter.desktop.ui import main_window as main_window_module  # noqa: E402
from proxyhunter.desktop.ui.main_window import MainWindow  # noqa: E402
from proxyhunter.desktop.ui.single_instance import (  # noqa: E402
    InstanceServer,
    notify_running_instance,
    server_name,
)


@pytest.fixture
def win(
    qtbot: Any, imported: DesktopService, store: Any, app_paths: AppPaths, monkeypatch: Any
) -> MainWindow:
    monkeypatch.setattr(main_window_module, "confirm", lambda *a, **k: True)
    monkeypatch.setattr(main_window_module, "show_error", lambda *a, **k: None)
    monkeypatch.setattr(main_window_module, "show_info", lambda *a, **k: None)
    window = MainWindow(imported, store, app_paths)
    qtbot.addWidget(window)
    window.show()
    return window


def test_diagnostics_dialog_report_and_save(qtbot: Any, win: MainWindow, tmp_path: Path) -> None:
    dialog = win.show_diagnostics()
    qtbot.addWidget(dialog)
    assert "Integrity check: ok" in dialog.text and TROJAN_SECRET not in dialog.text
    saved = dialog.save(str(tmp_path / "diag.txt"))
    assert saved is not None and "ProxyHunter Desktop diagnostics report" in saved.read_text(encoding="utf-8")
    dialog.copy()
    from PySide6.QtGui import QGuiApplication

    assert QGuiApplication.clipboard().text() == dialog.text
    menu_actions = [a.text() for m in win.menuBar().actions() for a in m.menu().actions()]
    assert "Diagnostics\u2026" in menu_actions and "Back up database\u2026" in menu_actions


def test_backup_and_restore_through_the_ui(qtbot: Any, win: MainWindow, tmp_path: Path) -> None:
    target = tmp_path / "ui-backup.db"
    with qtbot.waitSignal(win.jobs.job_finished, timeout=20000):
        win.backup_database(target)
    assert inspect_database_file(target).proxies == 9
    assert win.toast.kind == "success" and "Backup verified: 9" in win.toast.label.text()
    win.service.clear_data()
    win.refresh_all()
    assert win.dashboard.total.value.text() == "0"
    restore_jobs: list[str] = []
    win.jobs.job_started.connect(lambda job: restore_jobs.append(job.title))
    with qtbot.waitSignal(win.jobs.job_finished, timeout=20000):  # the check runs in the background
        assert win.restore_database(target) is True
    qtbot.waitUntil(lambda: not win.jobs.busy and restore_jobs == ["Check backup", "Restore"], timeout=20000)
    qtbot.waitUntil(lambda: win.dashboard.total.value.text() == "9", timeout=20000)
    assert win.toast.kind == "success" and "restored and verified: 9" in win.toast.label.text()
    bogus = tmp_path / "x.db"
    bogus.write_text("x", encoding="utf-8")
    with qtbot.waitSignal(win.jobs.job_finished, timeout=20000):
        assert win.restore_database(bogus) is True  # the check job starts, then reports the problem
    assert win.toast.kind == "error" and win.dashboard.total.value.text() == "9"


def test_dashboard_shows_source_health(win: MainWindow) -> None:
    text = win.dashboard.sources_summary.text()
    assert text.startswith("2 enabled sources:") and "not fetched yet" in text
    win.dashboard.sources_button.click()
    assert win.stack.currentWidget() is win.collect


def test_multi_select_and_export_selected(qtbot: Any, win: MainWindow, tmp_path: Path) -> None:
    win.go_to("Proxies")
    table = win.proxies.table
    model = table.selectionModel()
    for row in (0, 2):
        model.select(
            win.proxies.model.index(row, 0),
            QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
        )
    assert len(win.proxies.selected_views()) == 2
    win.show_selected_export()
    assert win.stack.currentWidget() is win.export and win.export.selection == "selected"
    assert "(2)" in win.export.selected_button.text()
    win.export.set_folder(tmp_path)
    with qtbot.waitSignal(win.jobs.job_finished, timeout=20000):
        win.export.export_button.click()
    exported = next(tmp_path.glob("proxyhunter-metadata-json-*.json"))
    assert json.loads(exported.read_text(encoding="utf-8"))["count"] == 2
    win.refresh_proxies()
    assert not win.export.selected_button.isEnabled()  # reload clears the selection


def test_second_launch_activates_the_running_window(qtbot: Any, win: MainWindow, app_paths: AppPaths) -> None:
    name = server_name(app_paths.home) + "-test"
    server = InstanceServer(name)
    assert server.listen()
    server.activation_requested.connect(win.bring_to_front)
    win.showMinimized()
    script = (
        "import sys\n"
        "from PySide6.QtCore import QCoreApplication\n"
        "from proxyhunter.desktop.ui.single_instance import notify_running_instance\n"
        "app = QCoreApplication([])\n"
        f"sys.exit(0 if notify_running_instance({name!r}) else 3)\n"
    )
    try:
        with qtbot.waitSignal(server.activation_requested, timeout=10000):
            second = subprocess.Popen([sys.executable, "-c", script])  # a genuine second process
        assert second.wait(timeout=20) == 0
        assert not win.isMinimized()
    finally:
        server.close()
    assert notify_running_instance(name + "-nobody", timeout_ms=200) is False


def test_accessible_names(win: MainWindow) -> None:
    assert win.nav.accessibleName() == "Main navigation"
    assert win.proxies.table.accessibleName() == "Stored configurations"
    assert win.proxies.search.accessibleName() == "Search server address"
    assert "trojan: 4" in win.dashboard.donut.accessibleDescription()
