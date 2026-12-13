"""Offline regressions from testing the published Desktop 0.2.0 preview."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError

from proxyhunter.core.exceptions import StorageError
from proxyhunter.desktop.backup import BackupError
from proxyhunter.desktop.diagnostics import as_dict, collect_diagnostics, render_report
from proxyhunter.desktop.exporter import ExportError, ExportFormat
from proxyhunter.desktop.service import DesktopService, ProxyFilter


@pytest.mark.parametrize("entry", ["team-lab.example.net", "team-lab.internal", "team-lab invalid"])
def test_diagnostics_omit_valid_and_invalid_scope_values(service: DesktopService, entry: str) -> None:
    validation = service.preferences.validation
    validation.authorization_confirmed = True
    validation.authorized_endpoints = [entry]
    validation.test_url = "https://private-check.example.net/team-path"
    report = collect_diagnostics(service, logs_dir=service.paths.logs_dir)
    for rendered in (render_report(report), json.dumps(as_dict(report))):
        assert "private-check" not in rendered
        assert "team-path" not in rendered
        assert "team-lab" not in rendered
        assert ("1 domain(s)" if entry.endswith(".net") else "disabled") in rendered


def test_export_of_more_than_the_limit_never_writes_a_partial_success(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Use the same selection/paging path as a real export, with a small budget and a real DB.
    original = imported.select_all
    monkeypatch.setattr(imported, "select_all", lambda query: original(query, limit=5))
    target = tmp_path / "endpoints.txt"
    target.write_text("previous export", encoding="utf-8")
    with pytest.raises(ExportError, match="filter"):
        imported.export(ProxyFilter(), ExportFormat.ENDPOINTS_TXT, target)
    assert target.read_text(encoding="utf-8") == "previous export"
    assert imported.export(ProxyFilter(search="t1.example"), ExportFormat.ENDPOINTS_TXT, target).items == 1


def test_clear_never_swaps_files_after_a_checkpoint_error(imported: DesktopService) -> None:
    live = imported.database_path
    before = imported._fingerprint_digest()
    safety = live.with_name(live.name + ".before-clear.bak")
    safety.write_bytes(b"previous safety copy")

    def interrupt_checkpoint(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        if "wal_checkpoint" in statement.lower():
            raise sqlite3.OperationalError("disk I/O error")

    engine = imported.database.engine
    event.listen(engine, "before_cursor_execute", interrupt_checkpoint)
    try:
        with pytest.raises(OperationalError, match="disk I/O error"):
            imported.clear_data()
    finally:
        event.remove(engine, "before_cursor_execute", interrupt_checkpoint)
    assert safety.read_bytes() == b"previous safety copy"
    assert imported._fingerprint_digest() == before


def test_clear_refuses_a_missing_live_file(imported: DesktopService) -> None:
    live = imported.database_path
    imported.close()
    moved = live.with_name("disconnected.db")
    live.rename(moved)
    with pytest.raises(StorageError, match="missing"):
        imported.clear_data()
    assert moved.is_file() and not live.exists()


def test_data_check_report_cannot_overwrite_existing_user_data(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxyhunter.desktop.paths import HOME_ENV_VAR
    from proxyhunter.desktop.selftest import run_data_check

    monkeypatch.setenv(HOME_ENV_VAR, str(imported.paths.home))
    before = imported._fingerprint_digest()
    imported.close()
    alias = tmp_path / "report.json"
    os.link(imported.database_path, alias)
    assert run_data_check(alias) != 0
    assert imported._fingerprint_digest() == before


def test_clear_with_a_pinned_wal_reader_keeps_both_databases(imported: DesktopService) -> None:
    live = imported.database_path
    safety = live.with_name(live.name + ".before-clear.bak")
    safety.write_bytes(b"previous backup")
    with closing(sqlite3.connect(live)) as reader:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM proxies").fetchone()
        with imported.database.engine.begin() as writer:
            writer.exec_driver_sql("PRAGMA busy_timeout=20")
            writer.exec_driver_sql("UPDATE proxies SET remark = 'committed while reader open'")
        with pytest.raises(BackupError, match="busy"):
            imported.clear_data()
        assert safety.read_bytes() == b"previous backup"
    rows, count = imported.query(ProxyFilter())
    assert count == 9 and all(view.remark == "committed while reader open" for view in rows)
    assert imported.clear_data() == safety
    with closing(sqlite3.connect(safety)) as saved:
        assert saved.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert saved.execute("SELECT DISTINCT remark FROM proxies").fetchall() == [
            ("committed while reader open",)
        ]


def test_export_uses_one_ordered_snapshot_when_a_record_changes(imported: DesktopService) -> None:
    selection = ProxyFilter(sort="latency", descending=False, status="pending")
    expected, total = imported.query(selection)
    first = expected[0]
    changes: list[int] = []

    def update_during_read(_conn: Any, _cursor: Any, sql: str, *_args: Any) -> None:
        if changes or "FROM proxies" not in sql or " ORDER BY " not in sql:
            return
        changes.append(first.id)
        with closing(sqlite3.connect(imported.database_path)) as writer, writer:
            writer.execute("UPDATE proxies SET host = 'changed.example.net' WHERE id = ?", (first.id,))

    engine = imported.database.engine
    event.listen(engine, "after_cursor_execute", update_during_read)
    try:
        selected = imported.select_all(selection, limit=total)
    finally:
        event.remove(engine, "after_cursor_execute", update_during_read)
    assert changes == [first.id]
    assert [(row.id, row.host, row.source_names) for row in selected] == [
        (row.id, row.host, row.source_names) for row in expected
    ]
    assert imported.repository.get(first.fingerprint).host == "changed.example.net"
