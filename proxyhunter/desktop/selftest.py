"""Offline functional self-test (``ProxyHunterDesktop.exe --self-test report.json``).

Used to verify packaged builds on a target machine. It works in a fresh temporary data
folder, generates its own sample file (documentation-style hosts and made-up
credentials), performs **no network access**, and exercises the real code paths:
background job thread, core import pipeline, SQLite storage, queries, verified exports,
preferences persistence, the fail-closed validation gate and the main window.
"""

from __future__ import annotations

import json
import platform
import shutil
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from proxyhunter.desktop import __version__
from proxyhunter.desktop.diagnostics import write_new_report

SAMPLE_COUNT = 6
COUNT_QUERIES = {  # fixed statements, no user input
    "proxies": "SELECT count(*) FROM proxies",
    "sources": "SELECT count(*) FROM sources",
    "runs": "SELECT count(*) FROM runs",
}


def _finish_report(path: Path, report: dict[str, Any], ok: bool) -> int:
    try:
        write_new_report(path, json.dumps(report, indent=2, default=str) + "\n", ".json")
    except (OSError, ValueError):
        print("Report not saved. Choose a new .json file in a writable folder.", file=sys.stderr)
        return 1
    return 0 if ok else 1


def _sample_lines() -> list[str]:
    lines = []
    for index in range(SAMPLE_COUNT // 2):
        lines.append(
            f"trojan://selftest-secret-{index}@trojan{index}.selftest.example.net:443"
            f"?security=tls&sni=trojan{index}.selftest.example.net#selftest-{index}"
        )
        lines.append(
            f"vless://{uuid.uuid4()}@vless{index}.selftest.example.org:443"
            "?encryption=none&security=tls&type=ws&path=%2Fws#selftest"
        )
    lines.append("socks5://127.0.0.1:1080")  # loopback: must be rejected by the static policy
    lines.append("this line is not a share link")
    return lines


def run_self_test(report_path: Path) -> int:
    checks: list[dict[str, Any]] = []
    started = time.monotonic()

    def check(name: str, function: Callable[[], Any]) -> Any:
        try:
            detail = function()
        except Exception as exc:
            checks.append({"name": name, "ok": False, "detail": type(exc).__name__})
            return None
        checks.append({"name": name, "ok": True, "detail": detail})
        return detail

    home = Path(tempfile.mkdtemp(prefix="proxyhunter-selftest-"))
    try:
        _run_checks(home, check)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    ok = bool(checks) and all(item["ok"] for item in checks)
    report = {
        "ok": ok,
        "version": __version__,
        "frozen": bool(getattr(sys, "frozen", False)),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "duration_s": round(time.monotonic() - started, 2),
        "checks": checks,
    }
    return _finish_report(report_path, report, ok)


def _run_checks(home: Path, check: Callable[[str, Callable[[], Any]], Any]) -> None:
    from PySide6.QtCore import QEventLoop, QTimer
    from PySide6.QtWidgets import QApplication

    from proxyhunter.desktop.exporter import ExportFormat
    from proxyhunter.desktop.jobs import Job
    from proxyhunter.desktop.paths import AppPaths, bundled_sources_file
    from proxyhunter.desktop.preferences import Preferences, PreferencesStore
    from proxyhunter.desktop.scope import ScopeError
    from proxyhunter.desktop.service import DesktopService, ProxyFilter

    app = QApplication.instance() or QApplication([sys.argv[0], "-platform", "offscreen"])
    paths = AppPaths(home / "home").ensure()
    store = PreferencesStore(paths.preferences_file)

    def preferences_roundtrip() -> str:
        preferences = Preferences()
        preferences.appearance.theme = "dark"
        preferences.storage.export_dir = str(home / "exports")
        store.save(preferences)
        loaded = store.load()
        assert loaded.appearance.theme == "dark" and loaded.storage.export_dir == str(home / "exports")
        return "saved and reloaded"

    check("preferences persist", preferences_roundtrip)
    check("bundled public source list", lambda: str(bundled_sources_file() is not None))
    service = check("open database", lambda: DesktopService(paths, store.load()))
    if service is None:
        return
    try:
        sample = home / "sample list.txt"
        sample.write_text("\n".join(_sample_lines()), encoding="utf-8")

        def import_in_background() -> str:
            outcome: dict[str, Any] = {}
            job = Job("Import", lambda _progress: service.import_file(sample))
            loop = QEventLoop()
            job.succeeded.connect(lambda result: outcome.setdefault("summary", result))
            job.failed.connect(lambda message: outcome.setdefault("error", message))
            job.finished.connect(loop.quit)
            QTimer.singleShot(60_000, loop.quit)
            job.start()
            loop.exec()
            job.wait(5_000)
            if "error" in outcome:
                raise RuntimeError(outcome["error"])
            summary = outcome["summary"]
            assert summary.new == SAMPLE_COUNT + 1, summary
            assert summary.invalid == 1, summary
            return f"{summary.new} stored, {summary.invalid} rejected by policy"

        check("import through background job", import_in_background)

        def query() -> str:
            _rows, total = service.query(ProxyFilter())
            _trojan, trojan_total = service.query(ProxyFilter(search="trojan"))
            _pending, pending_total = service.query(ProxyFilter(status="pending"))
            assert total == SAMPLE_COUNT + 1 and trojan_total == SAMPLE_COUNT // 2
            assert pending_total == SAMPLE_COUNT
            return f"total={total} search={trojan_total} pending={pending_total}"

        check("search and filter", query)

        def exports() -> str:
            results = []
            for fmt in (ExportFormat.METADATA_JSON, ExportFormat.METADATA_CSV, ExportFormat.SHARE_LINKS_TXT):
                destination = home / "exports" / f"selftest-{fmt.value}.out"
                result = service.export(
                    ProxyFilter(status="pending"),
                    fmt,
                    destination,
                    include_credentials=fmt.contains_credentials,
                )
                assert result.verified and result.items == SAMPLE_COUNT
                results.append(fmt.value)
            metadata = (home / "exports" / "selftest-metadata-json.out").read_text(encoding="utf-8")
            assert "selftest-secret" not in metadata, "credentials leaked into a metadata export"
            return ", ".join(results)

        check("verified exports", exports)

        def validation_gate() -> str:
            try:
                service.plan_validation()
            except ScopeError:
                pass
            else:
                raise AssertionError("validation ran without an authorized scope")
            import asyncio

            try:
                asyncio.run(service.pipeline.test())
            except ScopeError:
                return "active tests refused without authorization"
            raise AssertionError("the collection pipeline accepted an active test")

        check("validation fails closed", validation_gate)

        def main_window() -> str:
            from proxyhunter.desktop.ui.main_window import MainWindow

            window = MainWindow(service, store, paths)
            window.show()
            app.processEvents()
            shown = window.dashboard.total.value.text()
            rows = window.proxies.model.rowCount()
            window.close()
            app.processEvents()
            assert shown == f"{SAMPLE_COUNT + 1:,}" and rows == SAMPLE_COUNT + 1, (shown, rows)
            return f"dashboard total={shown}, table rows={rows}"

        check("main window", main_window)
    finally:
        service.close()


def run_data_check(report_path: Path) -> int:
    """Open the user's existing data like a normal start and report what is there (JSON).

    Moving a database left in the wrongly decoded folder by earlier versions, restore recovery
    and schema upgrades run exactly as on a normal start. When there is no database nothing is
    created and the check fails. Share links and paths are not reported.
    """
    import sqlite3

    from proxyhunter.desktop.paths import AppPaths, default_home
    from proxyhunter.desktop.preferences import PreferencesStore
    from proxyhunter.desktop.service import DesktopService, adopt_legacy_database, database_file_for

    paths = AppPaths(default_home())
    store = PreferencesStore(paths.preferences_file)
    preferences = store.load()
    database_file = database_file_for(paths, preferences)
    relocated = adopt_legacy_database(database_file)  # as a normal start does
    report: dict[str, Any] = {
        "version": __version__,
        "frozen": bool(getattr(sys, "frozen", False)),
        "preferences": {
            "theme": preferences.appearance.theme,
            "recovered_from_error": store.recovered_from_error,
        },
        "database": {"exists": database_file.is_file(), "relocated": relocated is not None},
    }
    ok = False
    if database_file.is_file():
        try:
            service = DesktopService(paths, preferences)
            try:
                with service.database.engine.connect() as connection:
                    integrity = connection.exec_driver_sql("PRAGMA integrity_check").scalar_one()
                    counts = {
                        name: int(connection.exec_driver_sql(query).scalar_one())
                        for name, query in COUNT_QUERIES.items()
                    }
                report["database"].update(
                    integrity=integrity,
                    schema_version=service.pipeline.db.schema_version(),
                    counts=counts,
                    restore_recovery=service.restore_recovery.outcome if service.restore_recovery else None,
                )
                ok = integrity == "ok"
            finally:
                service.close()
        except (Exception, sqlite3.Error) as exc:
            # SQL errors can include bound values; the support report needs the class, not the SQL.
            report["database"]["error"] = type(exc).__name__
    report["ok"] = ok
    return _finish_report(report_path, report, ok)
