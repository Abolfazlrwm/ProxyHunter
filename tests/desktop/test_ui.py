"""Desktop UI tests (pytest-qt, offscreen). Requires the ``desktop`` extra and pytest-qt."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("PySide6", reason="PySide6 is not installed (pip install -e .[desktop])")
pytest.importorskip("pytestqt", reason="pytest-qt is not installed")

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtGui import QGuiApplication  # noqa: E402
from PySide6.QtWidgets import QLabel, QMessageBox  # noqa: E402

from proxyhunter.desktop.jobs import Job, user_message  # noqa: E402
from proxyhunter.desktop.service import DesktopService  # noqa: E402
from proxyhunter.desktop.ui import dialogs  # noqa: E402
from proxyhunter.desktop.ui import main_window as main_window_module  # noqa: E402
from proxyhunter.desktop.ui.main_window import MainWindow  # noqa: E402


@pytest.fixture
def dialog_log(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """Replace modal dialogs: confirmations are accepted, messages are recorded."""
    log: dict[str, list[str]] = {"error": [], "info": [], "confirm": []}
    answers = {"confirm": True}

    def fake_confirm(_parent: Any, title: str, _text: str, **_kwargs: Any) -> bool:
        log["confirm"].append(title)
        return answers["confirm"]

    monkeypatch.setattr(main_window_module, "confirm", fake_confirm)
    monkeypatch.setattr(main_window_module, "show_error", lambda _p, title, text: log["error"].append(text))
    monkeypatch.setattr(main_window_module, "show_info", lambda _p, title, text: log["info"].append(text))
    log["answers"] = answers  # type: ignore[assignment]
    return log


@pytest.fixture
def window(qtbot: Any, imported: DesktopService, store: Any, app_paths: Any, dialog_log: Any) -> MainWindow:
    win = MainWindow(imported, store, app_paths)
    qtbot.addWidget(win)
    win.show()
    return win


def test_window_shows_real_local_data(window: MainWindow) -> None:
    assert window.windowTitle() == "ProxyHunter Desktop"
    assert window.dashboard.total.value.text() == "9"
    assert window.dashboard.pending.value.text() == "8"
    assert window.dashboard.failed.value.text() == "1"
    assert window.dashboard.empty.isHidden()
    assert window.proxies.model.rowCount() == 9
    assert window.stack.count() == window.nav.count() == 7
    assert [window.collect.table.item(row, 1).text() for row in range(2)] == ["public-a", "public-b"]


def test_empty_database_shows_empty_states(
    qtbot: Any, service: DesktopService, store: Any, app_paths: Any
) -> None:
    win = MainWindow(service, store, app_paths)
    qtbot.addWidget(win)
    assert not win.dashboard.empty.isHidden()
    assert not win.proxies.empty.isHidden()


def test_search_and_filters_update_the_table(qtbot: Any, window: MainWindow) -> None:
    window.proxies.search.setText("t2.example")
    qtbot.waitUntil(lambda: window.proxies.model.rowCount() == 1, timeout=3000)
    assert window.proxies.model.rows[0].host == "t2.example.net"
    window.proxies.search.clear()
    window.proxies.status.setCurrentIndex(window.proxies.status.findData("invalid"))
    qtbot.waitUntil(lambda: window.proxies.model.rowCount() == 1, timeout=3000)
    window.proxies.status.setCurrentIndex(0)
    window.proxies.protocol.setCurrentIndex(window.proxies.protocol.findText("vless"))
    qtbot.waitUntil(lambda: window.proxies.model.rowCount() == 4, timeout=3000)
    assert window.proxies.page_label.text().endswith("of 4 configurations")


def test_table_and_details_never_show_credentials(window: MainWindow) -> None:
    model = window.proxies.model
    cells = [model.data(model.index(row, column)) for row in range(model.rowCount()) for column in range(8)]
    assert not any("trojan-secret-value" in str(cell) or "://" in str(cell) for cell in cells)
    window.proxies.table.selectRow(0)
    window._show_selected_details()
    text = window.proxies.details.toPlainText()
    assert "trojan-secret-value" not in text and "@" not in text
    assert window.proxies.model.rows[0].uri not in text


def test_copy_share_link_requires_confirmation(window: MainWindow, dialog_log: Any) -> None:
    clipboard = QGuiApplication.clipboard()
    clipboard.setText("unchanged")
    view = window.proxies.model.rows[0]
    dialog_log["answers"]["confirm"] = False
    window.copy_share_link(view)
    assert clipboard.text() == "unchanged"
    dialog_log["answers"]["confirm"] = True
    window.copy_share_link(view)
    assert clipboard.text() == view.uri


def _long_job_factory(started: list[bool]) -> Any:
    async def factory(_progress: Any) -> None:
        started.append(True)
        await asyncio.sleep(3600)

    return factory


def test_collection_runs_in_background_and_can_be_cancelled(
    qtbot: Any, window: MainWindow, monkeypatch: Any
) -> None:
    started: list[bool] = []

    async def slow_collect(on_source: Any = None) -> None:
        started.append(True)
        await asyncio.sleep(3600)

    monkeypatch.setattr(window.service, "collect", slow_collect)
    window.collect.start_button.click()
    qtbot.waitUntil(lambda: bool(started), timeout=5000)
    assert window.jobs.busy
    assert not window.collect.start_button.isEnabled() and window.collect.stop_button.isEnabled()
    assert not window.validation.start_button.isEnabled()
    window.repaint()  # the GUI thread stays responsive while the job runs
    job = window.jobs.current
    with qtbot.waitSignal(window.jobs.job_finished, timeout=10000):
        window.collect.stop_button.click()
    assert job is not None and job.outcome == "cancelled"
    assert not window.jobs.busy and window.collect.start_button.isEnabled()
    assert "cancelled" in window.collect.summary.text().lower()


def test_collection_failure_is_reported_not_raised(
    qtbot: Any, window: MainWindow, dialog_log: Any, monkeypatch: Any
) -> None:
    async def broken(on_source: Any = None) -> None:
        raise RuntimeError("boom vless://secret@host:443")

    monkeypatch.setattr(window.service, "collect", broken)
    with qtbot.waitSignal(window.jobs.job_finished, timeout=10000):
        window.collect.start_button.click()
    assert dialog_log["error"] and "RuntimeError" in dialog_log["error"][0]
    assert "secret" not in dialog_log["error"][0]


def test_import_through_the_ui(qtbot: Any, window: MainWindow, tmp_path: Path, monkeypatch: Any) -> None:
    extra = tmp_path / "more.txt"
    extra.write_text("trojan://abc@new1.example.net:443?security=tls#n\n", encoding="utf-8")
    monkeypatch.setattr(
        main_window_module.QFileDialog, "getOpenFileName", lambda *args, **kwargs: (str(extra), "")
    )
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.collect.import_button.click()
    assert window.dashboard.total.value.text() == "10"
    assert "Imported more.txt" in window.collect.summary.text()


def test_closing_during_a_job_cancels_it(
    qtbot: Any, imported: DesktopService, store: Any, app_paths: Any, dialog_log: Any
) -> None:
    win = MainWindow(imported, store, app_paths)
    win.show()
    started: list[bool] = []
    job = Job("Collection", _long_job_factory(started))
    win._run(job, lambda _result: None, "Collection")
    qtbot.waitUntil(lambda: bool(started), timeout=5000)
    win.close()
    assert job.isFinished() and job.outcome == "cancelled"
    assert dialog_log["confirm"] == ["Quit ProxyHunter"]


def test_settings_persist_and_scope_is_validated(window: MainWindow, store: Any, dialog_log: Any) -> None:
    window.settings.theme.setCurrentIndex(window.settings.theme.findData("dark"))
    window.settings.collect_concurrency.setValue(7)
    window.save_settings()
    assert store.load().appearance.theme == "dark"
    assert store.load().collection.concurrency == 7
    window.settings.confirmed.setChecked(True)
    window.settings.endpoints.setPlainText("10.1.2.0/24")
    window.settings.test_url.setText("https://check.example.net/")
    window.save_settings()
    assert dialog_log["error"] and "public" in dialog_log["error"][-1]
    assert store.load().validation.authorization_confirmed is False
    window.settings.endpoints.setPlainText("example.org")
    window.save_settings()
    assert store.load().validation.authorized_endpoints == ["example.org"]
    assert "4 configuration(s) are due for testing" in window.validation.scope_label.text()
    assert window.validation.scope_label.objectName() == "Success"
    assert window.validation.start_button.isEnabled()


def test_source_toggle_is_persisted(window: MainWindow, store: Any) -> None:
    item = window.collect.table.item(0, 0)
    item.setCheckState(Qt.CheckState.Unchecked)
    assert store.load().collection.disabled_sources == ["public-a"]
    assert [s.enabled for s in window.service.sources()] == [False, True]


def test_validation_page_reports_disabled_scope(window: MainWindow) -> None:
    window.nav.setCurrentRow(3)
    assert "disabled" in window.validation.scope_label.text().lower()
    assert not window.validation.start_button.isEnabled()


def test_export_from_the_ui(qtbot: Any, window: MainWindow, tmp_path: Path) -> None:
    window.export.selection_group.button(2).setChecked(True)  # all stored configurations
    window.export.set_folder(tmp_path / "exports")
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.export.export_button.click()
    files = list((tmp_path / "exports").glob("proxyhunter-metadata-json-*.json"))
    assert len(files) == 1 and "verified 9 configuration" in window.export.result.text()
    window.export.format_group.button(3).setChecked(True)  # share links: credentials
    assert not window.export.export_button.isEnabled()
    window.export.acknowledge.setChecked(True)
    assert window.export.export_button.isEnabled()


def test_untrusted_text_is_never_rendered_as_rich_text(window: MainWindow) -> None:
    for label in (
        window.collect.summary,
        window.status_label,
        window.validation.result,
        window.export.result,
    ):
        assert label.textFormat() == Qt.TextFormat.PlainText
    box = dialogs._box(None, QMessageBox.Icon.Critical, "t", "<img src=x onerror=alert(1)>")
    assert box.textFormat() == Qt.TextFormat.PlainText
    banner = window.validation.scope_label
    assert isinstance(banner, QLabel) and banner.textFormat() == Qt.TextFormat.PlainText


def test_job_reports_errors_and_honours_early_cancel(qtbot: Any) -> None:
    async def fails(_progress: Any) -> None:
        raise ValueError("bad input")

    job = Job("x", fails)
    with qtbot.waitSignal(job.failed, timeout=5000) as blocker:
        job.start()
    job.wait(5000)
    assert blocker.args == ["bad input"] and job.outcome == "failed"
    early = Job("y", _long_job_factory([]))
    early.cancel()
    with qtbot.waitSignal(early.cancelled, timeout=5000):
        early.start()
    early.wait(5000)
    assert early.outcome == "cancelled"
    assert "Unexpected error" in user_message(KeyError("x"))


def test_self_test_passes_in_process(qtbot: Any, tmp_path: Path) -> None:
    from proxyhunter.desktop.app import main

    report = tmp_path / "report.json"
    assert main(["--self-test", str(report)]) == 0
    import json

    result = json.loads(report.read_text(encoding="utf-8"))
    assert result["ok"] and len(result["checks"]) == 8


def test_log_file_is_redacted(app_paths: Any) -> None:
    import logging

    from proxyhunter.desktop.app import configure_logging
    from proxyhunter.desktop.preferences import Preferences

    preferences = Preferences()
    log_file = configure_logging(app_paths, preferences)
    try:
        assert log_file is not None
        logger = logging.getLogger("proxyhunter.desktop.test")
        logger.warning("failed vless://11111111-2222-3333-4444-555555555555@host.example:443")
        try:
            raise RuntimeError("trojan://supersecretpassword@host.example:443")
        except RuntimeError:
            logger.exception("job failed")
        for handler in logging.getLogger().handlers:
            handler.flush()
        content = log_file.read_text(encoding="utf-8")
        assert "11111111-2222-3333-4444-555555555555" not in content
        assert "supersecretpassword" not in content
        assert "job failed" in content
        preferences.logging.log_to_file = False
        assert configure_logging(app_paths, preferences) is None
    finally:
        configure_logging(app_paths, Preferences(logging={"log_to_file": False}))


def test_themes_apply(qtbot: Any) -> None:
    from PySide6.QtWidgets import QApplication

    from proxyhunter.desktop.ui.theme import apply_theme, status_color

    app = QApplication.instance()
    assert apply_theme(app, "dark") == "dark"
    assert apply_theme(app, "light") == "light"
    assert apply_theme(app, "system") in ("light", "dark")
    assert status_color("verified", "dark") != status_color("offline", "dark")


def test_validation_flow_reports_levels_honestly(
    qtbot: Any, window: MainWindow, monkeypatch: Any, dialog_log: Any
) -> None:
    from proxyhunter.core.pipeline import TestSummary

    preferences = window.service.preferences.model_copy(deep=True)
    preferences.validation.authorized_endpoints = ["example.org"]
    preferences.validation.test_url = "https://check.example.net/"
    preferences.validation.authorization_confirmed = True
    window._persist(preferences)
    window.refresh_validation_plan()
    assert window.validation.start_button.isEnabled()
    seen: dict[str, Any] = {}

    async def fake_validate(plan: Any, on_progress: Any = None) -> TestSummary:
        seen["hosts"] = sorted(candidate.host for candidate in plan.candidates)
        for done in range(1, len(plan.candidates) + 1):
            on_progress(done, len(plan.candidates))
        return TestSummary(
            selected=4,
            tested=4,
            working=1,
            reachable=2,
            offline=1,
            verification_levels={"protocol": 1, "tls": 2},
            failures={"timeout": 1},
            duration_s=1.5,
        )

    monkeypatch.setattr(window.service, "validate", fake_validate)
    with qtbot.waitSignal(window.jobs.job_finished, timeout=10000):
        window.validation.start_button.click()
    assert dialog_log["confirm"][-1] == "Start validation"
    assert seen["hosts"] == [f"v{index}.example.org" for index in range(4)]
    text = window.validation.result.text()
    assert "1 verified end-to-end" in text and "2 reachable only (partial)" in text
    assert window.validation.levels.item(6, 2).text() == "1 passed"
    assert window.validation.levels.item(3, 2).text() == "2 passed"


def test_window_fits_the_available_screen(window: MainWindow) -> None:
    available = QGuiApplication.primaryScreen().availableGeometry()
    assert window.width() <= max(available.width(), window.minimumWidth())
    assert window.height() <= max(available.height(), window.minimumHeight())
    assert window.minimumHeight() <= 560


def test_lab_mode_setting_is_validated_and_shown(window: MainWindow, store: Any, dialog_log: Any) -> None:
    window.settings.lab_mode.setChecked(True)
    window.settings.test_url.setText("http://not-https.example.net/")
    window.save_settings()
    assert dialog_log["error"] and "https" in dialog_log["error"][-1]
    assert store.load().validation.lab_mode is False
    window.settings.test_url.setText("https://check.example.net/")
    window.save_settings()
    assert store.load().validation.lab_mode is True
    window.refresh_validation_plan()
    assert window.validation.scope_label.text().startswith("Local lab mode")
    assert not window.validation.start_button.isEnabled()  # sample imports are not on this computer
    assert window.validation.scope_label.objectName() == "Notice"  # neutral, not green, with nothing to test
    assert "Nothing to test right now" in window.validation.scope_label.text()


def test_menus_and_shortcuts(window: MainWindow, monkeypatch: Any) -> None:
    menus = {action.text().replace("&", ""): action.menu() for action in window.menuBar().actions()}
    assert list(menus) == ["File", "View", "Tasks", "Help"]
    shortcuts = {
        action.text(): action.shortcut().toString()
        for menu in menus.values()
        for action in menu.actions()
        if not action.shortcut().isEmpty()
    }
    assert shortcuts["Import file\u2026"] == "Ctrl+I"
    assert shortcuts["Refresh"] == "F5" and shortcuts["Search configurations"] == "Ctrl+F"
    assert shortcuts["Proxies"] == "Ctrl+3" and shortcuts["User guide"] == "F1"
    next(a for a in menus["View"].actions() if a.text() == "Proxies").trigger()
    assert window.stack.currentWidget() is window.proxies
    window.go_to("Dashboard")
    window.focus_search()
    assert window.stack.currentWidget() is window.proxies
    opened: list[str] = []
    monkeypatch.setattr(
        main_window_module.QDesktopServices, "openUrl", lambda url: opened.append(url.toString())
    )
    next(a for a in menus["Help"].actions() if a.text() == "Report a problem\u2026").trigger()
    assert opened == ["https://github.com/Abolfazlrwm/ProxyHunter/issues/new/choose"]


def test_theme_menu_persists_choice(window: MainWindow, store: Any) -> None:
    window.theme_actions["dark"].trigger()
    assert store.load().appearance.theme == "dark"
    assert window.theme_actions["dark"].isChecked()


def test_welcome_dialog_first_run_only(window: MainWindow, store: Any, monkeypatch: Any) -> None:
    from proxyhunter.desktop.ui import welcome

    shown: list[bool] = []
    monkeypatch.setattr(welcome.WelcomeDialog, "exec", lambda self: shown.append(True) or 1)
    assert window.show_welcome() is True
    assert store.load().interface.welcome_shown is True
    assert window.show_welcome() is False
    assert window.show_welcome(force=True) is True
    assert len(shown) == 2


def test_dashboard_charts_and_quick_actions(qtbot: Any, window: MainWindow, monkeypatch: Any) -> None:
    assert {s.label: s.value for s in window.dashboard.donut.slices} == {"trojan": 4, "vless": 4, "socks5": 1}
    assert window.dashboard.donut.total == 9
    status = {s.label: s.value for s in window.dashboard.status_bar.slices}
    assert status["Not tested"] == 8 and status["Invalid"] == 1
    assert "9 configurations stored locally" in window.dashboard.hero_sub.text()
    assert window.db_label.text().startswith("9 configurations")
    window.dashboard.grab()  # charts paint without errors
    window.dashboard.export_button.click()
    assert window.stack.currentWidget() is window.export and window.export.selection == "verified"
    started: list[bool] = []

    async def slow_collect(on_source: Any = None) -> None:
        started.append(True)
        await asyncio.sleep(3600)

    monkeypatch.setattr(window.service, "collect", slow_collect)
    window.dashboard.collect_button.click()
    qtbot.waitUntil(lambda: bool(started), timeout=5000)
    assert not window.dashboard.collect_button.isEnabled()
    with qtbot.waitSignal(window.jobs.job_finished, timeout=10000):
        window.cancel_job()
    assert window.dashboard.collect_button.isEnabled()
    assert window.toast.isVisible() and window.toast.kind == "warning"


def test_success_toast_after_export(qtbot: Any, window: MainWindow, tmp_path: Path) -> None:
    window.export.selection_group.button(2).setChecked(True)
    window.export.set_folder(tmp_path)
    with qtbot.waitSignal(window.jobs.job_finished, timeout=20000):
        window.export.export_button.click()
    assert window.toast.isVisible() and window.toast.kind == "success"
    assert "Export finished" in window.toast.label.text()
    assert window.toast.label.textFormat() == Qt.TextFormat.PlainText


def test_icons_render_for_both_themes(window: MainWindow) -> None:
    from proxyhunter.desktop.ui.icons import PATHS, pixmap

    for name in PATHS:
        assert not pixmap(name, "#123456").isNull()
    window.set_theme("dark")
    assert not window.nav.item(0).icon().isNull()
