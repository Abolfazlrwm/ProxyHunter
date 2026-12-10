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
    assert kind == "warning" and "Imported only the first 2" in text and "limit is 2" in text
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
