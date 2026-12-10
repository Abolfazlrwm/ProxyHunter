"""Application entry point: ``proxyhunter-desktop`` / ``ProxyHunterDesktop.exe``.

Command-line options (for support and automated verification, not needed by users):

``--self-test REPORT``
    Run a functional self-test in a temporary data folder (import a generated sample
    file, query, export and verify, save and reload preferences, build the main window)
    and write a JSON report to ``REPORT``. Exit code 0 means every check passed. No network
    access is performed.

``--check-data REPORT``
    Open the user's existing data exactly as a normal start does (restore recovery and
    schema upgrade included), check the database integrity and write counts and settings
    to a JSON report. Nothing is created when there is no database. Used to verify upgrades.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import traceback
from collections.abc import Sequence
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType
from typing import Any

from proxyhunter.core.logging import ConsoleFormatter, RedactionFilter
from proxyhunter.core.redaction import redact
from proxyhunter.desktop import APP_ID, APP_NAME, ORGANIZATION, __version__
from proxyhunter.desktop.paths import AppPaths, default_home, icon_file
from proxyhunter.desktop.preferences import Preferences, PreferencesStore

log = logging.getLogger("proxyhunter.desktop")
LOG_FILE_NAME = "proxyhunter-desktop.log"


class _RedactingFormatter(ConsoleFormatter):
    def formatException(self, ei: Any) -> str:
        return redact(super().formatException(ei))


def configure_logging(paths: AppPaths, preferences: Preferences) -> Path | None:
    """Log to a rotating, redacted file in the application data folder."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, "_proxyhunter_desktop", False):
            root.removeHandler(handler)
            handler.close()
    root.setLevel(preferences.logging.level)
    if not preferences.logging.log_to_file:
        return None
    paths.logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = paths.logs_dir / LOG_FILE_NAME
    handler = RotatingFileHandler(log_file, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    handler.addFilter(RedactionFilter())
    handler.setFormatter(_RedactingFormatter(color=False))
    handler._proxyhunter_desktop = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    return log_file


def _ensure_std_streams() -> None:
    """Windowed (no console) builds have no stdout/stderr; give libraries a sink."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


def _install_excepthook() -> None:
    def hook(kind: type[BaseException], value: BaseException, tb: TracebackType | None) -> None:
        log.critical("Unhandled error", exc_info=(kind, value, tb))
        try:
            from PySide6.QtWidgets import QApplication

            from proxyhunter.desktop.jobs import user_message
            from proxyhunter.desktop.ui.dialogs import show_error

            if QApplication.instance() is not None:
                show_error(None, APP_NAME, f"An unexpected error occurred.\n\n{user_message(value)}")
        except Exception:  # pragma: no cover - last resort
            traceback.print_exception(kind, value, tb)

    sys.excepthook = hook


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ProxyHunterDesktop", description=APP_NAME)
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument(
        "--self-test", metavar="REPORT", help="run the offline self-test and write a JSON report"
    )
    parser.add_argument(
        "--check-data", metavar="REPORT", help="check the existing user data and write a JSON report"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_std_streams()
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        from proxyhunter.desktop.selftest import run_self_test

        return run_self_test(Path(args.self_test))
    if args.check_data:
        from proxyhunter.desktop.selftest import run_data_check

        return run_data_check(Path(args.check_data))
    return run_gui()


def _splash(icon: Path | None) -> Any:
    """A small splash screen shown while the core libraries load."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QFont, QPainter, QPixmap
    from PySide6.QtWidgets import QSplashScreen

    pixmap = QPixmap(420, 180)
    pixmap.fill(QColor("#111827"))
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    if icon is not None:
        painter.drawPixmap(
            28,
            50,
            QPixmap(str(icon.with_suffix(".png"))).scaled(
                80, 80, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            ),
        )
    painter.setPen(QColor("#e6e8ec"))
    title = QFont()
    title.setPointSize(16)
    title.setBold(True)
    painter.setFont(title)
    painter.drawText(128, 82, APP_NAME)
    body = QFont()
    body.setPointSize(9)
    painter.setFont(body)
    painter.setPen(QColor("#9aa3b2"))
    painter.drawText(128, 108, f"Version {__version__}  \u00b7  starting\u2026")
    painter.end()
    splash = QSplashScreen(pixmap)
    splash.show()
    return splash


def open_service_with_recovery(paths: AppPaths, preferences: Preferences, splash: Any = None) -> Any:
    """Open the database; if it is unreadable, offer to move it aside and start with an empty one.

    The damaged file is renamed (never deleted) so it can still be inspected or restored.
    Returns the service, or ``None`` when the user declines or recovery fails.
    """
    from proxyhunter.core.exceptions import StorageError
    from proxyhunter.desktop.backup import RestoreUnresolvedError, acknowledge_unresolved_restore
    from proxyhunter.desktop.jobs import user_message
    from proxyhunter.desktop.service import DesktopService, database_file_for, quarantine_database
    from proxyhunter.desktop.ui.dialogs import confirm, show_error

    try:
        return DesktopService(paths, preferences)
    except RestoreUnresolvedError as exc:
        # The previous database cannot be located automatically: never create an empty one
        # silently. The user decides; every recovery file stays where it is.
        log.critical("desktop.restore_unresolved", exc_info=exc)
        if splash is not None:
            splash.hide()
        if not confirm(
            None,
            APP_NAME,
            f"{exc}\n\nStart with an empty database now? The recovery files are kept and can be "
            "restored later (Settings - Restore from backup).",
            accept="Start with an empty database",
        ):
            show_error(
                None, APP_NAME, f"ProxyHunter Desktop was not started.\n\nLog folder: {paths.logs_dir}"
            )
            return None
        acknowledge_unresolved_restore(database_file_for(paths, preferences))
        return open_service_with_recovery(paths, preferences, splash)
    except StorageError as exc:
        log.critical("desktop.database_unreadable", exc_info=exc)
        database_file = database_file_for(paths, preferences)
        if splash is not None:
            splash.hide()
        if not database_file.exists() or not confirm(
            None,
            APP_NAME,
            "The local database could not be opened. It may be damaged.\n\n"
            f"{user_message(exc)}\n\n"
            "ProxyHunter can move the damaged file aside (it is kept, not deleted) and start with an "
            "empty database. Your settings and exported files are not affected.",
            accept="Move aside and start fresh",
        ):
            show_error(
                None, APP_NAME, f"ProxyHunter Desktop could not start.\n\nLog folder: {paths.logs_dir}"
            )
            return None
        try:
            moved = quarantine_database(database_file)
            log.warning("desktop.database_quarantined target=%s", moved.name)
            return DesktopService(paths, preferences)
        except Exception as retry_error:
            log.critical("desktop.recovery_failed", exc_info=retry_error)
            show_error(
                None,
                APP_NAME,
                f"Recovery failed: {user_message(retry_error)}\n\nLog folder: {paths.logs_dir}",
            )
            return None
    except Exception as exc:
        log.critical("desktop.start_failed", exc_info=exc)
        if splash is not None:
            splash.hide()
        show_error(
            None,
            APP_NAME,
            f"ProxyHunter Desktop could not start.\n\n{user_message(exc)}\n\nLog folder: {paths.logs_dir}",
        )
        return None


def run_gui() -> int:
    from PySide6.QtCore import QLockFile
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from proxyhunter.desktop.ui.dialogs import show_info

    if sys.platform == "win32":
        try:  # group the taskbar icon under the application, not python.exe
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(f"{ORGANIZATION}.{APP_ID}")
        except Exception:  # noqa: S110 - cosmetic only
            pass

    app = QApplication.instance() or QApplication(sys.argv)
    assert isinstance(app, QApplication)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(ORGANIZATION)
    app.setApplicationVersion(__version__)
    icon = icon_file()
    if icon is not None:
        app.setWindowIcon(QIcon(str(icon)))

    paths = AppPaths(default_home()).ensure()
    lock = QLockFile(str(paths.home / "instance.lock"))
    lock.setStaleLockTime(0)
    from proxyhunter.desktop.ui.single_instance import InstanceServer, notify_running_instance, server_name

    instance_name = server_name(paths.home)
    if not lock.tryLock(200):
        if not notify_running_instance(instance_name):  # bring the open window to the front
            show_info(None, APP_NAME, f"{APP_NAME} is already running.")
        return 0
    splash = _splash(icon)
    app.processEvents()

    store = PreferencesStore(paths.preferences_file)
    preferences = store.load()
    configure_logging(paths, preferences)
    _install_excepthook()
    log.info("desktop.start version=%s", __version__)

    from proxyhunter.desktop.ui.main_window import MainWindow, apply_appearance

    apply_appearance(app, None, preferences)
    if store.recovered_from_error:
        splash.hide()
        show_info(
            None,
            APP_NAME,
            "Your settings file could not be read and was set aside (preferences.json.invalid). "
            "Default settings are used.",
        )
    service = open_service_with_recovery(paths, preferences, splash)
    if service is None:
        lock.unlock()
        return 1

    window: MainWindow | None = None

    def preferences_changed(updated: Preferences) -> None:
        configure_logging(paths, updated)
        apply_appearance(app, window, updated)

    window = MainWindow(service, store, paths, on_preferences_changed=preferences_changed)
    apply_appearance(app, window, preferences)
    window.restore_window_state()
    instance_server = InstanceServer(instance_name, app)
    instance_server.activation_requested.connect(window.bring_to_front)
    if not instance_server.listen():
        log.warning("desktop.instance_server_unavailable")
    window.show()
    splash.finish(window)
    from PySide6.QtCore import QTimer

    hints = app.styleHints()
    if hasattr(hints, "colorSchemeChanged"):  # "Follow Windows" reacts to theme switches at runtime

        def scheme_changed(*_args: object) -> None:
            if service.preferences.appearance.theme == "system":
                apply_appearance(app, window, service.preferences)

        hints.colorSchemeChanged.connect(scheme_changed)
    recovery = service.restore_recovery
    if recovery is not None:
        if recovery.outcome == "completed":
            QTimer.singleShot(800, lambda: window.notify(recovery.message, "info"))
        else:  # rolled back, not applied or unresolved: the user must see what happened to the data
            QTimer.singleShot(800, lambda: show_info(window, APP_NAME, recovery.message))
    if service.interrupted_runs:
        QTimer.singleShot(
            600,
            lambda: window.notify(
                f"{service.interrupted_runs} task(s) from the previous session did not finish "
                "and were marked as interrupted.",
                "warning",
            ),
        )
    QTimer.singleShot(350, window.show_welcome)  # first run only
    try:
        return int(app.exec())
    finally:
        log.info("desktop.exit")
        lock.unlock()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
