"""Application entry point: ``proxyhunter-desktop`` / ``ProxyHunterDesktop.exe``.

Command-line options (for support and automated verification, not needed by users):

``--self-test REPORT``
    Run a functional self-test in a temporary data folder (import a generated sample
    file, query, export and verify, save and reload preferences, build the main window)
    and write a JSON report to ``REPORT``. Exit code 0 means every check passed. No network
    access is performed.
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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_std_streams()
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.self_test:
        from proxyhunter.desktop.selftest import run_self_test

        return run_self_test(Path(args.self_test))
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


def run_gui() -> int:
    from PySide6.QtCore import QLockFile
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from proxyhunter.desktop.ui.dialogs import show_error, show_info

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
    if not lock.tryLock(200):
        show_info(None, APP_NAME, f"{APP_NAME} is already running.")
        return 0
    splash = _splash(icon)
    app.processEvents()

    store = PreferencesStore(paths.preferences_file)
    preferences = store.load()
    configure_logging(paths, preferences)
    _install_excepthook()
    log.info("desktop.start version=%s", __version__)

    from proxyhunter.desktop.service import DesktopService  # heavy: loads the core stack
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
    try:
        service = DesktopService(paths, preferences)
    except Exception as exc:
        log.critical("desktop.start_failed", exc_info=exc)
        from proxyhunter.desktop.jobs import user_message

        splash.hide()
        show_error(
            None,
            APP_NAME,
            "ProxyHunter Desktop could not open its database.\n\n"
            f"{user_message(exc)}\n\nLog folder: {paths.logs_dir}",
        )
        lock.unlock()
        return 1

    window: MainWindow | None = None

    def preferences_changed(updated: Preferences) -> None:
        configure_logging(paths, updated)
        apply_appearance(app, window, updated)

    window = MainWindow(service, store, paths, on_preferences_changed=preferences_changed)
    apply_appearance(app, window, preferences)
    window.show()
    splash.finish(window)
    from PySide6.QtCore import QTimer

    QTimer.singleShot(350, window.show_welcome)  # first run only
    try:
        return int(app.exec())
    finally:
        log.info("desktop.exit")
        lock.unlock()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
