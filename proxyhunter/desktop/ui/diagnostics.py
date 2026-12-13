"""Diagnostics dialog: health checks with a sanitized, copyable report."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontDatabase, QGuiApplication
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.desktop.diagnostics import Diagnostics, render_report, summary_line, write_new_report
from proxyhunter.desktop.ui.widgets import notice


class DiagnosticsDialog(QDialog):
    def __init__(
        self,
        collect: Callable[[], Diagnostics],
        open_logs: Callable[[], None],
        default_folder: Path,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Diagnostics")
        self.setMinimumSize(720, 520)
        self._collect = collect
        self._default_folder = default_folder
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 14)
        title = QLabel("Diagnostics")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Health checks of this installation. The report contains no share links, credentials or "
            "authorized endpoints. Review folder names and source details before sharing it."
        )
        subtitle.setObjectName("PageSubtitle")
        subtitle.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(subtitle)
        self.banner = notice("", "Notice")
        layout.addWidget(self.banner)
        self.report = QPlainTextEdit()
        self.report.setReadOnly(True)
        self.report.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.report.setAccessibleName("Diagnostics report")
        layout.addWidget(self.report, 1)
        buttons = QHBoxLayout()
        self.rerun_button = QPushButton("Run again")
        self.copy_button = QPushButton("Copy report")
        self.save_button = QPushButton("Save report\u2026")
        self.logs_button = QPushButton("Open log folder")
        close = QPushButton("Close")
        close.setObjectName("Primary")
        for button in (self.rerun_button, self.copy_button, self.save_button, self.logs_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self.rerun_button.clicked.connect(self.refresh)
        self.copy_button.clicked.connect(self.copy)
        self.save_button.clicked.connect(self.save)
        self.logs_button.clicked.connect(open_logs)
        close.clicked.connect(self.accept)
        self.diagnostics: Diagnostics | None = None
        self.refresh()

    def refresh(self) -> None:
        # The checks read the whole database (several seconds at the 200,000-configuration limit).
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            self.diagnostics = self._collect()
        finally:
            QGuiApplication.restoreOverrideCursor()
        status = self.diagnostics.status
        kind = {"ok": "Success", "warning": "Notice", "error": "Danger"}[status]
        self.banner.setObjectName(kind)
        self.banner.setText(summary_line(self.diagnostics))
        self.banner.style().unpolish(self.banner)
        self.banner.style().polish(self.banner)
        self.report.setPlainText(render_report(self.diagnostics))

    @property
    def text(self) -> str:
        return self.report.toPlainText()

    def copy(self) -> None:
        QGuiApplication.clipboard().setText(self.text)
        self.copy_button.setText("Copied")

    def save(self, path: str | None = None) -> Path | None:
        if path is None:
            path, _filter = QFileDialog.getSaveFileName(
                self,
                "Save diagnostics to a new text file",
                str(self._default_folder / "proxyhunter-diagnostics.txt"),
                "Text files (*.txt)",
            )
        if not path:
            return None
        target = Path(path)
        try:
            write_new_report(target, self.text + "\n", ".txt")
        except (OSError, ValueError) as exc:
            reason = (
                "The file already exists. Choose a new name."
                if isinstance(exc, FileExistsError)
                else "Choose a new .txt file in a writable folder with enough space."
            )
            self.banner.setText(f"Report not saved. {reason}")
            self.save_button.setText("Save report…")
            return None
        self.save_button.setText("Saved")
        return target
