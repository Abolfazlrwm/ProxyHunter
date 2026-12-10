"""Collect: fetch the bundled public sources or import a local file."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.core.pipeline import CollectSummary
from proxyhunter.desktop.service import SourceInfo, SourceProgress
from proxyhunter.desktop.ui.widgets import format_time, notice, page_header


class CollectPage(QWidget):
    start_requested = Signal()
    stop_requested = Signal()
    import_requested = Signal()
    source_toggled = Signal(str, bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._updating = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.addWidget(
            page_header(
                "Collect",
                "Fetch public configuration lists from the enabled sources, or import a file you "
                "already have. Sources are fetched with rate limits; nothing is tested here.",
            )
        )
        buttons = QHBoxLayout()
        self.start_button = QPushButton("Start collection")
        self.start_button.setObjectName("Primary")
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        self.import_button = QPushButton("Import file\u2026")
        self.import_button.setToolTip("Plain text, Base64 subscription, Clash, sing-box or JSON file")
        buttons.addWidget(self.start_button)
        buttons.addWidget(self.stop_button)
        buttons.addSpacing(16)
        buttons.addWidget(self.import_button)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setFormat("Idle")
        layout.addWidget(self.progress)
        self.summary = QLabel("")
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)

        layout.addWidget(QLabel("<b>Sources</b> (untick to disable a source)"))
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Enabled", "Source", "Type", "Trust", "Configurations", "Last fetch", "Last result"]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        header = self.table.horizontalHeader()
        for column in range(6):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.itemChanged.connect(self._on_item_changed)
        self.table.setAccessibleName("Sources")
        layout.addWidget(self.table, 2)

        layout.addWidget(QLabel("<b>Activity</b>"))
        self.activity = QListWidget()
        self.activity.setAccessibleName("Collection activity")
        self.activity.setMaximumHeight(140)
        layout.addWidget(self.activity, 1)
        layout.addWidget(
            notice(
                "Only add sources you are allowed to access. ProxyHunter respects rate limits and "
                "never bypasses logins, access controls or anti-bot protections."
            )
        )

        self.start_button.clicked.connect(self.start_requested)
        self.stop_button.clicked.connect(self.stop_requested)
        self.import_button.clicked.connect(self.import_requested)

    # ---------------------------------------------------------------- updates

    def set_sources(self, sources: list[SourceInfo]) -> None:
        self._updating = True
        try:
            self.table.setRowCount(len(sources))
            for row, source in enumerate(sources):
                check = QTableWidgetItem()
                check.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
                check.setCheckState(Qt.CheckState.Checked if source.enabled else Qt.CheckState.Unchecked)
                check.setData(Qt.ItemDataRole.UserRole, source.name)
                self.table.setItem(row, 0, check)
                name = QTableWidgetItem(source.name)
                if source.location:
                    name.setToolTip(source.location)
                self.table.setItem(row, 1, name)
                self.table.setItem(row, 2, QTableWidgetItem(source.type))
                self.table.setItem(row, 3, QTableWidgetItem(source.trust))
                configs = QTableWidgetItem(f"{source.configs:,}")
                configs.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(row, 4, configs)
                self.table.setItem(row, 5, QTableWidgetItem(format_time(source.last_fetch_at)))
                if source.last_fetch_at is None:
                    result = "Not fetched yet"
                elif source.consecutive_failures:
                    result = f"Failed ({source.consecutive_failures}x): {source.last_error or 'error'}"
                else:
                    result = "OK"
                self.table.setItem(row, 6, QTableWidgetItem(result))
        finally:
            self._updating = False

    def _on_item_changed(self, item: QTableWidgetItem) -> None:
        if self._updating or item.column() != 0:
            return
        name = item.data(Qt.ItemDataRole.UserRole)
        self.source_toggled.emit(str(name), item.checkState() == Qt.CheckState.Checked)

    def set_running(self, running: bool, *, collecting: bool = False) -> None:
        self.start_button.setEnabled(not running)
        self.import_button.setEnabled(not running)
        self.stop_button.setEnabled(running and collecting)
        self.table.setEnabled(not running)

    def begin(self, total_sources: int, label: str = "Collecting") -> None:
        self.activity.clear()
        self.summary.setText("")
        if total_sources > 0:
            self.progress.setRange(0, total_sources)
            self.progress.setValue(0)
            self.progress.setFormat(f"{label}: %v of %m sources")
        else:
            self.progress.setRange(0, 0)  # busy indicator
            self.progress.setFormat(label)

    def source_finished(self, progress: SourceProgress) -> None:
        self.progress.setRange(0, progress.total)
        self.progress.setValue(progress.finished)
        if progress.ok:
            text = f"\u2713 {progress.name}: {progress.configs:,} configurations"
        else:
            text = f"\u2717 {progress.name}: {progress.error or 'failed'}"
        self.activity.addItem(text)
        self.activity.scrollToBottom()

    def finish(self, message: str, summary: CollectSummary | None = None) -> None:
        self.progress.setRange(0, 1)
        self.progress.setValue(1 if summary is not None else 0)
        self.progress.setFormat("Done" if summary is not None else "Idle")
        if summary is not None:
            message = (
                f"{message} {summary.discovered:,} unique configurations found "
                f"({summary.new:,} new, {summary.updated:,} updated, {summary.duplicates:,} duplicates "
                f"merged, {summary.invalid:,} rejected by validation). "
                f"Sources: {summary.sources - summary.failed_sources} succeeded, "
                f"{summary.failed_sources} failed."
            )
            if summary.truncated:
                limited = ", ".join(summary.truncated)
                message += f" Size limit reached for: {limited} - some configurations were not stored."
            if summary.cooling_down:
                message += f" {len(summary.cooling_down)} repeatedly failing source(s) are paused."
        self.summary.setText(message)

    def add_activity(self, text: str) -> None:
        self.activity.addItem(text)
