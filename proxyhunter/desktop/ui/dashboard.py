"""Dashboard: totals from the local database, protocol distribution and recent activity."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.desktop.service import DashboardData
from proxyhunter.desktop.ui.widgets import StatCard, format_latency, format_time, notice, page_header

RUN_LABELS = {"collect": "Collection", "test": "Validation", "run": "Pipeline run"}


class DashboardPage(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        header_row = QHBoxLayout()
        header_row.addWidget(
            page_header("Dashboard", "Live figures from the local ProxyHunter database on this computer."), 1
        )
        self.refresh_button = QPushButton("Refresh")
        header_row.addWidget(self.refresh_button, alignment=Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header_row)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.total = StatCard("Collected configurations", "Unique configurations stored locally")
        self.verified = StatCard("Verified end-to-end", "A request through the proxy succeeded")
        self.reachable = StatCard("Reachable only", "TCP/TLS answered - not proof the proxy works")
        self.pending = StatCard("Not tested yet", "Parsed and structurally valid")
        self.failed = StatCard("Failed", "Offline, invalid or expired")
        self.latency = StatCard("Average latency", "Of end-to-end verified configurations")
        for index, card in enumerate(
            (self.total, self.verified, self.reachable, self.pending, self.failed, self.latency)
        ):
            grid.addWidget(card, index // 3, index % 3)
        layout.addLayout(grid)

        times = QHBoxLayout()
        self.last_collection = QLabel()
        self.last_test = QLabel()
        self.task_status = QLabel("Current task: idle")
        for label in (self.last_collection, self.last_test, self.task_status):
            label.setObjectName("Muted")
            label.setTextFormat(Qt.TextFormat.PlainText)
            times.addWidget(label)
            times.addSpacing(18)
        times.addStretch(1)
        layout.addLayout(times)

        self.empty = QLabel(
            "No configurations yet. Open Collect to fetch the bundled public sources, "
            "or import a local file of share links."
        )
        self.empty.setObjectName("EmptyState")
        self.empty.setWordWrap(True)
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.empty)

        lower = QHBoxLayout()
        left = QVBoxLayout()
        left.addWidget(QLabel("<b>Protocol distribution</b>"))
        self.protocols = QTableWidget(0, 4)
        self.protocols.setHorizontalHeaderLabels(["Protocol", "Stored", "Share", "Verified"])
        self.protocols.verticalHeader().setVisible(False)
        self.protocols.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.protocols.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.protocols.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        left.addWidget(self.protocols)
        right = QVBoxLayout()
        right.addWidget(QLabel("<b>Recent activity</b>"))
        self.runs = QTableWidget(0, 3)
        self.runs.setHorizontalHeaderLabels(["Task", "Status", "Finished"])
        self.runs.verticalHeader().setVisible(False)
        self.runs.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.runs.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.runs.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        right.addWidget(self.runs)
        lower.addLayout(left, 3)
        lower.addLayout(right, 2)
        layout.addLayout(lower, 1)
        layout.addWidget(
            notice(
                "Public proxies are operated by unknown third parties and may log or modify your "
                "traffic. A verified result only means a test request succeeded at that time."
            )
        )

    def set_task_status(self, text: str) -> None:
        self.task_status.setText(f"Current task: {text}")

    def update_data(self, data: DashboardData) -> None:
        self.total.set_value(f"{data.total:,}")
        self.verified.set_value(f"{data.verified:,}")
        self.reachable.set_value(f"{data.reachable:,}")
        self.pending.set_value(f"{data.pending:,}")
        self.failed.set_value(
            f"{data.failed:,}",
            f"Offline {data.offline:,} \u00b7 invalid {data.invalid:,} \u00b7 expired {data.expired:,}",
        )
        self.latency.set_value(format_latency(data.average_latency_ms))
        self.last_collection.setText(f"Last collection: {format_time(data.last_collection_at)}")
        self.last_test.setText(f"Last validation: {format_time(data.last_test_at)}")
        self.empty.setVisible(data.total == 0)

        rows = sorted(data.protocols, key=lambda row: -int(row.get("total", 0)))
        self.protocols.setRowCount(len(rows))
        for index, row in enumerate(rows):
            total = int(row.get("total", 0))
            self.protocols.setItem(index, 0, QTableWidgetItem(str(row.get("protocol", ""))))
            count = QTableWidgetItem(f"{total:,}")
            count.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.protocols.setItem(index, 1, count)
            bar = QProgressBar()
            bar.setRange(0, max(1, data.total))
            bar.setValue(total)
            bar.setFormat(f"{(100 * total / data.total) if data.total else 0:.1f} %")
            self.protocols.setCellWidget(index, 2, bar)
            verified = QTableWidgetItem(f"{int(row.get('working', 0)):,}")
            verified.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.protocols.setItem(index, 3, verified)

        self.runs.setRowCount(len(data.recent_runs))
        for index, run in enumerate(data.recent_runs):
            self.runs.setItem(index, 0, QTableWidgetItem(RUN_LABELS.get(run["kind"], run["kind"])))
            self.runs.setItem(index, 1, QTableWidgetItem(str(run["status"]).capitalize()))
            self.runs.setItem(
                index, 2, QTableWidgetItem(format_time(run.get("finished_at"), empty="Running"))
            )
