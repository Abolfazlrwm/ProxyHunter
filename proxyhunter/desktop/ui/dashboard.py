"""Dashboard: live figures from the local database, charts and quick actions."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.desktop.service import DashboardData
from proxyhunter.desktop.ui.charts import SERIES_COLORS, DonutChart, Slice, StackedBar
from proxyhunter.desktop.ui.widgets import StatCard, format_latency, format_time, notice

RUN_LABELS = {"collect": "Collection", "test": "Validation", "run": "Pipeline run"}
STATUS_COLORS = {
    "verified": "#16a34a",
    "reachable": "#d97706",
    "pending": "#64748b",
    "offline": "#dc2626",
    "invalid": "#9333ea",
    "expired": "#a16207",
    "untestable": "#0e7490",
}


def _section(title: str) -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("Card")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 12, 16, 12)
    heading = QLabel(title)
    heading.setObjectName("SectionTitle")
    layout.addWidget(heading)
    return frame, layout


class DashboardPage(QWidget):
    collect_requested = Signal()
    sources_requested = Signal()
    import_requested = Signal()
    export_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        self.scroll_area.setWidget(content)
        outer.addWidget(self.scroll_area)
        # Below the minimum size the page scrolls instead of clipping numbers and charts.
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 20, 24, 16)
        layout.setSpacing(12)

        hero = QFrame()
        hero.setObjectName("Hero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(22, 16, 22, 16)
        text = QVBoxLayout()
        title = QLabel("Dashboard")
        title.setObjectName("HeroTitle")
        self.hero_sub = QLabel("Live figures from the local ProxyHunter database on this computer.")
        self.hero_sub.setObjectName("HeroSub")
        self.hero_sub.setTextFormat(Qt.TextFormat.PlainText)
        self.hero_sub.setWordWrap(True)
        text.addWidget(title)
        text.addWidget(self.hero_sub)
        hero_layout.addLayout(text, 1)
        self.collect_button = QPushButton("Collect now")
        self.import_button = QPushButton("Import file\u2026")
        self.export_button = QPushButton("Export verified")
        self.refresh_button = QPushButton("Refresh")
        self.collect_button.setToolTip("Fetch the enabled public sources now (Ctrl+R)")
        self.import_button.setToolTip("Import share links from a local file (Ctrl+I)")
        self.export_button.setToolTip("Export configurations verified end-to-end (Ctrl+E)")
        self.refresh_button.setToolTip("Reload figures from the local database (F5)")
        for button in (self.collect_button, self.import_button, self.export_button, self.refresh_button):
            button.setObjectName("HeroButton")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            hero_layout.addWidget(button)
        layout.addWidget(hero)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.total = StatCard(
            "Collected configurations", "Unique configurations stored locally", accent="#2f6fed"
        )
        self.verified = StatCard(
            "Verified end-to-end", "A request through the proxy succeeded", accent="#16a34a"
        )
        self.reachable = StatCard(
            "Reachable only", "TCP/TLS answered - not proof the proxy works", accent="#d97706"
        )
        self.pending = StatCard("Not tested yet", "Parsed and structurally valid", accent="#64748b")
        self.failed = StatCard("Failed", "Offline, invalid or expired", accent="#dc2626")
        self.latency = StatCard("Average latency", "Of end-to-end verified configurations", accent="#8b5cf6")
        for index, card in enumerate(
            (self.total, self.verified, self.reachable, self.pending, self.failed, self.latency)
        ):
            card.setMinimumHeight(98)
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
            "No configurations yet. Select \u201cCollect now\u201d to fetch the bundled public sources, "
            "or import a file of share links you already have."
        )
        self.empty.setObjectName("EmptyState")
        self.empty.setWordWrap(True)
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.empty)

        lower = QHBoxLayout()
        lower.setSpacing(12)
        protocols_card, protocols_layout = _section("Protocol distribution")
        self.donut = DonutChart()
        self.donut.setAccessibleName("Protocol distribution chart")
        self.donut.center_caption = "configurations"
        protocols_layout.addWidget(self.donut, 1)
        right = QVBoxLayout()
        right.setSpacing(12)
        status_card, status_layout = _section("Status breakdown")
        self.status_bar = StackedBar()
        self.status_bar.setAccessibleName("Status breakdown chart")
        status_layout.addWidget(self.status_bar)
        sources_card, sources_layout = _section("Source health")
        sources_row = QHBoxLayout()
        self.sources_summary = QLabel("")
        self.sources_summary.setTextFormat(Qt.TextFormat.PlainText)
        self.sources_summary.setWordWrap(True)
        self.sources_button = QPushButton("Open Collect")
        self.sources_button.setToolTip("See every source, its last result and enable or disable sources")
        sources_row.addWidget(self.sources_summary, 1)
        sources_row.addWidget(self.sources_button, alignment=Qt.AlignmentFlag.AlignTop)
        sources_layout.addLayout(sources_row)
        self.sources_detail = QLabel("")
        self.sources_detail.setObjectName("Muted")
        self.sources_detail.setTextFormat(Qt.TextFormat.PlainText)
        self.sources_detail.setWordWrap(True)
        sources_layout.addWidget(self.sources_detail)
        sources_card.setMinimumHeight(120)
        runs_card, runs_layout = _section("Recent activity")
        self.runs = QTableWidget(0, 3)
        self.runs.setAccessibleName("Recent activity")
        self.runs.setHorizontalHeaderLabels(["Task", "Status", "Finished"])
        self.runs.verticalHeader().setVisible(False)
        self.runs.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.runs.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.runs.setShowGrid(False)
        self.runs.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        runs_layout.addWidget(self.runs)
        right.addWidget(status_card)
        right.addWidget(sources_card)
        right.addWidget(runs_card, 1)
        protocols_card.setMinimumHeight(260)
        status_card.setMinimumHeight(118)
        runs_card.setMinimumHeight(170)
        lower.addWidget(protocols_card, 3)
        lower.addLayout(right, 2)
        layout.addLayout(lower, 1)
        layout.addWidget(
            notice(
                "Public proxies are operated by unknown third parties and may log or modify your "
                "traffic. A verified result only means a test request succeeded at that time."
            )
        )
        self.collect_button.clicked.connect(self.collect_requested)
        self.sources_button.clicked.connect(self.sources_requested)
        self.import_button.clicked.connect(self.import_requested)
        self.export_button.clicked.connect(self.export_requested)

    def set_theme_colors(self, text: str, muted: str, track: str) -> None:
        self.donut.set_palette_colors(text, muted, track)
        self.status_bar.set_palette_colors(text, track)

    def set_task_status(self, text: str) -> None:
        self.task_status.setText(f"Current task: {text}")
        for button in (self.collect_button, self.import_button, self.export_button):
            button.setEnabled(text == "idle")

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
        ratio = 100 * data.verified / data.total if data.total else 0.0
        share = "< 0.1 %" if 0 < ratio < 0.1 else f"{ratio:.1f} %"
        self.hero_sub.setText(
            f"{data.total:,} configurations stored locally \u00b7 "
            f"{data.verified:,} verified end-to-end ({share})"
        )

        rows = sorted(data.protocols, key=lambda row: -int(row.get("total", 0)))
        self.donut.set_slices(
            [
                Slice(
                    str(row.get("protocol", "")),
                    int(row.get("total", 0)),
                    SERIES_COLORS[i % len(SERIES_COLORS)],
                )
                for i, row in enumerate(rows)
            ]
        )
        self.status_bar.set_slices(
            [
                Slice("Verified", data.verified, STATUS_COLORS["verified"]),
                Slice("Reachable", data.reachable, STATUS_COLORS["reachable"]),
                Slice("Not tested", data.pending, STATUS_COLORS["pending"]),
                Slice("Offline", data.offline, STATUS_COLORS["offline"]),
                Slice("Invalid", data.invalid, STATUS_COLORS["invalid"]),
                Slice("Expired", data.expired, STATUS_COLORS["expired"]),
                Slice("Untestable", data.untestable, STATUS_COLORS["untestable"]),
            ]
        )

        parts = [f"{data.sources_ok} OK", f"{len(data.failing_sources)} failing"]
        if data.sources_paused:
            parts.append(f"{data.sources_paused} paused")
        if data.sources_never_fetched:
            parts.append(f"{data.sources_never_fetched} not fetched yet")
        self.sources_summary.setText(f"{data.sources_enabled} enabled sources: " + " \u00b7 ".join(parts))
        details = [
            f"\u2717 {name} ({failures}\u00d7): {error[:90]}"
            for name, failures, error in data.failing_sources[:3]
        ]
        if len(data.failing_sources) > 3:
            details.append(f"\u2026 and {len(data.failing_sources) - 3} more on the Collect page")
        self.sources_detail.setText("\n".join(details) or "No source failures in the latest attempts.")
        self.runs.setRowCount(len(data.recent_runs))
        for index, run in enumerate(data.recent_runs):
            self.runs.setItem(index, 0, QTableWidgetItem(RUN_LABELS.get(run["kind"], run["kind"])))
            self.runs.setItem(index, 1, QTableWidgetItem(str(run["status"]).capitalize()))
            self.runs.setItem(
                index, 2, QTableWidgetItem(format_time(run.get("finished_at"), empty="Running"))
            )
