"""Proxies: searchable, sortable, paged table of stored configurations.

Share links (which contain credentials) are never shown in the table or details panel;
copying one to the clipboard requires an explicit confirmation.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, QTimer, Signal
from PySide6.QtGui import QBrush, QColor, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDoubleSpinBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.core.models import Protocol
from proxyhunter.database.repository import ProxyView
from proxyhunter.desktop.exporter import public_status, status_label
from proxyhunter.desktop.service import ProxyFilter
from proxyhunter.desktop.ui.theme import status_color
from proxyhunter.desktop.ui.widgets import format_latency, format_time, page_header

COLUMNS = ("Protocol", "Address", "Port", "Status", "Verification", "Latency", "Score", "Last checked")
SORTABLE = {5: "latency", 6: "score", 7: "last_checked"}
HEADER_TIPS = {
    3: "Verified = a request through the proxy succeeded. Reachable = only TCP/TLS answered.",
    4: "Deepest check that passed in the latest test (PROTOCOL = end-to-end).",
    5: "Click to sort by latency",
    6: "Click to sort by quality score (0-100)",
    7: "Click to sort by the time of the latest test",
}
STATUS_CHOICES = [
    ("Any status", None),
    ("Verified end-to-end", "verified"),
    ("Reachable only (partial)", "reachable"),
    ("Not tested yet", "pending"),
    ("Offline", "offline"),
    ("Invalid", "invalid"),
    ("Expired", "expired"),
    ("Untestable", "untestable"),
]
SORT_CHOICES = [
    ("Score", "score"),
    ("Latency", "latency"),
    ("Last checked", "last_checked"),
    ("First seen", "first_seen"),
]
PAGE_SIZE = 100


class ProxyTableModel(QAbstractTableModel):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.rows: list[ProxyView] = []
        self.theme = "light"

    def set_rows(self, rows: list[ProxyView]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.ToolTipRole:
            return HEADER_TIPS.get(section)
        return None

    def data(
        self, index: QModelIndex | QPersistentModelIndex, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if not index.isValid():
            return None
        view = self.rows[index.row()]
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            tested = view.last_checked_at is not None
            return (
                view.protocol.value,
                view.host,
                str(view.port),
                status_label(view),
                (view.validation_level or "none").upper() if tested else "\u2014",
                format_latency(view.latency_ms),
                f"{view.quality_score:.0f}" if tested else "\u2014",
                format_time(view.last_checked_at),
            )[column]
        if role == Qt.ItemDataRole.ForegroundRole and column == 3:
            return QBrush(QColor(status_color(public_status(view), self.theme)))
        if role == Qt.ItemDataRole.TextAlignmentRole and column in (2, 5, 6):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        if role == Qt.ItemDataRole.ToolTipRole and column == 1:
            return f"{view.host}:{view.port} \u2014 select the row for details; right-click to copy"
        if role == Qt.ItemDataRole.ToolTipRole and column == 3:
            if public_status(view) == "reachable":
                return "Only a partial check (TCP/TLS) succeeded. This is not proof that the proxy works."
            return view.status_reason or None
        return None


class ProxiesPage(QWidget):
    filter_changed = Signal()
    copy_link_requested = Signal(object)
    export_selected_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.offset = 0
        self.total = 0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.addWidget(
            page_header(
                "Proxies",
                "All stored configurations. Search matches the server address only; credentials "
                "are never displayed.",
            )
        )
        bar = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search address\u2026")
        self.search.setClearButtonEnabled(True)
        self.protocol = QComboBox()
        self.protocol.addItem("All protocols", None)
        for protocol in Protocol:
            self.protocol.addItem(protocol.value, protocol.value)
        self.status = QComboBox()
        for label, value in STATUS_CHOICES:
            self.status.addItem(label, value)
        self.min_score = QDoubleSpinBox()
        self.min_score.setRange(0, 100)
        self.min_score.setDecimals(0)
        self.min_score.setPrefix("Score \u2265 ")
        self.sort = QComboBox()
        for label, value in SORT_CHOICES:
            self.sort.addItem(f"Sort: {label}", value)
        self.direction = QComboBox()
        self.direction.addItem("Descending", True)
        self.direction.addItem("Ascending", False)
        self.clear_button = QPushButton("Clear")
        self.clear_button.setToolTip("Reset search, filters and sorting")
        self.search.setToolTip("Matches the server address only - credentials are never searched")
        self.status.setToolTip("Filter by the result of the latest test")
        self.min_score.setToolTip("Hide configurations below this quality score")
        self.search.setMinimumWidth(220)
        self.search.setAccessibleName("Search server address")
        self.protocol.setAccessibleName("Protocol filter")
        self.status.setAccessibleName("Status filter")
        self.min_score.setAccessibleName("Minimum quality score")
        self.sort.setAccessibleName("Sort by")
        self.direction.setAccessibleName("Sort direction")
        bar.addWidget(self.search, 1)
        bar.addWidget(self.clear_button)
        layout.addLayout(bar)
        filters = QHBoxLayout()  # second row keeps the search box usable on narrow windows
        for widget in (self.protocol, self.status, self.min_score, self.sort, self.direction):
            filters.addWidget(widget)
        filters.addStretch(1)
        layout.addLayout(filters)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.model = ProxyTableModel(self)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setAccessibleName("Stored configurations")
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        for column in range(len(COLUMNS)):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionsClickable(True)
        header.setSortIndicatorShown(True)
        self.table.horizontalHeader().sectionClicked.connect(self._on_header_clicked)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.empty = QLabel("No configurations match the current filters.")
        self.empty.setObjectName("EmptyState")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        table_box = QWidget()
        table_layout = QVBoxLayout(table_box)
        table_layout.setContentsMargins(0, 0, 0, 0)
        table_layout.addWidget(self.table)
        table_layout.addWidget(self.empty)
        splitter.addWidget(table_box)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setAccessibleName("Configuration details")
        self.details.setPlaceholderText("Select a configuration to see its verification details.")
        splitter.addWidget(self.details)
        splitter.setSizes([520, 180])
        layout.addWidget(splitter, 1)

        pager = QHBoxLayout()
        self.page_label = QLabel("")
        self.page_label.setObjectName("Muted")
        self.prev_button = QPushButton("\u2190 Previous")
        self.next_button = QPushButton("Next \u2192")
        pager.addWidget(self.page_label)
        pager.addStretch(1)
        pager.addWidget(self.prev_button)
        pager.addWidget(self.next_button)
        layout.addLayout(pager)

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(300)
        self._debounce.timeout.connect(self._reset_and_emit)
        self.search.textChanged.connect(lambda _text: self._debounce.start())
        for combo in (self.protocol, self.status, self.sort, self.direction):
            combo.currentIndexChanged.connect(lambda _index: self._reset_and_emit())
        self.min_score.valueChanged.connect(lambda _value: self._debounce.start())
        self.prev_button.clicked.connect(self._previous)
        self.next_button.clicked.connect(self._next)
        self.clear_button.clicked.connect(self.clear_filters)
        self.sort.currentIndexChanged.connect(lambda _index: self._update_sort_indicator())
        self.direction.currentIndexChanged.connect(lambda _index: self._update_sort_indicator())
        self._update_sort_indicator()

    def clear_filters(self) -> None:
        for widget in (self.search, self.protocol, self.status, self.min_score, self.sort, self.direction):
            widget.blockSignals(True)
        self.search.clear()
        self.protocol.setCurrentIndex(0)
        self.status.setCurrentIndex(0)
        self.min_score.setValue(0)
        self.sort.setCurrentIndex(0)
        self.direction.setCurrentIndex(0)
        for widget in (self.search, self.protocol, self.status, self.min_score, self.sort, self.direction):
            widget.blockSignals(False)
        self._update_sort_indicator()
        self._reset_and_emit()

    def _update_sort_indicator(self) -> None:
        column = next((col for col, key in SORTABLE.items() if key == self.sort.currentData()), -1)
        order = Qt.SortOrder.DescendingOrder if self.direction.currentData() else Qt.SortOrder.AscendingOrder
        self.table.horizontalHeader().setSortIndicator(column, order)

    # ---------------------------------------------------------------- filters

    def current_filter(self, *, paged: bool = True) -> ProxyFilter:
        score = self.min_score.value()
        return ProxyFilter(
            search=self.search.text(),
            protocol=Protocol(self.protocol.currentData()) if self.protocol.currentData() else None,
            status=self.status.currentData(),
            min_score=score if score > 0 else None,
            sort=str(self.sort.currentData()),
            descending=bool(self.direction.currentData()),
            offset=self.offset if paged else 0,
            limit=PAGE_SIZE,
        )

    def _reset_and_emit(self) -> None:
        self.offset = 0
        self.filter_changed.emit()

    def _on_header_clicked(self, section: int) -> None:
        key = SORTABLE.get(section)
        if key is None:
            return
        index = self.sort.findData(key)
        if index == self.sort.currentIndex():
            self.direction.setCurrentIndex(1 - self.direction.currentIndex())
        else:
            self.sort.setCurrentIndex(index)

    def _previous(self) -> None:
        self.offset = max(0, self.offset - PAGE_SIZE)
        self.filter_changed.emit()

    def _next(self) -> None:
        if self.offset + PAGE_SIZE < self.total:
            self.offset += PAGE_SIZE
            self.filter_changed.emit()

    # ---------------------------------------------------------------- results

    def set_results(self, rows: list[ProxyView], total: int) -> None:
        self.total = total
        if self.offset >= total and total > 0:
            self.offset = max(0, (total - 1) // PAGE_SIZE * PAGE_SIZE)
        self.model.set_rows(rows)
        first = self.offset + 1 if rows else 0
        self.page_label.setText(f"{first:,}\u2013{self.offset + len(rows):,} of {total:,} configurations")
        self.prev_button.setEnabled(self.offset > 0)
        self.next_button.setEnabled(self.offset + PAGE_SIZE < total)
        self.empty.setVisible(total == 0)
        self.table.setVisible(total > 0)
        self.details.clear()

    def selected_views(self) -> list[ProxyView]:
        model = self.table.selectionModel()
        rows = sorted({index.row() for index in model.selectedRows()}) if model else []
        return [self.model.rows[row] for row in rows if row < len(self.model.rows)]

    def selected_view(self) -> ProxyView | None:
        """The row whose details are shown: the current row if selected, else the first selected one."""
        selected = self.selected_views()
        if not selected:
            return None
        current = self.table.currentIndex()
        if current.isValid() and current.row() < len(self.model.rows):
            view = self.model.rows[current.row()]
            if view in selected:
                return view
        return selected[0]

    def show_details(self, view: ProxyView, history: list[dict[str, Any]]) -> None:
        lines = [
            f"Endpoint: {view.protocol.value}://{view.host}:{view.port}",
            f"Transport: {view.network} / security: {view.security or 'none'}",
            f"Status: {status_label(view)}",
            f"Deepest verified level: {(view.validation_level or 'none').upper()}",
        ]
        if view.failure_kind:
            lines.append(f"Last failure: {view.failure_kind} - {view.status_reason or ''}".rstrip(" -"))
        lines.append(
            f"Checks: {view.check_count} ({view.success_count} succeeded, {view.failure_count} failed)"
        )
        lines.append(f"Latency: {format_latency(view.latency_ms)}; score {view.quality_score:.1f}")
        details = view.score_details or {}
        if details.get("components"):
            points = []
            for name, component in sorted(details["components"].items()):
                value = component.get("points") if isinstance(component, dict) else component
                if isinstance(value, (int, float)):
                    points.append(f"{name} {value:.1f}")
            if points:
                lines.append(f"Score breakdown (points): {', '.join(points)}")
        if details.get("confidence"):
            lines.append(f"Score confidence: {details['confidence']}")
        lines.append(f"First seen: {format_time(view.first_seen_at)}")
        lines.append(f"Last checked: {format_time(view.last_checked_at)}")
        if view.expires_at is not None:
            lines.append(f"Expires: {format_time(view.expires_at)}")
        public_sources = [source.name for source in view.sources if not source.private]
        private_count = len(view.sources) - len(public_sources)
        source_text = ", ".join(public_sources) or "none"
        if private_count:
            source_text += f" (+{private_count} local import)"
        lines.append(f"Sources: {source_text}")
        if history:
            lines.append("")
            lines.append("Recent checks:")
            for entry in history[:10]:
                outcome = "ok" if entry.get("success") else (entry.get("failure_kind") or "failed")
                level = str(entry.get("validation_level") or "").upper()
                lines.append(
                    f"  {format_time(entry.get('tested_at'))}  {outcome:<11} {level:<10} "
                    f"{format_latency(entry.get('latency_ms'))}"
                )
        self.details.setPlainText("\n".join(lines))

    def _context_menu(self, position: Any) -> None:
        view = self.selected_view()
        if view is None:
            return
        menu = QMenu(self)
        count = len(self.selected_views())
        copy_endpoint = menu.addAction("Copy address")
        copy_link = menu.addAction("Copy share link (contains credentials)\u2026")
        menu.addSeparator()
        export_selected = menu.addAction(f"Export {count} selected\u2026")
        chosen = menu.exec(self.table.viewport().mapToGlobal(position))
        if chosen is export_selected:
            self.export_selected_requested.emit()
        elif chosen is copy_endpoint:
            QGuiApplication.clipboard().setText(f"{view.host}:{view.port}")
        elif chosen is copy_link:
            self.copy_link_requested.emit(view)
