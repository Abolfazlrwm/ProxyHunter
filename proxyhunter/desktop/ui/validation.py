"""Validation: scoped, cancellable active tests with honest verification levels."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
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

from proxyhunter.core.pipeline import TestSummary
from proxyhunter.desktop.service import ValidationPlan
from proxyhunter.desktop.ui.widgets import notice, page_header

LEVELS = [
    ("SYNTAX", "Share link parsed and structurally valid (offline, done during collection)."),
    ("DNS", "The server name resolved to a permitted public address."),
    ("TCP", "A TCP connection to the server was accepted."),
    ("TLS", "A TLS handshake with the server completed."),
    ("TRANSPORT", "The transport layer (WebSocket / HTTP upgrade / gRPC preface) answered."),
    ("HANDSHAKE", "The proxy protocol handshake was accepted."),
    (
        "PROTOCOL",
        "End-to-end: a request to the test URL succeeded through the proxy. Only this "
        "level is reported as Verified.",
    ),
]


class ValidationPage(QWidget):
    start_requested = Signal()
    stop_requested = Signal()
    open_settings_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.addWidget(
            page_header(
                "Validation",
                "Actively test stored configurations that are inside the scope you are authorized "
                "to test. Tests use bounded concurrency, per-endpoint limits and strict timeouts.",
            )
        )
        self.scope_label = notice("", "Notice")
        layout.addWidget(self.scope_label)
        buttons = QHBoxLayout()
        self.start_button = QPushButton("Start validation")
        self.start_button.setObjectName("Primary")
        self.stop_button = QPushButton("Cancel")
        self.stop_button.setEnabled(False)
        self.settings_button = QPushButton("Authorization settings\u2026")
        buttons.addWidget(self.start_button)
        buttons.addWidget(self.stop_button)
        buttons.addSpacing(16)
        buttons.addWidget(self.settings_button)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setFormat("Idle")
        layout.addWidget(self.progress)
        self.result = QLabel("")
        self.result.setTextFormat(Qt.TextFormat.PlainText)
        self.result.setWordWrap(True)
        layout.addWidget(self.result)

        layout.addWidget(QLabel("<b>Verification levels</b> (weakest to strongest)"))
        self.levels = QTableWidget(len(LEVELS), 3)
        self.levels.setAccessibleName("Verification levels")
        self.levels.setHorizontalHeaderLabels(["Level", "Meaning", "Last run"])
        self.levels.verticalHeader().setVisible(False)
        self.levels.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.levels.setSelectionMode(QTableWidget.SelectionMode.NoSelection)
        self.levels.setWordWrap(True)
        for row, (level, meaning) in enumerate(LEVELS):
            self.levels.setItem(row, 0, QTableWidgetItem(level))
            self.levels.setItem(row, 1, QTableWidgetItem(meaning))
            self.levels.setItem(row, 2, QTableWidgetItem("\u2014"))
        header = self.levels.horizontalHeader()
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.levels.resizeRowsToContents()
        layout.addWidget(self.levels, 1)
        layout.addWidget(
            notice(
                "A successful test proves only that the endpoint relayed one request at that moment. "
                "It does not make a public proxy private, anonymous or safe."
            )
        )
        self.start_button.clicked.connect(self.start_requested)
        self.stop_button.clicked.connect(self.stop_requested)
        self.settings_button.clicked.connect(self.open_settings_requested)
        self._can_start = False
        self.has_result = False

    def show_last(self, details: dict[str, Any] | None) -> None:
        """Show the stored summary of the most recent finished validation (after a restart)."""
        if not details or "tested" not in details:
            return
        summary = TestSummary(
            selected=int(details.get("selected", 0)),
            tested=int(details.get("tested", 0)),
            working=int(details.get("working", 0)),
            reachable=int(details.get("reachable", 0)),
            verification_levels=dict(details.get("verification_levels") or {}),
            offline=int(details.get("offline", 0)),
            invalid=int(details.get("invalid", 0)),
            untestable=int(details.get("untestable", 0)),
            duration_s=float(details.get("duration_s", 0.0)),
            failures=dict(details.get("failures") or {}),
        )
        self.finish("Last validation:", summary)
        self.progress.setFormat("Idle")

    def set_scope_state(self, plan: ValidationPlan | None, error: str | None) -> None:
        if error is not None or plan is None:
            kind, text = "Danger", error or "Active testing is disabled."
            self._can_start = False
        else:
            scope = plan.scope
            host = scope.test_url.split("/")[2]
            due = (
                f"{plan.eligible:,} configuration(s) are due for testing "
                f"(up to {len(plan.candidates):,} will be tested now); "
                f"{plan.out_of_scope:,} other stored configuration(s) will not be contacted."
            )
            if scope.lab:
                text = (
                    "Local lab mode: only proxy servers on this computer (127.0.0.1 / ::1) that you imported "
                    f"from a file are tested; test URL host: {host}. {due}"
                )
            else:
                text = (
                    f"Authorized scope: {len(scope.networks)} address range(s), "
                    f"{len(scope.domains)} domain(s); test URL host: {host}. {due}"
                )
            self._can_start = bool(plan.candidates)
            if not self._can_start:
                text += (
                    " Nothing to test right now: import configurations inside the scope, or wait until "
                    "recently tested ones are due again."
                )
            kind = "Success" if self._can_start else "Notice"
        self.scope_label.setObjectName(kind)
        self.scope_label.setText(text)
        self.scope_label.style().unpolish(self.scope_label)
        self.scope_label.style().polish(self.scope_label)
        self.start_button.setEnabled(self._can_start and not self.stop_button.isEnabled())

    def set_running(self, running: bool, *, validating: bool = False) -> None:
        self.stop_button.setEnabled(running and validating)
        self.start_button.setEnabled(self._can_start and not running)
        self.settings_button.setEnabled(not running)

    def begin(self, total: int) -> None:
        self.result.setText("")
        self.progress.setRange(0, max(1, total))
        self.progress.setValue(0)
        self.progress.setFormat("Testing: %v of %m")

    def update_progress(self, finished: int, total: int) -> None:
        self.progress.setRange(0, max(1, total))
        self.progress.setValue(finished)

    def finish(self, message: str, summary: TestSummary | None = None) -> None:
        if summary is not None:
            self.has_result = True
        self.progress.setFormat("Done" if summary is not None else "Idle")
        if summary is None:
            self.result.setText(message)
            return
        failures = ", ".join(f"{kind} {count}" for kind, count in sorted(summary.failures.items())) or "none"
        self.result.setText(
            f"{message} Tested {summary.tested:,} in {summary.duration_s:.1f} s: "
            f"{summary.working:,} verified end-to-end, {summary.reachable:,} reachable only (partial), "
            f"{summary.offline:,} offline, {summary.invalid:,} invalid or blocked, "
            f"{summary.untestable:,} untestable. Failure reasons: {failures}."
        )
        for row, (level, _meaning) in enumerate(LEVELS):
            count = summary.verification_levels.get(level.lower())
            self.levels.setItem(row, 2, QTableWidgetItem("\u2014" if count is None else f"{count:,} passed"))
