"""Export: verified local files; credentials only with explicit confirmation."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.desktop.exporter import ExportFormat
from proxyhunter.desktop.ui.widgets import notice, page_header

SELECTIONS = [
    ("verified", "Verified end-to-end only", "Configurations whose latest test passed at PROTOCOL level."),
    ("filter", "Current Proxies filter", "Everything matching the filters on the Proxies page."),
    ("all", "All stored configurations", "Every configuration, including untested and failed ones."),
    (
        "selected",
        "Selected rows",
        "The rows selected on the Proxies page (Ctrl/Shift+click to select several).",
    ),
]


class ExportPage(QWidget):
    export_requested = Signal()
    open_folder_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.addWidget(
            page_header(
                "Export",
                "Write configurations to a local file. Every file is re-read and checked after "
                "writing. Nothing is uploaded.",
            )
        )
        selection_box = QGroupBox("1. What to export")
        selection_layout = QVBoxLayout(selection_box)
        self.selection_group = QButtonGroup(self)
        for index, (key, label, hint) in enumerate(SELECTIONS):
            button = QRadioButton(f"{label} \u2014 {hint}")
            button.setProperty("key", key)
            self.selection_group.addButton(button, index)
            selection_layout.addWidget(button)
        self.selection_group.button(0).setChecked(True)
        self.selected_button = self.selection_group.button(len(SELECTIONS) - 1)
        self.set_selected_count(0)
        layout.addWidget(selection_box)

        format_box = QGroupBox("2. Format")
        format_layout = QVBoxLayout(format_box)
        self.format_group = QButtonGroup(self)
        self.formats = list(ExportFormat)
        for index, fmt in enumerate(self.formats):
            button = QRadioButton(fmt.label)
            button.setToolTip(fmt.description)
            self.format_group.addButton(button, index)
            format_layout.addWidget(button)
        self.format_group.button(0).setChecked(True)
        self.format_description = QLabel("")
        self.format_description.setObjectName("Muted")
        self.format_description.setWordWrap(True)
        format_layout.addWidget(self.format_description)
        self.credential_warning = notice(
            "This format contains full share links with UUIDs, passwords or secrets. Anyone with the "
            "file can use these configurations. Store it privately and do not publish it.",
            "Danger",
        )
        format_layout.addWidget(self.credential_warning)
        self.acknowledge = QCheckBox("I understand that this file contains credentials")
        format_layout.addWidget(self.acknowledge)
        layout.addWidget(format_box)

        destination_box = QGroupBox("3. Destination folder")
        destination_layout = QHBoxLayout(destination_box)
        self.folder = QLineEdit()
        browse = QPushButton("Browse\u2026")
        destination_layout.addWidget(self.folder, 1)
        destination_layout.addWidget(browse)
        layout.addWidget(destination_box)

        actions = QHBoxLayout()
        self.export_button = QPushButton("Export")
        self.export_button.setObjectName("Primary")
        self.open_button = QPushButton("Open folder")
        actions.addWidget(self.export_button)
        actions.addWidget(self.open_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.result = QLabel("")
        self.result.setTextFormat(Qt.TextFormat.PlainText)
        self.result.setWordWrap(True)
        self.result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.result)
        layout.addStretch(1)

        browse.clicked.connect(self._browse)
        self.format_group.idToggled.connect(lambda _id, _checked: self._update_format())
        self.acknowledge.toggled.connect(lambda _checked: self._update_format())
        self.export_button.clicked.connect(self.export_requested)
        self.open_button.clicked.connect(self.open_folder_requested)
        self._busy = False
        self._update_format()

    def set_selected_count(self, count: int) -> None:
        label, hint = SELECTIONS[-1][1], SELECTIONS[-1][2]
        self.selected_count = count
        self.selected_button.setText(f"{label} ({count}) \u2014 {hint}")
        self.selected_button.setEnabled(count > 0)
        if count == 0 and self.selected_button.isChecked():
            self.selection_group.button(0).setChecked(True)

    @property
    def selected_format(self) -> ExportFormat:
        return self.formats[max(0, self.format_group.checkedId())]

    @property
    def selection(self) -> str:
        button = self.selection_group.checkedButton()
        return str(button.property("key")) if button is not None else "verified"

    @property
    def credentials_acknowledged(self) -> bool:
        return self.acknowledge.isChecked()

    def set_folder(self, folder: Path) -> None:
        self.folder.setText(str(folder))

    def _browse(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Choose export folder", self.folder.text())
        if chosen:
            self.folder.setText(chosen)

    def _update_format(self) -> None:
        fmt = self.selected_format
        self.format_description.setText(fmt.description)
        sensitive = fmt.contains_credentials
        self.credential_warning.setVisible(sensitive)
        self.acknowledge.setVisible(sensitive)
        if not sensitive:
            self.acknowledge.setChecked(False)
        self.export_button.setEnabled(not self._busy and (not sensitive or self.acknowledge.isChecked()))

    def set_running(self, running: bool) -> None:
        self._busy = running
        self._update_format()

    def show_result(self, text: str) -> None:
        self.result.setText(text)
