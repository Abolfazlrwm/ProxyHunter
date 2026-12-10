"""Settings: collection, validation authorization, storage, logging and appearance."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.ui.widgets import notice, page_header


def _hint(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Muted")
    label.setWordWrap(True)
    label.setContentsMargins(24, 0, 0, 6)
    return label


def _folder_row(edit: QLineEdit, title: str, parent: QWidget) -> QWidget:
    row = QWidget()
    layout = QHBoxLayout(row)
    layout.setContentsMargins(0, 0, 0, 0)
    browse = QPushButton("Browse\u2026")
    layout.addWidget(edit, 1)
    layout.addWidget(browse)

    def choose() -> None:
        chosen = QFileDialog.getExistingDirectory(parent, title, edit.text())
        if chosen:
            edit.setText(chosen)

    browse.clicked.connect(choose)
    return row


class SettingsPage(QWidget):
    save_requested = Signal()
    open_logs_requested = Signal()
    clear_data_requested = Signal()
    backup_requested = Signal()
    restore_requested = Signal()
    diagnostics_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.addWidget(page_header("Settings", "Changes take effect when you press Save."))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)  # content wraps instead
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 8, 0)

        collection = QGroupBox("Collection")
        form = QFormLayout(collection)
        self.collect_concurrency = QSpinBox()
        self.collect_concurrency.setRange(1, 16)
        self.source_timeout = QDoubleSpinBox()
        self.source_timeout.setRange(10, 900)
        self.source_timeout.setSuffix(" s")
        self.source_timeout.setDecimals(0)
        form.addRow("Sources fetched in parallel", self.collect_concurrency)
        form.addRow("Timeout per source", self.source_timeout)
        layout.addWidget(collection)

        validation = QGroupBox("Validation and authorization")
        vform = QFormLayout(validation)
        vform.addRow(
            notice(
                "Active tests contact third-party servers. List only endpoints you own or have "
                "permission to test. Testing stays disabled until the list, an HTTPS test URL and the "
                "confirmation below are provided.",
            )
        )
        self.endpoints = QPlainTextEdit()
        self.endpoints.setPlaceholderText(
            "One per line: public IP (198.51.100.7), range (198.51.100.0/24) or domain (example.net)"
        )
        self.endpoints.setFixedHeight(96)
        self.test_url = QLineEdit()
        self.test_url.setPlaceholderText("https://your-approved-endpoint.example/")
        self.expected_status = QLineEdit()
        self.expected_status.setPlaceholderText("200, 204")
        self.validate_concurrency = QSpinBox()
        self.validate_concurrency.setRange(1, 128)
        self.connect_timeout = QDoubleSpinBox()
        self.connect_timeout.setRange(1, 30)
        self.connect_timeout.setSuffix(" s")
        self.attempts = QSpinBox()
        self.attempts.setRange(1, 5)
        self.max_tests = QSpinBox()
        self.max_tests.setRange(1, 5000)
        self.telegram_dc = QCheckBox("Allow Telegram data-center checks")
        self.telegram_dc.setToolTip("Needed to verify MTProto and Telegram SOCKS5 proxies end-to-end.")
        self.lab_mode = QCheckBox("Local lab mode")
        self.lab_mode.setToolTip(
            "Free way to try validation with a server you own. The endpoint list and confirmation "
            "above are not used in this mode; a test URL is still required."
        )
        self.honor_insecure = QCheckBox("Honour 'allowInsecure' in share links")
        self.honor_insecure.setToolTip("Skips certificate checks for configurations that request it.")
        self.confirmed = QCheckBox("I confirm I am authorized to test the endpoints listed above")

        vform.addRow("Authorized endpoints", self.endpoints)
        vform.addRow("Test URL (HTTPS)", self.test_url)
        vform.addRow("Expected HTTP status", self.expected_status)
        vform.addRow("Parallel tests", self.validate_concurrency)
        vform.addRow("Connect timeout", self.connect_timeout)
        vform.addRow("Attempts per configuration", self.attempts)
        vform.addRow("Maximum tests per run", self.max_tests)
        vform.addRow(self.telegram_dc)
        vform.addRow(_hint("Used to verify MTProto and Telegram SOCKS5 proxies end-to-end."))
        vform.addRow(self.honor_insecure)
        vform.addRow(_hint("Off by default: every TLS certificate is verified."))
        vform.addRow(self.lab_mode)
        vform.addRow(
            _hint(
                "Tests only proxy servers on this computer (127.0.0.1 / ::1) that you imported from a "
                "file, e.g. v2rayN's local SOCKS port or your own Xray. Free; no authorization list needed."
            )
        )
        vform.addRow(self.confirmed)
        layout.addWidget(validation)

        storage = QGroupBox("Storage")
        sform = QFormLayout(storage)
        self.data_dir = QLineEdit()
        self.data_dir.setPlaceholderText("Default (application data folder)")
        self.export_dir = QLineEdit()
        self.export_dir.setPlaceholderText("Default (Documents\\ProxyHunter Exports)")
        sform.addRow("Database folder", _folder_row(self.data_dir, "Database folder", self))
        sform.addRow("Default export folder", _folder_row(self.export_dir, "Export folder", self))
        self.backup_button = QPushButton("Back up database now\u2026")
        self.backup_button.setToolTip(
            "Write a verified copy of the database to a file you choose. The backup contains the stored "
            "share links, including credentials - keep it private."
        )
        self.restore_button = QPushButton("Restore from backup\u2026")
        self.restore_button.setToolTip("Replace the database with a verified backup; the current one is kept")
        self.clear_button = QPushButton("Delete all stored configurations\u2026")
        backup_row = QWidget()
        backup_layout = QHBoxLayout(backup_row)
        backup_layout.setContentsMargins(0, 0, 0, 0)
        backup_layout.addWidget(self.backup_button)
        backup_layout.addWidget(self.restore_button)
        backup_layout.addStretch(1)
        sform.addRow("Backups", backup_row)
        sform.addRow("", self.clear_button)
        layout.addWidget(storage)

        logging_box = QGroupBox("Logging")
        lform = QFormLayout(logging_box)
        self.log_level = QComboBox()
        self.log_level.addItems(["DEBUG", "INFO", "WARNING", "ERROR"])
        self.log_to_file = QCheckBox("Write a log file (credentials are always redacted)")
        open_logs = QPushButton("Open log folder")
        self.diagnostics_button = QPushButton("Diagnostics\u2026")
        lform.addRow("Log level", self.log_level)
        lform.addRow(self.log_to_file)
        logs_row = QWidget()
        logs_layout = QHBoxLayout(logs_row)
        logs_layout.setContentsMargins(0, 0, 0, 0)
        logs_layout.addWidget(open_logs)
        logs_layout.addWidget(self.diagnostics_button)
        logs_layout.addStretch(1)
        lform.addRow("", logs_row)
        layout.addWidget(logging_box)

        appearance = QGroupBox("Appearance")
        aform = QFormLayout(appearance)
        self.theme = QComboBox()
        self.theme.addItem("Follow Windows", "system")
        self.theme.addItem("Light", "light")
        self.theme.addItem("Dark", "dark")
        aform.addRow("Theme", self.theme)
        layout.addWidget(appearance)
        layout.addStretch(1)
        scroll.setWidget(body)
        outer.addWidget(scroll, 1)

        actions = QHBoxLayout()
        self.save_button = QPushButton("Save")
        self.save_button.setObjectName("Primary")
        self.revert_button = QPushButton("Revert")
        actions.addWidget(self.save_button)
        actions.addWidget(self.revert_button)
        actions.addStretch(1)
        outer.addLayout(actions)

        self._loaded = Preferences()
        self.save_button.clicked.connect(self.save_requested)
        self.revert_button.clicked.connect(lambda: self.load(self._loaded))
        open_logs.clicked.connect(self.open_logs_requested)
        self.clear_button.clicked.connect(self.clear_data_requested)
        self.backup_button.clicked.connect(self.backup_requested)
        self.restore_button.clicked.connect(self.restore_requested)
        self.diagnostics_button.clicked.connect(self.diagnostics_requested)

    def load(self, preferences: Preferences) -> None:
        self._loaded = preferences
        self.collect_concurrency.setValue(preferences.collection.concurrency)
        self.source_timeout.setValue(preferences.collection.source_timeout)
        validation = preferences.validation
        self.endpoints.setPlainText("\n".join(validation.authorized_endpoints))
        self.test_url.setText(validation.test_url)
        self.expected_status.setText(", ".join(str(code) for code in validation.expected_status))
        self.validate_concurrency.setValue(validation.concurrency)
        self.connect_timeout.setValue(validation.connect_timeout)
        self.attempts.setValue(validation.attempts)
        self.max_tests.setValue(validation.max_tests_per_run)
        self.telegram_dc.setChecked(validation.allow_telegram_dc_checks)
        self.honor_insecure.setChecked(validation.honor_allow_insecure)
        self.lab_mode.setChecked(validation.lab_mode)
        self.confirmed.setChecked(validation.authorization_confirmed)
        self.data_dir.setText(preferences.storage.data_dir)
        self.export_dir.setText(preferences.storage.export_dir)
        self.log_level.setCurrentText(preferences.logging.level)
        self.log_to_file.setChecked(preferences.logging.log_to_file)
        self.theme.setCurrentIndex(max(0, self.theme.findData(preferences.appearance.theme)))

    def collect_preferences(self) -> Preferences:
        """Build a new preferences object from the form (raises ``ValueError`` on bad input)."""
        statuses: list[int] = []
        for part in self.expected_status.text().replace(";", ",").split(","):
            part = part.strip()
            if not part:
                continue
            if not part.isdigit() or not 100 <= int(part) <= 599:
                raise ValueError(f"'{part}' is not a valid HTTP status code.")
            statuses.append(int(part))
        endpoints = [line.strip() for line in self.endpoints.toPlainText().splitlines() if line.strip()]
        data = self._loaded.model_dump()
        data["collection"].update(
            concurrency=self.collect_concurrency.value(), source_timeout=self.source_timeout.value()
        )
        data["validation"].update(
            authorized_endpoints=endpoints,
            test_url=self.test_url.text().strip(),
            expected_status=statuses or [200, 204],
            concurrency=self.validate_concurrency.value(),
            connect_timeout=self.connect_timeout.value(),
            attempts=self.attempts.value(),
            max_tests_per_run=self.max_tests.value(),
            allow_telegram_dc_checks=self.telegram_dc.isChecked(),
            honor_allow_insecure=self.honor_insecure.isChecked(),
            lab_mode=self.lab_mode.isChecked(),
            authorization_confirmed=self.confirmed.isChecked(),
        )
        data["storage"].update(
            data_dir=self.data_dir.text().strip(), export_dir=self.export_dir.text().strip()
        )
        data["logging"].update(level=self.log_level.currentText(), log_to_file=self.log_to_file.isChecked())
        data["appearance"].update(theme=self.theme.currentData())
        return Preferences.model_validate(data)
