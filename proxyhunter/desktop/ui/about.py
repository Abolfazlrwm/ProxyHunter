"""About page."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget

from proxyhunter.desktop import APP_NAME
from proxyhunter.desktop.ui.widgets import notice, page_header

PROJECT_URL = "https://github.com/Abolfazlrwm/ProxyHunter"


class AboutPage(QWidget):
    def __init__(self, versions: dict[str, str], data_dir: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.addWidget(
            page_header(APP_NAME, f"Version {versions['desktop']} (ProxyHunter core {versions['core']})")
        )
        text = QLabel(
            "ProxyHunter Desktop collects public proxy configurations from public sources, validates "
            "them, scores them and lets you export the results locally. It runs entirely on this "
            "computer: there are no accounts, no telemetry and no automatic uploads."
        )
        text.setWordWrap(True)
        layout.addWidget(text)
        link = QLabel(f'Project and documentation: <a href="{PROJECT_URL}">{PROJECT_URL}</a>')
        link.setTextFormat(Qt.TextFormat.RichText)
        link.setOpenExternalLinks(True)
        layout.addWidget(link)
        self.data_label = QLabel(f"Data folder: {data_dir}")
        self.data_label.setTextFormat(Qt.TextFormat.PlainText)
        self.data_label.setObjectName("Muted")
        self.data_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.data_label)
        layout.addWidget(QLabel("License: MIT"))
        layout.addWidget(
            notice(
                "Public proxies are untrusted. Operators can monitor, log or modify traffic. Never send "
                "passwords or personal data through a proxy you do not control. Use ProxyHunter only "
                "with sources and endpoints you are permitted to access and test."
            )
        )
        layout.addStretch(1)

    def set_data_dir(self, data_dir: str) -> None:
        self.data_label.setText(f"Data folder: {data_dir}")
