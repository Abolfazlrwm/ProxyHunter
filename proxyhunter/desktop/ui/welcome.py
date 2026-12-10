"""First-run welcome dialog."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget

from proxyhunter.desktop import APP_NAME, __version__
from proxyhunter.desktop.paths import icon_file

STEPS = (
    ("1", "Collect", "Fetch the bundled public lists, or import a file of share links you already have."),
    ("2", "Browse", "Search, filter and sort everything locally. Credentials are never displayed."),
    (
        "3",
        "Validate",
        "Test only what you are allowed to test - or use the free local lab mode with your own server.",
    ),
    ("4", "Export", "Write verified JSON, CSV, share-link or subscription files. Nothing is uploaded."),
)


class WelcomeDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"Welcome to {APP_NAME}")
        self.setModal(True)
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 22, 26, 18)
        layout.setSpacing(12)
        header = QHBoxLayout()
        icon = icon_file("proxyhunter.png")
        if icon is not None:
            logo = QLabel()
            logo.setPixmap(
                QPixmap(str(icon)).scaled(
                    56, 56, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
                )
            )
            header.addWidget(logo)
        titles = QVBoxLayout()
        title = QLabel(APP_NAME)
        title.setObjectName("PageTitle")
        subtitle = QLabel(f"Version {__version__} \u00b7 MVP preview \u00b7 runs entirely on this computer")
        subtitle.setObjectName("PageSubtitle")
        titles.addWidget(title)
        titles.addWidget(subtitle)
        header.addLayout(titles, 1)
        layout.addLayout(header)
        for number, name, text in STEPS:
            row = QHBoxLayout()
            badge = QLabel(number)
            badge.setObjectName("StepBadge")
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge.setFixedSize(28, 28)
            label = QLabel(f"<b>{name}</b> \u2014 {text}")
            label.setWordWrap(True)
            row.addWidget(badge, alignment=Qt.AlignmentFlag.AlignTop)
            row.addWidget(label, 1)
            layout.addLayout(row)
        warning = QLabel(
            "Public proxies are untrusted: their operators can see and modify your traffic. "
            "Never send passwords or personal data through a proxy you do not control."
        )
        warning.setObjectName("Notice")
        warning.setWordWrap(True)
        layout.addWidget(warning)
        bottom = QHBoxLayout()
        self.dont_show = QCheckBox("Don't show this again")
        self.dont_show.setChecked(True)
        start = QPushButton("Get started")
        start.setObjectName("Primary")
        start.setDefault(True)
        start.clicked.connect(self.accept)
        bottom.addWidget(self.dont_show)
        bottom.addStretch(1)
        bottom.addWidget(start)
        layout.addLayout(bottom)
