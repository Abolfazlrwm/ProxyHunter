"""Non-blocking toast notifications shown in the bottom-right corner of the window."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, Qt, QTimer
from PySide6.QtWidgets import QFrame, QGraphicsOpacityEffect, QHBoxLayout, QLabel, QWidget

KINDS = {"success": "#16a34a", "error": "#dc2626", "info": "#2f6fed", "warning": "#d97706"}


class Toast(QFrame):
    """A message that fades out after ``duration_ms`` (click to dismiss)."""

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setObjectName("Toast")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 16, 10)
        self.accent = QFrame()
        self.accent.setFixedWidth(4)
        self.label = QLabel()
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.label.setWordWrap(True)
        self.label.setMaximumWidth(380)
        layout.addWidget(self.accent)
        layout.addWidget(self.label, 1)
        self.effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.effect)
        self.fade = QPropertyAnimation(self.effect, b"opacity", self)
        self.fade.setDuration(350)
        self.fade.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.fade.finished.connect(self._after_fade)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.dismiss)
        self.hide()

    def show_message(self, text: str, kind: str = "info", duration_ms: int = 4500) -> None:
        self.accent.setStyleSheet(f"background: {KINDS.get(kind, KINDS['info'])}; border-radius: 2px;")
        self.label.setText(text)
        self.kind = kind
        self.adjustSize()
        self.reposition()
        self.fade.stop()
        self.effect.setOpacity(1.0)
        self.show()
        self.raise_()
        self.timer.start(duration_ms)

    def reposition(self) -> None:
        parent = self.parentWidget()
        if parent is None:
            return
        margin = 18
        self.move(parent.width() - self.width() - margin, parent.height() - self.height() - margin - 26)

    def dismiss(self) -> None:
        self.fade.stop()
        self.fade.setStartValue(self.effect.opacity())
        self.fade.setEndValue(0.0)
        self.fade.start()

    def _after_fade(self) -> None:
        if self.effect.opacity() <= 0.01:
            self.hide()

    def mousePressEvent(self, _event: object) -> None:
        self.timer.stop()
        self.dismiss()
