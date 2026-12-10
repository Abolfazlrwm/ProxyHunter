"""Small reusable widgets and formatting helpers."""

from __future__ import annotations

from datetime import UTC, datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget


def parse_time(value: datetime | str | None) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def format_time(value: datetime | str | None, *, empty: str = "Never") -> str:
    """Local time plus a relative hint, e.g. ``2026-12-10 14:05 (3 min ago)``."""
    moment = parse_time(value)
    if moment is None:
        return empty
    local = moment.astimezone()
    seconds = int((datetime.now(UTC) - moment).total_seconds())
    if seconds < 0:
        relative = "just now"
    elif seconds < 60:
        relative = f"{seconds} s ago"
    elif seconds < 3600:
        relative = f"{seconds // 60} min ago"
    elif seconds < 86400:
        relative = f"{seconds // 3600} h ago"
    else:
        relative = f"{seconds // 86400} d ago"
    return f"{local:%Y-%m-%d %H:%M} ({relative})"


def format_latency(value: float | None) -> str:
    return "\u2014" if value is None else f"{value:.0f} ms"


def page_header(title: str, subtitle: str) -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 8)
    layout.setSpacing(2)
    heading = QLabel(title)
    heading.setObjectName("PageTitle")
    sub = QLabel(subtitle)
    sub.setObjectName("PageSubtitle")
    sub.setWordWrap(True)
    layout.addWidget(heading)
    layout.addWidget(sub)
    return box


def notice(text: str, kind: str = "Notice") -> QLabel:
    """A bordered information banner (``Notice``, ``Danger`` or ``Success``)."""
    label = QLabel(text)
    label.setObjectName(kind)
    label.setAccessibleName({"Danger": "Warning", "Success": "Status"}.get(kind, "Notice"))
    label.setWordWrap(True)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


class StatCard(QFrame):
    """A titled number with an optional hint line."""

    def __init__(
        self, title: str, hint: str = "", parent: QWidget | None = None, *, accent: str = ""
    ) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        if accent:
            strip = QFrame()
            strip.setFixedWidth(4)
            strip.setStyleSheet(
                f"background: {accent}; border-top-left-radius: 8px; border-bottom-left-radius: 8px;"
            )
            outer.addWidget(strip)
        body = QWidget()
        outer.addWidget(body, 1)
        layout = QVBoxLayout(body)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(2)
        self.title = QLabel(title)
        self.title.setObjectName("CardTitle")
        self.value = QLabel("\u2014")
        self.value.setObjectName("CardValue")
        self.hint = QLabel(hint)
        self.hint.setObjectName("CardHint")
        self.hint.setWordWrap(True)
        layout.addWidget(self.title)
        layout.addWidget(self.value)
        layout.addWidget(self.hint)

    def set_value(self, value: str, hint: str | None = None) -> None:
        self.value.setText(value)
        if hint is not None:
            self.hint.setText(hint)
