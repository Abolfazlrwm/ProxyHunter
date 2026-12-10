"""Lightweight QPainter charts (no extra dependencies)."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPaintEvent, QPen
from PySide6.QtWidgets import QSizePolicy, QWidget

SERIES_COLORS = (
    "#2f6fed",
    "#8b5cf6",
    "#06b6d4",
    "#10b981",
    "#f59e0b",
    "#ef4444",
    "#ec4899",
    "#64748b",
)


@dataclass(slots=True)
class Slice:
    label: str
    value: int
    color: str


class DonutChart(QWidget):
    """Donut with a centre total and a legend (label, value, share)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.slices: list[Slice] = []
        self.center_caption = "total"
        self.text_color = QColor("#1d2230")
        self.muted_color = QColor("#5f6878")
        self.track_color = QColor("#e7eaf0")
        self.setMinimumSize(QSize(300, 190))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def set_palette_colors(self, text: str, muted: str, track: str) -> None:
        self.text_color, self.muted_color, self.track_color = QColor(text), QColor(muted), QColor(track)
        self.update()

    def set_slices(self, slices: list[Slice]) -> None:
        self.slices = [item for item in slices if item.value > 0]
        self.setAccessibleDescription(
            ", ".join(f"{item.label}: {item.value}" for item in self.slices) or "No data"
        )
        self.update()

    @property
    def total(self) -> int:
        return sum(item.value for item in self.slices)

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        height = self.height()
        diameter = max(60, min(height - 20, int(self.width() * 0.45)))
        ring = max(12, diameter // 7)
        box = QRectF(10 + ring / 2, (height - diameter) / 2 + ring / 2, diameter - ring, diameter - ring)
        pen = QPen(self.track_color, ring)
        pen.setCapStyle(Qt.PenCapStyle.FlatCap)
        painter.setPen(pen)
        painter.drawEllipse(box)
        total = self.total
        start = 90 * 16
        for item in self.slices:
            span = -round(360 * 16 * item.value / total) if total else 0
            pen.setColor(QColor(item.color))
            painter.setPen(pen)
            painter.drawArc(box, start, span)
            start += span
        big = QFont(self.font())
        big.setPointSizeF(self.font().pointSizeF() * 1.6)
        big.setBold(True)
        painter.setFont(big)
        painter.setPen(self.text_color)
        painter.drawText(box.adjusted(0, -10, 0, -10), Qt.AlignmentFlag.AlignCenter, f"{total:,}")
        small = QFont(self.font())
        small.setPointSizeF(self.font().pointSizeF() * 0.85)
        painter.setFont(small)
        painter.setPen(self.muted_color)
        painter.drawText(box.adjusted(0, 22, 0, 22), Qt.AlignmentFlag.AlignCenter, self.center_caption)

        x = 10 + diameter + 18
        row = 22
        y = max(8, (height - row * len(self.slices)) / 2)
        painter.setFont(self.font())
        for item in self.slices:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(item.color))
            painter.drawRoundedRect(QRectF(x, y + 5, 10, 10), 3, 3)
            painter.setPen(self.text_color)
            painter.drawText(QRectF(x + 18, y, 120, row), Qt.AlignmentFlag.AlignVCenter, item.label)
            share = 100 * item.value / total if total else 0
            painter.setPen(self.muted_color)
            painter.drawText(
                QRectF(x + 120, y, max(60, self.width() - x - 130), row),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight,
                f"{item.value:,}  \u00b7  {share:.1f} %",
            )
            y += row
        if not self.slices:
            painter.setPen(self.muted_color)
            painter.drawText(
                QRectF(x, 0, self.width() - x, height), Qt.AlignmentFlag.AlignVCenter, "No data yet"
            )
        painter.end()


class StackedBar(QWidget):
    """Horizontal 100 % bar with a wrapped legend below it."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.slices: list[Slice] = []
        self.text_color = QColor("#1d2230")
        self.track_color = QColor("#e7eaf0")
        self.setMinimumHeight(74)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def set_palette_colors(self, text: str, track: str) -> None:
        self.text_color, self.track_color = QColor(text), QColor(track)
        self.update()

    def set_slices(self, slices: list[Slice]) -> None:
        self.slices = slices
        self.setAccessibleDescription(", ".join(f"{item.label}: {item.value}" for item in slices))
        self.update()

    def paintEvent(self, _event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = self.width() - 4
        bar = QRectF(2, 4, width, 14)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self.track_color)
        painter.drawRoundedRect(bar, 7, 7)
        total = sum(item.value for item in self.slices)
        x = bar.left()
        painter.save()
        path = QPainterPath()
        path.addRoundedRect(QRectF(bar), 7, 7)
        painter.setClipPath(path)
        for item in self.slices:
            if not total or not item.value:
                continue
            span = width * item.value / total
            painter.setBrush(QColor(item.color))
            painter.drawRect(QRectF(x, bar.top(), span, bar.height()))
            x += span
        painter.restore()
        lx, ly = 2.0, 30.0
        for item in self.slices:
            text = f"{item.label} {item.value:,}"
            advance = painter.fontMetrics().horizontalAdvance(text) + 34
            if lx + advance > width and lx > 2:
                lx, ly = 2.0, ly + 22
            painter.setBrush(QColor(item.color))
            painter.drawRoundedRect(QRectF(lx, ly + 4, 10, 10), 3, 3)
            painter.setPen(self.text_color)
            painter.drawText(QRectF(lx + 16, ly, advance, 18), Qt.AlignmentFlag.AlignVCenter, text)
            painter.setPen(Qt.PenStyle.NoPen)
            lx += advance
        painter.end()
