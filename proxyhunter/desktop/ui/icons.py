"""Minimal line icons (inline SVG, rendered with QtSvg) that follow the theme colours."""

from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, QSize, Qt
from PySide6.QtGui import QIcon, QImage, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_FRAME = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" '
    'stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">{body}</svg>'
)
_SHAPES: dict[str, tuple[str, ...]] = {
    "dashboard": (
        '<rect x="3" y="3" width="7.5" height="9" rx="1.6"/>',
        '<rect x="13.5" y="3" width="7.5" height="5" rx="1.6"/>',
        '<rect x="13.5" y="11" width="7.5" height="10" rx="1.6"/>',
        '<rect x="3" y="15" width="7.5" height="6" rx="1.6"/>',
    ),
    "collect": (
        '<path d="M12 3v12"/>',
        '<path d="M7 10l5 5 5-5"/>',
        '<path d="M4 17v2.5A1.5 1.5 0 0 0 5.5 21h13a1.5 1.5 0 0 0 1.5-1.5V17"/>',
    ),
    "proxies": (
        '<path d="M9 6h11"/>',
        '<path d="M9 12h11"/>',
        '<path d="M9 18h11"/>',
        '<circle cx="4.5" cy="6" r="1.2"/>',
        '<circle cx="4.5" cy="12" r="1.2"/>',
        '<circle cx="4.5" cy="18" r="1.2"/>',
    ),
    "validation": (
        '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.3-7.5 9.5-4.3-1.2-7.5-4.9-7.5-9.5V6z"/>',
        '<path d="M8.5 12l2.5 2.5 4.5-5"/>',
    ),
    "export": (
        '<path d="M12 15V3"/>',
        '<path d="M7 8l5-5 5 5"/>',
        '<path d="M4 17v2.5A1.5 1.5 0 0 0 5.5 21h13a1.5 1.5 0 0 0 1.5-1.5V17"/>',
    ),
    "settings": (
        '<path d="M4 6h9"/>',
        '<path d="M17 6h3"/>',
        '<circle cx="15" cy="6" r="2"/>',
        '<path d="M4 12h3"/>',
        '<path d="M11 12h9"/>',
        '<circle cx="9" cy="12" r="2"/>',
        '<path d="M4 18h11"/>',
        '<path d="M19 18h1"/>',
        '<circle cx="17" cy="18" r="2"/>',
    ),
    "about": (
        '<circle cx="12" cy="12" r="9"/>',
        '<path d="M12 11v5.5"/>',
        '<path d="M12 7.5h.01"/>',
    ),
    "refresh": (
        '<path d="M20 11a8 8 0 0 0-14.3-4.9L4 8"/>',
        '<path d="M4 3v5h5"/>',
        '<path d="M4 13a8 8 0 0 0 14.3 4.9L20 16"/>',
        '<path d="M20 21v-5h-5"/>',
    ),
    "import": (
        '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/>',
        '<path d="M14 3v5h5"/>',
        '<path d="M12 11v6"/>',
        '<path d="M9 14l3 3 3-3"/>',
    ),
    "play": ('<path d="M7 4.5v15l12-7.5z"/>',),
    "stop": ('<rect x="6" y="6" width="12" height="12" rx="2"/>',),
    "lab": (
        '<path d="M9 3h6"/>',
        '<path d="M10 3v6L4.5 18.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3"/>',
        '<path d="M7.5 15h9"/>',
    ),
}
PATHS = {name: "".join(shapes) for name, shapes in _SHAPES.items()}


def svg(name: str, color: str) -> bytes:
    return _FRAME.format(color=color, body=PATHS[name]).encode("utf-8")


def pixmap(name: str, color: str, size: int = 18, ratio: float = 2.0) -> QPixmap:
    """Render icon ``name`` in ``color`` (high-DPI aware)."""
    renderer = QSvgRenderer(QByteArray(svg(name, color)))
    side = int(size * ratio)
    image = QImage(side, side, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, side, side))
    painter.end()
    result = QPixmap.fromImage(image)
    result.setDevicePixelRatio(ratio)
    return result


def icon(name: str, color: str, *, selected_color: str = "#ffffff", size: int = 18) -> QIcon:
    """Icon with a separate colour for the selected / active state."""
    result = QIcon()
    result.addPixmap(pixmap(name, color, size), QIcon.Mode.Normal)
    result.addPixmap(pixmap(name, selected_color, size), QIcon.Mode.Selected)
    result.addPixmap(pixmap(name, selected_color, size), QIcon.Mode.Active)
    return result


ICON_SIZE = QSize(18, 18)
