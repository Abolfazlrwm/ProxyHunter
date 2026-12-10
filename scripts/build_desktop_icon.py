"""Render the project favicon (SVG) into the desktop icon resources.

Writes ``proxyhunter.png`` (256 px) and a multi-size ``proxyhunter.ico`` with PNG-encoded
entries (supported by Windows Vista and later). Requires only PySide6:

    python scripts/build_desktop_icon.py
"""

from __future__ import annotations

import struct
from pathlib import Path

from PySide6.QtCore import QBuffer, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "proxyhunter" / "dashboard" / "static" / "favicon.svg"
OUT = ROOT / "proxyhunter" / "desktop" / "resources"
SIZES = (16, 24, 32, 48, 64, 128, 256)


def render_png(renderer: QSvgRenderer, size: int) -> bytes:
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter)
    painter.end()
    buffer = QBuffer()
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(buffer.data())


def build_ico(images: dict[int, bytes]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(images))
    entries = b""
    payload = b""
    offset = 6 + 16 * len(images)
    for size, png in images.items():
        dimension = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(png), offset)
        payload += png
        offset += len(png)
    return header + entries + payload


def main() -> None:
    app = QGuiApplication(["build_desktop_icon", "-platform", "offscreen"])
    renderer = QSvgRenderer(str(SVG))
    if not renderer.isValid():
        raise SystemExit(f"cannot render {SVG}")
    images = {size: render_png(renderer, size) for size in SIZES}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "proxyhunter.png").write_bytes(images[256])
    (OUT / "proxyhunter.ico").write_bytes(build_ico(images))
    del app
    print(f"wrote {OUT / 'proxyhunter.ico'} and {OUT / 'proxyhunter.png'}")


if __name__ == "__main__":
    main()
