"""Static dashboard assets (served by the API at ``/dashboard`` or hosted statically)."""

from pathlib import Path

STATIC_DIR = Path(__file__).resolve().parent / "static"

__all__ = ["STATIC_DIR"]
