"""Local file source (useful for curated lists and offline testing)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from proxyhunter.core.exceptions import SourceError
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext


def _read_bounded(raw_path: str, limit: int) -> tuple[str, str]:
    """Read a file as text, refusing missing or oversized files (runs in a worker thread)."""
    path = Path(raw_path).expanduser()
    if not path.is_file():
        raise SourceError(f"file not found: {path.name}")
    if path.stat().st_size > limit:
        raise SourceError(f"file {path.name} exceeds {limit} bytes")
    return path.name, path.read_text(encoding="utf-8", errors="replace")


class FileSource(BaseSource):
    """Reads a local text file (``path``)."""

    type_name = "file"
    required_fields = ("path",)

    def location(self) -> str:
        return f"file:{Path(self.definition.path or '').name}"

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        name, content = await asyncio.to_thread(
            _read_bounded, self.definition.path or "", ctx.settings.http.max_response_bytes
        )
        return [self.document(content, origin=f"file:{name}")]
