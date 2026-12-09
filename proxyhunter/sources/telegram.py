"""Public Telegram channel source.

Uses Telegram's official public web preview ``https://t.me/s/<channel>``, which is
available without authentication for *public* channels only. Private channels,
groups and anything requiring login are never accessed. Older posts are fetched
with the ``?before=<post id>`` pagination parameter (bounded by ``pages``).
"""

from __future__ import annotations

import re

from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext

_CHANNEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
_POST_ID_RE = re.compile(r'data-post="[A-Za-z0-9_]+/(\d+)"')
_CHANNEL_URL_RE = re.compile(r"^(?:https?://)?(?:www\.)?(?:t|telegram)\.me/(?:s/)?([A-Za-z0-9_]+)/?$")
MAX_PAGE_BYTES = 5 * 1024 * 1024


def normalize_channel(value: str) -> str:
    """Accept ``name``, ``@name`` or ``https://t.me/name`` and return ``name``."""
    text = value.strip()
    match = _CHANNEL_URL_RE.match(text)
    if match:
        text = match.group(1)
    return text.lstrip("@")


class TelegramChannelSource(BaseSource):
    """Messages of a public Telegram channel (``channel``, ``pages``)."""

    type_name = "telegram"
    required_fields = ("channel",)

    def validate(self) -> None:
        channel = normalize_channel(self.definition.channel or "")
        if not _CHANNEL_RE.match(channel):
            raise ConfigurationError(f"source {self.name!r}: invalid public channel name")
        self.channel = channel

    def location(self) -> str:
        return f"t.me/s/{self.channel}"

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        documents: list[RawDocument] = []
        before: int | None = None
        for _page in range(self.definition.pages):
            url = f"https://t.me/s/{self.channel}" + (f"?before={before}" if before else "")
            response = await ctx.http.get(url, max_bytes=MAX_PAGE_BYTES)
            page = response.text()
            hint = "html" if self.definition.format == "auto" else self.definition.format
            documents.append(self.document(page, origin=url, format_hint=hint))
            post_ids = [int(value) for value in _POST_ID_RE.findall(page)]
            if not post_ids:
                break
            oldest = min(post_ids)
            if oldest <= 1 or (before is not None and oldest >= before):
                break
            before = oldest
        return documents
