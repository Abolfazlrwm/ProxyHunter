"""Discovery of Telegram proxy links in free text and HTML."""

from __future__ import annotations

import html
import re

TELEGRAM_LINK_RE = re.compile(
    r"(?i)(?:tg://(?:proxy|socks)|https?://(?:www\.)?(?:t|telegram)\.(?:me|dog)/(?:proxy|socks))"
    r"\?[^\s<>\"'`\\]+"
)


def find_telegram_links(text: str) -> list[str]:
    """Return Telegram proxy links found in ``text`` (HTML entities are decoded)."""
    decoded = html.unescape(text)
    links: list[str] = []
    seen: set[str] = set()
    for match in TELEGRAM_LINK_RE.finditer(decoded):
        link = match.group(0).rstrip(".,;:!?)]}")
        if link not in seen:
            seen.add(link)
            links.append(link)
    return links
