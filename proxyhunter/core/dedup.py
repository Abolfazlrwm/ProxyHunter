"""Duplicate detection across sources.

Two configurations are duplicates when the protocol handler's ``identity`` matches
(endpoint, credentials and transport); remarks and link formatting are ignored, so
``socks5://1.2.3.4:1080`` and ``tg://socks?server=1.2.3.4&port=1080`` collapse into
one record that remembers every source it was seen in.
"""

from __future__ import annotations

from datetime import datetime

from proxyhunter.core.models import DiscoveredConfig, ProxyConfig
from proxyhunter.protocols.registry import ProtocolRegistry


def _merge_expiry(current: datetime | None, new: datetime | None) -> datetime | None:
    if current is None:
        return new
    if new is None:
        return current
    return max(current, new)


class Deduplicator:
    """Accumulates discovered configurations keyed by fingerprint."""

    def __init__(self, registry: ProtocolRegistry) -> None:
        self.registry = registry
        self._items: dict[str, DiscoveredConfig] = {}
        self.duplicates = 0

    def __len__(self) -> int:
        return len(self._items)

    def add(
        self,
        config: ProxyConfig,
        source: str,
        seen_at: datetime,
        expires_at: datetime | None = None,
    ) -> bool:
        """Add ``config`` found in ``source``; returns ``True`` if it was new."""
        fingerprint = self.registry.fingerprint(config)
        existing = self._items.get(fingerprint)
        if existing is None:
            self._items[fingerprint] = DiscoveredConfig(
                config=config,
                fingerprint=fingerprint,
                uri=self.registry.to_uri(config),
                sources={source},
                first_seen=seen_at,
                expires_at=expires_at,
            )
            return True
        self.duplicates += 1
        existing.sources.add(source)
        if config.is_telegram and not existing.config.is_telegram:
            existing.config.is_telegram = True
        if not existing.config.remark and config.remark:
            existing.config.remark = config.remark
        existing.expires_at = _merge_expiry(existing.expires_at, expires_at)
        return False

    def results(self) -> list[DiscoveredConfig]:
        """All unique configurations in discovery order."""
        return list(self._items.values())
