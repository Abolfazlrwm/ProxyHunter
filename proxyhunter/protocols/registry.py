"""Registry mapping URI schemes and protocols to their handlers."""

from __future__ import annotations

import hashlib
import json

from proxyhunter.core.exceptions import ParseError, UnsupportedProtocolError
from proxyhunter.core.models import Protocol, ProxyConfig
from proxyhunter.protocols.base import ProtocolHandler

# Stateless encoder; preserve the exact legacy fingerprint bytes without allocating a new
# encoder on every configuration. No identities or credentials are cached.
_IDENTITY_ENCODER = json.JSONEncoder(ensure_ascii=False)
_TELEGRAM_LINK_SCHEMES = frozenset({"tg", "http", "https"})


class ProtocolRegistry:
    """Dispatches parsing, rendering, validation and fingerprinting by protocol."""

    def __init__(self) -> None:
        self._handlers: dict[Protocol, ProtocolHandler] = {}
        self._schemes: dict[str, ProtocolHandler] = {}

    def register(self, handler: ProtocolHandler, *, replace: bool = False) -> None:
        """Register ``handler`` for its protocol and URI schemes."""
        if handler.protocol in self._handlers and not replace:
            raise ValueError(f"handler for {handler.protocol.value} already registered")
        self._handlers[handler.protocol] = handler
        for scheme in handler.schemes:
            self._schemes[scheme.lower()] = handler

    def handler(self, protocol: Protocol) -> ProtocolHandler:
        """Return the handler for ``protocol``."""
        try:
            return self._handlers[protocol]
        except KeyError as exc:
            raise UnsupportedProtocolError(f"no handler registered for {protocol}") from exc

    @property
    def protocols(self) -> list[Protocol]:
        """Registered protocols."""
        return list(self._handlers)

    @property
    def schemes(self) -> set[str]:
        """Registered URI schemes."""
        return set(self._schemes)

    def parse(self, uri: str) -> ProxyConfig:
        """Parse any supported share link.

        Raises:
            UnsupportedProtocolError: for unknown schemes.
            ParseError: for malformed links.
        """
        from proxyhunter.telegram_proxy.links import is_telegram_link, parse_telegram_link

        text = uri.strip()
        if len(text) > 8192:
            raise ParseError("share link is too long", category="too_long")
        scheme, sep, _ = text.partition("://")
        scheme = scheme.lower()
        handler = self._schemes.get(scheme) if sep else None
        # Only tg:// and http(s)://t.me/ links can be Telegram links; skip that (urlsplit
        # based) check for every other registered scheme - it ran for every parsed link.
        if handler is not None and scheme not in _TELEGRAM_LINK_SCHEMES:
            return handler.parse(text)
        if is_telegram_link(text):
            return parse_telegram_link(text)
        if not sep:
            raise ParseError("not a URI")
        if handler is None:
            raise UnsupportedProtocolError(f"unsupported scheme {scheme!r}")
        return handler.parse(text)

    def validate(self, config: ProxyConfig) -> None:
        """Run the protocol specific structural validation."""
        self.handler(config.protocol).validate(config)

    def parse_and_validate(self, uri: str) -> ProxyConfig:
        """Parse and validate ``uri``."""
        config = self.parse(uri)
        self.validate(config)
        return config

    def to_uri(self, config: ProxyConfig) -> str:
        """Render the canonical share link for ``config``."""
        return self.handler(config.protocol).to_uri(config)

    def fingerprint(self, config: ProxyConfig) -> str:
        """Stable SHA-256 fingerprint of the proxy identity (remarks excluded)."""
        identity = self.handler(config.protocol).identity(config)
        material = _IDENTITY_ENCODER.encode([config.protocol.value, *map(str, identity)])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


def create_default_registry() -> ProtocolRegistry:
    """Registry with every built-in protocol handler."""
    from proxyhunter.protocols.http_proxy import HttpProxyHandler, HttpsProxyHandler
    from proxyhunter.protocols.shadowsocks import ShadowsocksHandler
    from proxyhunter.protocols.socks5 import Socks5Handler
    from proxyhunter.protocols.trojan import TrojanHandler
    from proxyhunter.protocols.vless import VLESSHandler
    from proxyhunter.protocols.vmess import VMessHandler
    from proxyhunter.telegram_proxy.handler import MTProtoHandler

    registry = ProtocolRegistry()
    for handler in (
        VMessHandler(),
        VLESSHandler(),
        TrojanHandler(),
        ShadowsocksHandler(),
        Socks5Handler(),
        HttpProxyHandler(),
        HttpsProxyHandler(),
        MTProtoHandler(),
    ):
        registry.register(handler)
    return registry
