"""Parsing and generation of Telegram proxy links.

Supported forms::

    tg://proxy?server=HOST&port=PORT&secret=SECRET
    https://t.me/proxy?server=HOST&port=PORT&secret=SECRET
    tg://socks?server=HOST&port=PORT[&user=USER&pass=PASS]
    https://t.me/socks?server=HOST&port=PORT[&user=USER&pass=PASS]

MTProto secrets may be hex or base64(url) encoded:

* 16 bytes                    - simple (classic) secret
* ``0xdd`` + 16 bytes         - secure mode (random padding)
* ``0xee`` + 16 bytes + domain - fake-TLS mode with the emulated domain
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import parse_qsl, quote, urlsplit

from proxyhunter.core.exceptions import ParseError, SecurityPolicyError
from proxyhunter.core.models import Protocol, ProxyConfig
from proxyhunter.core.security import normalize_hostname
from proxyhunter.core.utils import b64decode_any
from proxyhunter.protocols.common import normalize_host, parse_port

TELEGRAM_HOSTS = frozenset({"t.me", "www.t.me", "telegram.me", "www.telegram.me", "telegram.dog"})
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
MAX_FAKE_TLS_DOMAIN = 222


class SecretType(StrEnum):
    """MTProto proxy secret modes."""

    SIMPLE = "simple"
    SECURE = "secure"
    FAKE_TLS = "fake_tls"


@dataclass(frozen=True, slots=True)
class MTProtoSecret:
    """Decoded MTProto proxy secret."""

    key: bytes
    kind: SecretType
    domain: str | None = None

    @classmethod
    def parse(cls, value: str) -> MTProtoSecret:
        """Decode a hex or base64 secret.

        Raises:
            ParseError: if the secret is malformed.
        """
        text = (value or "").strip()
        if not text:
            raise ParseError("empty MTProto secret", category="credentials")
        if _HEX_RE.match(text) and len(text) % 2 == 0:
            raw = bytes.fromhex(text)
        else:
            try:
                raw = b64decode_any(text)
            except ValueError as exc:
                raise ParseError("MTProto secret is neither hex nor base64", category="credentials") from exc
        return cls.from_bytes(raw)

    @classmethod
    def from_bytes(cls, raw: bytes) -> MTProtoSecret:
        """Interpret raw secret bytes."""
        if len(raw) == 16:
            return cls(raw, SecretType.SIMPLE)
        if len(raw) == 17 and raw[0] == 0xDD:
            return cls(raw[1:], SecretType.SECURE)
        if len(raw) > 17 and raw[0] == 0xEE:
            try:
                domain = normalize_hostname(raw[17:].decode("ascii"))
            except (UnicodeDecodeError, SecurityPolicyError) as exc:
                raise ParseError("invalid fake-TLS domain in MTProto secret", category="credentials") from exc
            if len(domain) > MAX_FAKE_TLS_DOMAIN:
                raise ParseError("fake-TLS domain is too long", category="credentials")
            return cls(raw[1:17], SecretType.FAKE_TLS, domain)
        raise ParseError("unsupported MTProto secret format", category="credentials")

    def to_hex(self) -> str:
        """Canonical lowercase hex representation (as used in ``tg://`` links)."""
        if self.kind is SecretType.SIMPLE:
            return self.key.hex()
        if self.kind is SecretType.SECURE:
            return "dd" + self.key.hex()
        return "ee" + self.key.hex() + (self.domain or "").encode("ascii").hex()

    @property
    def proto_tag(self) -> bytes:
        """Transport tag: intermediate for simple secrets, padded intermediate otherwise."""
        return b"\xee\xee\xee\xee" if self.kind is SecretType.SIMPLE else b"\xdd\xdd\xdd\xdd"


def _query(query: str) -> dict[str, str]:
    result: dict[str, str] = {}
    # Preserve literal '+' (standard base64 secrets) instead of decoding it as a space.
    for key, value in parse_qsl(query.replace("+", "%2B"), keep_blank_values=True):
        result.setdefault(key.lower(), value.strip())
    return result


def is_telegram_link(uri: str) -> bool:
    """Return ``True`` for ``tg://proxy|socks`` and ``https://t.me/proxy|socks`` links."""
    try:
        parts = urlsplit(uri.strip())
    except ValueError:
        return False
    scheme = parts.scheme.lower()
    if scheme == "tg":
        return (parts.netloc or parts.path.strip("/")).lower() in {"proxy", "socks"}
    if scheme in {"http", "https"} and (parts.hostname or "").lower() in TELEGRAM_HOSTS:
        return parts.path.strip("/").lower() in {"proxy", "socks"}
    return False


def parse_telegram_link(uri: str) -> ProxyConfig:
    """Parse a Telegram proxy link into a :class:`ProxyConfig`.

    Raises:
        ParseError: if the link is not a valid Telegram proxy link.
    """
    try:
        parts = urlsplit(uri.strip())
    except ValueError as exc:
        raise ParseError(f"malformed Telegram link: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme == "tg":
        kind = (parts.netloc or parts.path.strip("/")).lower()
    elif scheme in {"http", "https"} and (parts.hostname or "").lower() in TELEGRAM_HOSTS:
        kind = parts.path.strip("/").lower()
    else:
        raise ParseError("not a Telegram proxy link")
    params = _query(parts.query)
    server = params.get("server", "")
    if not server:
        raise ParseError("Telegram proxy link without server", category="host")
    host = normalize_host(server)
    port = parse_port(params.get("port", ""))
    if kind == "proxy":
        secret = MTProtoSecret.parse(params.get("secret", ""))
        extra = {"secret_type": secret.kind.value}
        if secret.domain:
            extra["fake_tls_domain"] = secret.domain
        return ProxyConfig(
            protocol=Protocol.MTPROTO,
            host=host,
            port=port,
            secret=secret.to_hex(),
            is_telegram=True,
            extra=extra,
        )
    if kind == "socks":
        user = params.get("user") or None
        return ProxyConfig(
            protocol=Protocol.SOCKS5,
            host=host,
            port=port,
            username=user,
            password=params.get("pass", "") if user else None,
            is_telegram=True,
        )
    raise ParseError(f"unsupported Telegram link type {kind!r}")


def _prefix(style: str, kind: str) -> str:
    return f"tg://{kind}?" if style == "tg" else f"https://t.me/{kind}?"


def build_mtproto_link(config: ProxyConfig, style: str = "tg") -> str:
    """Render an MTProto proxy link."""
    secret = MTProtoSecret.parse(config.secret or "").to_hex()
    return f"{_prefix(style, 'proxy')}server={quote(config.host, safe='')}&port={config.port}&secret={secret}"


def build_socks_link(config: ProxyConfig, style: str = "tg") -> str:
    """Render a Telegram SOCKS5 proxy link."""
    link = f"{_prefix(style, 'socks')}server={quote(config.host, safe='')}&port={config.port}"
    if config.username:
        link += f"&user={quote(config.username, safe='')}&pass={quote(config.password or '', safe='')}"
    return link


def build_telegram_link(config: ProxyConfig, style: str = "tg") -> str:
    """Render the Telegram link for an MTProto or SOCKS5 configuration."""
    if config.protocol is Protocol.MTPROTO:
        return build_mtproto_link(config, style)
    if config.protocol is Protocol.SOCKS5:
        return build_socks_link(config, style)
    raise ValueError(f"{config.protocol.value} cannot be shared as a Telegram link")
