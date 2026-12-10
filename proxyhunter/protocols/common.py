"""Helpers shared by protocol parsers and clients."""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Mapping
from urllib.parse import parse_qsl, quote, unquote

from proxyhunter.core.exceptions import ConfigValidationError, ParseError, SecurityPolicyError
from proxyhunter.core.security import normalize_hostname, parse_ip
from proxyhunter.core.utils import sanitize_text

_TRUE_VALUES = {"1", "true", "yes", "on"}
_UNSAFE_HEADER_CHARS = re.compile(r"[\r\n\x00]")
_CANONICAL_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
_ZERO_UUID = uuid.UUID(int=0)


def parse_port(value: object) -> int:
    """Parse a TCP port number.

    Raises:
        ParseError: if the value is not an integer in ``1..65535``.
    """
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ParseError(f"invalid port {value!r}", category="port") from exc
    if not 1 <= port <= 65535:
        raise ParseError(f"port {port} out of range", category="port")
    return port


def normalize_host(host: str) -> str:
    """Normalise a configuration host (lowercase, IDNA, IPv6 canonical form)."""
    if not host:
        raise ParseError("missing host", category="host")
    try:
        return normalize_hostname(host)
    except SecurityPolicyError as exc:
        raise ParseError(str(exc), category="host") from exc


def format_host(host: str) -> str:
    """Wrap IPv6 literals in brackets for use in URIs."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def parse_bool(value: object) -> bool:
    """Interpret common truthy string representations."""
    return str(value).strip().lower() in _TRUE_VALUES


def parse_query(query: str) -> dict[str, str]:
    """Parse a query string, keeping the first value of each key."""
    result: dict[str, str] = {}
    for key, value in parse_qsl(query, keep_blank_values=True):
        result.setdefault(key, value)
    return result


def _quote_query_component(value: str) -> str:
    # Most protocol names, keys and enum values consist entirely of safe ASCII.
    # Never memoize user input: an unbounded cache could retain credentials.
    return value if value.isascii() and value.isalnum() else quote(value, safe="")


def encode_query(params: Mapping[str, object | None]) -> str:
    """Build a deterministic query string (sorted keys, empty values dropped)."""
    items = []
    for key in sorted(params):
        value = params[key]
        if value is None or value == "":
            continue
        items.append(f"{_quote_query_component(key)}={_quote_query_component(str(value))}")
    return "&".join(items)


def decode_remark(fragment: str) -> str:
    """Decode and sanitise a share-link fragment used as a remark."""
    return sanitize_text(unquote(fragment), max_length=120)


def encode_remark(remark: str) -> str:
    """Percent-encode a remark for the fragment component."""
    return quote(remark, safe="") if remark else ""


def split_alpn(value: str | None) -> tuple[str, ...]:
    """Split a comma separated ALPN list."""
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


def check_header_value(value: str | None, field_name: str) -> None:
    """Reject values that could inject HTTP headers when used in requests.

    Raises:
        ConfigValidationError: if the value contains CR, LF or NUL or is too long.
    """
    if value is None:
        return
    if _UNSAFE_HEADER_CHARS.search(value) or len(value) > 2048:
        raise ConfigValidationError(
            f"{field_name} contains forbidden characters or is too long", category="transport"
        )


def normalize_uuid(value: str) -> str:
    """Return the canonical UUID string used by VMess/VLESS.

    Xray accepts any 1-30 byte string as an ID and maps it to a UUIDv5 with the
    all-zero namespace; this function applies the same mapping.

    Raises:
        ConfigValidationError: for empty or over-long non-UUID identifiers.
    """
    text = value.strip()
    if _CANONICAL_UUID.fullmatch(text):
        return text
    try:
        return str(uuid.UUID(text))
    except ValueError:
        pass
    if not 1 <= len(text.encode("utf-8")) <= 30:
        raise ConfigValidationError("invalid UUID", category="credentials")
    return str(uuid.uuid5(_ZERO_UUID, text))


def encode_socks_address(host: str, port: int) -> bytes:
    """SOCKS5 style address (also used by Trojan and Shadowsocks)."""
    ip = parse_ip(host)
    port_bytes = port.to_bytes(2, "big")
    if isinstance(ip, ipaddress.IPv4Address):
        return b"\x01" + ip.packed + port_bytes
    if isinstance(ip, ipaddress.IPv6Address):
        return b"\x04" + ip.packed + port_bytes
    encoded = host.encode("idna")
    if len(encoded) > 255:
        raise ConfigValidationError("domain name too long", category="host")
    return b"\x03" + bytes([len(encoded)]) + encoded + port_bytes


def encode_v2ray_address(host: str, port: int) -> bytes:
    """VMess / VLESS address encoding: port first, then type (1=IPv4, 2=domain, 3=IPv6)."""
    ip = parse_ip(host)
    port_bytes = port.to_bytes(2, "big")
    if isinstance(ip, ipaddress.IPv4Address):
        return port_bytes + b"\x01" + ip.packed
    if isinstance(ip, ipaddress.IPv6Address):
        return port_bytes + b"\x03" + ip.packed
    encoded = host.encode("idna")
    if len(encoded) > 255:
        raise ConfigValidationError("domain name too long", category="host")
    return port_bytes + b"\x02" + bytes([len(encoded)]) + encoded
