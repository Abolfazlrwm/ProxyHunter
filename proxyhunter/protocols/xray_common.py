"""Shared handling of Xray/V2Ray share-link parameters (VLESS, Trojan, VMess AEAD links)."""

from __future__ import annotations

from urllib.parse import unquote, urlsplit

from proxyhunter.core.exceptions import ParseError
from proxyhunter.core.models import ProxyConfig
from proxyhunter.protocols.base import UDP_NETWORKS, Capability, CapabilityInfo
from proxyhunter.protocols.common import (
    encode_query,
    normalize_host,
    parse_bool,
    parse_port,
    parse_query,
    split_alpn,
)

_KNOWN_KEYS = {
    "type",
    "network",
    "net",
    "security",
    "sni",
    "peer",
    "servername",
    "alpn",
    "fp",
    "allowInsecure",
    "allowinsecure",
    "insecure",
    "path",
    "host",
    "serviceName",
    "servicename",
    "headerType",
    "headertype",
    "flow",
    "encryption",
    "pbk",
    "sid",
    "spx",
}

_NETWORK_ALIASES = {"http": "h2", "raw": "tcp", "splithttp": "xhttp", "mkcp": "kcp"}
_NO_SECURITY = {"", "none", "false", "0", "off", "null"}


def normalize_network(value: str | None) -> str:
    """Normalise transport names (``raw`` -> ``tcp``, ``http`` -> ``h2``...)."""
    network = (value or "tcp").strip().lower() or "tcp"
    return _NETWORK_ALIASES.get(network, network)


def normalize_security(value: str | None, default: str = "none") -> str:
    """Normalise security names (``false``/``0``/empty -> ``none``)."""
    security = (value if value is not None else default).strip().lower()
    return "none" if security in _NO_SECURITY else security


def clear_tls_fields(config: ProxyConfig) -> None:
    """Drop TLS-only parameters from configurations that do not use TLS.

    Some generators fill ``sni``/``alpn`` with junk on plain-TCP configurations;
    clients ignore those fields, so they must not affect validation or identity.
    """
    if config.security == "none":
        config.sni = None
        config.alpn = ()
        config.fingerprint = None
        config.allow_insecure = False


def split_authority_uri(uri: str, scheme: str) -> tuple[str, str, int, dict[str, str], str]:
    """Split ``scheme://userinfo@host:port?query#fragment``.

    Returns:
        ``(userinfo, host, port, params, fragment)`` with ``userinfo`` percent-decoded.

    Raises:
        ParseError: if any component is missing or malformed.
    """
    text = uri.strip()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ParseError(f"malformed {scheme} URI: {exc}") from exc
    if parts.scheme.lower() != scheme:
        raise ParseError(f"not a {scheme} URI")
    if "@" not in parts.netloc:
        raise ParseError(f"{scheme} URI is missing credentials", category="credentials")
    userinfo = unquote(parts.netloc.rpartition("@")[0])
    if not userinfo:
        raise ParseError(f"{scheme} URI has empty credentials", category="credentials")
    if not parts.hostname:
        raise ParseError(f"{scheme} URI is missing a host", category="host")
    if port is None:
        raise ParseError(f"{scheme} URI is missing a port", category="port")
    return (
        userinfo,
        normalize_host(parts.hostname),
        parse_port(port),
        parse_query(parts.query),
        parts.fragment,
    )


def apply_transport_params(config: ProxyConfig, params: dict[str, str], *, default_security: str) -> None:
    """Populate transport/security fields of ``config`` from share-link parameters."""
    config.network = normalize_network(params.get("type") or params.get("network") or params.get("net"))
    config.security = normalize_security(params.get("security"), default_security)
    config.sni = (params.get("sni") or params.get("peer") or params.get("servername") or "").strip() or None
    config.alpn = split_alpn(params.get("alpn"))
    config.fingerprint = params.get("fp") or None
    config.allow_insecure = parse_bool(
        params.get("allowInsecure") or params.get("allowinsecure") or params.get("insecure") or "0"
    )
    config.path = params.get("path") or None
    config.host_header = params.get("host") or None
    config.service_name = params.get("serviceName") or params.get("servicename") or None
    config.header_type = (params.get("headerType") or params.get("headertype") or "").lower() or None
    config.flow = params.get("flow") or None
    config.encryption = params.get("encryption") or None
    config.reality_public_key = params.get("pbk") or None
    config.reality_short_id = params.get("sid") or None
    config.reality_spider_x = params.get("spx") or None
    config.extra = {key: value for key, value in params.items() if key not in _KNOWN_KEYS and value}
    clear_tls_fields(config)


def transport_params(config: ProxyConfig, *, include_encryption: bool) -> str:
    """Build the canonical query string for VLESS/Trojan/VMess-AEAD links."""
    params: dict[str, object | None] = dict(config.extra)
    params.update(
        {
            "type": config.network,
            "security": config.security,
            "sni": config.sni,
            "alpn": ",".join(config.alpn) or None,
            "fp": config.fingerprint,
            "allowInsecure": "1" if config.allow_insecure else None,
            "path": config.path,
            "host": config.host_header,
            "serviceName": config.service_name,
            "headerType": config.header_type,
            "flow": config.flow,
            "pbk": config.reality_public_key,
            "sid": config.reality_short_id,
            "spx": config.reality_spider_x,
        }
    )
    if include_encryption:
        params["encryption"] = config.encryption or "none"
    return encode_query(params)


def transport_identity(config: ProxyConfig) -> tuple[object, ...]:
    """Transport fields that distinguish otherwise identical endpoints."""
    return (
        config.network,
        config.security,
        (config.sni or "").lower(),
        config.path or "",
        (config.host_header or "").lower(),
        config.service_name or "",
        config.header_type or "",
        config.flow or "",
    )


def streaming_capability(config: ProxyConfig, *, label: str) -> CapabilityInfo:
    """Verification depth for V2Ray-family transports supported by the built-in clients."""
    if config.network in UDP_NETWORKS:
        return CapabilityInfo(Capability.UNTESTABLE, f"{config.network} is a UDP transport")
    if config.security == "reality":
        return CapabilityInfo(Capability.TLS, "REALITY is verified up to the TLS handshake")
    supported_network = config.network in {"tcp", "ws", "httpupgrade"}
    # headerType (HTTP obfuscation) only applies to raw TCP; clients ignore it for ws and
    # httpupgrade, where generators often leave values such as "auto" in v2rayN links.
    supported_header = config.network != "tcp" or config.header_type in (None, "", "none")
    if supported_network and supported_header and config.security in {"tls", "none"}:
        return CapabilityInfo(Capability.FULL)
    reason = f"{label} over {config.network} is verified up to the transport layer"
    if config.security in {"tls", "xtls"}:
        return CapabilityInfo(Capability.TLS, reason)
    return CapabilityInfo(Capability.TCP, reason)
