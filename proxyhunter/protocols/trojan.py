"""Trojan protocol parser and client.

Request format (after TLS / WebSocket)::

    hex(SHA224(password)) CRLF  CMD(1)  ATYP ADDR PORT  CRLF  payload

A wrong password makes the server fall back to its decoy web server, so the test
request to the probe URL only succeeds when the credentials are valid.
"""

from __future__ import annotations

import hashlib
from urllib.parse import quote

from proxyhunter.core.exceptions import ConfigValidationError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage
from proxyhunter.protocols.base import CapabilityInfo, CheckContext, ProtocolHandler
from proxyhunter.protocols.common import decode_remark, encode_remark, encode_socks_address, format_host
from proxyhunter.protocols.streams import HeaderOnFirstWriteStream, Stream
from proxyhunter.protocols.transport import open_transport
from proxyhunter.protocols.xray_common import (
    apply_transport_params,
    split_authority_uri,
    streaming_capability,
    transport_identity,
    transport_params,
)


def trojan_request_header(password: str, host: str, port: int) -> bytes:
    """Build the Trojan CONNECT request header."""
    digest = hashlib.sha224(password.encode("utf-8")).hexdigest().encode("ascii")
    return digest + b"\r\n" + b"\x01" + encode_socks_address(host, port) + b"\r\n"


class TrojanHandler(ProtocolHandler):
    """``trojan://password@host:port?security=tls&sni=...&type=ws#remark``"""

    protocol = Protocol.TROJAN
    schemes = ("trojan",)

    def parse(self, uri: str) -> ProxyConfig:
        password, host, port, params, fragment = split_authority_uri(uri, "trojan")
        config = ProxyConfig(protocol=Protocol.TROJAN, host=host, port=port, password=password)
        apply_transport_params(config, params, default_security="tls")
        config.remark = decode_remark(fragment)
        return config

    def to_uri(self, config: ProxyConfig) -> str:
        query = transport_params(config, include_encryption=False)
        uri = f"trojan://{quote(config.password or '', safe='')}@{format_host(config.host)}:{config.port}"
        if query:
            uri = f"{uri}?{query}"
        fragment = encode_remark(config.remark)
        return f"{uri}#{fragment}" if fragment else uri

    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        return (config.host, config.port, config.password or "", *transport_identity(config))

    def validate(self, config: ProxyConfig) -> None:
        super().validate(config)
        if not config.password:
            raise ConfigValidationError("Trojan password is empty", category="credentials")
        if config.security not in {"tls", "none", "reality", "xtls"}:
            raise ConfigValidationError(
                f"unsupported Trojan security {config.security!r}", category="transport"
            )

    def capability(self, config: ProxyConfig) -> CapabilityInfo:
        return streaming_capability(config, label="Trojan")

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        stream = await open_transport(config, ctx)
        ctx.progress.enter(TestStage.HANDSHAKE)
        return HeaderOnFirstWriteStream(stream, trojan_request_header(config.password or "", host, port))
