"""Outer transport layers shared by VMess, VLESS and Trojan (TCP/TLS + WS/HTTP upgrade)."""

from __future__ import annotations

from proxyhunter.core.models import ProxyConfig, TestStage, ValidationLevel
from proxyhunter.core.security import parse_ip
from proxyhunter.protocols.base import CheckContext, TLSOptions
from proxyhunter.protocols.streams import Stream
from proxyhunter.protocols.websocket import http_upgrade_connect, websocket_connect

HTTP_BASED_NETWORKS = frozenset({"ws", "httpupgrade", "h2", "http", "xhttp", "splithttp", "grpc"})


def tls_options_for(config: ProxyConfig, ctx: CheckContext) -> TLSOptions | None:
    """Derive TLS options (SNI, verification, ALPN) for ``config``."""
    if not config.uses_tls:
        return None
    server_name = config.sni
    if not server_name and config.network in HTTP_BASED_NETWORKS and config.host_header:
        server_name = config.host_header.split(",")[0].strip() or None
    if not server_name and parse_ip(config.host) is None:
        server_name = config.host
    verify = ctx.verify_tls_for(config)
    if server_name is None and verify:
        server_name = config.host  # verification against an IP SAN
    alpn = config.alpn
    if config.network in {"ws", "httpupgrade"}:
        alpn = ("http/1.1",)
    return TLSOptions(server_hostname=server_name, verify=verify, alpn=tuple(alpn))


async def open_transport(config: ProxyConfig, ctx: CheckContext, *, upgrade: bool = True) -> Stream:
    """Connect to the proxy and set up TLS and (optionally) the WS/HTTP-upgrade layer."""
    stream: Stream = await ctx.dial(tls_options_for(config, ctx))
    if not upgrade or config.network not in {"ws", "httpupgrade"}:
        return stream
    ctx.progress.enter(TestStage.TRANSPORT)
    host_header = (config.host_header or "").split(",")[0].strip() or config.sni or config.host
    if config.network == "ws":
        stream = await websocket_connect(stream, host=host_header, path=config.path)
    else:
        stream = await http_upgrade_connect(stream, host=host_header, path=config.path)
    ctx.progress.reach(ValidationLevel.TRANSPORT)
    return stream
