"""HTTP and HTTPS (TLS-wrapped) forward proxy parser and client."""

from __future__ import annotations

import base64
from typing import ClassVar
from urllib.parse import quote, unquote, urlsplit

from proxyhunter.core.exceptions import HandshakeError, ParseError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.core.security import parse_ip
from proxyhunter.protocols.base import CheckContext, CheckOutcome, ProtocolHandler, TLSOptions
from proxyhunter.protocols.common import (
    decode_remark,
    encode_remark,
    format_host,
    normalize_host,
    parse_bool,
    parse_port,
    parse_query,
)
from proxyhunter.protocols.probe import (
    MAX_RESPONSE_HEAD,
    USER_AGENT,
    build_get_request,
    parse_http_head,
)
from proxyhunter.protocols.streams import Stream


def proxy_auth_header(config: ProxyConfig) -> dict[str, str]:
    """``Proxy-Authorization`` header for configurations with credentials."""
    if not config.username:
        return {}
    token = base64.b64encode(f"{config.username}:{config.password or ''}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {token}"}


async def http_connect(stream: Stream, host: str, port: int, headers: dict[str, str]) -> None:
    """Send ``CONNECT host:port`` and require a 2xx answer.

    Raises:
        HandshakeError: if the proxy refuses the tunnel.
    """
    authority = f"{format_host(host)}:{port}"
    lines = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        f"User-Agent: {USER_AGENT}",
        "Proxy-Connection: keep-alive",
    ]
    lines.extend(f"{name}: {value}" for name, value in headers.items())
    await stream.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    head = await stream.read_until(b"\r\n\r\n", MAX_RESPONSE_HEAD)
    status, _reason, _headers = parse_http_head(head)
    if status == 407:
        raise HandshakeError("proxy authentication required or rejected (HTTP 407)")
    if not 200 <= status < 300:
        raise HandshakeError(f"CONNECT rejected with HTTP {status}")


class HttpProxyHandler(ProtocolHandler):
    """``http://[user:pass@]host:port``"""

    protocol = Protocol.HTTP
    schemes: ClassVar[tuple[str, ...]] = ("http",)
    use_tls: ClassVar[bool] = False

    def parse(self, uri: str) -> ProxyConfig:
        try:
            parts = urlsplit(uri.strip())
            port_value = parts.port
        except ValueError as exc:
            raise ParseError(f"malformed proxy URI: {exc}") from exc
        if parts.scheme.lower() not in self.schemes:
            raise ParseError(f"not a {self.protocol.value} proxy URI")
        if parts.path not in ("", "/"):
            raise ParseError("proxy URI must not contain a path")
        if port_value is None:
            raise ParseError("proxy URI must contain an explicit port", category="port")
        if not parts.hostname:
            raise ParseError("missing host", category="host")
        params = parse_query(parts.query)
        username = unquote(parts.username) if parts.username else None
        password = unquote(parts.password) if parts.password is not None else None
        return ProxyConfig(
            protocol=self.protocol,
            host=normalize_host(parts.hostname),
            port=parse_port(port_value),
            username=username or None,
            password=password if username else None,
            sni=params.get("sni") or None,
            allow_insecure=parse_bool(params.get("allowInsecure", "0")),
            security="tls" if self.use_tls else "none",
            remark=decode_remark(parts.fragment),
        )

    def to_uri(self, config: ProxyConfig) -> str:
        auth = ""
        if config.username:
            auth = f"{quote(config.username, safe='')}:{quote(config.password or '', safe='')}@"
        scheme = "https" if self.use_tls else "http"
        uri = f"{scheme}://{auth}{format_host(config.host)}:{config.port}"
        query = []
        if self.use_tls and config.sni:
            query.append(f"sni={quote(config.sni, safe='')}")
        if self.use_tls and config.allow_insecure:
            query.append("allowInsecure=1")
        if query:
            uri = f"{uri}/?{'&'.join(query)}"
        fragment = encode_remark(config.remark)
        return f"{uri}#{fragment}" if fragment else uri

    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        return (config.host, config.port, config.username or "", config.password or "")

    def _tls(self, config: ProxyConfig, ctx: CheckContext) -> TLSOptions | None:
        if not self.use_tls:
            return None
        server_name = config.sni or (config.host if parse_ip(config.host) is None else None)
        verify = ctx.verify_tls_for(config)
        if server_name is None and verify:
            server_name = config.host
        return TLSOptions(server_hostname=server_name, verify=verify, alpn=("http/1.1",))

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        stream = await ctx.dial(self._tls(config, ctx))
        try:
            ctx.progress.enter(TestStage.HANDSHAKE)
            await http_connect(stream, host, port, proxy_auth_header(config))
            ctx.progress.reach(ValidationLevel.HANDSHAKE)
        except BaseException:
            await stream.close()
            raise
        return stream

    async def check(self, config: ProxyConfig, ctx: CheckContext) -> CheckOutcome:
        if not ctx.tunnel_test:
            stream = await ctx.dial(self._tls(config, ctx))
            await stream.close()
            return CheckOutcome(ctx.progress.level, detail="tunnel test disabled")
        if ctx.probe.scheme == "https":
            return await super().check(config, ctx)
        # Plain-HTTP test URL: use an absolute-form request, supported by every HTTP proxy.
        stream = await ctx.dial(self._tls(config, ctx))
        try:
            ctx.progress.enter(TestStage.TUNNEL)
            await stream.write(
                build_get_request(ctx.probe, absolute_form=True, extra=proxy_auth_header(config))
            )
            head = await stream.read_until(b"\r\n\r\n", MAX_RESPONSE_HEAD)
            status, _reason, _headers = parse_http_head(head)
        finally:
            await stream.close()
        ctx.progress.reach(ValidationLevel.HANDSHAKE)
        if status == 407:
            raise HandshakeError("proxy authentication required or rejected (HTTP 407)")
        if status not in ctx.probe.expected_status:
            raise HandshakeError(f"test URL returned unexpected HTTP status {status} via proxy")
        ctx.progress.reach(ValidationLevel.PROTOCOL)
        return CheckOutcome(ValidationLevel.PROTOCOL)


class HttpsProxyHandler(HttpProxyHandler):
    """``https://[user:pass@]host:port`` - HTTP proxy reached over TLS."""

    protocol = Protocol.HTTPS
    schemes = ("https",)
    use_tls = True
