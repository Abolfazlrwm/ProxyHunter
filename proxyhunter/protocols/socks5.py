"""SOCKS5 (RFC 1928 / RFC 1929) parser and client."""

from __future__ import annotations

import re
from urllib.parse import quote, unquote, urlsplit

from proxyhunter.core.exceptions import ConfigValidationError, HandshakeError, ParseError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.core.utils import b64decode_text
from proxyhunter.protocols.base import CheckContext, CheckOutcome, ProtocolHandler
from proxyhunter.protocols.common import (
    decode_remark,
    encode_remark,
    encode_socks_address,
    format_host,
    normalize_host,
    parse_port,
)
from proxyhunter.protocols.streams import Stream

_REPLY_MESSAGES = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}
_HOSTPORT_RE = re.compile(r"^(\[[0-9a-fA-F:.]+\]|[^:\[\]]+):(\d{1,5})$")


def split_host_port(value: str) -> tuple[str, int]:
    """Split ``host:port`` (IPv6 hosts in brackets)."""
    match = _HOSTPORT_RE.match(value.strip())
    if not match:
        raise ParseError("expected host:port")
    return normalize_host(match.group(1)), parse_port(match.group(2))


async def socks5_handshake(stream: Stream, username: str | None, password: str | None) -> None:
    """Negotiate authentication with a SOCKS5 server.

    Raises:
        HandshakeError: if the peer is not a SOCKS5 server or rejects authentication.
    """
    methods = [0x00]
    if username is not None:
        methods.append(0x02)
    await stream.write(bytes([0x05, len(methods), *methods]))
    version, method = await stream.readexactly(2)
    if version != 0x05:
        raise HandshakeError("peer is not a SOCKS5 server")
    if method == 0xFF:
        raise HandshakeError("SOCKS5 server accepted none of the offered auth methods")
    if method == 0x02:
        if username is None:
            raise HandshakeError("SOCKS5 server requires username/password authentication")
        user = username.encode("utf-8")
        secret = (password or "").encode("utf-8")
        await stream.write(bytes([0x01, len(user)]) + user + bytes([len(secret)]) + secret)
        _ver, status = await stream.readexactly(2)
        if status != 0x00:
            raise HandshakeError("SOCKS5 authentication failed")
    elif method != 0x00:
        raise HandshakeError(f"SOCKS5 server selected unsupported method {method:#x}")


async def socks5_connect(stream: Stream, host: str, port: int) -> None:
    """Issue a CONNECT request for ``host:port`` and consume the reply.

    Raises:
        HandshakeError: if the server refuses the request.
    """
    await stream.write(b"\x05\x01\x00" + encode_socks_address(host, port))
    version, reply, _reserved, address_type = await stream.readexactly(4)
    if version != 0x05:
        raise HandshakeError("invalid SOCKS5 reply")
    if reply != 0x00:
        raise HandshakeError(f"SOCKS5 CONNECT failed: {_REPLY_MESSAGES.get(reply, hex(reply))}")
    if address_type == 0x01:
        await stream.readexactly(4 + 2)
    elif address_type == 0x04:
        await stream.readexactly(16 + 2)
    elif address_type == 0x03:
        length = (await stream.readexactly(1))[0]
        await stream.readexactly(length + 2)
    else:
        raise HandshakeError("invalid SOCKS5 bound address type")


class Socks5Handler(ProtocolHandler):
    """``socks5://user:pass@host:port`` and v2rayN ``socks://base64(user:pass)@host:port``."""

    protocol = Protocol.SOCKS5
    schemes = ("socks5", "socks", "socks5h")

    def parse(self, uri: str) -> ProxyConfig:
        text = uri.strip()
        try:
            parts = urlsplit(text)
        except ValueError as exc:
            raise ParseError(f"malformed SOCKS URI: {exc}") from exc
        if parts.scheme.lower() not in self.schemes:
            raise ParseError("not a SOCKS URI")
        netloc = parts.netloc
        username: str | None = None
        password: str | None = None
        if "@" in netloc:
            userinfo, _, hostport = netloc.rpartition("@")
            if ":" in userinfo:
                raw_user, _, raw_pass = userinfo.partition(":")
                username, password = unquote(raw_user), unquote(raw_pass)
            else:
                try:
                    decoded = b64decode_text(unquote(userinfo))
                except ValueError:
                    decoded = ""
                if ":" in decoded:
                    username, _, password = decoded.partition(":")
                else:
                    username, password = unquote(userinfo), ""
        else:
            hostport = netloc
            if not _HOSTPORT_RE.match(hostport):
                try:
                    decoded = b64decode_text(unquote(hostport))
                except ValueError as exc:
                    raise ParseError("invalid SOCKS URI authority", category="encoding") from exc
                return self.parse(f"socks5://{decoded}#{parts.fragment}")
        host, port = split_host_port(hostport)
        return ProxyConfig(
            protocol=Protocol.SOCKS5,
            host=host,
            port=port,
            username=username or None,
            password=password if username else None,
            remark=decode_remark(parts.fragment),
        )

    def to_uri(self, config: ProxyConfig) -> str:
        auth = ""
        if config.username:
            auth = f"{quote(config.username, safe='')}:{quote(config.password or '', safe='')}@"
        fragment = encode_remark(config.remark)
        uri = f"socks5://{auth}{format_host(config.host)}:{config.port}"
        return f"{uri}#{fragment}" if fragment else uri

    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        return (config.host, config.port, config.username or "", config.password or "")

    def validate(self, config: ProxyConfig) -> None:
        super().validate(config)
        if config.username and len(config.username.encode("utf-8")) > 255:
            raise ConfigValidationError("SOCKS5 username too long", category="credentials")
        if config.password and len(config.password.encode("utf-8")) > 255:
            raise ConfigValidationError("SOCKS5 password too long", category="credentials")

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        stream = await ctx.dial(None)
        try:
            ctx.progress.enter(TestStage.HANDSHAKE)
            await socks5_handshake(stream, config.username, config.password)
            ctx.progress.reach(ValidationLevel.HANDSHAKE)
            ctx.progress.enter(TestStage.TUNNEL)
            await socks5_connect(stream, host, port)
        except BaseException:
            await stream.close()
            raise
        return stream

    async def check(self, config: ProxyConfig, ctx: CheckContext) -> CheckOutcome:
        if ctx.tunnel_test:
            return await super().check(config, ctx)
        stream = await ctx.dial(None)
        try:
            ctx.progress.enter(TestStage.HANDSHAKE)
            await socks5_handshake(stream, config.username, config.password)
        finally:
            await stream.close()
        ctx.progress.reach(ValidationLevel.HANDSHAKE)
        return CheckOutcome(ValidationLevel.HANDSHAKE, detail="tunnel test disabled")
