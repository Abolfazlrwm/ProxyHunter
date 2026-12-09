"""VLESS protocol parser and client (``encryption=none``).

Request::

    VER(1)=0  UUID(16)  ADDONS_LEN(1)=0  CMD(1)=1  PORT(2)  ATYP(1)  ADDR  payload

Response::

    VER(1)=0  ADDONS_LEN(1)  ADDONS  payload

XTLS flows (``xtls-rprx-vision``), REALITY and non-streaming transports are verified
up to the TLS/transport layer only; this is reported as a weaker validation level.
"""

from __future__ import annotations

import uuid
from urllib.parse import quote

from proxyhunter.core.exceptions import ConfigValidationError, HandshakeError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.protocols.base import Capability, CapabilityInfo, CheckContext, ProtocolHandler
from proxyhunter.protocols.common import (
    decode_remark,
    encode_remark,
    encode_v2ray_address,
    format_host,
    normalize_uuid,
)
from proxyhunter.protocols.streams import Stream
from proxyhunter.protocols.transport import open_transport
from proxyhunter.protocols.xray_common import (
    apply_transport_params,
    split_authority_uri,
    streaming_capability,
    transport_identity,
    transport_params,
)


def vless_request_header(user_id: str, host: str, port: int) -> bytes:
    """Build a VLESS TCP request header without addons."""
    return b"\x00" + uuid.UUID(user_id).bytes + b"\x00" + b"\x01" + encode_v2ray_address(host, port)


class VLESSStream(Stream):
    """Sends the request header with the first payload and strips the response header."""

    def __init__(self, inner: Stream, header: bytes, ctx: CheckContext | None = None) -> None:
        super().__init__()
        self._inner = inner
        self._header: bytes | None = header
        self._response_parsed = False
        self._ctx = ctx

    async def write(self, data: bytes) -> None:
        if self._header is not None:
            data = self._header + data
            self._header = None
        await self._inner.write(data)

    async def _recv(self, max_bytes: int) -> bytes:
        if self._header is not None:
            header, self._header = self._header, None
            await self._inner.write(header)
        if not self._response_parsed:
            version, addons_length = await self._inner.readexactly(2)
            if version != 0x00:
                raise HandshakeError(f"unexpected VLESS response version {version}")
            if addons_length:
                await self._inner.readexactly(addons_length)
            self._response_parsed = True
            if self._ctx is not None:
                self._ctx.progress.reach(ValidationLevel.HANDSHAKE)
        return await self._inner.read(max_bytes)

    async def close(self) -> None:
        await self._inner.close()


class VLESSHandler(ProtocolHandler):
    """``vless://uuid@host:port?encryption=none&security=tls&type=ws&...#remark``"""

    protocol = Protocol.VLESS
    schemes = ("vless",)

    def parse(self, uri: str) -> ProxyConfig:
        user_id, host, port, params, fragment = split_authority_uri(uri, "vless")
        config = ProxyConfig(protocol=Protocol.VLESS, host=host, port=port, uuid=user_id)
        apply_transport_params(config, params, default_security="none")
        config.encryption = config.encryption or "none"
        config.remark = decode_remark(fragment)
        return config

    def to_uri(self, config: ProxyConfig) -> str:
        query = transport_params(config, include_encryption=True)
        uri = f"vless://{quote(config.uuid or '', safe='')}@{format_host(config.host)}:{config.port}"
        if query:
            uri = f"{uri}?{query}"
        fragment = encode_remark(config.remark)
        return f"{uri}#{fragment}" if fragment else uri

    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        user_id = config.uuid or ""
        try:
            user_id = normalize_uuid(user_id)
        except ConfigValidationError:
            pass
        return (config.host, config.port, user_id, *transport_identity(config))

    def validate(self, config: ProxyConfig) -> None:
        super().validate(config)
        if not config.uuid:
            raise ConfigValidationError("VLESS id is empty", category="credentials")
        normalize_uuid(config.uuid)
        if config.security not in {"tls", "none", "reality", "xtls"}:
            raise ConfigValidationError(
                f"unsupported VLESS security {config.security!r}", category="transport"
            )
        if config.security == "reality" and not config.reality_public_key:
            raise ConfigValidationError(
                "REALITY configuration without public key (pbk)", category="transport"
            )

    def capability(self, config: ProxyConfig) -> CapabilityInfo:
        base = streaming_capability(config, label="VLESS")
        if base.capability is not Capability.FULL:
            return base
        if (config.encryption or "none") != "none":
            return CapabilityInfo(
                Capability.TLS if config.uses_tls else Capability.TCP,
                "VLESS encryption is verified up to the transport layer",
            )
        if config.flow:
            return CapabilityInfo(
                Capability.TLS if config.uses_tls else Capability.TCP,
                f"flow {config.flow} is verified up to the transport layer",
            )
        return base

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        stream = await open_transport(config, ctx)
        ctx.progress.enter(TestStage.HANDSHAKE)
        header = vless_request_header(normalize_uuid(config.uuid or ""), host, port)
        return VLESSStream(stream, header, ctx)
