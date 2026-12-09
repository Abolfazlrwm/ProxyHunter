"""Minimal RFC 6455 WebSocket client and Xray-style HTTP upgrade transport."""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Mapping

from proxyhunter import __version__
from proxyhunter.core.exceptions import HandshakeError
from proxyhunter.protocols.probe import parse_http_head
from proxyhunter.protocols.streams import Stream

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA
MAX_FRAME_SIZE = 2 * 1024 * 1024  # bounded memory per test connection
MAX_HEADER_SIZE = 16 * 1024
USER_AGENT = f"Mozilla/5.0 (compatible; ProxyHunter/{__version__})"


def apply_mask(data: bytes, key: bytes) -> bytes:
    """XOR ``data`` with the repeating 4-byte ``key``."""
    if not data:
        return b""
    length = len(data)
    repeated = (key * (length // 4 + 1))[:length]
    return (int.from_bytes(data, "little") ^ int.from_bytes(repeated, "little")).to_bytes(length, "little")


def encode_frame(opcode: int, payload: bytes, *, mask: bool = True) -> bytes:
    """Encode a single final WebSocket frame."""
    header = bytearray([0x80 | opcode])
    length = len(payload)
    mask_bit = 0x80 if mask else 0
    if length < 126:
        header.append(mask_bit | length)
    elif length < 65536:
        header.append(mask_bit | 126)
        header += length.to_bytes(2, "big")
    else:
        header.append(mask_bit | 127)
        header += length.to_bytes(8, "big")
    if mask:
        key = os.urandom(4)
        header += key
        payload = apply_mask(payload, key)
    return bytes(header) + payload


def _normalise_path(path: str | None) -> str:
    value = path or "/"
    if not value.startswith("/"):
        value = "/" + value
    return value.replace(" ", "%20")


def _upgrade_request(host: str, path: str, key: str, headers: Mapping[str, str] | None) -> bytes:
    lines = [
        f"GET {_normalise_path(path)} HTTP/1.1",
        f"Host: {host}",
        f"User-Agent: {USER_AGENT}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    for name, value in (headers or {}).items():
        if any(ch in name + value for ch in "\r\n\x00"):
            raise HandshakeError("header contains forbidden characters")
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", errors="strict")


class WebSocketStream(Stream):
    """Binary WebSocket message stream (client side, masked frames)."""

    def __init__(self, inner: Stream) -> None:
        super().__init__()
        self._inner = inner
        self._closed = False

    async def write(self, data: bytes) -> None:
        await self._inner.write(encode_frame(OP_BINARY, data, mask=True))

    async def _read_frame(self) -> tuple[int, bytes]:
        first, second = await self._inner.readexactly(2)
        opcode = first & 0x0F
        masked = bool(second & 0x80)
        length = second & 0x7F
        if length == 126:
            length = int.from_bytes(await self._inner.readexactly(2), "big")
        elif length == 127:
            length = int.from_bytes(await self._inner.readexactly(8), "big")
        if length > MAX_FRAME_SIZE:
            raise HandshakeError("WebSocket frame exceeds size limit")
        key = await self._inner.readexactly(4) if masked else b""
        payload = await self._inner.readexactly(length) if length else b""
        if masked:
            payload = apply_mask(payload, key)
        return opcode, payload

    async def _recv(self, max_bytes: int) -> bytes:
        while not self._closed:
            opcode, payload = await self._read_frame()
            if opcode == OP_CLOSE:
                self._closed = True
                return b""
            if opcode == OP_PING:
                await self._inner.write(encode_frame(OP_PONG, payload, mask=True))
                continue
            if opcode == OP_PONG:
                continue
            if opcode in (OP_CONTINUATION, OP_TEXT, OP_BINARY):
                if payload:
                    return payload
                continue
            raise HandshakeError(f"unexpected WebSocket opcode {opcode}")
        return b""

    async def close(self) -> None:
        await self._inner.close()


async def websocket_connect(
    inner: Stream, *, host: str, path: str | None, headers: Mapping[str, str] | None = None
) -> WebSocketStream:
    """Perform the WebSocket opening handshake over ``inner``.

    Raises:
        HandshakeError: if the server does not accept the upgrade.
    """
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    await inner.write(_upgrade_request(host, path or "/", key, headers))
    head = await inner.read_until(b"\r\n\r\n", MAX_HEADER_SIZE)
    status, _reason, response_headers = parse_http_head(head)
    if status != 101:
        raise HandshakeError(f"WebSocket upgrade rejected (HTTP {status})")
    digest = hashlib.sha1(key.encode("ascii") + WS_GUID, usedforsecurity=False).digest()
    expected = base64.b64encode(digest).decode("ascii")
    if response_headers.get("sec-websocket-accept", "").strip() != expected:
        raise HandshakeError("WebSocket upgrade returned an invalid Sec-WebSocket-Accept")
    return WebSocketStream(inner)


async def http_upgrade_connect(
    inner: Stream, *, host: str, path: str | None, headers: Mapping[str, str] | None = None
) -> Stream:
    """Xray ``httpupgrade`` transport: HTTP/1.1 upgrade followed by a raw byte stream."""
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    await inner.write(_upgrade_request(host, path or "/", key, headers))
    head = await inner.read_until(b"\r\n\r\n", MAX_HEADER_SIZE)
    status, _reason, _headers = parse_http_head(head)
    if status != 101:
        raise HandshakeError(f"HTTP upgrade rejected (HTTP {status})")
    return inner
