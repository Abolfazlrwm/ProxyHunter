from __future__ import annotations

import base64
import hashlib

import pytest

from proxyhunter.core.exceptions import HandshakeError
from proxyhunter.protocols.probe import ProbeTarget, build_get_request, parse_http_head
from proxyhunter.protocols.websocket import (
    MAX_FRAME_SIZE,
    OP_BINARY,
    OP_CLOSE,
    OP_PING,
    OP_PONG,
    WS_GUID,
    WebSocketStream,
    apply_mask,
    encode_frame,
    websocket_connect,
)
from tests.helpers.memory import MemoryStream


def test_mask_is_an_involution() -> None:
    data = bytes(range(256)) * 3 + b"tail"
    key = b"\x01\x02\x03\x04"
    assert apply_mask(apply_mask(data, key), key) == data
    assert apply_mask(b"", key) == b""


@pytest.mark.parametrize("size,header", [(125, 2), (126, 4), (65535, 4), (65536, 10)])
def test_frame_length_encoding(size: int, header: int) -> None:
    frame = encode_frame(OP_BINARY, b"x" * size, mask=False)
    assert len(frame) == header + size
    masked = encode_frame(OP_BINARY, b"x" * size, mask=True)
    assert len(masked) == header + 4 + size


async def test_websocket_stream_handles_control_frames() -> None:
    inner = MemoryStream(
        encode_frame(OP_PING, b"hi", mask=False)
        + encode_frame(OP_BINARY, b"payload", mask=False)
        + encode_frame(OP_CLOSE, b"", mask=False)
    )
    ws = WebSocketStream(inner)
    assert await ws.read() == b"payload"
    assert await ws.read() == b""
    pong = bytes(inner.written)
    assert pong[0] & 0x0F == OP_PONG
    assert pong[1] & 0x80  # client frames are masked


async def test_websocket_rejects_oversized_frames() -> None:
    header = bytes([0x80 | OP_BINARY, 127]) + (MAX_FRAME_SIZE + 1).to_bytes(8, "big")
    ws = WebSocketStream(MemoryStream(header))  # the payload is never sent or buffered
    with pytest.raises(HandshakeError, match="size limit"):
        await ws.read()


async def test_websocket_handshake_validates_accept() -> None:
    inner = MemoryStream()

    class Responder(MemoryStream):
        async def write(self, data: bytes) -> None:
            await super().write(data)
            key = [
                line.split(": ")[1]
                for line in data.decode().split("\r\n")
                if line.startswith("Sec-WebSocket-Key")
            ][0]
            accept = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest()).decode()
            self.feed(f"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())

    responder = Responder()
    ws = await websocket_connect(responder, host="cdn.example", path="/ws?ed=2048")
    request = responder.written.decode()
    assert request.startswith("GET /ws?ed=2048 HTTP/1.1\r\n")
    assert "Host: cdn.example" in request
    assert isinstance(ws, WebSocketStream)

    inner.feed(b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: wrong\r\n\r\n")
    with pytest.raises(HandshakeError):
        await websocket_connect(inner, host="h", path="/")
    rejected = MemoryStream(b"HTTP/1.1 403 Forbidden\r\n\r\n")
    with pytest.raises(HandshakeError):
        await websocket_connect(rejected, host="h", path="/")


async def test_stream_helpers() -> None:
    stream = MemoryStream(b"HTTP/1.1 204 No Content\r\nX: 1\r\n\r\nbody")
    head = await stream.read_until(b"\r\n\r\n", 1024)
    assert parse_http_head(head) == (204, "No Content", {"x": "1"})
    assert await stream.readexactly(4) == b"body"
    with pytest.raises(HandshakeError):
        await stream.readexactly(1)
    with pytest.raises(HandshakeError):
        await MemoryStream(b"x" * 5000).read_until(b"\r\n\r\n", 100)
    with pytest.raises(HandshakeError):
        parse_http_head(b"garbage\r\n\r\n")


def test_probe_target_and_request() -> None:
    target = ProbeTarget.from_url("http://example.com:8080/generate_204?x=1", [204])
    assert target.host_header == "example.com:8080"
    assert target.request_path == "/generate_204?x=1"
    request = build_get_request(target).decode()
    assert request.startswith("GET /generate_204?x=1 HTTP/1.1\r\nHost: example.com:8080\r\n")
    absolute = build_get_request(target, absolute_form=True).decode()
    assert absolute.startswith("GET http://example.com:8080/generate_204?x=1 HTTP/1.1")
    assert ProbeTarget.from_url("https://example.com/").port == 443
