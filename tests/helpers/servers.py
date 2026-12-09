"""Minimal local protocol servers used by integration tests.

The server sides are written from the protocol specifications independently of the
client code paths they exercise (they reuse only primitive helpers such as the KDF,
which has its own independent unit test). Every server relays to a local HTTP
target, so a successful check proves the full tunnel works end to end.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import os
import ssl
import time
import uuid
import zlib
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from proxyhunter.protocols.shadowsocks import AEAD_CIPHERS, AEADState, derive_subkey, evp_bytes_to_key
from proxyhunter.protocols.streams import Stream, TCPStream
from proxyhunter.protocols.vmess import ChunkOpener, ChunkSealer, cmd_key, fnv1a32, kdf, kdf16
from proxyhunter.protocols.websocket import OP_BINARY, WS_GUID, WebSocketStream, encode_frame
from proxyhunter.telegram_proxy.links import MTProtoSecret, SecretType
from proxyhunter.telegram_proxy.mtproto import (
    RES_PQ,
    TAG_INTERMEDIATE,
    TAG_PADDED_INTERMEDIATE,
    ObfuscatedCipher,
)

# --------------------------------------------------------------------------- #
# Infrastructure
# --------------------------------------------------------------------------- #


class BaseServer:
    """asyncio TCP server on 127.0.0.1 (optionally TLS) with clean shutdown."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        self.ssl_context = ssl_context
        self.port = 0
        self.connections = 0
        self.errors: list[BaseException] = []
        self._server: asyncio.base_events.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> BaseServer:
        self._server = await asyncio.start_server(self._on_connect, "127.0.0.1", 0, ssl=self.ssl_context)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._server is None:
            return
        self._server.close()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        for writer in list(self._writers):
            writer.close()
            # the close waiter of a cancelled handler may itself be cancelled
            with contextlib.suppress(Exception, asyncio.CancelledError):
                await asyncio.wait_for(writer.wait_closed(), timeout=1)
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._server.wait_closed(), timeout=2)
        self._server = None

    async def __aenter__(self) -> Any:
        return await self.start()

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)  # type: ignore[arg-type]
        self._writers.add(writer)
        stream = TCPStream(reader, writer)
        try:
            await self.handle(stream)
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError, asyncio.CancelledError):
            pass
        except Exception as exc:  # recorded for assertions
            self.errors.append(exc)
        finally:
            with contextlib.suppress(Exception):
                await stream.close()
            self._writers.discard(writer)
            if task is not None:
                self._tasks.discard(task)  # type: ignore[arg-type]

    async def handle(self, stream: Stream) -> None:
        raise NotImplementedError


async def relay(stream: Stream, host: str, port: int, initial: bytes = b"") -> None:
    """Connect to ``host:port`` and pipe data in both directions."""
    reader, writer = await asyncio.open_connection(host, port)
    if initial:
        writer.write(initial)
        await writer.drain()

    async def upstream() -> None:
        with contextlib.suppress(Exception):
            while True:
                data = await stream.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()

    async def downstream() -> None:
        with contextlib.suppress(Exception):
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await stream.write(data)

    up = asyncio.create_task(upstream())
    try:
        await downstream()
    finally:
        up.cancel()
        with contextlib.suppress(BaseException):
            await up
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=1)


async def read_socks_address(stream: Stream) -> tuple[str, int]:
    """Read ATYP ADDR PORT (SOCKS5 / Trojan / Shadowsocks encoding)."""
    atyp = (await stream.readexactly(1))[0]
    if atyp == 1:
        host = str(ipaddress.IPv4Address(await stream.readexactly(4)))
    elif atyp == 4:
        host = str(ipaddress.IPv6Address(await stream.readexactly(16)))
    elif atyp == 3:
        length = (await stream.readexactly(1))[0]
        host = (await stream.readexactly(length)).decode()
    else:
        raise ValueError(f"bad atyp {atyp}")
    port = int.from_bytes(await stream.readexactly(2), "big")
    return host, port


def parse_socks_address(data: bytes) -> tuple[str, int, int]:
    """Parse an address from bytes, returning ``(host, port, consumed)``."""
    atyp = data[0]
    if atyp == 1:
        return str(ipaddress.IPv4Address(data[1:5])), int.from_bytes(data[5:7], "big"), 7
    if atyp == 4:
        return str(ipaddress.IPv6Address(data[1:17])), int.from_bytes(data[17:19], "big"), 19
    length = data[1]
    host = data[2 : 2 + length].decode()
    return host, int.from_bytes(data[2 + length : 4 + length], "big"), 4 + length


async def read_v2ray_address(stream: Stream) -> tuple[str, int]:
    """VMess / VLESS address: PORT(2) ATYP(1=v4, 2=domain, 3=v6) ADDR."""
    port = int.from_bytes(await stream.readexactly(2), "big")
    atyp = (await stream.readexactly(1))[0]
    if atyp == 1:
        host = str(ipaddress.IPv4Address(await stream.readexactly(4)))
    elif atyp == 3:
        host = str(ipaddress.IPv6Address(await stream.readexactly(16)))
    else:
        length = (await stream.readexactly(1))[0]
        host = (await stream.readexactly(length)).decode()
    return host, port


# --------------------------------------------------------------------------- #
# WebSocket (server side)
# --------------------------------------------------------------------------- #


class ServerWebSocketStream(WebSocketStream):
    async def write(self, data: bytes) -> None:
        await self._inner.write(encode_frame(OP_BINARY, data, mask=False))


async def accept_upgrade(stream: Stream, path: str, *, websocket: bool, seen: list[dict[str, str]]) -> Stream:
    head = (await stream.read_until(b"\r\n\r\n", 65536)).decode("latin-1")
    request_line, *lines = head.split("\r\n")
    _method, request_path, _version = request_line.split(" ", 2)
    headers = {}
    for line in lines:
        if ": " in line:
            key, value = line.split(": ", 1)
            headers[key.lower()] = value
    seen.append({"path": request_path, **headers})
    if request_path.split("?")[0] != path or headers.get("upgrade", "").lower() != "websocket":
        await stream.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        raise ConnectionError("bad upgrade request")
    response = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    if websocket:
        accept = base64.b64encode(
            hashlib.sha1(headers["sec-websocket-key"].encode() + WS_GUID).digest()
        ).decode()
        response += f"Sec-WebSocket-Accept: {accept}\r\n"
    await stream.write((response + "\r\n").encode())
    return ServerWebSocketStream(stream) if websocket else stream


class TransportMixin:
    """Optional WS / HTTP-upgrade layer for V2Ray-family test servers."""

    transport = "tcp"
    path = "/"
    upgrade_requests: list[dict[str, str]]

    async def unwrap(self, stream: Stream) -> Stream:
        if self.transport == "ws":
            return await accept_upgrade(stream, self.path, websocket=True, seen=self.upgrade_requests)
        if self.transport == "httpupgrade":
            return await accept_upgrade(stream, self.path, websocket=False, seen=self.upgrade_requests)
        return stream


# --------------------------------------------------------------------------- #
# Servers
# --------------------------------------------------------------------------- #


class HttpTargetServer(BaseServer):
    """The test URL host: 204 for /generate_204, N bytes for /download?bytes=N."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None) -> None:
        super().__init__(ssl_context)
        self.requests: list[str] = []

    async def handle(self, stream: Stream) -> None:
        head = (await stream.read_until(b"\r\n\r\n", 65536)).decode("latin-1")
        _method, target, _ = head.split("\r\n")[0].split(" ", 2)
        self.requests.append(target)
        parts = urlsplit(target)
        if parts.path == "/generate_204":
            await stream.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        elif parts.path == "/download":
            size = int(parse_qs(parts.query).get("bytes", ["100000"])[0])
            await stream.write(
                f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n".encode()
                + b"x" * size
            )
        else:
            await stream.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


class Socks5Server(BaseServer):
    def __init__(self, username: str | None = None, password: str | None = None) -> None:
        super().__init__()
        self.username = username
        self.password = password
        self.targets: list[tuple[str, int]] = []

    async def handle(self, stream: Stream) -> None:
        _version, count = await stream.readexactly(2)
        methods = await stream.readexactly(count)
        if self.username is not None:
            if 2 not in methods:
                await stream.write(b"\x05\xff")
                return
            await stream.write(b"\x05\x02")
            _v, ulen = await stream.readexactly(2)
            user = (await stream.readexactly(ulen)).decode()
            plen = (await stream.readexactly(1))[0]
            password = (await stream.readexactly(plen)).decode()
            ok = user == self.username and password == self.password
            await stream.write(b"\x01\x00" if ok else b"\x01\x01")
            if not ok:
                return
        else:
            await stream.write(b"\x05\x00")
        _ver, _cmd, _rsv = await stream.readexactly(3)
        host, port = await read_socks_address(stream)
        self.targets.append((host, port))
        await stream.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await relay(stream, host, port)


class HttpProxyServer(BaseServer):
    def __init__(
        self,
        username: str | None = None,
        password: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(ssl_context)
        self.username = username
        self.password = password
        self.methods: list[str] = []

    async def handle(self, stream: Stream) -> None:
        head = (await stream.read_until(b"\r\n\r\n", 65536)).decode("latin-1")
        lines = head.split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        self.methods.append(method)
        headers = {
            line.split(": ", 1)[0].lower(): line.split(": ", 1)[1] for line in lines[1:] if ": " in line
        }
        if self.username is not None:
            expected = "Basic " + base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            if headers.get("proxy-authorization") != expected:
                await stream.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                return
        if method == "CONNECT":
            host, port = target.rsplit(":", 1)
            await stream.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await relay(stream, host.strip("[]"), int(port))
            return
        parts = urlsplit(target)
        forwarded = [f"{method} {parts.path or '/'}{'?' + parts.query if parts.query else ''} HTTP/1.1"]
        forwarded += [line for line in lines[1:] if line and not line.lower().startswith("proxy-")]
        await relay(
            stream, parts.hostname or "", parts.port or 80, ("\r\n".join(forwarded) + "\r\n\r\n").encode()
        )


class TrojanServer(TransportMixin, BaseServer):
    def __init__(
        self, password: str, ssl_context: ssl.SSLContext | None, transport: str = "tcp", path: str = "/"
    ) -> None:
        super().__init__(ssl_context)
        self.password = password
        self.transport = transport
        self.path = path
        self.upgrade_requests = []
        self.rejected = 0

    async def handle(self, stream: Stream) -> None:
        stream = await self.unwrap(stream)
        line = await stream.read_until(b"\r\n", 4096)
        if line[:-2] != hashlib.sha224(self.password.encode()).hexdigest().encode():
            self.rejected += 1
            await stream.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")  # decoy fallback
            return
        _cmd = await stream.readexactly(1)
        host, port = await read_socks_address(stream)
        await stream.readexactly(2)
        await relay(stream, host, port)


class VlessServer(TransportMixin, BaseServer):
    def __init__(
        self, user_id: str, ssl_context: ssl.SSLContext | None = None, transport: str = "tcp", path: str = "/"
    ) -> None:
        super().__init__(ssl_context)
        self.user_id = uuid.UUID(user_id)
        self.transport = transport
        self.path = path
        self.upgrade_requests = []
        self.rejected = 0

    async def handle(self, stream: Stream) -> None:
        stream = await self.unwrap(stream)
        version = (await stream.readexactly(1))[0]
        user = await stream.readexactly(16)
        if version != 0 or user != self.user_id.bytes:
            self.rejected += 1
            return
        addons = (await stream.readexactly(1))[0]
        await stream.readexactly(addons)
        _cmd = await stream.readexactly(1)
        host, port = await read_v2ray_address(stream)
        await stream.write(b"\x00\x00")
        await relay(stream, host, port)


class _VmessServerStream(Stream):
    def __init__(self, inner: Stream, body_key: bytes, body_iv: bytes, response_auth: int) -> None:
        super().__init__()
        self._inner = inner
        self._opener = ChunkOpener(body_key, body_iv)
        self._response_key = hashlib.sha256(body_key).digest()[:16]
        self._response_iv = hashlib.sha256(body_iv).digest()[:16]
        self._sealer = ChunkSealer(self._response_key, self._response_iv)
        self._response_auth = response_auth
        self._header_sent = False

    async def _recv(self, max_bytes: int) -> bytes:
        chunk = await self._opener.read_chunk(self._inner)
        return chunk or b""

    async def write(self, data: bytes) -> None:
        output = b""
        if not self._header_sent:
            header = bytes([self._response_auth, 0, 0, 0])
            length_key = kdf16(self._response_key, b"AEAD Resp Header Len Key")
            length_iv = kdf(self._response_iv, b"AEAD Resp Header Len IV")[:12]
            payload_key = kdf16(self._response_key, b"AEAD Resp Header Key")
            payload_iv = kdf(self._response_iv, b"AEAD Resp Header IV")[:12]
            output += AESGCM(length_key).encrypt(length_iv, len(header).to_bytes(2, "big"), None)
            output += AESGCM(payload_key).encrypt(payload_iv, header, None)
            self._header_sent = True
        await self._inner.write(output + self._sealer.seal(data))

    async def close(self) -> None:
        await self._inner.close()


class VmessServer(TransportMixin, BaseServer):
    """VMess AEAD server (header authentication, chunk masking and padding)."""

    def __init__(
        self, user_id: str, ssl_context: ssl.SSLContext | None = None, transport: str = "tcp", path: str = "/"
    ) -> None:
        super().__init__(ssl_context)
        self.key = cmd_key(user_id)
        self.transport = transport
        self.path = path
        self.upgrade_requests = []
        self.rejected = 0
        self.headers: list[dict[str, int]] = []

    async def handle(self, stream: Stream) -> None:
        stream = await self.unwrap(stream)
        auth_id = await stream.readexactly(16)
        decryptor = Cipher(
            algorithms.AES(kdf16(self.key, b"AES Auth ID Encryption")), modes.ECB()
        ).decryptor()
        plain = decryptor.update(auth_id) + decryptor.finalize()
        timestamp = int.from_bytes(plain[:8], "big")
        if zlib.crc32(plain[:12]) != int.from_bytes(plain[12:], "big") or abs(time.time() - timestamp) > 120:
            self.rejected += 1
            return
        sealed_length = await stream.readexactly(18)
        nonce = await stream.readexactly(8)
        length_key = kdf16(self.key, b"VMess Header AEAD Key_Length", auth_id, nonce)
        length_iv = kdf(self.key, b"VMess Header AEAD Nonce_Length", auth_id, nonce)[:12]
        length = int.from_bytes(AESGCM(length_key).decrypt(length_iv, sealed_length, auth_id), "big")
        payload_key = kdf16(self.key, b"VMess Header AEAD Key", auth_id, nonce)
        payload_iv = kdf(self.key, b"VMess Header AEAD Nonce", auth_id, nonce)[:12]
        header = AESGCM(payload_key).decrypt(payload_iv, await stream.readexactly(length + 16), auth_id)
        if fnv1a32(header[:-4]) != int.from_bytes(header[-4:], "big"):
            raise ValueError("bad FNV checksum")
        body_iv, body_key, response_auth = header[1:17], header[17:33], header[33]
        option, padding_security, command = header[34], header[35], header[37]
        self.headers.append(
            {"version": header[0], "option": option, "security": padding_security & 0x0F, "command": command}
        )
        port = int.from_bytes(header[38:40], "big")
        atyp = header[40]
        if atyp == 1:
            host = str(ipaddress.IPv4Address(header[41:45]))
        elif atyp == 3:
            host = str(ipaddress.IPv6Address(header[41:57]))
        else:
            host = header[42 : 42 + header[41]].decode()
        await relay(_VmessServerStream(stream, body_key, body_iv, response_auth), host, port)


class _ShadowsocksServerStream(Stream):
    def __init__(self, inner: Stream, method: str, master: bytes, decryptor: AEADState) -> None:
        super().__init__()
        self._inner = inner
        self._key_length, self._cipher_cls = AEAD_CIPHERS[method]
        self._master = master
        self._decryptor = decryptor
        self._encryptor: AEADState | None = None

    async def read_chunk(self) -> bytes:
        head = await self._inner.read(18)
        if not head:
            return b""
        if len(head) < 18:
            head += await self._inner.readexactly(18 - len(head))
        length = int.from_bytes(self._decryptor.open(head), "big")
        return self._decryptor.open(await self._inner.readexactly(length + 16))

    async def _recv(self, max_bytes: int) -> bytes:
        return await self.read_chunk()

    async def write(self, data: bytes) -> None:
        prefix = b""
        if self._encryptor is None:
            salt = os.urandom(self._key_length)
            self._encryptor = AEADState(self._cipher_cls, derive_subkey(self._master, salt))
            prefix = salt
        out = prefix
        for offset in range(0, len(data), 0x3FFF):
            chunk = data[offset : offset + 0x3FFF]
            out += self._encryptor.seal(len(chunk).to_bytes(2, "big")) + self._encryptor.seal(chunk)
        await self._inner.write(out)

    async def close(self) -> None:
        await self._inner.close()


class ShadowsocksServer(BaseServer):
    def __init__(self, method: str, password: str) -> None:
        super().__init__()
        self.method = method
        self.master = evp_bytes_to_key(password.encode(), AEAD_CIPHERS[method][0])
        self.rejected = 0

    async def handle(self, stream: Stream) -> None:
        key_length, cipher_cls = AEAD_CIPHERS[self.method]
        salt = await stream.readexactly(key_length)
        server_stream = _ShadowsocksServerStream(
            stream, self.method, self.master, AEADState(cipher_cls, derive_subkey(self.master, salt))
        )
        try:
            first = await server_stream.read_chunk()
        except Exception:
            self.rejected += 1
            return
        host, port, consumed = parse_socks_address(first)
        await relay(server_stream, host, port, first[consumed:])


def _res_pq_message(nonce: bytes) -> bytes:
    body = RES_PQ.to_bytes(4, "little") + nonce + os.urandom(16)
    body += b"\x08" + os.urandom(8) + b"\x00\x00\x00"  # pq as TL bytes
    body += (0x1CB5C415).to_bytes(4, "little") + (1).to_bytes(4, "little") + os.urandom(8)
    message_id = (int(time.time() * (1 << 32)) & ~3) | 1
    return b"\x00" * 8 + message_id.to_bytes(8, "little") + len(body).to_bytes(4, "little") + body


def _frame(payload: bytes, tag: bytes) -> bytes:
    if tag == TAG_PADDED_INTERMEDIATE:
        padding = os.urandom(3)
        return (len(payload) + len(padding)).to_bytes(4, "little") + payload + padding
    return len(payload).to_bytes(4, "little") + payload


class TelegramDCServer(BaseServer):
    """Fake Telegram data center speaking the plain intermediate transport."""

    def __init__(self) -> None:
        super().__init__()
        self.requests = 0

    async def handle(self, stream: Stream) -> None:
        tag = await stream.readexactly(4)
        if tag != TAG_INTERMEDIATE:
            return
        length = int.from_bytes(await stream.readexactly(4), "little")
        payload = await stream.readexactly(length)
        nonce = payload[24:40]
        self.requests += 1
        await stream.write(_frame(_res_pq_message(nonce), TAG_INTERMEDIATE))


class _TLSRecordReader(Stream):
    def __init__(self, inner: Stream) -> None:
        super().__init__()
        self._inner = inner

    async def _recv(self, max_bytes: int) -> bytes:
        while True:
            header = await self._inner.readexactly(5)
            payload = await self._inner.readexactly(int.from_bytes(header[3:5], "big"))
            if header[0] == 0x17:
                return payload

    async def write(self, data: bytes) -> None:
        await self._inner.write(b"\x17\x03\x03" + len(data).to_bytes(2, "big") + data)

    async def close(self) -> None:
        await self._inner.close()


class MTProxyServer(BaseServer):
    """MTProto proxy (classic, secure and fake-TLS) answering ``req_pq_multi`` itself."""

    def __init__(self, secret_hex: str) -> None:
        super().__init__()
        self.secret = MTProtoSecret.parse(secret_hex)
        self.tags: list[bytes] = []
        self.dc_ids: list[int] = []
        self.sni: list[str] = []
        self.rejected = 0

    async def _fake_tls(self, stream: Stream) -> Stream | None:
        header = await stream.readexactly(5)
        record = header + await stream.readexactly(int.from_bytes(header[3:5], "big"))
        digest = record[11:43]
        computed = hmac.new(
            self.secret.key, record[:11] + b"\x00" * 32 + record[43:], hashlib.sha256
        ).digest()
        xored = bytes(a ^ b for a, b in zip(digest, computed, strict=True))
        timestamp = int.from_bytes(xored[28:], "little")
        if xored[:28] != b"\x00" * 28 or abs(time.time() - timestamp) > 300 or len(record) != 517:
            self.rejected += 1
            return None
        if self.secret.domain and self.secret.domain.encode() in record:
            self.sni.append(self.secret.domain)
        session_id = record[44 : 44 + record[43]]
        server_hello = b"\x03\x03" + b"\x00" * 32 + bytes([len(session_id)]) + session_id
        server_hello += b"\x13\x01\x00\x00\x2e\x00\x33\x00\x24\x00\x1d\x00\x20" + os.urandom(32)
        server_hello += b"\x00\x2b\x00\x02\x03\x04"
        fake_data = os.urandom(1024)
        packet = b"\x16\x03\x03" + (len(server_hello) + 4).to_bytes(2, "big")
        packet += b"\x02" + len(server_hello).to_bytes(3, "big") + server_hello
        packet += (
            b"\x14\x03\x03\x00\x01\x01" + b"\x17\x03\x03" + len(fake_data).to_bytes(2, "big") + fake_data
        )
        server_digest = hmac.new(self.secret.key, digest + packet, hashlib.sha256).digest()
        packet = packet[:11] + server_digest + packet[43:]
        await stream.write(packet)
        return _TLSRecordReader(stream)

    async def handle(self, stream: Stream) -> None:
        if self.secret.kind is SecretType.FAKE_TLS:
            wrapped = await self._fake_tls(stream)
            if wrapped is None:
                return
            stream = wrapped
        init = await stream.readexactly(64)
        cipher = ObfuscatedCipher(init, self.secret.key, server_side=True)
        decrypted = cipher.decrypt(init)
        tag = decrypted[56:60]
        if tag not in (TAG_INTERMEDIATE, TAG_PADDED_INTERMEDIATE):
            self.rejected += 1
            return
        self.tags.append(tag)
        self.dc_ids.append(int.from_bytes(decrypted[60:62], "little", signed=True))
        length = int.from_bytes(cipher.decrypt(await stream.readexactly(4)), "little")
        payload = cipher.decrypt(await stream.readexactly(length))
        if int.from_bytes(payload[20:24], "little") != 0xBE7E8EF1:
            self.rejected += 1
            return
        await stream.write(cipher.encrypt(_frame(_res_pq_message(payload[24:40]), tag)))
