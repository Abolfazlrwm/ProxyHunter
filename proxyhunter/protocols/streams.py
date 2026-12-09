"""Minimal async byte streams that protocol clients can layer on top of each other.

A protocol client typically builds a stack like::

    TCPStream -> (TLS via start_tls) -> WebSocketStream -> VMessStream -> TLSStream (test URL)

Every layer implements :class:`Stream`, which provides buffered ``read``,
``readexactly`` and ``read_until`` on top of a single ``_recv`` primitive.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ssl
from abc import ABC, abstractmethod
from collections.abc import Sequence

from proxyhunter.core.exceptions import HandshakeError

DEFAULT_READ_SIZE = 65536


class Stream(ABC):
    """Abstract bidirectional byte stream with an internal read buffer."""

    def __init__(self) -> None:
        self._buffer = bytearray()

    @abstractmethod
    async def _recv(self, max_bytes: int) -> bytes:
        """Receive up to ``max_bytes`` bytes; return ``b""`` on EOF."""

    @abstractmethod
    async def write(self, data: bytes) -> None:
        """Send ``data``."""

    @abstractmethod
    async def close(self) -> None:
        """Close the stream (and any underlying stream)."""

    async def read(self, max_bytes: int = DEFAULT_READ_SIZE) -> bytes:
        """Read up to ``max_bytes`` bytes (``b""`` on EOF)."""
        if self._buffer:
            data = bytes(self._buffer[:max_bytes])
            del self._buffer[:max_bytes]
            return data
        data = await self._recv(max_bytes)
        if len(data) > max_bytes:
            self._buffer.extend(data[max_bytes:])
            data = data[:max_bytes]
        return data

    async def readexactly(self, size: int) -> bytes:
        """Read exactly ``size`` bytes.

        Raises:
            HandshakeError: if the peer closes the connection early.
        """
        while len(self._buffer) < size:
            chunk = await self._recv(DEFAULT_READ_SIZE)
            if not chunk:
                raise HandshakeError(f"connection closed by peer after {len(self._buffer)} of {size} bytes")
            self._buffer.extend(chunk)
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    async def read_until(self, separator: bytes, limit: int) -> bytes:
        """Read until ``separator`` (inclusive), failing if more than ``limit`` bytes arrive."""
        while True:
            index = self._buffer.find(separator)
            if index >= 0:
                end = index + len(separator)
                data = bytes(self._buffer[:end])
                del self._buffer[:end]
                return data
            if len(self._buffer) > limit:
                raise HandshakeError("response header exceeds size limit")
            chunk = await self._recv(DEFAULT_READ_SIZE)
            if not chunk:
                raise HandshakeError("connection closed by peer before end of response header")
            self._buffer.extend(chunk)

    def unread(self, data: bytes) -> None:
        """Push ``data`` back to the front of the read buffer."""
        self._buffer[:0] = data


class TCPStream(Stream):
    """Stream over an asyncio TCP connection (optionally upgraded to TLS)."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        super().__init__()
        self._reader = reader
        self._writer = writer

    async def _recv(self, max_bytes: int) -> bytes:
        return await self._reader.read(max_bytes)

    async def write(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def start_tls(self, context: ssl.SSLContext, server_hostname: str | None, timeout: float) -> None:
        """Upgrade the connection to TLS in place."""
        await self._writer.start_tls(context, server_hostname=server_hostname, ssl_handshake_timeout=timeout)

    @property
    def negotiated_alpn(self) -> str | None:
        """ALPN protocol selected by the server, if TLS is active."""
        ssl_object = self._writer.get_extra_info("ssl_object")
        return ssl_object.selected_alpn_protocol() if ssl_object is not None else None

    async def close(self) -> None:
        if not self._writer.is_closing():
            self._writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._writer.wait_closed(), timeout=1.0)


class TLSStream(Stream):
    """TLS client implemented with memory BIOs, usable over any :class:`Stream`.

    Used to speak HTTPS to the test URL *through* an established proxy tunnel.
    """

    def __init__(self, inner: Stream, context: ssl.SSLContext, server_hostname: str | None) -> None:
        super().__init__()
        self._inner = inner
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._ssl = context.wrap_bio(
            self._incoming, self._outgoing, server_side=False, server_hostname=server_hostname
        )

    @property
    def negotiated_alpn(self) -> str | None:
        """ALPN protocol selected by the server (after the handshake)."""
        return self._ssl.selected_alpn_protocol()

    async def handshake(self) -> None:
        """Perform the TLS handshake.

        Raises:
            HandshakeError: on EOF during the handshake.
            ssl.SSLError: on certificate or protocol errors.
        """
        while True:
            try:
                self._ssl.do_handshake()
                break
            except ssl.SSLWantReadError:
                await self._flush()
                data = await self._inner.read(DEFAULT_READ_SIZE)
                if not data:
                    raise HandshakeError("connection closed during TLS handshake") from None
                self._incoming.write(data)
        await self._flush()

    async def _flush(self) -> None:
        pending = self._outgoing.read()
        if pending:
            await self._inner.write(pending)

    async def write(self, data: bytes) -> None:
        self._ssl.write(data)
        await self._flush()

    async def _recv(self, max_bytes: int) -> bytes:
        while True:
            try:
                return self._ssl.read(max_bytes)
            except ssl.SSLWantReadError:
                await self._flush()
                data = await self._inner.read(DEFAULT_READ_SIZE)
                if not data:
                    return b""
                self._incoming.write(data)
            except ssl.SSLZeroReturnError:
                return b""

    async def close(self) -> None:
        await self._inner.close()


class HeaderOnFirstWriteStream(Stream):
    """Prepends a protocol header to the first payload written (saves a round-trip)."""

    def __init__(self, inner: Stream, header: bytes) -> None:
        super().__init__()
        self._inner = inner
        self._header: bytes | None = header

    async def write(self, data: bytes) -> None:
        if self._header is not None:
            data = self._header + data
            self._header = None
        await self._inner.write(data)

    async def _recv(self, max_bytes: int) -> bytes:
        if self._header is not None:
            header, self._header = self._header, None
            await self._inner.write(header)
        return await self._inner.read(max_bytes)

    async def close(self) -> None:
        await self._inner.close()


@functools.lru_cache(maxsize=32)
def client_ssl_context(verify: bool, alpn: tuple[str, ...] = ()) -> ssl.SSLContext:
    """Return a cached client SSL context.

    Args:
        verify: Verify certificates and hostnames.
        alpn: ALPN protocols to offer.
    """
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if alpn:
        context.set_alpn_protocols(list(alpn))
    return context


def alpn_tuple(values: Sequence[str] | None) -> tuple[str, ...]:
    """Normalise ALPN values to a hashable tuple."""
    return tuple(values or ())
