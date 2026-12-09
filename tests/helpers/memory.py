"""In-memory streams for protocol unit tests."""

from __future__ import annotations

import asyncio

from proxyhunter.protocols.streams import Stream


class MemoryStream(Stream):
    """Stream reading from a preset buffer and recording writes."""

    def __init__(self, incoming: bytes = b"") -> None:
        super().__init__()
        self.incoming = bytearray(incoming)
        self.written = bytearray()
        self.closed = False

    def feed(self, data: bytes) -> None:
        self.incoming += data

    async def _recv(self, max_bytes: int) -> bytes:
        if not self.incoming:
            return b""
        data = bytes(self.incoming[:max_bytes])
        del self.incoming[:max_bytes]
        return data

    async def write(self, data: bytes) -> None:
        self.written += data

    async def close(self) -> None:
        self.closed = True


class PipeStream(Stream):
    """One end of an in-memory bidirectional pipe."""

    def __init__(self) -> None:
        super().__init__()
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.peer: PipeStream | None = None
        self.closed = False

    async def _recv(self, max_bytes: int) -> bytes:
        return await self.queue.get()

    async def write(self, data: bytes) -> None:
        assert self.peer is not None
        if data:
            self.peer.queue.put_nowait(bytes(data))

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            if self.peer is not None:
                self.peer.queue.put_nowait(b"")


def pipe() -> tuple[PipeStream, PipeStream]:
    """Return two connected :class:`PipeStream` ends."""
    left, right = PipeStream(), PipeStream()
    left.peer, right.peer = right, left
    return left, right
