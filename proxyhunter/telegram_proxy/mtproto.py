"""MTProto proxy client used for safe connectivity verification.

Verification sends one unauthenticated ``req_pq_multi`` request (the first message
every Telegram client sends) through the proxy to a Telegram data center and
requires a ``resPQ`` answer carrying our nonce. For fake-TLS secrets the proxy's
ServerHello is additionally authenticated with HMAC-SHA256 over the secret, exactly
like official Telegram clients do, so a decoy web server can never pass the check.

Nothing else is sent and no authorization key is created.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from proxyhunter.core.exceptions import HandshakeError
from proxyhunter.protocols.streams import Stream

REQ_PQ_MULTI = 0xBE7E8EF1
RES_PQ = 0x05162463
TAG_ABRIDGED = b"\xef\xef\xef\xef"
TAG_INTERMEDIATE = b"\xee\xee\xee\xee"
TAG_PADDED_INTERMEDIATE = b"\xdd\xdd\xdd\xdd"
MAX_PACKET = 1 << 20
TLS_RECORD_LIMIT = 16384
_FORBIDDEN_PREFIXES = (
    b"HEAD",
    b"POST",
    b"GET ",
    b"OPTI",
    b"\x16\x03\x01\x02",
    TAG_PADDED_INTERMEDIATE,
    TAG_INTERMEDIATE,
)
_GREASE = tuple(((value << 4) | 0x0A).to_bytes(1, "big") * 2 for value in range(16))
CLIENT_HELLO_SIZE = 517
CCS_RECORD = b"\x14\x03\x03\x00\x01\x01"


# --------------------------------------------------------------------------- #
# Obfuscated2 transport
# --------------------------------------------------------------------------- #


def generate_init_header(proto_tag: bytes, dc_id: int) -> bytearray:
    """Random 64-byte obfuscation header with protocol tag and DC id."""
    while True:
        header = bytearray(os.urandom(64))
        if header[0] == 0xEF or bytes(header[:4]) in _FORBIDDEN_PREFIXES:
            continue
        if header[4:8] == b"\x00\x00\x00\x00":
            continue
        header[56:60] = proto_tag
        header[60:62] = dc_id.to_bytes(2, "little", signed=True)
        return header


class ObfuscatedCipher:
    """AES-256-CTR keystreams derived from the obfuscation header (and secret)."""

    def __init__(self, header: bytes, secret_key: bytes | None, *, server_side: bool = False) -> None:
        forward_key, forward_iv = header[8:40], header[40:56]
        reverse = header[8:56][::-1]
        backward_key, backward_iv = reverse[:32], reverse[32:48]
        if secret_key:
            forward_key = hashlib.sha256(forward_key + secret_key).digest()
            backward_key = hashlib.sha256(backward_key + secret_key).digest()
        send_key, send_iv, recv_key, recv_iv = (
            (backward_key, backward_iv, forward_key, forward_iv)
            if server_side
            else (forward_key, forward_iv, backward_key, backward_iv)
        )
        self._encryptor = Cipher(algorithms.AES(send_key), modes.CTR(send_iv)).encryptor()
        self._decryptor = Cipher(algorithms.AES(recv_key), modes.CTR(recv_iv)).decryptor()

    def encrypt(self, data: bytes) -> bytes:
        """Encrypt outgoing bytes."""
        return self._encryptor.update(data)

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt incoming bytes."""
        return self._decryptor.update(data)


def obfuscated_handshake(
    proto_tag: bytes, dc_id: int, secret_key: bytes | None
) -> tuple[bytes, ObfuscatedCipher]:
    """Return the 64-byte wire header and the cipher for the session."""
    header = generate_init_header(proto_tag, dc_id)
    cipher = ObfuscatedCipher(bytes(header), secret_key)
    encrypted = cipher.encrypt(bytes(header))
    return bytes(header[:56]) + encrypted[56:64], cipher


class ObfuscatedStream(Stream):
    """Encrypts writes / decrypts reads with :class:`ObfuscatedCipher`."""

    def __init__(self, inner: Stream, cipher: ObfuscatedCipher, init_header: bytes | None = None) -> None:
        super().__init__()
        self._inner = inner
        self._cipher = cipher
        self._pending = init_header

    async def write(self, data: bytes) -> None:
        payload = self._cipher.encrypt(data)
        if self._pending is not None:
            payload = self._pending + payload
            self._pending = None
        await self._inner.write(payload)

    async def _recv(self, max_bytes: int) -> bytes:
        data = await self._inner.read(max_bytes)
        return self._cipher.decrypt(data) if data else b""

    async def close(self) -> None:
        await self._inner.close()


# --------------------------------------------------------------------------- #
# MTProto framing
# --------------------------------------------------------------------------- #


def build_req_pq_multi(now: float | None = None) -> tuple[bytes, bytes]:
    """Unencrypted ``req_pq_multi`` message and its nonce."""
    nonce = os.urandom(16)
    body = REQ_PQ_MULTI.to_bytes(4, "little") + nonce
    message_id = int((time.time() if now is None else now) * (1 << 32)) & ~3
    message = b"\x00" * 8 + message_id.to_bytes(8, "little") + len(body).to_bytes(4, "little") + body
    return message, nonce


def frame_packet(payload: bytes, proto_tag: bytes) -> bytes:
    """Frame ``payload`` with the intermediate or padded-intermediate transport."""
    if proto_tag == TAG_PADDED_INTERMEDIATE:
        padding = os.urandom(secrets.randbelow(16))
        return (len(payload) + len(padding)).to_bytes(4, "little") + payload + padding
    if proto_tag == TAG_INTERMEDIATE:
        return len(payload).to_bytes(4, "little") + payload
    raise ValueError("unsupported protocol tag")


async def read_packet(stream: Stream) -> bytes:
    """Read one intermediate / padded-intermediate packet."""
    length = int.from_bytes(await stream.readexactly(4), "little") & 0x7FFFFFFF
    if length > MAX_PACKET:
        raise HandshakeError("MTProto packet too large")
    return await stream.readexactly(length)


def parse_res_pq(payload: bytes, nonce: bytes) -> None:
    """Validate a ``resPQ`` answer.

    Raises:
        HandshakeError: for transport errors or unexpected answers.
    """
    if len(payload) == 4:
        code = int.from_bytes(payload, "little", signed=True)
        raise HandshakeError(f"Telegram transport error {code}")
    if len(payload) < 20 + 20:
        raise HandshakeError("MTProto response too short")
    if payload[:8] != b"\x00" * 8:
        raise HandshakeError("unexpected encrypted MTProto response")
    length = int.from_bytes(payload[16:20], "little")
    body = payload[20 : 20 + length]
    if len(body) < 20 or int.from_bytes(body[:4], "little") != RES_PQ:
        raise HandshakeError("unexpected MTProto constructor in response")
    if not hmac.compare_digest(body[4:20], nonce):
        raise HandshakeError("MTProto nonce mismatch")


# --------------------------------------------------------------------------- #
# Fake TLS
# --------------------------------------------------------------------------- #


def _ext(ext_type: bytes, data: bytes) -> bytes:
    return ext_type + len(data).to_bytes(2, "big") + data


def build_client_hello(
    domain: str, secret_key: bytes, *, timestamp: int | None = None
) -> tuple[bytes, bytes]:
    """Build a 517-byte fake-TLS ClientHello.

    Returns:
        ``(record, client_random)`` where ``client_random`` is the HMAC based digest
        embedded in the random field (needed to authenticate the ServerHello).
    """
    sni = domain.encode("ascii")
    grease = list(_GREASE)
    secrets.SystemRandom().shuffle(grease)
    key_share = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    cipher_suites = grease[0] + bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
    group = grease[2]
    extensions = b"".join(
        [
            _ext(grease[1], b""),
            _ext(
                b"\x00\x00", (len(sni) + 3).to_bytes(2, "big") + b"\x00" + len(sni).to_bytes(2, "big") + sni
            ),
            _ext(b"\x00\x17", b""),
            _ext(b"\xff\x01", b"\x00"),
            _ext(b"\x00\x0a", b"\x00\x08" + group + b"\x00\x1d\x00\x17\x00\x18"),
            _ext(b"\x00\x0b", b"\x01\x00"),
            _ext(b"\x00\x23", b""),
            _ext(b"\x00\x10", b"\x00\x0c\x02h2\x08http/1.1"),
            _ext(b"\x00\x05", b"\x01\x00\x00\x00\x00"),
            _ext(b"\x00\x0d", b"\x00\x10" + bytes.fromhex("04030804040105030805050108060601")),
            _ext(b"\x00\x12", b""),
            _ext(
                b"\x00\x33",
                (41).to_bytes(2, "big") + group + b"\x00\x01\x00" + b"\x00\x1d\x00\x20" + key_share,
            ),
            _ext(b"\x00\x2d", b"\x01\x01"),
            _ext(b"\x00\x2b", b"\x06" + grease[3] + b"\x03\x04\x03\x03"),
            _ext(b"\x00\x1b", b"\x02\x00\x02"),
            _ext(grease[4], b"\x00"),
        ]
    )
    session_id = os.urandom(32)
    fixed = (
        b"\x03\x03"
        + b"\x00" * 32
        + bytes([len(session_id)])
        + session_id
        + len(cipher_suites).to_bytes(2, "big")
        + cipher_suites
        + b"\x01\x00"
    )
    padding_length = (CLIENT_HELLO_SIZE - 9) - len(fixed) - 2 - len(extensions) - 4
    if padding_length < 0:
        raise HandshakeError("fake-TLS domain is too long for the ClientHello")
    extensions += _ext(b"\x00\x15", b"\x00" * padding_length)
    body = fixed + len(extensions).to_bytes(2, "big") + extensions
    record = bytearray(
        b"\x16\x03\x01" + (len(body) + 4).to_bytes(2, "big") + b"\x01" + len(body).to_bytes(3, "big") + body
    )
    if len(record) != CLIENT_HELLO_SIZE:  # pragma: no cover - guarded by the arithmetic above
        raise HandshakeError("internal error building ClientHello")
    digest = hmac.new(secret_key, bytes(record), hashlib.sha256).digest()
    now = int(time.time()) if timestamp is None else timestamp
    tail = (int.from_bytes(digest[28:32], "little") ^ now).to_bytes(4, "little")
    client_random = digest[:28] + tail
    record[11:43] = client_random
    return bytes(record), client_random


async def read_server_hello(stream: Stream) -> bytes:
    """Read the fake-TLS ServerHello + ChangeCipherSpec + first application record."""
    header = await stream.readexactly(5)
    if header[:3] != b"\x16\x03\x03":
        raise HandshakeError("server did not answer with a TLS 1.2+ handshake record")
    length = int.from_bytes(header[3:5], "big")
    if length > TLS_RECORD_LIMIT:
        raise HandshakeError("oversized ServerHello record")
    hello = header + await stream.readexactly(length)
    marker = await stream.readexactly(9)
    if marker != CCS_RECORD + b"\x17\x03\x03":
        raise HandshakeError("unexpected records after ServerHello")
    app_length = int.from_bytes(await stream.readexactly(2), "big")
    if app_length > TLS_RECORD_LIMIT + 256:
        raise HandshakeError("oversized application record")
    application = await stream.readexactly(app_length)
    return hello + marker + app_length.to_bytes(2, "big") + application


def verify_server_hello(response: bytes, client_random: bytes, secret_key: bytes) -> None:
    """Authenticate the ServerHello random field (HMAC over client random + response).

    Raises:
        HandshakeError: if the response was not produced by a proxy knowing the secret.
    """
    if len(response) < 43:
        raise HandshakeError("ServerHello too short")
    zeroed = response[:11] + b"\x00" * 32 + response[43:]
    expected = hmac.new(secret_key, client_random + zeroed, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, response[11:43]):
        raise HandshakeError(
            "fake-TLS ServerHello failed authentication (wrong secret or not an MTProto proxy)"
        )


class FakeTLSStream(Stream):
    """Wraps data in TLS application-data records (fake-TLS mode)."""

    def __init__(self, inner: Stream) -> None:
        super().__init__()
        self._inner = inner
        self._first_write = True

    async def write(self, data: bytes) -> None:
        output = bytearray()
        if self._first_write:
            output += CCS_RECORD
            self._first_write = False
        for offset in range(0, len(data), TLS_RECORD_LIMIT):
            chunk = data[offset : offset + TLS_RECORD_LIMIT]
            output += b"\x17\x03\x03" + len(chunk).to_bytes(2, "big") + chunk
        await self._inner.write(bytes(output))

    async def _recv(self, max_bytes: int) -> bytes:
        while True:
            header = await self._inner.read(5)
            if not header:
                return b""
            if len(header) < 5:
                header += await self._inner.readexactly(5 - len(header))
            length = int.from_bytes(header[3:5], "big")
            if length > TLS_RECORD_LIMIT + 256:
                raise HandshakeError("oversized TLS record")
            payload = await self._inner.readexactly(length)
            if header[0] == 0x14:
                continue
            if header[0] != 0x17:
                raise HandshakeError(f"unexpected TLS record type {header[0]}")
            if payload:
                return payload

    async def close(self) -> None:
        await self._inner.close()


async def mtproto_request_via(stream: Stream, proto_tag: bytes) -> None:
    """Send ``req_pq_multi`` over an established (plain or obfuscated) stream and verify."""
    request, nonce = build_req_pq_multi()
    await stream.write(frame_packet(request, proto_tag))
    parse_res_pq(await read_packet(stream), nonce)
