"""Independent checks of the cryptographic building blocks."""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from proxyhunter.protocols.shadowsocks import AEADState, derive_subkey, evp_bytes_to_key
from proxyhunter.protocols.vmess import (
    ChunkOpener,
    ChunkSealer,
    ShakeMask,
    build_request_header,
    cmd_key,
    fnv1a32,
    kdf,
    kdf16,
    seal_header,
)
from tests.helpers.memory import MemoryStream

UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"


def generic_hmac(hash_fn: Callable[[bytes], bytes], block_size: int, key: bytes, message: bytes) -> bytes:
    """Textbook HMAC over an arbitrary hash function (RFC 2104)."""
    if len(key) > block_size:
        key = hash_fn(key)
    key = key.ljust(block_size, b"\x00")
    inner = hash_fn(bytes(b ^ 0x36 for b in key) + message)
    return hash_fn(bytes(b ^ 0x5C for b in key) + inner)


def test_vmess_kdf_matches_textbook_nested_hmac() -> None:
    def h0(data: bytes) -> bytes:
        return hmac.new(b"VMess AEAD KDF", data, hashlib.sha256).digest()

    def h1(data: bytes) -> bytes:
        return generic_hmac(h0, 64, b"path-one", data)

    def h2(data: bytes) -> bytes:
        return generic_hmac(h1, 64, b"path-two" * 10, data)  # long key path (> block size)

    key = os.urandom(16)
    assert kdf(key) == h0(key)
    assert kdf(key, b"path-one") == h1(key)
    assert kdf(key, b"path-one", b"path-two" * 10) == h2(key)
    assert kdf16(key, b"path-one") == h1(key)[:16]


def test_fnv1a32_known_vectors() -> None:
    assert fnv1a32(b"") == 0x811C9DC5
    assert fnv1a32(b"a") == 0xE40C292C
    assert fnv1a32(b"foobar") == 0xBF9CF968


def test_cmd_key_definition() -> None:
    import uuid

    expected = hashlib.md5(uuid.UUID(UUID).bytes + b"c48619fe-8f02-49e0-b9e9-edf763e17e21").digest()
    assert cmd_key(UUID) == expected


def test_shake_mask_is_a_prefix_stable_stream() -> None:
    nonce = os.urandom(16)
    mask = ShakeMask(nonce)
    values = [mask.next_uint16() for _ in range(700)]  # crosses the initial 1024-byte buffer
    stream = hashlib.shake_128(nonce).digest(1400)
    assert values == [int.from_bytes(stream[i : i + 2], "big") for i in range(0, 1400, 2)]


def test_sealed_header_can_be_opened_with_spec_derivations() -> None:
    key = cmd_key(UUID)
    header = build_request_header(os.urandom(16), os.urandom(16), 7, "example.com", 443)
    assert fnv1a32(header[:-4]) == int.from_bytes(header[-4:], "big")
    sealed = seal_header(key, header)
    auth_id, sealed_length, nonce = sealed[:16], sealed[16:34], sealed[34:42]
    length_key = kdf16(key, b"VMess Header AEAD Key_Length", auth_id, nonce)
    length_iv = kdf(key, b"VMess Header AEAD Nonce_Length", auth_id, nonce)[:12]
    length = int.from_bytes(AESGCM(length_key).decrypt(length_iv, sealed_length, auth_id), "big")
    assert length == len(header)
    payload_key = kdf16(key, b"VMess Header AEAD Key", auth_id, nonce)
    payload_iv = kdf(key, b"VMess Header AEAD Nonce", auth_id, nonce)[:12]
    assert AESGCM(payload_key).decrypt(payload_iv, sealed[42:], auth_id) == header


async def test_vmess_chunk_stream_roundtrip() -> None:
    key, iv = os.urandom(16), os.urandom(16)
    sealer = ChunkSealer(key, iv)
    payloads = [b"first", b"", b"x" * 5000]
    wire = b"".join(sealer.seal(payload) for payload in payloads[:1] + payloads[2:])
    opener = ChunkOpener(key, iv)
    stream = MemoryStream(wire)
    assert await opener.read_chunk(stream) == b"first"
    assert await opener.read_chunk(stream) == b"x" * 5000
    # An empty sealed payload is the end-of-stream marker
    eof = ChunkOpener(key, iv)
    end_stream = MemoryStream(ChunkSealer(key, iv).seal(b""))
    assert await eof.read_chunk(end_stream) is None


def test_evp_bytes_to_key() -> None:
    password = b"password"
    first = hashlib.md5(password).digest()
    second = hashlib.md5(first + password).digest()
    assert evp_bytes_to_key(password, 16) == first
    assert evp_bytes_to_key(password, 32) == first + second
    assert evp_bytes_to_key(password, 24) == (first + second)[:24]


def test_hkdf_sha1_subkey_matches_rfc5869() -> None:
    master, salt = os.urandom(32), os.urandom(32)
    prk = hmac.new(salt, master, hashlib.sha1).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < 32:
        block = hmac.new(prk, block + b"ss-subkey" + bytes([counter]), hashlib.sha1).digest()
        okm += block
        counter += 1
    assert derive_subkey(master, salt) == okm[:32]


def test_shadowsocks_nonce_is_little_endian_counter() -> None:
    key = os.urandom(16)
    state = AEADState(AESGCM, key)
    first = state.seal(b"a")
    second = state.seal(b"b")
    assert AESGCM(key).decrypt((0).to_bytes(12, "little"), first, None) == b"a"
    assert AESGCM(key).decrypt((1).to_bytes(12, "little"), second, None) == b"b"
