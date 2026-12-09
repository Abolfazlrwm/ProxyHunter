"""Shadowsocks parser (SIP002 / legacy) and AEAD client.

AEAD stream format (SIP004)::

    salt  [E(len)+tag][E(payload)+tag]  [E(len)+tag][E(payload)+tag] ...

with per-session subkey ``HKDF-SHA1(master_key, salt, "ss-subkey")`` and a
little-endian nonce counter. The first payload starts with the SOCKS-style target
address. Full verification is available for the AEAD ciphers supported by the
``cryptography`` package; Shadowsocks-2022, legacy stream ciphers and plugin-based
configurations are verified at the TCP level only.
"""

from __future__ import annotations

import hashlib
import os
from urllib.parse import quote, unquote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from proxyhunter.core.exceptions import ConfigValidationError, HandshakeError, ParseError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.core.utils import b64decode_text, b64encode_text
from proxyhunter.protocols.base import (
    Capability,
    CapabilityInfo,
    CheckContext,
    ProtocolHandler,
)
from proxyhunter.protocols.common import (
    decode_remark,
    encode_query,
    encode_remark,
    encode_socks_address,
    format_host,
    parse_query,
)
from proxyhunter.protocols.socks5 import split_host_port
from proxyhunter.protocols.streams import Stream

AEAD_CIPHERS: dict[str, tuple[int, type[AESGCM] | type[ChaCha20Poly1305]]] = {
    "aes-128-gcm": (16, AESGCM),
    "aes-192-gcm": (24, AESGCM),
    "aes-256-gcm": (32, AESGCM),
    "chacha20-ietf-poly1305": (32, ChaCha20Poly1305),
    "chacha20-poly1305": (32, ChaCha20Poly1305),
}
SS2022_CIPHERS = frozenset(
    {"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"}
)
LEGACY_CIPHERS = frozenset(
    {
        "xchacha20-ietf-poly1305",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "camellia-128-cfb",
        "camellia-192-cfb",
        "camellia-256-cfb",
        "chacha20-ietf",
        "chacha20",
        "salsa20",
        "rc4-md5",
        "bf-cfb",
        "none",
        "plain",
    }
)
KNOWN_CIPHERS = frozenset(AEAD_CIPHERS) | SS2022_CIPHERS | LEGACY_CIPHERS
MAX_PAYLOAD = 0x3FFF
TAG_SIZE = 16


def evp_bytes_to_key(password: bytes, key_length: int) -> bytes:
    """OpenSSL ``EVP_BytesToKey`` with MD5 and no salt (Shadowsocks master key)."""
    blocks: list[bytes] = []
    previous = b""
    while sum(len(block) for block in blocks) < key_length:
        previous = hashlib.md5(previous + password, usedforsecurity=False).digest()
        blocks.append(previous)
    return b"".join(blocks)[:key_length]


def derive_subkey(master_key: bytes, salt: bytes) -> bytes:
    """``HKDF-SHA1(master_key, salt, info="ss-subkey")``."""
    return HKDF(algorithm=hashes.SHA1(), length=len(master_key), salt=salt, info=b"ss-subkey").derive(  # noqa: S303
        master_key
    )


class AEADState:
    """AEAD cipher with the Shadowsocks little-endian nonce counter."""

    def __init__(self, cipher_cls: type[AESGCM] | type[ChaCha20Poly1305], key: bytes) -> None:
        self._aead = cipher_cls(key)
        self._counter = 0

    def _nonce(self) -> bytes:
        nonce = self._counter.to_bytes(12, "little")
        self._counter += 1
        return nonce

    def seal(self, data: bytes) -> bytes:
        """Encrypt one AEAD block."""
        return self._aead.encrypt(self._nonce(), data, None)

    def open(self, data: bytes) -> bytes:
        """Decrypt one AEAD block."""
        return self._aead.decrypt(self._nonce(), data, None)


class ShadowsocksAEADStream(Stream):
    """Client side Shadowsocks AEAD stream to ``host:port``."""

    def __init__(
        self, inner: Stream, method: str, password: str, host: str, port: int, salt: bytes | None = None
    ) -> None:
        super().__init__()
        key_length, cipher_cls = AEAD_CIPHERS[method]
        self._inner = inner
        self._cipher_cls = cipher_cls
        self._key_length = key_length
        self._master = evp_bytes_to_key(password.encode("utf-8"), key_length)
        self._salt = salt if salt is not None else os.urandom(key_length)
        self._encryptor = AEADState(cipher_cls, derive_subkey(self._master, self._salt))
        self._decryptor: AEADState | None = None
        self._address: bytes | None = encode_socks_address(host, port)

    def _encode(self, payload: bytes) -> bytes:
        output = bytearray()
        for offset in range(0, len(payload), MAX_PAYLOAD):
            chunk = payload[offset : offset + MAX_PAYLOAD]
            output += self._encryptor.seal(len(chunk).to_bytes(2, "big"))
            output += self._encryptor.seal(chunk)
        return bytes(output)

    async def write(self, data: bytes) -> None:
        prefix = b""
        if self._address is not None:
            prefix = self._salt
            data = self._address + data
            self._address = None
        await self._inner.write(prefix + self._encode(data))

    async def _recv(self, max_bytes: int) -> bytes:
        if self._address is not None:
            await self.write(b"")
        try:
            if self._decryptor is None:
                salt = await self._inner.readexactly(self._key_length)
                self._decryptor = AEADState(self._cipher_cls, derive_subkey(self._master, salt))
            head = await self._inner.read(2 + TAG_SIZE)
            if not head:
                return b""
            if len(head) < 2 + TAG_SIZE:
                head += await self._inner.readexactly(2 + TAG_SIZE - len(head))
            length = int.from_bytes(self._decryptor.open(head), "big") & MAX_PAYLOAD
            return self._decryptor.open(await self._inner.readexactly(length + TAG_SIZE))
        except InvalidTag as exc:
            raise HandshakeError("Shadowsocks authentication failed (wrong password or cipher)") from exc

    async def close(self) -> None:
        await self._inner.close()


def _split_userinfo(userinfo: str) -> tuple[str, str]:
    text = unquote(userinfo)
    if ":" in text:
        method, _, password = text.partition(":")
        if method.lower() in KNOWN_CIPHERS:
            return method.lower(), password
    try:
        decoded = b64decode_text(text)
    except ValueError as exc:
        raise ParseError("invalid Shadowsocks credentials", category="credentials") from exc
    method, sep, password = decoded.partition(":")
    if not sep:
        raise ParseError("invalid Shadowsocks credentials", category="credentials")
    return method.strip().lower(), password


class ShadowsocksHandler(ProtocolHandler):
    """``ss://base64url(method:password)@host:port/?plugin=...#tag`` and legacy links."""

    protocol = Protocol.SHADOWSOCKS
    schemes = ("ss",)

    def parse(self, uri: str) -> ProxyConfig:
        text = uri.strip()
        if not text.lower().startswith("ss://"):
            raise ParseError("not a Shadowsocks URI")
        body = text[5:]
        body, _, fragment = body.partition("#")
        main, _, query = body.partition("?")
        main = main.rstrip("/")
        if "@" in main:
            userinfo, _, hostport = main.rpartition("@")
            method, password = _split_userinfo(userinfo)
        else:
            try:
                decoded = b64decode_text(unquote(main))
            except ValueError as exc:
                raise ParseError("invalid legacy Shadowsocks payload", category="encoding") from exc
            creds, sep, hostport = decoded.rpartition("@")
            if not sep:
                raise ParseError("invalid legacy Shadowsocks payload", category="encoding")
            method, _, password = creds.partition(":")
            method = method.strip().lower()
        host, port = split_host_port(hostport.strip())
        params = parse_query(query)
        plugin = params.get("plugin") or None
        plugin_name, plugin_opts = None, None
        if plugin:
            plugin_name, _, plugin_opts = plugin.partition(";")
        return ProxyConfig(
            protocol=Protocol.SHADOWSOCKS,
            host=host,
            port=port,
            method=method,
            password=password,
            plugin=plugin_name or None,
            plugin_opts=plugin_opts or None,
            remark=decode_remark(fragment),
        )

    def to_uri(self, config: ProxyConfig) -> str:
        method = config.method or ""
        password = config.password or ""
        if method in SS2022_CIPHERS:
            userinfo = f"{quote(method, safe='')}:{quote(password, safe='')}"
        else:
            userinfo = b64encode_text(f"{method}:{password}", urlsafe=True, padding=False)
        uri = f"ss://{userinfo}@{format_host(config.host)}:{config.port}"
        if config.plugin:
            plugin = config.plugin + (f";{config.plugin_opts}" if config.plugin_opts else "")
            uri = f"{uri}/?{encode_query({'plugin': plugin})}"
        fragment = encode_remark(config.remark)
        return f"{uri}#{fragment}" if fragment else uri

    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        return (
            config.host,
            config.port,
            config.method or "",
            config.password or "",
            config.plugin or "",
            config.plugin_opts or "",
        )

    def validate(self, config: ProxyConfig) -> None:
        super().validate(config)
        if (config.method or "") not in KNOWN_CIPHERS:
            raise ConfigValidationError(f"unknown Shadowsocks cipher {config.method!r}", category="cipher")
        if not config.password and config.method not in {"none", "plain"}:
            raise ConfigValidationError("Shadowsocks password is empty", category="credentials")

    def capability(self, config: ProxyConfig) -> CapabilityInfo:
        if config.plugin:
            return CapabilityInfo(Capability.TCP, f"plugin {config.plugin} is verified at TCP level only")
        if config.method in AEAD_CIPHERS:
            return CapabilityInfo(Capability.FULL)
        return CapabilityInfo(Capability.TCP, f"cipher {config.method} is verified at TCP level only")

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        stream = await ctx.dial(None)
        ctx.progress.enter(TestStage.HANDSHAKE)
        return _HandshakeTrackingStream(
            ShadowsocksAEADStream(stream, config.method or "", config.password or "", host, port), ctx
        )


class _HandshakeTrackingStream(Stream):
    """Marks the handshake level once the server's first authenticated chunk arrives."""

    def __init__(self, inner: Stream, ctx: CheckContext) -> None:
        super().__init__()
        self._inner = inner
        self._ctx = ctx

    async def write(self, data: bytes) -> None:
        await self._inner.write(data)

    async def _recv(self, max_bytes: int) -> bytes:
        data = await self._inner.read(max_bytes)
        if data:
            self._ctx.progress.reach(ValidationLevel.HANDSHAKE)
        return data

    async def close(self) -> None:
        await self._inner.close()
