"""VMess parser and AEAD client.

Supported share-link formats:

* v2rayN: ``vmess://base64(JSON)`` (``v``, ``ps``, ``add``, ``port``, ``id``, ``aid``,
  ``scy``, ``net``, ``type``, ``host``, ``path``, ``tls``, ``sni``, ``alpn``, ``fp``)
* Xray standard: ``vmess://uuid@host:port?type=ws&security=tls...#remark``
* Shadowrocket: ``vmess://base64(cipher:uuid@host:port)?remarks=..&obfs=websocket``

The client implements the VMess AEAD header (AuthID + sealed header, as used by
Xray/V2Ray since 2021) and an AES-128-GCM chunk stream with chunk masking and
global padding. Legacy MD5 (``alterId > 0``) authentication is not implemented;
modern servers accept AEAD headers for all users.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
import zlib
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from typing import Protocol as TypingProtocol
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from proxyhunter.core.exceptions import ConfigValidationError, HandshakeError, ParseError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.core.utils import b64decode_text, b64encode_text, sanitize_text
from proxyhunter.protocols.base import CapabilityInfo, CheckContext, ProtocolHandler
from proxyhunter.protocols.common import (
    decode_remark,
    encode_remark,
    encode_v2ray_address,
    format_host,
    normalize_host,
    normalize_uuid,
    parse_bool,
    parse_port,
    parse_query,
    split_alpn,
)
from proxyhunter.protocols.streams import Stream
from proxyhunter.protocols.transport import open_transport
from proxyhunter.protocols.xray_common import (
    apply_transport_params,
    clear_tls_fields,
    normalize_network,
    normalize_security,
    split_authority_uri,
    streaming_capability,
    transport_identity,
    transport_params,
)

VMESS_CIPHERS = frozenset({"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero", "aes-128-cfb", ""})
_BROKEN_REMARK_RE = re.compile(r'"ps"\s*:\s*[^"{},]*"?\s*(?=,|})')
_CMD_KEY_SALT = b"c48619fe-8f02-49e0-b9e9-edf763e17e21"
_KDF_ROOT = b"VMess AEAD KDF"
SECURITY_AES128_GCM = 0x03
OPTION_CHUNK_STREAM = 0x01
OPTION_CHUNK_MASKING = 0x04
OPTION_GLOBAL_PADDING = 0x08
REQUEST_OPTIONS = OPTION_CHUNK_STREAM | OPTION_CHUNK_MASKING | OPTION_GLOBAL_PADDING
COMMAND_TCP = 0x01
MAX_CHUNK_PAYLOAD = 8192
GCM_OVERHEAD = 16


# --------------------------------------------------------------------------- #
# Key derivation (VMess AEAD nested HMAC construction)
# --------------------------------------------------------------------------- #


class _Hasher(TypingProtocol):
    def update(self, data: bytes, /) -> None: ...

    def digest(self) -> bytes: ...

    def copy(self) -> _Hasher: ...


class _NestedHMAC:
    """HMAC whose underlying hash function is another HMAC (V2Ray ``hMacCreator``)."""

    block_size = 64
    digest_size = 32

    def __init__(self, key: bytes, parent: Callable[[], _Hasher]) -> None:
        if len(key) > self.block_size:
            hasher = parent()
            hasher.update(key)
            key = hasher.digest()
        key = key.ljust(self.block_size, b"\x00")
        self._inner = parent()
        self._inner.update(bytes(b ^ 0x36 for b in key))
        self._outer = parent()
        self._outer.update(bytes(b ^ 0x5C for b in key))

    def update(self, data: bytes, /) -> None:
        self._inner.update(data)

    def copy(self) -> _NestedHMAC:
        clone = object.__new__(_NestedHMAC)
        clone._inner = self._inner.copy()
        clone._outer = self._outer.copy()
        return clone

    def digest(self) -> bytes:
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()


def _root_hasher() -> _Hasher:
    return hmac.new(_KDF_ROOT, digestmod=hashlib.sha256)


def kdf(key: bytes, *path: bytes) -> bytes:
    """VMess AEAD KDF (32 bytes)."""
    factory: Callable[[], _Hasher] = _root_hasher
    for segment in path:
        factory = functools.partial(_NestedHMAC, segment, factory)
    hasher = factory()
    hasher.update(key)
    return hasher.digest()


def kdf16(key: bytes, *path: bytes) -> bytes:
    """First 16 bytes of :func:`kdf`."""
    return kdf(key, *path)[:16]


def cmd_key(user_id: str) -> bytes:
    """``MD5(UUID || magic)`` command key."""
    return hashlib.md5(uuid.UUID(user_id).bytes + _CMD_KEY_SALT, usedforsecurity=False).digest()


def create_auth_id(key: bytes, timestamp: int) -> bytes:
    """Encrypted AuthID: AES-ECB(KDF16(cmdKey), time || rand4 || crc32)."""
    plain = timestamp.to_bytes(8, "big") + os.urandom(4)
    plain += zlib.crc32(plain).to_bytes(4, "big")
    encryptor = Cipher(algorithms.AES(kdf16(key, b"AES Auth ID Encryption")), modes.ECB()).encryptor()  # noqa: S305
    return encryptor.update(plain) + encryptor.finalize()


def seal_header(key: bytes, header: bytes, timestamp: int | None = None) -> bytes:
    """Seal a request header: ``AuthID || E(len) || nonce || E(header)``."""
    auth_id = create_auth_id(key, int(time.time()) if timestamp is None else timestamp)
    nonce = os.urandom(8)
    length_key = kdf16(key, b"VMess Header AEAD Key_Length", auth_id, nonce)
    length_iv = kdf(key, b"VMess Header AEAD Nonce_Length", auth_id, nonce)[:12]
    sealed_length = AESGCM(length_key).encrypt(length_iv, len(header).to_bytes(2, "big"), auth_id)
    payload_key = kdf16(key, b"VMess Header AEAD Key", auth_id, nonce)
    payload_iv = kdf(key, b"VMess Header AEAD Nonce", auth_id, nonce)[:12]
    sealed_header = AESGCM(payload_key).encrypt(payload_iv, header, auth_id)
    return auth_id + sealed_length + nonce + sealed_header


def fnv1a32(data: bytes) -> int:
    """32-bit FNV-1a hash."""
    value = 0x811C9DC5
    for byte in data:
        value ^= byte
        value = (value * 0x01000193) & 0xFFFFFFFF
    return value


def build_request_header(body_iv: bytes, body_key: bytes, response_auth: int, host: str, port: int) -> bytes:
    """Plain VMess request header (before AEAD sealing)."""
    padding_length = secrets.randbelow(16)
    header = bytearray([0x01])
    header += body_iv
    header += body_key
    header.append(response_auth)
    header.append(REQUEST_OPTIONS)
    header.append((padding_length << 4) | SECURITY_AES128_GCM)
    header.append(0x00)
    header.append(COMMAND_TCP)
    header += encode_v2ray_address(host, port)
    header += os.urandom(padding_length)
    header += fnv1a32(bytes(header)).to_bytes(4, "big")
    return bytes(header)


class ShakeMask:
    """SHAKE128 based size mask / padding generator."""

    def __init__(self, nonce: bytes) -> None:
        self._nonce = nonce
        self._stream = b""
        self._offset = 0

    def next_uint16(self) -> int:
        """Next big-endian 16-bit value from the SHAKE128 stream."""
        if self._offset + 2 > len(self._stream):
            self._stream = hashlib.shake_128(self._nonce).digest(max(1024, len(self._stream) * 2))
        value = int.from_bytes(self._stream[self._offset : self._offset + 2], "big")
        self._offset += 2
        return value


class ChunkSealer:
    """Client -> server body encoder (AES-128-GCM, masking, padding)."""

    def __init__(self, key: bytes, iv: bytes) -> None:
        self._aead = AESGCM(key)
        self._iv = iv
        self._count = 0
        self._mask = ShakeMask(iv)

    def seal(self, payload: bytes) -> bytes:
        """Encode one chunk."""
        padding = self._mask.next_uint16() % 64
        nonce = self._count.to_bytes(2, "big") + self._iv[2:12]
        self._count = (self._count + 1) & 0xFFFF
        encrypted = self._aead.encrypt(nonce, payload, b"")
        size = (len(encrypted) + padding) ^ self._mask.next_uint16()
        return size.to_bytes(2, "big") + encrypted + os.urandom(padding)


class ChunkOpener:
    """Server -> client body decoder."""

    def __init__(self, key: bytes, iv: bytes) -> None:
        self._aead = AESGCM(key)
        self._iv = iv
        self._count = 0
        self._mask = ShakeMask(iv)

    async def read_chunk(self, stream: Stream) -> bytes | None:
        """Read one chunk; ``None`` signals end of stream."""
        size_bytes = await stream.readexactly(2)
        padding = self._mask.next_uint16() % 64
        size = int.from_bytes(size_bytes, "big") ^ self._mask.next_uint16()
        if size == GCM_OVERHEAD + padding:
            return None
        if size < GCM_OVERHEAD + padding:
            raise HandshakeError("invalid VMess chunk size")
        data = await stream.readexactly(size)
        nonce = self._count.to_bytes(2, "big") + self._iv[2:12]
        self._count = (self._count + 1) & 0xFFFF
        try:
            return self._aead.decrypt(nonce, data[: size - padding], b"")
        except InvalidTag as exc:
            raise HandshakeError("VMess chunk authentication failed") from exc


async def read_response_header(
    stream: Stream, response_key: bytes, response_iv: bytes, response_auth: int
) -> None:
    """Read and authenticate the AEAD response header.

    Raises:
        HandshakeError: on authentication failure (e.g. wrong UUID or clock skew).
    """
    length_key = kdf16(response_key, b"AEAD Resp Header Len Key")
    length_iv = kdf(response_iv, b"AEAD Resp Header Len IV")[:12]
    sealed_length = await stream.readexactly(2 + GCM_OVERHEAD)
    try:
        length = int.from_bytes(AESGCM(length_key).decrypt(length_iv, sealed_length, None), "big")
        payload_key = kdf16(response_key, b"AEAD Resp Header Key")
        payload_iv = kdf(response_iv, b"AEAD Resp Header IV")[:12]
        sealed = await stream.readexactly(length + GCM_OVERHEAD)
        header = AESGCM(payload_key).decrypt(payload_iv, sealed, None)
    except InvalidTag as exc:
        raise HandshakeError("VMess response header authentication failed") from exc
    if not header or header[0] != response_auth:
        raise HandshakeError("VMess response authentication value mismatch")


class VMessStream(Stream):
    """Client side VMess AEAD stream to ``host:port``."""

    def __init__(
        self,
        inner: Stream,
        user_id: str,
        host: str,
        port: int,
        ctx: CheckContext | None = None,
    ) -> None:
        super().__init__()
        self._inner = inner
        self._ctx = ctx
        body_key = os.urandom(16)
        body_iv = os.urandom(16)
        self._response_auth = secrets.randbelow(256)
        self._sealer = ChunkSealer(body_key, body_iv)
        self._response_key = hashlib.sha256(body_key).digest()[:16]
        self._response_iv = hashlib.sha256(body_iv).digest()[:16]
        self._opener = ChunkOpener(self._response_key, self._response_iv)
        header = build_request_header(body_iv, body_key, self._response_auth, host, port)
        self._pending_header: bytes | None = seal_header(cmd_key(user_id), header)
        self._response_checked = False
        self._eof = False

    async def write(self, data: bytes) -> None:
        output = bytearray()
        if self._pending_header is not None:
            output += self._pending_header
            self._pending_header = None
        for offset in range(0, len(data), MAX_CHUNK_PAYLOAD):
            output += self._sealer.seal(data[offset : offset + MAX_CHUNK_PAYLOAD])
        if output:
            await self._inner.write(bytes(output))

    async def _recv(self, max_bytes: int) -> bytes:
        if self._pending_header is not None:
            header, self._pending_header = self._pending_header, None
            await self._inner.write(header)
        if not self._response_checked:
            await read_response_header(
                self._inner, self._response_key, self._response_iv, self._response_auth
            )
            self._response_checked = True
            if self._ctx is not None:
                self._ctx.progress.reach(ValidationLevel.HANDSHAKE)
        while not self._eof:
            chunk = await self._opener.read_chunk(self._inner)
            if chunk is None:
                self._eof = True
                break
            if chunk:
                return chunk
        return b""

    async def close(self) -> None:
        await self._inner.close()


# --------------------------------------------------------------------------- #
# Share-link handling
# --------------------------------------------------------------------------- #


def _json_str(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    return "" if value is None else str(value).strip()


def _load_vmess_json(decoded: str) -> Any:
    """Parse the v2rayN JSON payload, repairing a corrupted ``ps`` (remark) field.

    Several public generators emit ``"ps": [flag]name",`` (missing opening quote).
    Only the remark is affected, so it is blanked and parsing is retried; any other
    corruption is still rejected.
    """
    try:
        return json.loads(decoded)
    except json.JSONDecodeError as first_error:
        repaired = _BROKEN_REMARK_RE.sub('"ps": ""', decoded, count=1)
        if repaired == decoded:
            raise ParseError("VMess payload is not valid JSON", category="encoding") from first_error
        try:
            return json.loads(repaired)
        except json.JSONDecodeError as exc:
            raise ParseError("VMess payload is not valid JSON", category="encoding") from exc


class VMessHandler(ProtocolHandler):
    """VMess share links (v2rayN JSON, Xray standard and Shadowrocket formats)."""

    protocol = Protocol.VMESS
    schemes = ("vmess",)

    def parse(self, uri: str) -> ProxyConfig:
        text = uri.strip()
        if not text.lower().startswith("vmess://"):
            raise ParseError("not a VMess URI")
        body = text[len("vmess://") :]
        # Base64 never contains '@', so an '@' before the query means the Xray standard form.
        if "@" in body.split("?", 1)[0].split("#", 1)[0]:
            return self._parse_standard(text)
        payload, _, query = body.partition("?")
        payload = payload.split("#", 1)[0]
        try:
            decoded = b64decode_text(payload)
        except ValueError as exc:
            raise ParseError("VMess payload is not valid base64", category="encoding") from exc
        decoded = decoded.strip()
        if decoded.startswith("{"):
            return self._parse_v2rayn(decoded)
        if "@" in decoded:
            return self._parse_shadowrocket(decoded, query)
        raise ParseError("unrecognised VMess payload", category="encoding")

    def _parse_v2rayn(self, decoded: str) -> ProxyConfig:
        data = _load_vmess_json(decoded)
        if not isinstance(data, dict):
            raise ParseError("VMess payload must be a JSON object", category="encoding")
        network = normalize_network(_json_str(data, "net"))
        tls_value = normalize_security(_json_str(data, "tls"))
        header_type = _json_str(data, "type").lower() or None
        path = _json_str(data, "path") or None
        method = (_json_str(data, "scy") or "auto").lower()
        config = ProxyConfig(
            protocol=Protocol.VMESS,
            host=normalize_host(_json_str(data, "add")),
            port=parse_port(_json_str(data, "port")),
            uuid=_json_str(data, "id"),
            alter_id=int(_json_str(data, "aid") or 0) if _json_str(data, "aid").isdigit() else 0,
            method="auto" if method == "null" else method,
            network=network,
            security=tls_value if tls_value in {"tls", "reality", "xtls"} else "none",
            sni=_json_str(data, "sni") or None,
            alpn=split_alpn(_json_str(data, "alpn")),
            fingerprint=_json_str(data, "fp") or None,
            allow_insecure=parse_bool(
                _json_str(data, "allowInsecure") or _json_str(data, "skip-cert-verify")
            ),
            host_header=_json_str(data, "host") or None,
            remark=sanitize_text(_json_str(data, "ps")),
        )
        if network == "grpc":
            config.service_name = path
            config.extra["mode"] = header_type or "gun"
        else:
            config.path = path
            config.header_type = header_type if header_type not in (None, "none") else None
        clear_tls_fields(config)
        return config

    def _parse_standard(self, text: str) -> ProxyConfig:
        user_id, host, port, params, fragment = split_authority_uri(text, "vmess")
        config = ProxyConfig(protocol=Protocol.VMESS, host=host, port=port, uuid=user_id)
        apply_transport_params(config, params, default_security="none")
        config.method = (config.encryption or "auto").lower()
        config.encryption = None
        config.remark = decode_remark(fragment)
        return config

    def _parse_shadowrocket(self, decoded: str, query: str) -> ProxyConfig:
        creds, _, hostport = decoded.rpartition("@")
        method, _, user_id = creds.partition(":")
        host, _, port = hostport.rpartition(":")
        params = parse_query(query)
        obfs = params.get("obfs", "none").lower()
        network = (
            "ws" if obfs in {"websocket", "ws"} else normalize_network(obfs if obfs != "none" else "tcp")
        )
        config = ProxyConfig(
            protocol=Protocol.VMESS,
            host=normalize_host(host),
            port=parse_port(port),
            uuid=user_id,
            method=(method or "auto").lower(),
            alter_id=int(params.get("alterId", "0")) if params.get("alterId", "0").isdigit() else 0,
            network=network,
            security="tls" if parse_bool(params.get("tls", "0")) else "none",
            sni=params.get("peer") or None,
            path=params.get("path") or None,
            host_header=params.get("obfsParam") or None,
            allow_insecure=parse_bool(params.get("allowInsecure", "0")),
            remark=sanitize_text(params.get("remarks", "")),
        )
        clear_tls_fields(config)
        return config

    def to_uri(self, config: ProxyConfig) -> str:
        path = config.service_name if config.network == "grpc" else config.path
        header_type = config.extra.get("mode", "gun") if config.network == "grpc" else config.header_type
        payload = {
            "v": "2",
            "ps": config.remark,
            "add": config.host,
            "port": str(config.port),
            "id": config.uuid or "",
            "aid": str(config.alter_id),
            "scy": config.method or "auto",
            "net": config.network,
            "type": header_type or "none",
            "host": config.host_header or "",
            "path": path or "",
            "tls": config.security if config.security != "none" else "",
            "sni": config.sni or "",
            "alpn": ",".join(config.alpn),
            "fp": config.fingerprint or "",
        }
        if config.allow_insecure:
            payload["allowInsecure"] = "1"
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return "vmess://" + b64encode_text(encoded)

    def to_standard_uri(self, config: ProxyConfig) -> str:
        """Render the Xray standard ``vmess://uuid@host:port?...`` form."""
        clone = replace(config, encryption=config.method or "auto")
        query = transport_params(clone, include_encryption=True)
        uri = f"vmess://{quote(config.uuid or '', safe='')}@{format_host(config.host)}:{config.port}?{query}"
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
            raise ConfigValidationError("VMess id is empty", category="credentials")
        normalize_uuid(config.uuid)
        if (config.method or "auto") not in VMESS_CIPHERS:
            raise ConfigValidationError(f"unsupported VMess cipher {config.method!r}", category="cipher")
        if not 0 <= config.alter_id <= 65535:
            raise ConfigValidationError("alterId out of range")

    def capability(self, config: ProxyConfig) -> CapabilityInfo:
        return streaming_capability(config, label="VMess")

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        stream = await open_transport(config, ctx)
        ctx.progress.enter(TestStage.HANDSHAKE)
        return VMessStream(stream, normalize_uuid(config.uuid or ""), host, port, ctx)
