from __future__ import annotations

import base64
import hashlib
import hmac
import time

import pytest

from proxyhunter.core.exceptions import HandshakeError, ParseError
from proxyhunter.core.models import Protocol
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.telegram_proxy.discovery import find_telegram_links
from proxyhunter.telegram_proxy.links import (
    MTProtoSecret,
    SecretType,
    build_mtproto_link,
    build_socks_link,
    is_telegram_link,
    parse_telegram_link,
)
from proxyhunter.telegram_proxy.mtproto import (
    RES_PQ,
    TAG_PADDED_INTERMEDIATE,
    ObfuscatedCipher,
    build_client_hello,
    build_req_pq_multi,
    frame_packet,
    obfuscated_handshake,
    parse_res_pq,
    verify_server_hello,
)

KEY_HEX = "0123456789abcdef0123456789abcdef"
DOMAIN_HEX = b"www.google.com".hex()


@pytest.mark.parametrize(
    "secret,kind,domain",
    [
        (KEY_HEX, SecretType.SIMPLE, None),
        ("dd" + KEY_HEX, SecretType.SECURE, None),
        ("ee" + KEY_HEX + DOMAIN_HEX, SecretType.FAKE_TLS, "www.google.com"),
        ("EE" + KEY_HEX.upper() + DOMAIN_HEX, SecretType.FAKE_TLS, "www.google.com"),
        (
            base64.urlsafe_b64encode(bytes.fromhex("ee" + KEY_HEX + DOMAIN_HEX)).decode().rstrip("="),
            SecretType.FAKE_TLS,
            "www.google.com",
        ),
    ],
)
def test_secret_parsing(secret: str, kind: SecretType, domain: str | None) -> None:
    parsed = MTProtoSecret.parse(secret)
    assert parsed.kind is kind
    assert parsed.key == bytes.fromhex(KEY_HEX)
    assert parsed.domain == domain
    assert MTProtoSecret.parse(parsed.to_hex()) == parsed


@pytest.mark.parametrize("secret", ["", "abcd", "ff" + KEY_HEX, "ee" + KEY_HEX + "ff00", "zz!!"])
def test_invalid_secrets(secret: str) -> None:
    with pytest.raises(ParseError):
        MTProtoSecret.parse(secret)


def test_parse_and_build_links(registry: ProtocolRegistry) -> None:
    secret = "ee" + KEY_HEX + DOMAIN_HEX
    for link in (
        f"tg://proxy?server=1.2.3.4&port=443&secret={secret}",
        f"https://t.me/proxy?server=1.2.3.4&port=443&secret={secret}",
        f"https://telegram.me/proxy?server=1.2.3.4&amp;port=443&secret={secret}".replace("&amp;", "&"),
    ):
        assert is_telegram_link(link)
        config = registry.parse(link)
        assert config.protocol is Protocol.MTPROTO
        assert config.is_telegram
        assert config.extra["secret_type"] == "fake_tls"
        assert config.extra["fake_tls_domain"] == "www.google.com"
    built = build_mtproto_link(config, "https")
    assert built == f"https://t.me/proxy?server=1.2.3.4&port=443&secret={secret}"
    assert registry.to_uri(config).startswith("tg://proxy?")

    socks = parse_telegram_link("tg://socks?server=5.6.7.8&port=1080&user=u&pass=p%40ss")
    assert socks.protocol is Protocol.SOCKS5 and socks.is_telegram
    assert socks.username == "u" and socks.password == "p@ss"
    assert build_socks_link(socks, "tg") == "tg://socks?server=5.6.7.8&port=1080&user=u&pass=p%40ss"
    assert not is_telegram_link("https://t.me/somechannel")
    with pytest.raises(ParseError):
        parse_telegram_link("tg://proxy?server=1.2.3.4&port=443")


def test_find_links_in_html() -> None:
    html = (
        '<a href="https://t.me/proxy?server=1.2.3.4&amp;port=443&amp;secret=dd'
        + KEY_HEX
        + '">Connect</a> text tg://socks?server=5.6.7.8&port=1080. and again '
        + "https://t.me/proxy?server=1.2.3.4&port=443&secret=dd"
        + KEY_HEX
    )
    links = find_telegram_links(html)
    assert links == [
        f"https://t.me/proxy?server=1.2.3.4&port=443&secret=dd{KEY_HEX}",
        "tg://socks?server=5.6.7.8&port=1080",
    ]


def test_fake_tls_client_hello_structure() -> None:
    key = bytes.fromhex(KEY_HEX)
    now = int(time.time())
    record, client_random = build_client_hello("www.google.com", key, timestamp=now)
    assert len(record) == 517
    assert record.startswith(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03")
    assert b"www.google.com" in record
    # Server side verification (as implemented by MTProxy servers)
    zeroed = record[:11] + b"\x00" * 32 + record[43:]
    computed = hmac.new(key, zeroed, hashlib.sha256).digest()
    xored = bytes(a ^ b for a, b in zip(record[11:43], computed, strict=True))
    assert xored[:28] == b"\x00" * 28
    assert int.from_bytes(xored[28:], "little") == now
    assert record[11:43] == client_random


def test_fake_tls_server_hello_verification() -> None:
    key = bytes.fromhex(KEY_HEX)
    client_random = bytes(range(32))
    hello = b"\x16\x03\x03\x00\x30" + b"\x02\x00\x00\x2c" + b"\x03\x03" + b"\x00" * 32 + b"\x00" * 10
    response = hello + b"\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x04" + b"abcd"
    digest = hmac.new(key, client_random + response, hashlib.sha256).digest()
    signed = response[:11] + digest + response[43:]
    verify_server_hello(signed, client_random, key)
    tampered = signed[:-1] + b"X"
    with pytest.raises(HandshakeError):
        verify_server_hello(tampered, client_random, key)
    with pytest.raises(HandshakeError):
        verify_server_hello(signed, bytes(32), key)


def test_obfuscated2_roundtrip_between_client_and_server() -> None:
    key = bytes.fromhex(KEY_HEX)
    wire, client = obfuscated_handshake(TAG_PADDED_INTERMEDIATE, 2, key)
    assert len(wire) == 64
    server = ObfuscatedCipher(wire, key, server_side=True)
    decrypted_header = server.decrypt(wire)
    assert decrypted_header[56:60] == TAG_PADDED_INTERMEDIATE
    assert int.from_bytes(decrypted_header[60:62], "little", signed=True) == 2
    payload = b"hello telegram"
    assert server.decrypt(client.encrypt(payload)) == payload
    assert client.decrypt(server.encrypt(b"reply")) == b"reply"
    wrong = ObfuscatedCipher(wire, b"\x00" * 16, server_side=True)
    assert wrong.decrypt(wire)[56:60] != TAG_PADDED_INTERMEDIATE


def test_req_pq_and_res_pq_parsing() -> None:
    message, nonce = build_req_pq_multi()
    assert message[:8] == b"\x00" * 8
    assert int.from_bytes(message[8:16], "little") % 4 == 0
    assert int.from_bytes(message[20:24], "little") == 0xBE7E8EF1
    body = RES_PQ.to_bytes(4, "little") + nonce + b"\x11" * 16 + b"\x08" + b"\x01" * 11
    answer = b"\x00" * 8 + (1).to_bytes(8, "little") + len(body).to_bytes(4, "little") + body
    parse_res_pq(answer, nonce)
    with pytest.raises(HandshakeError):
        parse_res_pq(answer, b"\x00" * 16)
    with pytest.raises(HandshakeError):
        parse_res_pq((-404).to_bytes(4, "little", signed=True), nonce)
    with pytest.raises(HandshakeError):
        parse_res_pq(b"\x01" * 60, nonce)
    framed = frame_packet(message, TAG_PADDED_INTERMEDIATE)
    assert int.from_bytes(framed[:4], "little") >= len(message)


def test_mtproto_handler_contract(registry: ProtocolRegistry) -> None:
    from dataclasses import replace

    from proxyhunter.core.exceptions import ConfigValidationError
    from proxyhunter.telegram_proxy.handler import MTProtoHandler

    handler = MTProtoHandler()
    with pytest.raises(ParseError, match="not an MTProto"):
        handler.parse("tg://socks?server=192.0.2.1&port=1080")
    config = handler.parse(f"tg://proxy?server=192.0.2.1&port=443&secret=dd{KEY_HEX}")
    handler.validate(config)
    # identical keys in different encodings are the same proxy; a broken secret is still hashable
    upper = replace(config, secret=("dd" + KEY_HEX).upper())
    assert handler.identity(upper) == handler.identity(config)
    broken = replace(config, secret="zz-not-a-secret")
    assert handler.identity(broken) == ("192.0.2.1", 443, "zz-not-a-secret")
    with pytest.raises(ConfigValidationError):
        handler.validate(broken)
    assert registry.to_uri(config) == f"tg://proxy?server=192.0.2.1&port=443&secret=dd{KEY_HEX}"
