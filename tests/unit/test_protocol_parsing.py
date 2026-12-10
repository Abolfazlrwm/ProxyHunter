from __future__ import annotations

import base64
import json
from urllib.parse import quote

import pytest

from proxyhunter.core.exceptions import ConfigValidationError, ParseError, UnsupportedProtocolError
from proxyhunter.core.models import Protocol
from proxyhunter.protocols.base import Capability
from proxyhunter.protocols.registry import ProtocolRegistry

UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"


def vmess_uri(**overrides: object) -> str:
    payload = {
        "v": "2",
        "ps": "test node",
        "add": "Example.COM",
        "port": "443",
        "id": UUID,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ray?ed=2048",
        "tls": "tls",
        "sni": "cdn.example.com",
        "alpn": "h2,http/1.1",
        "fp": "chrome",
    }
    payload.update(overrides)
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def roundtrip(registry: ProtocolRegistry, uri: str) -> tuple[object, object]:
    first = registry.parse(uri)
    registry.validate(first)
    second = registry.parse(registry.to_uri(first))
    return first, second


# ----------------------------------------------------------------------- VMess


def test_vmess_v2rayn_parse_and_roundtrip(registry: ProtocolRegistry) -> None:
    config, again = roundtrip(registry, vmess_uri())
    assert config.protocol is Protocol.VMESS
    assert config.host == "example.com"
    assert config.port == 443
    assert config.uuid == UUID
    assert config.network == "ws"
    assert config.security == "tls"
    assert config.path == "/ray?ed=2048"
    assert config.host_header == "cdn.example.com"
    assert config.alpn == ("h2", "http/1.1")
    assert config.remark == "test node"
    for field in (
        "host",
        "port",
        "uuid",
        "network",
        "security",
        "path",
        "host_header",
        "sni",
        "alpn",
        "fingerprint",
    ):
        assert getattr(again, field) == getattr(config, field)


def test_vmess_grpc_maps_service_name(registry: ProtocolRegistry) -> None:
    config = registry.parse(vmess_uri(net="grpc", path="mygrpc", type="multi"))
    assert config.service_name == "mygrpc"
    assert config.extra["mode"] == "multi"
    assert registry.handler(Protocol.VMESS).capability(config).capability is Capability.TLS


def test_vmess_standard_and_shadowrocket_formats(registry: ProtocolRegistry) -> None:
    standard = registry.parse(f"vmess://{UUID}@1.2.3.4:8080?type=tcp&encryption=aes-128-gcm#std")
    assert (standard.host, standard.port, standard.method, standard.remark) == (
        "1.2.3.4",
        8080,
        "aes-128-gcm",
        "std",
    )
    rocket_payload = base64.b64encode(f"auto:{UUID}@5.6.7.8:443".encode()).decode()
    rocket = registry.parse(
        f"vmess://{rocket_payload}?remarks=rocket&obfs=websocket&path=/ws&obfsParam=h.example&tls=1&peer=h.example"
    )
    assert rocket.network == "ws" and rocket.security == "tls" and rocket.sni == "h.example"
    assert rocket.host_header == "h.example" and rocket.remark == "rocket"


def test_vmess_repairs_corrupted_remark(registry: ProtocolRegistry) -> None:
    broken = (
        '{"add": "1.2.3.4", "aid": "0", "id": "' + UUID + '", "net": "tcp", "port": "443", '
        '"ps": [x]t.me/Channel", "scy": "auto", "tls": "", "v": "2"}'
    )
    config = registry.parse("vmess://" + base64.b64encode(broken.encode()).decode())
    assert config.host == "1.2.3.4"
    assert config.remark == ""


def test_vmess_drops_tls_fields_without_tls(registry: ProtocolRegistry) -> None:
    config = registry.parse(vmess_uri(tls="", sni="/?telegram---junk", net="tcp"))
    assert config.security == "none"
    assert config.sni is None
    registry.validate(config)


@pytest.mark.parametrize(
    "uri,error",
    [
        ("vmess://not-base64!!!", ParseError),
        ("vmess://" + base64.b64encode(b"[1, 2]").decode(), ParseError),
    ],
)
def test_vmess_parse_errors(registry: ProtocolRegistry, uri: str, error: type[Exception]) -> None:
    with pytest.raises(error):
        registry.parse(uri)


def test_vmess_validation_errors(registry: ProtocolRegistry) -> None:
    config = registry.parse(vmess_uri(id=""))
    with pytest.raises(ConfigValidationError):
        registry.validate(config)
    config = registry.parse(vmess_uri(scy="rot13"))
    with pytest.raises(ConfigValidationError):
        registry.validate(config)
    config = registry.parse(vmess_uri(path="/a\r\nInjected: 1"))
    with pytest.raises(ConfigValidationError):
        registry.validate(config)


def test_vmess_non_uuid_id_is_mapped(registry: ProtocolRegistry) -> None:
    config = registry.parse(vmess_uri(id="my-short-id"))
    registry.validate(config)


# ----------------------------------------------------------------------- VLESS


def test_vless_reality_parse(registry: ProtocolRegistry) -> None:
    uri = (
        f"vless://{UUID}@[2001:db8::10]:443?encryption=none&security=reality&sni=www.microsoft.com"
        "&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=6ba85179e30d4fc2&type=tcp"
        "&flow=xtls-rprx-vision#reality%20node"
    )
    config, again = roundtrip(registry, uri)
    assert config.host == "2001:db8::10"
    assert config.security == "reality"
    assert config.reality_public_key == "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"
    assert config.flow == "xtls-rprx-vision"
    assert config.remark == "reality node"
    assert again.reality_short_id == "6ba85179e30d4fc2"
    assert registry.handler(Protocol.VLESS).capability(config).capability is Capability.TLS


def test_vless_ws_tls_full_capability(registry: ProtocolRegistry) -> None:
    config = registry.parse(
        f"vless://{UUID}@1.2.3.4:443?security=tls&type=ws&path=%2Fws&host=cdn.example&sni=cdn.example"
    )
    assert config.path == "/ws"
    assert registry.handler(Protocol.VLESS).capability(config).capability is Capability.FULL


def test_vless_security_spellings(registry: ProtocolRegistry) -> None:
    assert registry.parse(f"vless://{UUID}@1.2.3.4:80?security=false&type=tcp").security == "none"
    assert registry.parse(f"vless://{UUID}@1.2.3.4:80?type=tcp").security == "none"


def test_vless_unknown_params_preserved(registry: ProtocolRegistry) -> None:
    config = registry.parse(f"vless://{UUID}@1.2.3.4:443?security=tls&type=grpc&serviceName=svc&mode=multi")
    assert config.extra == {"mode": "multi"}
    assert "mode=multi" in registry.to_uri(config)


@pytest.mark.parametrize(
    "uri",
    [
        "vless://1.2.3.4:443",  # no credentials
        f"vless://{UUID}@1.2.3.4",  # no port
        f"vless://{UUID}@1.2.3.4:0",
        f"vless://{UUID}@1.2.3.4:99999",
        f"vless://{UUID}@:443",
    ],
)
def test_vless_parse_errors(registry: ProtocolRegistry, uri: str) -> None:
    with pytest.raises(ParseError):
        registry.parse(uri)


def test_vless_reality_without_key_invalid(registry: ProtocolRegistry) -> None:
    config = registry.parse(f"vless://{UUID}@1.2.3.4:443?security=reality&sni=a.example")
    with pytest.raises(ConfigValidationError):
        registry.validate(config)


# ---------------------------------------------------------------------- Trojan


def test_trojan_defaults_to_tls(registry: ProtocolRegistry) -> None:
    password = "p@ss:w/rd#1"
    config, again = roundtrip(
        registry, f"trojan://{quote(password, safe='')}@example.org:443?sni=example.org#t1"
    )
    assert config.password == password
    assert config.security == "tls"
    assert again.password == password
    assert registry.handler(Protocol.TROJAN).capability(config).capability is Capability.FULL


def test_trojan_kcp_is_untestable(registry: ProtocolRegistry) -> None:
    config = registry.parse("trojan://pw@example.org:443?type=kcp")
    assert registry.handler(Protocol.TROJAN).capability(config).capability is Capability.UNTESTABLE


# ----------------------------------------------------------------- Shadowsocks


def test_shadowsocks_sip002_and_legacy(registry: ProtocolRegistry) -> None:
    userinfo = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:secret pass").decode().rstrip("=")
    sip002 = registry.parse(
        f"ss://{userinfo}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#node"
    )
    assert sip002.method == "chacha20-ietf-poly1305"
    assert sip002.password == "secret pass"
    assert sip002.plugin == "obfs-local"
    assert sip002.plugin_opts == "obfs=http;obfs-host=example.com"
    assert registry.handler(Protocol.SHADOWSOCKS).capability(sip002).capability is Capability.TCP

    legacy = registry.parse(
        "ss://" + base64.b64encode(b"aes-256-gcm:pw@example.net:443").decode() + "#legacy"
    )
    assert (legacy.method, legacy.password, legacy.host, legacy.port) == (
        "aes-256-gcm",
        "pw",
        "example.net",
        443,
    )
    assert registry.handler(Protocol.SHADOWSOCKS).capability(legacy).capability is Capability.FULL

    plain = registry.parse("ss://2022-blake3-aes-128-gcm:YmFzZTY0a2V5MTIzNDU2Nw%3D%3D@1.2.3.4:443#ss2022")
    assert plain.method == "2022-blake3-aes-128-gcm"
    assert plain.password == "YmFzZTY0a2V5MTIzNDU2Nw=="
    again = registry.parse(registry.to_uri(plain))
    assert again.password == plain.password


def test_shadowsocks_roundtrip_and_validation(registry: ProtocolRegistry) -> None:
    userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:pw").decode()
    config, again = roundtrip(registry, f"ss://{userinfo}@[2001:db8::1]:8388#v6")
    assert again.host == "2001:db8::1" and again.method == "aes-128-gcm"
    bad = registry.parse("ss://" + base64.urlsafe_b64encode(b"rot13:pw").decode() + "@1.2.3.4:1")
    with pytest.raises(ConfigValidationError):
        registry.validate(bad)


# ---------------------------------------------------------------- SOCKS / HTTP


def test_socks_formats(registry: ProtocolRegistry) -> None:
    plain = registry.parse("socks5://alice:s%40cret@1.2.3.4:1080#s")
    assert (plain.username, plain.password) == ("alice", "s@cret")
    v2rayn = registry.parse("socks://" + base64.b64encode(b"bob:pw").decode() + "@5.6.7.8:1080#v2rayn")
    assert (v2rayn.username, v2rayn.password) == ("bob", "pw")
    anonymous = registry.parse("socks5://[2001:db8::2]:1080")
    assert anonymous.username is None and anonymous.host == "2001:db8::2"
    assert registry.to_uri(plain).startswith("socks5://alice:s%40cret@1.2.3.4:1080")


def test_http_proxy_formats(registry: ProtocolRegistry) -> None:
    http = registry.parse("http://user:pw@1.2.3.4:3128")
    assert http.protocol is Protocol.HTTP and http.username == "user"
    https = registry.parse("https://proxy.example.com:443/?sni=front.example#tls")
    assert https.protocol is Protocol.HTTPS and https.sni == "front.example" and https.security == "tls"
    with pytest.raises(ParseError):
        registry.parse("https://github.com/owner/repo")
    with pytest.raises(ParseError):
        registry.parse("http://example.com")


def test_unsupported_scheme(registry: ProtocolRegistry) -> None:
    with pytest.raises(UnsupportedProtocolError):
        registry.parse("hysteria2://pw@1.2.3.4:443")
    with pytest.raises(ParseError):
        registry.parse("no scheme at all")


# ---------------------------------------------------------------- Fingerprints


def test_fingerprint_ignores_remark_and_link_style(registry: ProtocolRegistry) -> None:
    first = registry.parse(f"vless://{UUID}@1.2.3.4:443?security=tls&sni=a.example#one")
    second = registry.parse(f"vless://{UUID.upper()}@1.2.3.4:443?sni=a.example&security=tls#two")
    assert registry.fingerprint(first) == registry.fingerprint(second)
    socks = registry.parse("socks5://1.2.3.4:1080")
    telegram = registry.parse("tg://socks?server=1.2.3.4&port=1080")
    assert telegram.is_telegram
    assert registry.fingerprint(socks) == registry.fingerprint(telegram)


def test_fingerprint_distinguishes_credentials(registry: ProtocolRegistry) -> None:
    one = registry.parse("trojan://a@example.org:443")
    two = registry.parse("trojan://b@example.org:443")
    assert registry.fingerprint(one) != registry.fingerprint(two)


MT_SECRET = "dd0123456789abcdef0123456789abcdef"


@pytest.mark.parametrize(
    ("link", "protocol", "telegram"),
    [
        (f"tg://proxy?server=1.2.3.4&port=443&secret={MT_SECRET}", Protocol.MTPROTO, True),
        (f"tg:proxy?server=1.2.3.4&port=443&secret={MT_SECRET}", Protocol.MTPROTO, True),
        ("TG://socks?server=1.2.3.4&port=1080", Protocol.SOCKS5, True),
        (f"https://t.me/proxy?server=1.2.3.4&port=443&secret={MT_SECRET}", Protocol.MTPROTO, True),
        ("http://T.ME/socks?server=1.2.3.4&port=1080", Protocol.SOCKS5, True),
        ("https://telegram.me/socks?server=1.2.3.4&port=1080", Protocol.SOCKS5, True),
        ("http://1.2.3.4:8080", Protocol.HTTP, False),
        ("https://1.2.3.4:8443", Protocol.HTTPS, False),
        ("  socks5://1.2.3.4:1080\n", Protocol.SOCKS5, False),
        (f"VLESS://{UUID}@1.2.3.4:443?security=tls&sni=a.example", Protocol.VLESS, False),
    ],
)
def test_registry_dispatches_telegram_and_plain_links(
    registry: ProtocolRegistry, link: str, protocol: Protocol, telegram: bool
) -> None:
    """Telegram links are recognised before the scheme handlers (tg, http and https only)."""
    config = registry.parse(link)
    assert config.protocol is protocol
    assert config.is_telegram is telegram


@pytest.mark.parametrize(
    ("link", "error"),
    [
        ("tg://unknown?server=1.2.3.4&port=443", ParseError),
        ("https://t.me/joinchat/abc", ParseError),  # not a proxy link; an HTTPS proxy has no path
        ("foo://1.2.3.4:1", UnsupportedProtocolError),
        ("1.2.3.4:1080", ParseError),
    ],
)
def test_registry_rejects_unknown_and_malformed_links(
    registry: ProtocolRegistry, link: str, error: type[Exception]
) -> None:
    with pytest.raises(error):
        registry.parse(link)
