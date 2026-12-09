"""End-to-end connectivity checks against local protocol servers."""

from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest

from proxyhunter.core.config import Settings
from proxyhunter.core.models import ProxyStatus, TestStage, ValidationLevel
from proxyhunter.core.tester import ConnectivityTester, TestItem
from proxyhunter.protocols.registry import ProtocolRegistry
from tests.conftest import SettingsFactory
from tests.helpers.certs import CertBundle
from tests.helpers.servers import (
    BaseServer,
    HttpProxyServer,
    HttpTargetServer,
    MTProxyServer,
    ShadowsocksServer,
    Socks5Server,
    TelegramDCServer,
    TrojanServer,
    VlessServer,
    VmessServer,
    read_socks_address,
    relay,
)

pytestmark = pytest.mark.integration
UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
KEY_HEX = "0123456789abcdef0123456789abcdef"


@pytest.fixture
async def servers() -> AsyncIterator[list[BaseServer]]:
    started: list[BaseServer] = []
    yield started
    for server in started:
        await server.stop()


async def start(servers: list[BaseServer], server: BaseServer) -> Any:
    await server.start()
    servers.append(server)
    return server


async def check(settings: Settings, registry: ProtocolRegistry, uri: str):
    config = registry.parse(uri)
    tester = ConnectivityTester(settings, registry)
    return await tester.test_one(TestItem(registry.fingerprint(config), config))


def vmess_link(port: int, **extra: str) -> str:
    payload = {
        "v": "2",
        "ps": "local",
        "add": "127.0.0.1",
        "port": str(port),
        "id": UUID,
        "aid": "0",
        "scy": "auto",
        "net": "tcp",
        "type": "none",
        "tls": "",
    }
    payload.update(extra)
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def assert_working(result: Any, level: ValidationLevel = ValidationLevel.PROTOCOL) -> None:
    assert result.status is ProxyStatus.WORKING, result.error
    assert result.success
    assert result.level is level
    assert result.latency_ms is not None and result.latency_ms > 0
    assert result.successes == result.attempts == 2
    assert result.jitter_ms is not None


async def test_socks5_with_and_without_auth(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    target: HttpTargetServer,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    anonymous = await start(servers, Socks5Server())
    assert_working(await check(settings, registry, f"socks5://127.0.0.1:{anonymous.port}"))
    assert anonymous.targets[0] == ("127.0.0.1", target.port)

    authed = await start(servers, Socks5Server("alice", "s3cret"))
    assert_working(await check(settings, registry, f"socks5://alice:s3cret@127.0.0.1:{authed.port}"))
    wrong = await check(settings, registry, f"socks5://alice:wrong@127.0.0.1:{authed.port}")
    assert wrong.status is ProxyStatus.OFFLINE
    assert wrong.stage is TestStage.HANDSHAKE
    assert "authentication failed" in (wrong.error or "")
    assert "wrong" not in (wrong.error or "")


async def test_http_and_https_proxies(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    certs: CertBundle,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    plain = await start(servers, HttpProxyServer("u", "p"))
    assert_working(await check(settings, registry, f"http://u:p@127.0.0.1:{plain.port}"))
    assert plain.methods == ["GET", "GET"]  # absolute-form request for plain HTTP test URLs
    denied = await check(settings, registry, f"http://u:bad@127.0.0.1:{plain.port}")
    assert denied.status is ProxyStatus.OFFLINE and "407" in (denied.error or "")

    tls = await start(servers, HttpProxyServer(ssl_context=certs.server_context()))
    assert_working(
        await check(settings, registry, f"https://127.0.0.1:{tls.port}/?sni=localhost&allowInsecure=1")
    )
    unverified = await check(settings, registry, f"https://127.0.0.1:{tls.port}/?sni=localhost")
    assert unverified.status is ProxyStatus.OFFLINE and unverified.stage is TestStage.TLS


async def test_trojan_tls_tcp_and_websocket(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    certs: CertBundle,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    server = await start(servers, TrojanServer("tr0jan", certs.server_context()))
    assert_working(
        await check(
            settings, registry, f"trojan://tr0jan@127.0.0.1:{server.port}?sni=localhost&allowInsecure=1"
        )
    )
    wrong = await check(
        settings, registry, f"trojan://nope@127.0.0.1:{server.port}?sni=localhost&allowInsecure=1"
    )
    assert wrong.status is ProxyStatus.OFFLINE and server.rejected >= 1
    strict = await check(settings, registry, f"trojan://tr0jan@127.0.0.1:{server.port}?sni=localhost")
    assert strict.status is ProxyStatus.OFFLINE and strict.stage is TestStage.TLS

    ws = await start(servers, TrojanServer("tr0jan", certs.server_context(), transport="ws", path="/tj"))
    uri = f"trojan://tr0jan@127.0.0.1:{ws.port}?security=tls&type=ws&path=%2Ftj%3Fed%3D2048&host=cdn.example&sni=localhost&allowInsecure=1"
    assert_working(await check(settings, registry, uri))
    assert ws.upgrade_requests[0]["host"] == "cdn.example"
    assert ws.upgrade_requests[0]["path"] == "/tj?ed=2048"


@pytest.mark.parametrize("transport", ["tcp", "ws", "httpupgrade"])
async def test_vless_transports(
    transport: str,
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    server = await start(servers, VlessServer(UUID, transport=transport, path="/vl"))
    assert_working(
        await check(
            settings,
            registry,
            f"vless://{UUID}@127.0.0.1:{server.port}?encryption=none&type={transport}&path=%2Fvl&host=h.example",
        )
    )
    wrong = await check(
        settings,
        registry,
        f"vless://{UUID.replace('a', 'b')}@127.0.0.1:{server.port}?type={transport}&path=%2Fvl",
    )
    assert wrong.status is ProxyStatus.OFFLINE


async def test_vless_over_tls(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    certs: CertBundle,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    server = await start(
        servers, VlessServer(UUID, ssl_context=certs.server_context(), transport="ws", path="/x")
    )
    uri = (
        f"vless://{UUID}@127.0.0.1:{server.port}?security=tls&sni=localhost&allowInsecure=1&type=ws&path=%2Fx"
    )
    assert_working(await check(settings, registry, uri))


async def test_vless_reality_verified_at_tls_level(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    certs: CertBundle,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url, "tls_verify": "never"})
    server = await start(servers, VlessServer(UUID, ssl_context=certs.server_context()))
    uri = f"vless://{UUID}@127.0.0.1:{server.port}?security=reality&sni=localhost&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&type=tcp"
    assert_working(await check(settings, registry, uri), level=ValidationLevel.TLS)


@pytest.mark.parametrize("transport", ["tcp", "ws"])
async def test_vmess_aead(
    transport: str,
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    server = await start(servers, VmessServer(UUID, transport=transport, path="/vm"))
    assert_working(await check(settings, registry, vmess_link(server.port, net=transport, path="/vm")))
    header = server.headers[0]
    assert header == {"version": 1, "option": 0x0D, "security": 3, "command": 1}
    wrong = await check(
        settings,
        registry,
        vmess_link(server.port, net=transport, path="/vm", id="b3482e88-686a-4a58-8126-99c9df64b7bf"),
    )
    assert wrong.status is ProxyStatus.OFFLINE and server.rejected >= 1


@pytest.mark.parametrize("method", ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"])
async def test_shadowsocks_aead(
    method: str,
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    servers: list[BaseServer],
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    server = await start(servers, ShadowsocksServer(method, "ss-pass"))
    userinfo = base64.urlsafe_b64encode(f"{method}:ss-pass".encode()).decode().rstrip("=")
    assert_working(await check(settings, registry, f"ss://{userinfo}@127.0.0.1:{server.port}#ss"))
    bad = base64.urlsafe_b64encode(f"{method}:wrong".encode()).decode().rstrip("=")
    wrong = await check(settings, registry, f"ss://{bad}@127.0.0.1:{server.port}#ss")
    assert wrong.status is ProxyStatus.OFFLINE


@pytest.mark.parametrize(
    "secret",
    [KEY_HEX, "dd" + KEY_HEX, "ee" + KEY_HEX + b"www.example.com".hex()],
    ids=["simple", "secure", "fake-tls"],
)
async def test_mtproto_proxy(
    secret: str, make_settings: SettingsFactory, registry: ProtocolRegistry, servers: list[BaseServer]
) -> None:
    settings = make_settings(testing={"telegram": {"dc_id": 4}})
    server = await start(servers, MTProxyServer(secret))
    result = await check(
        settings, registry, f"tg://proxy?server=127.0.0.1&port={server.port}&secret={secret}"
    )
    assert_working(result)
    assert server.dc_ids == [4, 4]
    expected_tag = b"\xee\xee\xee\xee" if secret == KEY_HEX else b"\xdd\xdd\xdd\xdd"
    assert set(server.tags) == {expected_tag}
    if secret.startswith("ee"):
        assert server.sni == ["www.example.com", "www.example.com"]
    wrong_secret = secret[:-4] + ("0000" if not secret.endswith("0000") else "1111")
    if secret.startswith("ee"):
        wrong_secret = "ee" + "f" * 32 + b"www.example.com".hex()
    wrong = await check(
        settings, registry, f"https://t.me/proxy?server=127.0.0.1&port={server.port}&secret={wrong_secret}"
    )
    assert wrong.status is ProxyStatus.OFFLINE
    assert wrong_secret[2:34] not in (wrong.error or "")


async def test_telegram_socks_reaches_data_center(
    make_settings: SettingsFactory, registry: ProtocolRegistry, servers: list[BaseServer]
) -> None:
    dc = await start(servers, TelegramDCServer())
    socks = await start(servers, Socks5Server())
    settings = make_settings(
        testing={"telegram": {"dc_id": 2, "dc_addresses": {2: "127.0.0.1"}, "dc_port": dc.port}}
    )
    result = await check(settings, registry, f"tg://socks?server=127.0.0.1&port={socks.port}")
    assert_working(result)
    assert dc.requests == 2
    assert socks.targets == [("127.0.0.1", dc.port)] * 2


async def test_https_test_url_through_tunnel(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    certs: CertBundle,
    servers: list[BaseServer],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import proxyhunter.protocols.probe as probe

    https_target = await start(servers, HttpTargetServer(ssl_context=certs.server_context()))
    socks = await start(servers, Socks5Server())
    monkeypatch.setattr(probe, "target_ssl_context", certs.client_context)
    settings = make_settings(testing={"test_url": f"https://localhost:{https_target.port}/generate_204"})
    assert_working(await check(settings, registry, f"socks5://127.0.0.1:{socks.port}"))
    monkeypatch.undo()
    intercepted = await check(settings, registry, f"socks5://127.0.0.1:{socks.port}")
    assert intercepted.status is ProxyStatus.OFFLINE  # untrusted certificate on the test URL


async def test_throughput_measurement(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    target: HttpTargetServer,
    servers: list[BaseServer],
) -> None:
    socks = await start(servers, Socks5Server())
    settings = make_settings(
        testing={
            "test_url": test_url,
            "throughput": {
                "enabled": True,
                "url": f"http://127.0.0.1:{target.port}/download?bytes=200000",
                "max_bytes": 200000,
            },
        }
    )
    result = await check(settings, registry, f"socks5://127.0.0.1:{socks.port}")
    assert_working(result)
    assert result.throughput_kbps is not None and result.throughput_kbps > 0


async def test_failures_and_policy(
    make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str, servers: list[BaseServer]
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    closed = BaseServer()
    await closed.start()
    port = closed.port
    await closed.stop()
    refused = await check(settings, registry, f"socks5://127.0.0.1:{port}")
    assert refused.status is ProxyStatus.OFFLINE
    assert refused.stage is TestStage.TCP and refused.attempts == 1  # fail fast when unreachable

    strict = make_settings(testing={"test_url": test_url}, security={"allow_private_addresses": False})
    blocked = await check(strict, registry, "socks5://127.0.0.1:1080")
    assert blocked.status is ProxyStatus.INVALID and blocked.stage is TestStage.POLICY
    blocked_port = await check(settings, registry, "socks5://127.0.0.1:25")
    assert blocked_port.status is ProxyStatus.INVALID
    udp = await check(settings, registry, f"vless://{UUID}@127.0.0.1:443?type=kcp")
    assert udp.status is ProxyStatus.UNTESTABLE
    dns = await check(settings, registry, "socks5://does-not-exist.invalid:1080")
    assert dns.status is ProxyStatus.OFFLINE and dns.stage is TestStage.DNS


async def test_handshake_only_mode(
    make_settings: SettingsFactory, registry: ProtocolRegistry, servers: list[BaseServer]
) -> None:
    socks = await start(servers, Socks5Server())
    settings = make_settings(testing={"tunnel_test": False})
    result = await check(settings, registry, f"socks5://127.0.0.1:{socks.port}")
    assert_working(result, level=ValidationLevel.HANDSHAKE)
    assert socks.targets == []  # nothing was relayed


async def test_many_configs_concurrently(
    make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str, servers: list[BaseServer]
) -> None:
    socks = await start(servers, Socks5Server())
    settings = make_settings(testing={"test_url": test_url, "concurrency": 8, "per_ip_concurrency": 4})
    tester = ConnectivityTester(settings, registry)
    items = []
    for index in range(12):
        config = registry.parse(f"socks5://user{index}:pw@127.0.0.1:{socks.port}")
        config.username = None if index % 2 else config.username
        items.append(TestItem(f"fp{index}", config))
    seen: list[str] = []

    async def on_result(result: Any) -> None:
        seen.append(result.fingerprint)

    results = await tester.test_many(items, on_result=on_result)
    assert len(results) == 12 and sorted(seen) == sorted(item.fingerprint for item in items)
    assert all(result.status is ProxyStatus.WORKING for result in results)


class ScriptedSocks5(BaseServer):
    """SOCKS5 server answering with scripted bytes (relays only after a success reply)."""

    def __init__(self, greeting: bytes, reply: bytes | None = None) -> None:
        super().__init__()
        self.greeting = greeting
        self.reply = reply

    async def handle(self, stream: Any) -> None:
        _version, count = await stream.readexactly(2)
        await stream.readexactly(count)
        await stream.write(self.greeting)
        if self.reply is None:
            return
        await stream.readexactly(3)
        host, port = await read_socks_address(stream)
        await stream.write(self.reply)
        if self.reply[1] == 0x00:
            await relay(stream, host, port)


@pytest.mark.parametrize(
    ("greeting", "reply", "stage", "message"),
    [
        pytest.param(b"\x04\x00", None, TestStage.HANDSHAKE, "not a SOCKS5 server", id="wrong-version"),
        pytest.param(b"\x05\xff", None, TestStage.HANDSHAKE, "none of the offered", id="no-method"),
        pytest.param(b"\x05\x02", None, TestStage.HANDSHAKE, "requires username", id="auth-required"),
        pytest.param(b"\x05\x03", None, TestStage.HANDSHAKE, "unsupported method 0x3", id="odd-method"),
        pytest.param(
            b"\x05\x00", b"\x05\x05\x00\x01" + bytes(6), TestStage.TUNNEL, "connection refused", id="refused"
        ),
        pytest.param(
            b"\x05\x00", b"\x05\x2a\x00\x01" + bytes(6), TestStage.TUNNEL, "0x2a", id="unknown-code"
        ),
        pytest.param(
            b"\x05\x00", b"\x04\x00\x00\x01" + bytes(6), TestStage.TUNNEL, "invalid SOCKS5", id="bad-reply"
        ),
        pytest.param(b"\x05\x00", b"\x05\x00\x00\x09", TestStage.TUNNEL, "bound address type", id="bad-atyp"),
    ],
)
async def test_socks5_protocol_failures(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    servers: list[BaseServer],
    greeting: bytes,
    reply: bytes | None,
    stage: TestStage,
    message: str,
) -> None:
    from proxyhunter.core.models import FailureKind

    settings = make_settings(testing={"test_url": test_url, "attempts": 1})
    server = await start(servers, ScriptedSocks5(greeting, reply))
    result = await check(settings, registry, f"socks5://127.0.0.1:{server.port}")
    assert result.status is ProxyStatus.OFFLINE
    assert result.stage is stage, result.error
    assert message in (result.error or "")
    assert result.failure in {FailureKind.HANDSHAKE, FailureKind.TUNNEL}


@pytest.mark.parametrize(
    "bound",
    [
        pytest.param(b"\x03\x09localhost\x00\x50", id="domain"),
        pytest.param(b"\x04" + bytes(16) + b"\x00\x50", id="ipv6"),
    ],
)
async def test_socks5_bound_address_forms(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    servers: list[BaseServer],
    bound: bytes,
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    server = await start(servers, ScriptedSocks5(b"\x05\x00", b"\x05\x00\x00" + bound))
    assert_working(await check(settings, registry, f"socks5://127.0.0.1:{server.port}"))


async def test_http_proxy_connect_tunnel(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    certs: CertBundle,
    target: HttpTargetServer,
    servers: list[BaseServer],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import proxyhunter.protocols.probe as probe

    https_target = await start(servers, HttpTargetServer(ssl_context=certs.server_context()))
    monkeypatch.setattr(probe, "target_ssl_context", certs.client_context)
    settings = make_settings(
        testing={
            "test_url": f"https://localhost:{https_target.port}/generate_204",
            "throughput": {
                "enabled": True,
                "url": f"http://127.0.0.1:{target.port}/download?bytes=100000",
                "max_bytes": 100000,
            },
        }
    )
    proxy = await start(servers, HttpProxyServer("u", "p"))
    result = await check(settings, registry, f"http://u:p@127.0.0.1:{proxy.port}")
    assert_working(result)
    assert proxy.methods[:2] == ["CONNECT", "CONNECT"]  # HTTPS test URL goes through a tunnel
    assert result.throughput_kbps is not None and result.throughput_kbps > 0
    denied = await check(settings, registry, f"http://u:wrong@127.0.0.1:{proxy.port}")
    assert denied.status is ProxyStatus.OFFLINE and denied.stage is TestStage.HANDSHAKE
    assert "407" in (denied.error or "") and "wrong" not in (denied.error or "")

    class RefusingProxy(BaseServer):
        async def handle(self, stream: Any) -> None:
            await stream.read_until(b"\r\n\r\n", 65536)
            await stream.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

    refusing = await start(servers, RefusingProxy())
    refused = await check(settings, registry, f"http://127.0.0.1:{refusing.port}")
    assert refused.status is ProxyStatus.OFFLINE and "CONNECT rejected with HTTP 403" in (refused.error or "")


async def test_http_proxy_handshake_only_mode(
    make_settings: SettingsFactory, registry: ProtocolRegistry, servers: list[BaseServer]
) -> None:
    proxy = await start(servers, HttpProxyServer())
    settings = make_settings(testing={"tunnel_test": False})
    result = await check(settings, registry, f"http://127.0.0.1:{proxy.port}")
    assert result.status is ProxyStatus.WORKING and result.level is ValidationLevel.TCP
    assert proxy.methods == []  # nothing was requested through the proxy
