"""Failure taxonomy: each failure kind is produced by a real local server scenario."""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator

import pytest

from proxyhunter.core.exceptions import HandshakeError, SecurityPolicyError
from proxyhunter.core.failures import classify_failure, exception_chain
from proxyhunter.core.models import AttemptResult, FailureKind, ProxyStatus, TestStage, ValidationLevel
from proxyhunter.core.tester import ConnectivityTester, TestItem
from proxyhunter.protocols.registry import ProtocolRegistry
from tests.conftest import SettingsFactory
from tests.helpers.certs import CertBundle
from tests.helpers.servers import (
    BaseServer,
    HttpTargetServer,
    MTProxyServer,
    Socks5Server,
    TelegramDCServer,
    TrojanServer,
)

pytestmark = pytest.mark.integration
UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
FAST = {"attempts": 1, "connect_timeout": 1.0, "handshake_timeout": 1.0, "attempt_timeout": 2.0}


@pytest.fixture
async def servers() -> AsyncIterator[list[BaseServer]]:
    started: list[BaseServer] = []
    yield started
    for server in started:
        await server.stop()


@pytest.fixture
async def not_tls() -> AsyncIterator[int]:
    """A TCP server that immediately answers with plain HTTP (not TLS) and closes."""

    async def handle(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    yield server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()


@pytest.fixture
async def blackhole() -> AsyncIterator[int]:
    """A TCP server that accepts connections and never answers."""
    connections: list[asyncio.StreamWriter] = []

    async def handle(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connections.append(writer)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    yield port
    server.close()
    for writer in connections:
        writer.close()
    await server.wait_closed()


async def check(settings: object, registry: ProtocolRegistry, uri: str):  # type: ignore[no-untyped-def]
    config = registry.parse(uri)
    tester = ConnectivityTester(settings, registry)  # type: ignore[arg-type]
    return await tester.test_one(TestItem(registry.fingerprint(config), config))


# --------------------------------------------------------------------------- unit level


def test_classifier_uses_exception_chain_and_stage() -> None:
    def chained(outer: BaseException, cause: BaseException) -> BaseException:
        outer.__cause__ = cause
        return outer

    timeout = chained(ConnectionError("TCP connect timed out"), TimeoutError())
    refused = chained(ConnectionError("TCP connect failed"), ConnectionRefusedError())
    cert = ssl.SSLCertVerificationError("certificate verify failed")
    assert classify_failure(timeout, TestStage.TCP) is FailureKind.TIMEOUT
    assert classify_failure(refused, TestStage.TCP) is FailureKind.UNREACHABLE
    assert classify_failure(TimeoutError(), TestStage.TUNNEL) is FailureKind.TIMEOUT
    assert classify_failure(cert, TestStage.TLS) is FailureKind.CERTIFICATE
    assert classify_failure(ssl.SSLError("wrong version number"), TestStage.TLS) is FailureKind.TLS
    assert classify_failure(HandshakeError("closed"), TestStage.TLS) is FailureKind.TLS
    assert classify_failure(HandshakeError("upgrade rejected"), TestStage.TRANSPORT) is FailureKind.HANDSHAKE
    assert classify_failure(HandshakeError("auth failed"), TestStage.HANDSHAKE) is FailureKind.HANDSHAKE
    assert classify_failure(HandshakeError("closed"), TestStage.TUNNEL) is FailureKind.TUNNEL
    assert classify_failure(TimeoutError(), TestStage.DNS) is FailureKind.DNS
    assert classify_failure(SecurityPolicyError("private"), TestStage.DNS) is FailureKind.BLOCKED
    assert classify_failure(RuntimeError("?"), TestStage.COMPLETE) is FailureKind.ERROR

    looped = RuntimeError("a")
    looped.__context__ = looped  # cycles must not hang the classifier
    assert list(exception_chain(looped)) == [looped]


def test_partial_success_is_classified_as_unstable(
    make_settings: SettingsFactory, registry: ProtocolRegistry
) -> None:
    settings = make_settings(testing={"min_success_ratio": 0.9})
    tester = ConnectivityTester(settings, registry)
    item = TestItem("fp", registry.parse("socks5://1.2.3.4:1080"))
    attempts = [
        AttemptResult(True, TestStage.COMPLETE, ValidationLevel.PROTOCOL, latency_ms=100.0),
        AttemptResult(
            False, TestStage.TUNNEL, ValidationLevel.HANDSHAKE, error="closed", failure=FailureKind.TUNNEL
        ),
    ]
    result = tester._aggregate(item, attempts)
    assert result.status is ProxyStatus.OFFLINE and result.failure is FailureKind.UNSTABLE
    working = tester._aggregate(item, attempts[:1])
    assert working.success and working.failure is None


# ------------------------------------------------------------------- local servers


async def test_unreachable_timeout_and_dns(
    make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str, blackhole: int
) -> None:
    settings = make_settings(testing={"test_url": test_url, **FAST})
    # Windows reports a refused loopback connection only after SYN retries (~2 s).
    patient = make_settings(
        testing={"test_url": test_url, **FAST, "connect_timeout": 5.0, "attempt_timeout": 8.0}
    )
    closed = BaseServer()
    await closed.start()
    port = closed.port
    await closed.stop()
    refused = await check(patient, registry, f"socks5://127.0.0.1:{port}")
    assert (refused.failure, refused.stage) == (FailureKind.UNREACHABLE, TestStage.TCP)

    silent = await check(settings, registry, f"socks5://127.0.0.1:{blackhole}")
    assert silent.failure is FailureKind.TIMEOUT and silent.level is ValidationLevel.TCP

    dns = await check(settings, registry, "socks5://does-not-exist.invalid:1080")
    assert (dns.failure, dns.status) == (FailureKind.DNS, ProxyStatus.OFFLINE)


async def test_tls_certificate_handshake_and_tunnel_failures(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    test_url: str,
    target: HttpTargetServer,
    certs: CertBundle,
    servers: list[BaseServer],
    not_tls: int,
) -> None:
    settings = make_settings(testing={"test_url": test_url, **FAST})
    trojan = TrojanServer("tr0jan", certs.server_context())
    await trojan.start()
    servers.append(trojan)

    untrusted = await check(settings, registry, f"trojan://tr0jan@127.0.0.1:{trojan.port}?sni=localhost")
    assert (untrusted.failure, untrusted.stage) == (FailureKind.CERTIFICATE, TestStage.TLS)

    plain = await check(
        settings, registry, f"trojan://tr0jan@127.0.0.1:{not_tls}?sni=localhost&allowInsecure=1"
    )
    assert (plain.failure, plain.stage) == (FailureKind.TLS, TestStage.TLS)
    silent = await check(
        settings, registry, f"trojan://tr0jan@127.0.0.1:{target.port}?sni=localhost&allowInsecure=1"
    )
    assert (silent.failure, silent.stage) == (FailureKind.TIMEOUT, TestStage.TLS)

    wrong_password = await check(
        settings, registry, f"trojan://nope@127.0.0.1:{trojan.port}?sni=localhost&allowInsecure=1"
    )
    assert wrong_password.failure is FailureKind.TUNNEL and wrong_password.level is ValidationLevel.TLS

    socks = Socks5Server("alice", "s3cret")
    await socks.start()
    servers.append(socks)
    rejected = await check(settings, registry, f"socks5://alice:wrong@127.0.0.1:{socks.port}")
    assert (rejected.failure, rejected.stage) == (FailureKind.HANDSHAKE, TestStage.HANDSHAKE)

    working = await check(settings, registry, f"socks5://alice:s3cret@127.0.0.1:{socks.port}")
    assert working.success and working.failure is None and working.telegram_verified is False


async def test_policy_and_capability_failures(
    make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str
) -> None:
    settings = make_settings(testing={"test_url": test_url, **FAST})
    strict = make_settings(testing={"test_url": test_url}, security={"allow_private_addresses": False})
    blocked = await check(strict, registry, "socks5://127.0.0.1:1080")
    assert (blocked.failure, blocked.status) == (FailureKind.BLOCKED, ProxyStatus.INVALID)
    blocked_port = await check(settings, registry, "socks5://127.0.0.1:25")
    assert blocked_port.failure is FailureKind.BLOCKED
    udp = await check(settings, registry, f"vless://{UUID}@127.0.0.1:443?type=kcp")
    assert (udp.failure, udp.status) == (FailureKind.UNSUPPORTED, ProxyStatus.UNTESTABLE)


async def test_telegram_checks_mark_results_as_telegram_verified(
    make_settings: SettingsFactory, registry: ProtocolRegistry, servers: list[BaseServer]
) -> None:
    dc = TelegramDCServer()
    socks = Socks5Server()
    mtproxy = MTProxyServer("dd" + "0123456789abcdef0123456789abcdef")
    for server in (dc, socks, mtproxy):
        await server.start()
        servers.append(server)
    settings = make_settings(
        testing={"telegram": {"dc_id": 2, "dc_addresses": {2: "127.0.0.1"}, "dc_port": dc.port}}
    )
    via_dc = await check(settings, registry, f"tg://socks?server=127.0.0.1&port={socks.port}")
    assert via_dc.success and via_dc.telegram_verified
    mtproto = await check(
        settings,
        registry,
        f"tg://proxy?server=127.0.0.1&port={mtproxy.port}&secret=dd0123456789abcdef0123456789abcdef",
    )
    assert mtproto.success and mtproto.telegram_verified

    no_dc_check = make_settings(testing={"telegram": {"verify_socks_via_telegram": False}})
    plain = await check(no_dc_check, registry, f"tg://socks?server=127.0.0.1&port={socks.port}")
    assert plain.telegram_verified is False  # an HTTP probe never proves Telegram compatibility


async def test_cached_dns_failures_do_not_accumulate_tracebacks(
    make_settings: SettingsFactory, registry: ProtocolRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    import traceback

    tester = ConnectivityTester(make_settings(), registry)
    lookups = 0

    async def failing_resolve(config: object, **kwargs: object) -> list[str]:
        nonlocal lookups
        lookups += 1
        raise OSError("DNS resolution failed for dead.example")

    monkeypatch.setattr(tester.validator, "resolve", failing_resolve)
    config = registry.parse("trojan://pw@dead.example:443")
    depths = []
    for _ in range(6):
        with pytest.raises(OSError, match="dead.example") as caught:
            await tester._resolve(config)
        depths.append(len(traceback.extract_tb(caught.value.__traceback__)))
    assert lookups == 1  # one DNS query per host and run
    assert len(set(depths[1:])) == 1  # re-raising the cached error does not grow its traceback


async def test_hosted_policy_rejects_extra_destinations_before_dns(
    make_settings: SettingsFactory, registry: ProtocolRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(
        testing={
            "telegram": {"allow_dc_checks": False},
            "policy": {"literal_endpoints_only": True, "endpoint_allowlist": ["127.0.0.1"]},
        }
    )

    async def unexpected(*_args: object, **_kwargs: object) -> list[str]:
        pytest.fail("refused hosted target reached resolver")

    monkeypatch.setattr(ConnectivityTester, "_resolve", unexpected)
    for link in [
        "socks5://outside.example.org:1080",
        "socks5://127.0.0.2:1080",
        "tg://proxy?server=127.0.0.1&port=443&secret=" + "11" * 16,
    ]:
        result = await check(settings, registry, link)
        assert result.failure is FailureKind.BLOCKED
        assert not result.success
