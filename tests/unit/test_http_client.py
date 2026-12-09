"""SafeHttpClient against a real local aiohttp server."""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator

import pytest
from aiohttp import web

from proxyhunter.core.config import HttpSettings, SecuritySettings
from proxyhunter.core.exceptions import (
    BlockedAddressError,
    FetchError,
    ResponseTooLargeError,
    SecurityPolicyError,
)
from proxyhunter.core.http import SafeHttpClient, SafeResolver, _scrub_urls
from proxyhunter.core.security import NetworkPolicy


@pytest.fixture
async def server() -> AsyncIterator[tuple[str, dict[str, int]]]:
    hits: dict[str, int] = {"flaky": 0, "missing": 0}

    async def ok(_: web.Request) -> web.Response:
        return web.Response(text="vless://example")

    async def redirect(_: web.Request) -> web.Response:
        raise web.HTTPFound("/ok")

    async def redirect_external(request: web.Request) -> web.Response:
        raise web.HTTPFound(f"http://localhost:{request.url.port}/headers")

    async def headers(request: web.Request) -> web.Response:
        return web.Response(text=request.headers.get("Authorization", "none"))

    async def big(_: web.Request) -> web.StreamResponse:
        response = web.StreamResponse()
        await response.prepare(_)
        for _i in range(40):
            await response.write(b"x" * 1024)
        await response.write_eof()
        return response

    async def flaky(_: web.Request) -> web.Response:
        hits["flaky"] += 1
        if hits["flaky"] < 2:
            return web.Response(status=503, headers={"Retry-After": "0"})
        return web.Response(text="recovered")

    async def missing(_: web.Request) -> web.Response:
        hits["missing"] += 1
        return web.Response(status=404)

    async def loop(_: web.Request) -> web.Response:
        raise web.HTTPFound("/loop")

    app = web.Application()
    for path, handler in {
        "/ok": ok,
        "/redirect": redirect,
        "/redirect-external": redirect_external,
        "/headers": headers,
        "/big": big,
        "/flaky": flaky,
        "/missing": missing,
        "/loop": loop,
    }.items():
        app.router.add_get(path, handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
    yield f"http://127.0.0.1:{port}", hits
    await runner.cleanup()


def lab_client(**http: object) -> SafeHttpClient:
    settings = HttpSettings(max_retries=3, backoff_base=0.01, backoff_max=0.05, **http)  # type: ignore[arg-type]
    security = SecuritySettings(
        allow_private_addresses=True, enforce_source_allowlist=False, allowed_source_ports=[]
    )
    return SafeHttpClient(settings, security)


async def test_get_redirect_and_retry(server: tuple[str, dict[str, int]]) -> None:
    base, hits = server
    async with lab_client() as client:
        response = await client.get(f"{base}/ok")
        assert response.status == 200 and response.text() == "vless://example"
        assert (await client.get(f"{base}/redirect")).url.endswith("/ok")
        assert (await client.get(f"{base}/flaky")).text() == "recovered"
        with pytest.raises(FetchError) as info:
            await client.get(f"{base}/missing")
        assert info.value.status == 404
        assert hits["missing"] == 1  # 4xx is not retried
        with pytest.raises(FetchError, match="too many redirects"):
            await client.get(f"{base}/loop")


async def test_size_limit(server: tuple[str, dict[str, int]]) -> None:
    base, _ = server
    async with lab_client() as client:
        with pytest.raises(ResponseTooLargeError):
            await client.get(f"{base}/big", max_bytes=10_000)
        assert len((await client.get(f"{base}/big", max_bytes=100_000)).content) == 40 * 1024


async def test_authorization_dropped_on_cross_host_redirect(server: tuple[str, dict[str, int]]) -> None:
    base, _ = server
    async with lab_client() as client:
        same_host = await client.get(f"{base}/headers", headers={"Authorization": "Bearer t0ken"})
        assert same_host.text() == "Bearer t0ken"
        other_host = await client.get(f"{base}/redirect-external", headers={"Authorization": "Bearer t0ken"})
        assert other_host.text() == "none"


async def test_private_addresses_blocked_by_default(server: tuple[str, dict[str, int]]) -> None:
    base, _ = server
    async with SafeHttpClient(
        HttpSettings(max_retries=1), SecuritySettings(enforce_source_allowlist=False, allowed_source_ports=[])
    ) as client:
        with pytest.raises(SecurityPolicyError):
            await client.get(f"{base}/ok")


async def test_redirect_to_non_allowlisted_host_blocked(server: tuple[str, dict[str, int]]) -> None:
    base, _ = server
    security = SecuritySettings(
        allow_private_addresses=True,
        enforce_source_allowlist=True,
        source_allowlist=["127.0.0.1"],
        allowed_source_ports=[],
    )
    async with SafeHttpClient(HttpSettings(max_retries=1), security) as client:
        assert (await client.get(f"{base}/ok")).status == 200
        with pytest.raises(SecurityPolicyError):
            await client.get(f"{base}/redirect-external")  # -> localhost, not allowlisted


async def test_safe_resolver_filters_addresses() -> None:
    class FakeInner:
        async def resolve(
            self, host: str, port: int = 0, family: int = socket.AF_INET
        ) -> list[dict[str, object]]:
            return [
                {
                    "hostname": host,
                    "host": "10.0.0.1",
                    "port": port,
                    "family": socket.AF_INET,
                    "proto": 6,
                    "flags": 0,
                },
                {
                    "hostname": host,
                    "host": "1.1.1.1",
                    "port": port,
                    "family": socket.AF_INET,
                    "proto": 6,
                    "flags": 0,
                },
            ]

        async def close(self) -> None:
            return None

    resolver = SafeResolver(NetworkPolicy())
    resolver._inner = FakeInner()  # type: ignore[assignment]
    results = await resolver.resolve("example.com", 443)
    assert [item["host"] for item in results] == ["1.1.1.1"]

    class PrivateOnly(FakeInner):
        async def resolve(
            self, host: str, port: int = 0, family: int = socket.AF_INET
        ) -> list[dict[str, object]]:
            return [
                {
                    "hostname": host,
                    "host": "192.168.1.1",
                    "port": port,
                    "family": socket.AF_INET,
                    "proto": 6,
                    "flags": 0,
                }
            ]

    resolver._inner = PrivateOnly()  # type: ignore[assignment]
    with pytest.raises(BlockedAddressError):
        await resolver.resolve("rebind.example", 443)
    await resolver.close()


async def test_error_messages_only_mention_the_host(server: tuple[str, dict[str, int]]) -> None:
    base, _ = server
    async with lab_client() as client:
        with pytest.raises(FetchError) as info:
            await client.get(f"{base}/missing?list=t0ken")
    message = str(info.value)
    assert info.value.status == 404
    assert base.split("//", 1)[1] in message  # host:port still identifies the server
    assert "/missing" not in message and "t0ken" not in message


def test_urls_inside_library_errors_are_scrubbed() -> None:
    text = "Cannot fetch https://host.example:8443/sub/t0ken?x=1 (reason) and http://other.example"
    assert _scrub_urls(text) == "Cannot fetch https://host.example:8443/… (reason) and http://other.example/"
