"""REST API and dashboard."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from proxyhunter.api.app import create_app
from proxyhunter.core.config import ScoringSettings, Settings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, Trust, ValidationLevel
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.utils import utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.models import SCHEMA_VERSION
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.protocols.registry import create_default_registry
from proxyhunter.sources.collector import SourceRunResult
from tests.conftest import SettingsFactory

pytestmark = pytest.mark.integration
UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"


def seed(settings: Settings) -> Database:
    database = Database(settings.database)
    database.create_schema()
    repo = ProxyRepository(database)
    registry = create_default_registry()
    repo.sync_sources(
        [
            SourceDefinition(name="main", type="url", url="https://x", trust=Trust.TRUSTED),
            SourceDefinition(name="shady", type="url", url="https://y", trust=Trust.UNTRUSTED),
        ]
    )
    dedup = Deduplicator(registry)
    now = utcnow()
    entries = [
        (f"vless://{UUID}@1.0.0.1:443?security=tls&sni=a.example", "main", True, 120.0),
        ("trojan://pw1@1.0.0.2:443", "main", True, 400.0),
        ("trojan://pw2@1.0.0.3:443", "main", True, 900.0),
        ("socks5://1.0.0.4:1080", "main", False, None),
        ("tg://proxy?server=1.0.0.5&port=443&secret=dd0123456789abcdef0123456789abcdef", "main", True, 300.0),
        ("trojan://shady@1.0.0.6:443", "shady", True, 50.0),
        ("trojan://untested@1.0.0.7:443", "main", None, None),
    ]
    for uri, source, _, _ in entries:
        dedup.add(registry.parse(uri), source, now)
    found = dedup.results()
    repo.upsert_discovered(found, now=now)
    results = []
    for item, (_, _, success, latency) in zip(found, entries, strict=True):
        if success is None:
            continue
        results.append(
            CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING if success else ProxyStatus.OFFLINE,
                success=success,
                stage=TestStage.COMPLETE if success else TestStage.TCP,
                level=ValidationLevel.PROTOCOL if success else ValidationLevel.DNS,
                tested_at=now,
                latency_ms=latency,
                attempts=3,
                successes=3 if success else 0,
            )
        )
    repo.save_test_results(results, QualityScorer(ScoringSettings()), now=now)
    run_id = repo.start_run("collect")
    repo.finish_run(run_id, "success", {})
    return database


@pytest.fixture
def client(make_settings: SettingsFactory) -> Iterator[TestClient]:
    settings = make_settings(
        api={"rate_limit_per_minute": 6000, "rate_limit_burst": 1000, "expose_config_uris": True}
    )
    database = seed(settings)
    with TestClient(create_app(settings, database=database)) as test_client:
        yield test_client
    database.dispose()


def test_health_and_stats(client: TestClient) -> None:
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok" and body["database"] is True and body["last_collection_at"]
    stats = client.get("/api/v1/stats").json()
    assert stats["totals"]["working"] == 5
    assert stats["totals"]["offline"] == 1
    assert {row["protocol"] for row in stats["protocols"]} == {"vless", "trojan", "socks5", "mtproto"}
    assert client.get("/api/v1/sources").json()[0]["name"] in {"main", "shady"}
    assert isinstance(client.get("/api/v1/history?days=7").json(), list)


def test_configs_listing_pagination_and_filters(client: TestClient) -> None:
    page = client.get("/api/v1/configs", params={"page_size": 2}).json()
    assert page["total"] == 5  # 4 working from publishable sources + 1 untested; offline/untrusted hidden
    assert page["pages"] == 3 and len(page["items"]) == 2
    uris = [item["uri"] for item in client.get("/api/v1/configs?page_size=50").json()["items"]]
    assert not any("shady" in uri for uri in uris)
    assert not any("1.0.0.4" in uri for uri in uris)
    by_latency = client.get("/api/v1/configs/working", params={"sort": "latency", "order": "asc"}).json()
    assert [item["latency_ms"] for item in by_latency["items"]] == [120.0, 300.0, 400.0, 900.0]
    trojan = client.get("/api/v1/configs/trojan").json()
    assert trojan["total"] == 2 and all(item["protocol"] == "trojan" for item in trojan["items"])
    fast = client.get("/api/v1/configs/working", params={"max_latency_ms": 350}).json()
    assert fast["total"] == 2
    pending = client.get("/api/v1/configs", params={"status": "pending"}).json()
    assert pending["total"] == 1 and pending["items"][0]["status"] == "pending"
    page_two = client.get("/api/v1/configs/working", params={"page": 2, "page_size": 3}).json()
    assert len(page_two["items"]) == 1


def test_validation_errors(client: TestClient) -> None:
    assert client.get("/api/v1/configs/ftp").status_code == 422
    assert client.get("/api/v1/configs", params={"page_size": 100000}).status_code == 422
    assert client.get("/api/v1/configs", params={"min_score": 101}).status_code == 422
    assert client.get("/api/v1/configs", params={"status": "offline"}).status_code == 422
    assert client.get("/api/v1/telegram-proxies", params={"type": "vless"}).status_code == 422


def test_telegram_proxies(client: TestClient) -> None:
    body = client.get("/api/v1/telegram-proxies").json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["type"] == "mtproto" and item["secret_type"] == "secure"
    assert item["link"].startswith("https://t.me/proxy?server=1.0.0.5")


def test_security_headers_and_dashboard(client: TestClient) -> None:
    api = client.get("/api/v1/health")
    assert api.headers["x-content-type-options"] == "nosniff"
    assert api.headers["cache-control"] == "no-store"
    assert "x-ratelimit-limit" in api.headers
    root = client.get("/", follow_redirects=False)
    assert root.status_code in (302, 307) and root.headers["location"] == "/dashboard/"
    page = client.get("/dashboard/")
    assert page.status_code == 200 and "ProxyHunter" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
    # static hosting (GitHub Pages) cannot send headers: the page carries the same policy itself
    assert "connect-src 'self'" in page.text and 'http-equiv="Content-Security-Policy"' in page.text
    script = client.get("/dashboard/app.js").text
    assert 'switch (params.get("data"))' in script  # ?data= only selects fixed sources
    assert page.headers["cache-control"] == "no-cache"
    assert client.get("/dashboard/app.js").status_code == 200
    assert client.get("/openapi.json").json()["info"]["title"] == "ProxyHunter API"


def test_rate_limiting(make_settings: SettingsFactory) -> None:
    # 1 token per minute: no refill can happen during the test, even on a heavily loaded machine
    settings = make_settings(api={"rate_limit_per_minute": 1, "rate_limit_burst": 3})
    database = seed(settings)
    try:
        with TestClient(create_app(settings, database=database)) as limited:
            codes = [limited.get("/api/v1/health").status_code for _ in range(5)]
            assert codes[:3] == [200, 200, 200]
            assert codes[3:] == [429, 429]
            blocked = limited.get("/api/v1/health")
            assert int(blocked.headers["retry-after"]) >= 1
            assert blocked.json()["detail"] == "rate limit exceeded"
            assert limited.get("/dashboard/").status_code == 200  # static assets are not rate limited
    finally:
        database.dispose()


def limited_codes(client: TestClient, forwarded: list[str | None]) -> list[int]:
    codes = []
    for value in forwarded:
        headers = {"X-Forwarded-For": value} if value is not None else {}
        codes.append(client.get("/api/v1/health", headers=headers).status_code)
    return codes


@pytest.mark.parametrize("trust", [True, False])
def test_forwarded_for_from_untrusted_peers_is_ignored(make_settings: SettingsFactory, trust: bool) -> None:
    # the TestClient peer ("testclient") is not a trusted proxy: a client reaching the API
    # directly cannot escape its bucket by rotating forged X-Forwarded-For values
    settings = make_settings(
        api={"rate_limit_per_minute": 1, "rate_limit_burst": 2, "trust_forwarded_headers": trust}
    )
    database = seed(settings)
    try:
        with TestClient(create_app(settings, database=database)) as client:
            assert limited_codes(client, [f"198.51.100.{index}" for index in range(5)]) == [
                200,
                200,
                429,
                429,
                429,
            ]
    finally:
        database.dispose()


def test_forwarded_for_from_a_trusted_proxy(make_settings: SettingsFactory) -> None:
    settings = make_settings(
        api={
            "rate_limit_per_minute": 1,
            "rate_limit_burst": 2,
            "trust_forwarded_headers": True,
            "trusted_proxies": ["127.0.0.1", "10.0.0.0/8"],
        }
    )
    database = seed(settings)
    try:
        app = create_app(settings, database=database)
        with TestClient(app, client=("127.0.0.1", 40000)) as proxy:
            # client -> 10.1.2.3 (internal proxy) -> 127.0.0.1 (edge proxy) -> API: forged left-most
            # entries are ignored, the right-most untrusted address is the client
            forged = [f"6.6.6.{index}, 203.0.113.7, 10.1.2.3" for index in range(4)]
            assert limited_codes(proxy, forged) == [200, 200, 429, 429]
            assert limited_codes(proxy, ["198.51.100.9"]) == [200]  # another client, own bucket
            assert limited_codes(proxy, [None, None, None]) == [200, 200, 429]  # no header: the proxy itself
            assert limited_codes(proxy, [" , "]) == [429]  # empty entries: still the proxy's bucket
            # every hop trusted: the left-most one is the client (uvicorn semantics), its own bucket
            assert limited_codes(proxy, ["10.9.9.9", "10.9.9.9", "10.9.9.9"]) == [200, 200, 429]
        with TestClient(app, client=("192.0.2.200", 40000)) as stranger:  # same headers, untrusted peer
            assert limited_codes(stranger, ["203.0.113.50", "203.0.113.51", "203.0.113.52"]) == [
                200,
                200,
                429,
            ]
    finally:
        database.dispose()


@pytest.mark.parametrize("entry", ["*", "example.com", "10.0.0.0/33", ""])
def test_trusted_proxies_must_be_explicit_addresses(entry: str) -> None:
    with pytest.raises(ValueError, match="trusted_proxies"):
        Settings.model_validate({"api": {"trusted_proxies": [entry]}})
    assert Settings.model_validate(
        {"api": {"trusted_proxies": ["10.0.0.0/8", "::1"]}}
    ).api.trusted_proxies == [
        "10.0.0.0/8",
        "::1/128",
    ]


def test_api_is_credential_free_by_default(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    assert settings.api.expose_config_uris is False
    database = seed(settings)
    try:
        with TestClient(create_app(settings, database=database)) as hidden:
            listing = hidden.get("/api/v1/configs", params={"page_size": 50})
            items = listing.json()["items"]
            assert items and all(item["uri"] is None for item in items)
            telegram = hidden.get("/api/v1/telegram-proxies")
            assert telegram.json()["items"][0]["link"] is None
            for body in (listing.text, telegram.text):
                assert UUID not in body and "pw1" not in body and "0123456789abcdef" not in body
    finally:
        database.dispose()


def test_private_sources_are_never_disclosed(make_settings: SettingsFactory) -> None:
    settings = make_settings(api={"expose_config_uris": True})
    database = seed(settings)
    repo = ProxyRepository(database)
    registry = create_default_registry()
    private = SourceDefinition(name="secret-feed", type="url", url="https://z", private=True, publish=True)
    assert private.publish is True  # explicit opt-in: its configurations may be published ...
    repo.sync_sources(
        [
            SourceDefinition(name="main", type="url", url="https://x", trust=Trust.TRUSTED),
            SourceDefinition(name="shady", type="url", url="https://y", trust=Trust.UNTRUSTED),
            private,
        ]
    )
    dedup = Deduplicator(registry)
    dedup.add(
        registry.parse(f"vless://{UUID}@1.0.0.1:443?security=tls&sni=a.example"), "secret-feed", utcnow()
    )
    repo.upsert_discovered(dedup.results())
    repo.record_source_runs([SourceRunResult(name="secret-feed", type="url", ok=True, started_at=utcnow())])
    try:
        with TestClient(create_app(settings, database=database)) as client:
            listing = client.get("/api/v1/configs", params={"page_size": 50})
            assert "secret-feed" not in listing.text  # ... but the source is never named
            assert any(item["sources"] == ["main"] for item in listing.json()["items"])
            probe = client.get("/api/v1/configs", params={"source": "secret-feed"}).json()
            assert probe["total"] == 0  # membership of a private source cannot be probed
            assert client.get("/api/v1/configs", params={"source": "main"}).json()["total"] > 0
            stats = client.get("/api/v1/stats").json()
            assert stats["private_sources"] == 1
            assert "secret-feed" not in client.get("/api/v1/sources").text
    finally:
        database.dispose()


def test_proxy_details_history_and_status(client: TestClient) -> None:
    working = client.get("/api/v1/configs/working", params={"sort": "latency", "order": "asc"}).json()[
        "items"
    ]
    fastest = working[0]
    detail = client.get(f"/api/v1/proxies/{fastest['id']}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["id"] == fastest["id"] and body["latency_ms"] == 120.0 and body["uri"]
    assert body["failure_kind"] is None and body["check_count"] == 1 and body["success_count"] == 1
    score = body["score"]
    assert score["model"] == 2 and score["confidence"] == "low" and fastest["confidence"] == "low"
    points = sum(component["points"] for component in score["components"].values())
    assert abs(points - body["quality_score"]) <= 0.05
    assert len(body["history"]) == 1 and body["history"][0]["success"] is True
    assert "error" not in body["history"][0]
    assert "privacy" in body["disclaimer"]
    assert client.get(f"/api/v1/proxies/{fastest['id']}/history").json()[0]["validation_level"] == "protocol"
    assert client.get(f"/api/v1/proxies/{fastest['id']}", params={"history_limit": 0}).json()["history"] == []

    assert client.get("/api/v1/proxies/not-an-id").status_code == 422
    assert client.get("/api/v1/proxies/0000000000000000").status_code == 404

    status = client.get("/api/v1/status").json()
    assert status["schema_version"] == SCHEMA_VERSION and status["totals"]["working"] == 5
    assert status["collection"]["status"] == "success" and status["validation"] is None


def test_failed_and_unpublishable_proxies_in_details(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    database = seed(settings)
    repo = ProxyRepository(database)
    registry = create_default_registry()
    shady = repo.get(registry.fingerprint(registry.parse("trojan://shady@1.0.0.6:443")))
    offline = repo.get(registry.fingerprint(registry.parse("socks5://1.0.0.4:1080")))
    try:
        with TestClient(create_app(settings, database=database)) as client:
            assert (
                client.get(f"/api/v1/proxies/{shady.fingerprint[:16]}").status_code == 404
            )  # untrusted only
            detail = client.get(f"/api/v1/proxies/{offline.fingerprint[:16]}").json()
            assert (
                detail["status"] == "offline" and detail["uri"] is None and detail["failure_kind"] == "error"
            )
            assert detail["score"]["category"] == "offline" and detail["score"]["reason"]
    finally:
        database.dispose()


def test_telegram_listing_requires_a_data_center_check(make_settings: SettingsFactory) -> None:
    settings = make_settings(api={"expose_config_uris": True})
    database = seed(settings)
    repo = ProxyRepository(database)
    registry = create_default_registry()
    dedup = Deduplicator(registry)
    now = utcnow()
    for uri in ("tg://socks?server=1.0.0.20&port=1080", "tg://socks?server=1.0.0.21&port=1080"):
        dedup.add(registry.parse(uri), "main", now)
    found = dedup.results()
    repo.upsert_discovered(found, now=now)
    results = []
    for index, item in enumerate(found):
        results.append(
            CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING,
                success=True,
                stage=TestStage.COMPLETE,
                level=ValidationLevel.PROTOCOL,
                tested_at=now,
                latency_ms=200.0,
                attempts=3,
                successes=3,
                telegram_verified=index == 0,  # only the first one reached a Telegram DC
            )
        )
    repo.save_test_results(results, QualityScorer(ScoringSettings()), now=now)
    try:
        with TestClient(create_app(settings, database=database)) as client:
            items = client.get("/api/v1/telegram-proxies", params={"type": "socks5"}).json()["items"]
            assert [item["host"] for item in items] == ["1.0.0.20"]
            verified = client.get(f"/api/v1/proxies/{found[0].fingerprint[:16]}").json()
            unverified = client.get(f"/api/v1/proxies/{found[1].fingerprint[:16]}").json()
            assert verified["telegram_verified"] is True and unverified["telegram_verified"] is False
    finally:
        database.dispose()


def test_host_search_is_literal(client: TestClient) -> None:
    found = client.get("/api/v1/configs/working", params={"q": "1.0.0.1"}).json()
    assert [item["host"] for item in found["items"]] == ["1.0.0.1"]
    for wildcard in ("%", "_", "1.0.0._"):
        assert client.get("/api/v1/configs", params={"q": wildcard}).json()["total"] == 0
    assert client.get("/api/v1/configs", params={"q": "x" * 65}).status_code == 422


def test_api_cannot_trigger_network_activity(client: TestClient) -> None:
    """Read-only by design: no write methods and no parameter that names a target to contact."""
    schema = client.get("/openapi.json").json()
    for path, methods in schema["paths"].items():
        assert set(methods) == {"get"}, path
        for operation in methods.values():
            names = {parameter["name"] for parameter in operation.get("parameters", [])}
            assert not names & {"url", "uri", "link", "target", "endpoint", "address"}, path
    assert client.post("/api/v1/configs").status_code == 405


def test_interactive_docs_can_be_disabled(make_settings: SettingsFactory) -> None:
    settings = make_settings(api={"enable_docs": False})
    database = seed(settings)
    try:
        with TestClient(create_app(settings, database=database)) as client:
            assert client.get("/docs").status_code == 404
            assert client.get("/openapi.json").json()["info"]["title"] == "ProxyHunter API"
    finally:
        database.dispose()
