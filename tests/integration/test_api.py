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
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.protocols.registry import create_default_registry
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
    settings = make_settings(api={"rate_limit_per_minute": 6000, "rate_limit_burst": 1000})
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
    settings = make_settings(api={"rate_limit_per_minute": 60, "rate_limit_burst": 3})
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


def test_uris_can_be_hidden(make_settings: SettingsFactory) -> None:
    settings = make_settings(api={"expose_config_uris": False})
    database = seed(settings)
    try:
        with TestClient(create_app(settings, database=database)) as hidden:
            items = hidden.get("/api/v1/configs/working").json()["items"]
            assert items and all(item["uri"] is None for item in items)
            assert hidden.get("/api/v1/telegram-proxies").json()["items"][0]["link"] is None
    finally:
        database.dispose()
