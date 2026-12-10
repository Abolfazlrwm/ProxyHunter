"""Readiness endpoint and Prometheus metrics (format, values and the absence of secrets)."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from proxyhunter import __version__
from proxyhunter.api.app import create_app
from proxyhunter.api.metrics import endpoint_group
from proxyhunter.core.config import ScoringSettings, Settings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.models import CheckResult, FailureKind, ProxyStatus, TestStage, Trust, ValidationLevel
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.utils import utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.migrations import LATEST_VERSION
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.protocols.registry import create_default_registry
from proxyhunter.sources.collector import SourceRunResult
from tests.conftest import SettingsFactory

pytestmark = pytest.mark.integration
UUID = "5f0c3a2e-9d1b-4c7a-8e6f-0a1b2c3d4e5f"
SECRETS = (
    UUID,
    "trojan-secret-password",
    "dd00112233445566778899aabbccddeeff",
    "secret-feed",  # private source name
    "token=abc123",  # part of a source URL
    "upstream exploded",  # error message
    "198.51.100.",  # proxy hosts
)
SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{([a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\]|\\.)*",?)*\})? (\S+)$')


def seed(settings: Settings) -> Database:
    database = Database(settings.database)
    database.create_schema()
    repository = ProxyRepository(database)
    registry = create_default_registry()
    repository.sync_sources(
        [
            SourceDefinition(name="public-feed", type="url", url="https://example.com/list?token=abc123"),
            SourceDefinition(
                name="secret-feed", type="url", url="https://example.com/private?token=abc123", private=True
            ),
            SourceDefinition(
                name="community", type="url", url="https://example.org/c", trust=Trust.COMMUNITY
            ),
        ],
        {"public-feed": "https://example.com/list?token=abc123"},
    )
    now = utcnow()
    repository.record_source_runs(
        [
            SourceRunResult(name="public-feed", type="url", ok=True, started_at=now, configs=3),
            SourceRunResult(
                name="secret-feed", type="url", ok=False, started_at=now, error="upstream exploded"
            ),
            SourceRunResult(
                name="community", type="url", ok=False, started_at=now, error="upstream exploded"
            ),
        ]
    )
    deduplicator = Deduplicator(registry)
    links = [
        (f"vless://{UUID}@198.51.100.1:443?security=tls&sni=a.example", "public-feed"),
        ("trojan://trojan-secret-password@198.51.100.2:443", "secret-feed"),
        ("tg://proxy?server=198.51.100.3&port=443&secret=dd00112233445566778899aabbccddeeff", "public-feed"),
        ("socks5://198.51.100.4:1080", "community"),
    ]
    for link, source in links:
        deduplicator.add(registry.parse(link), source, now)
    found = deduplicator.results()
    repository.upsert_discovered(found, now=now)
    outcomes = [True, True, True, False]
    results = [
        CheckResult(
            fingerprint=item.fingerprint,
            status=ProxyStatus.WORKING if ok else ProxyStatus.OFFLINE,
            success=ok,
            stage=TestStage.COMPLETE if ok else TestStage.TCP,
            level=ValidationLevel.PROTOCOL if ok else ValidationLevel.DNS,
            tested_at=now,
            latency_ms=100.0 if ok else None,
            attempts=2,
            successes=2 if ok else 0,
            error=None if ok else "upstream exploded",
            failure=None if ok else FailureKind.TIMEOUT,
        )
        for item, ok in zip(found, outcomes, strict=True)
    ]
    repository.save_test_results(results, QualityScorer(ScoringSettings()), now=now)
    collect = repository.start_run("collect")
    repository.finish_run(
        collect,
        "partial",
        {
            "sources": 3,
            "failed_sources": 2,
            "discovered": 4,
            "new": 4,
            "errors": {"secret-feed": "upstream exploded"},
        },
    )
    test = repository.start_run("test")
    repository.finish_run(
        test,
        "success",
        {
            "tested": 4,
            "working": 3,
            "by_protocol": {"vless": {"tested": 1, "working": 1}, "socks5": {"tested": 1, "working": 0}},
            "failures": {"timeout": 1},
        },
    )
    return database


@pytest.fixture
def settings(make_settings: SettingsFactory, metrics_token: str) -> Settings:
    return make_settings(
        api={"enable_metrics": True, "rate_limit_per_minute": 6000, "rate_limit_burst": 1000}
    )


@pytest.fixture
def metrics_token(monkeypatch: pytest.MonkeyPatch) -> str:
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv("PROXYHUNTER_METRICS_TOKEN", token)
    return token


@pytest.fixture
def client(settings: Settings, metrics_token: str) -> Iterator[TestClient]:
    database = seed(settings)
    with TestClient(create_app(settings, database=database)) as test_client:
        test_client.headers["Authorization"] = f"Bearer {metrics_token}"
        yield test_client
    database.dispose()


def parse(body: str) -> dict[str, list[tuple[dict[str, str], float]]]:
    """Strict-enough parser for the text format: every line must be valid."""
    samples: dict[str, list[tuple[dict[str, str], float]]] = {}
    declared: dict[str, str] = {}
    for line in body.splitlines():
        if line.startswith("# HELP "):
            continue
        if line.startswith("# TYPE "):
            _, _, name, kind = line.split(" ", 3)
            assert name not in declared, f"duplicate family {name}"
            declared[name] = kind
            continue
        match = SAMPLE.match(line)
        assert match, f"invalid sample line: {line!r}"
        name, value = match.group(1), match.group(4)
        labels = dict(re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"', match.group(2) or ""))
        family = re.sub(r"_(bucket|sum|count)$", "", name) if name not in declared else name
        assert family in declared, f"sample without TYPE: {name}"
        samples.setdefault(name, []).append((labels, float(value)))
    return samples


def value(samples: dict[str, list[tuple[dict[str, str], float]]], name: str, **labels: str) -> float:
    matches = [
        number for found, number in samples.get(name, []) if all(found.get(k) == v for k, v in labels.items())
    ]
    assert len(matches) == 1, (name, labels, samples.get(name))
    return matches[0]


def test_metrics_are_disabled_by_default(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    database = seed(settings)
    try:
        with TestClient(create_app(settings, database=database)) as plain:
            assert plain.get("/metrics").status_code == 404
    finally:
        database.dispose()


def test_metrics_expose_aggregates_without_secrets(client: TestClient) -> None:
    for _ in range(3):
        assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/proxies/0123456789abcdef").status_code == 404
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    body = response.text
    for secret in SECRETS:
        assert secret not in body, secret
    samples = parse(body)

    assert value(samples, "proxyhunter_build_info", version=__version__) == 1
    assert value(samples, "proxyhunter_database_up") == 1
    assert value(samples, "proxyhunter_schema_version") == LATEST_VERSION
    assert value(samples, "proxyhunter_proxies", status="working") == 3
    assert value(samples, "proxyhunter_proxies", status="offline") == 1
    assert value(samples, "proxyhunter_protocol_working", protocol="mtproto") == 1
    assert value(samples, "proxyhunter_failures", protocol="socks5", kind="timeout") == 1
    assert value(samples, "proxyhunter_telegram_proxies", type="mtproto", state="working") == 1
    # public sources are named, the private one only counted
    assert value(samples, "proxyhunter_source_consecutive_failures", source="community") == 1
    assert value(samples, "proxyhunter_source_working", source="public-feed") == 2
    assert value(samples, "proxyhunter_private_sources") == 1
    sources = {
        labels.get("source") for name, rows in samples.items() for labels, _ in rows if "source" in labels
    }
    assert sources == {"public-feed", "community"}
    # latest runs and their counts, never their error texts
    assert value(samples, "proxyhunter_last_run_status", kind="collect", status="partial") == 1
    assert value(samples, "proxyhunter_last_run_status", kind="collect", status="success") == 0
    assert value(samples, "proxyhunter_last_collect", count="failed_sources") == 2
    assert value(samples, "proxyhunter_last_test_working", protocol="vless") == 1
    assert value(samples, "proxyhunter_last_test_failures", kind="timeout") == 1
    # this process: requests per endpoint group (no raw paths), cumulative histograms
    assert value(samples, "proxyhunter_http_requests_total", endpoint="health", code="200") == 3
    assert value(samples, "proxyhunter_http_requests_total", endpoint="proxies", code="404") == 1
    buckets = [
        (float(labels["le"]), number)
        for labels, number in samples["proxyhunter_http_request_duration_seconds_bucket"]
        if labels["endpoint"] == "health"
    ]
    counts = [number for _, number in sorted(buckets)]
    assert counts == sorted(counts) and counts[-1] == 3
    assert value(samples, "proxyhunter_http_request_duration_seconds_count", endpoint="health") == 3
    assert value(samples, "proxyhunter_db_statement_duration_seconds_count", operation="select") > 0


def test_metrics_fail_closed_without_configured_token(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PROXYHUNTER_METRICS_TOKEN")
    with pytest.raises(ValueError, match="metrics require"):
        create_app(settings)


def test_metrics_auth_even_on_cache_hit(client: TestClient, metrics_token: str) -> None:
    assert client.get("/metrics").status_code == 200
    del client.headers["Authorization"]
    for headers in (
        {},
        {"Authorization": "Basic unsupported"},
        {"Authorization": "Bearer invalid"},
        {"X-Forwarded-For": "127.0.0.1"},
        [("Authorization", f"Bearer {metrics_token}"), ("Authorization", "Bearer invalid")],
    ):
        response = client.get("/metrics", headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert metrics_token not in response.text
        assert "proxyhunter_" not in response.text


def test_label_values_are_bounded() -> None:
    assert endpoint_group("/api/v1/proxies/0123456789abcdef/history") == "proxies"
    assert endpoint_group("/api/v1/../../etc/passwd") == "unknown"
    assert endpoint_group("/dashboard/app.js") == "dashboard"
    assert endpoint_group("/anything?x=1") == "other"


def test_metrics_report_a_database_outage(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*_args: Any, **_kwargs: Any) -> Any:
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    monkeypatch.setattr(ProxyRepository, "count_by_status", unavailable)
    response = client.get("/metrics")
    assert response.status_code == 200
    samples = parse(response.text)
    assert value(samples, "proxyhunter_database_up") == 0
    assert "proxyhunter_proxies" not in samples


def test_readiness(client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    ready = client.get("/api/v1/ready")
    assert ready.status_code == 200
    assert ready.json() == {
        "status": "ready",
        "database": True,
        "schema_version": LATEST_VERSION,
        "expected_schema_version": LATEST_VERSION,
        "reason": None,
    }
    monkeypatch.setattr(Database, "schema_version", lambda self: LATEST_VERSION - 1)
    outdated = client.get("/api/v1/ready")
    assert outdated.status_code == 503 and "run init-db" in outdated.json()["reason"]
    monkeypatch.setattr(Database, "ping", lambda self: False)
    down = client.get("/api/v1/ready")
    assert down.status_code == 503 and down.json()["reason"] == "database unavailable"
    assert client.get("/api/v1/health").status_code == 200  # liveness stays up
