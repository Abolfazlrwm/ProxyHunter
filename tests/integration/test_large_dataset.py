"""Large collection datasets end to end: extraction, de-duplication, storage, publishing.

The dataset is bigger than every internal batch (500 rows per write batch, 5 000 ids per
``IN`` list), so all chunking code paths run. Besides correctness the test guards against
performance regressions in a timing-independent way: the number of SQL statements must not
grow with the number of proxies (no per-row queries).

Inputs are deterministic share links on RFC 5737 documentation addresses; nothing is
contacted. Runs on SQLite and, in CI, on PostgreSQL 16/17 (``PROXYHUNTER_TEST_DATABASE_URL``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import event

from proxyhunter.core.config import ScoringSettings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.extractor import ConfigExtractor
from proxyhunter.core.generations import current_generation
from proxyhunter.core.models import CheckResult, FailureKind, ProxyStatus, TestStage, ValidationLevel
from proxyhunter.core.publisher import Publisher
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.utils import utcnow
from proxyhunter.core.validator import PolicyVerdict
from proxyhunter.database.engine import Database
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.protocols.registry import ProtocolRegistry
from tests.conftest import SettingsFactory

UNIQUE = 6_000
DUPLICATE_EVERY = 10  # every 10th configuration appears a second time with another remark
NETWORKS = ("192.0.2", "198.51.100", "203.0.113")


def synthetic_link(index: int, remark: str) -> str:
    host = f"{NETWORKS[index % 3]}.{index // 3 % 250 + 1}"
    port = 1_024 + index // 750
    kind = index % 4
    if kind == 0:
        user = uuid.uuid5(uuid.NAMESPACE_URL, f"proxyhunter-large-{index}")
        return f"vless://{user}@{host}:{port}?security=tls&sni=cdn{index}.example&type=ws&path=%2Fws#{remark}"
    if kind == 1:
        return f"trojan://large-{index}@{host}:{port}?sni=t{index}.example#{remark}"
    if kind == 2:
        userinfo = base64.urlsafe_b64encode(f"aes-256-gcm:large-{index}".encode()).decode().rstrip("=")
        return f"ss://{userinfo}@{host}:{port}#{remark}"
    return f"socks5://{host}:{port}#{remark}"


def document() -> str:
    lines = [synthetic_link(index, f"src-{index}") for index in range(UNIQUE)]
    lines += [synthetic_link(index, "again") for index in range(0, UNIQUE, DUPLICATE_EVERY)]
    return "\n".join(lines)


@contextmanager
def count_statements(database: Database) -> Iterator[Counter[str]]:
    counts: Counter[str] = Counter()

    def listener(conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        counts[statement.split(None, 1)[0].upper()] += 1

    event.listen(database.engine, "before_cursor_execute", listener)
    try:
        yield counts
    finally:
        event.remove(database.engine, "before_cursor_execute", listener)


def check_result(fingerprint: str, index: int, now: Any) -> CheckResult:
    if index % 3 == 2:
        return CheckResult(
            fingerprint=fingerprint,
            status=ProxyStatus.OFFLINE,
            success=False,
            stage=TestStage.TCP,
            level=ValidationLevel.DNS,
            tested_at=now,
            error="connection refused",
            failure=FailureKind.UNREACHABLE,
            attempts=3,
            successes=0,
        )
    return CheckResult(
        fingerprint=fingerprint,
        status=ProxyStatus.WORKING,
        success=True,
        stage=TestStage.COMPLETE,
        level=ValidationLevel.PROTOCOL,
        tested_at=now,
        latency_ms=50.0 + index % 700,
        jitter_ms=3.0,
        attempts=3,
        successes=3,
    )


def test_a_large_collection_is_stored_and_published_completely(
    make_settings: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path
) -> None:
    extraction = ConfigExtractor(registry, max_configs=UNIQUE * 2).extract(document())
    assert len(extraction.configs) == UNIQUE + UNIQUE // DUPLICATE_EVERY
    deduplicator = Deduplicator(registry)
    now = utcnow()
    for config in extraction.configs:
        deduplicator.add(config, "large-feed", now)
    discovered = deduplicator.results()
    assert len(discovered) == UNIQUE
    assert Counter(item.config.protocol.value for item in discovered) == {
        "vless": UNIQUE // 4,
        "trojan": UNIQUE // 4,
        "shadowsocks": UNIQUE // 4,
        "socks5": UNIQUE // 4,
    }

    settings = make_settings(
        publishing={
            "output_dir": str(tmp_path / "out"),
            "max_working": 0,
            "max_per_protocol": 0,
            "rename_remarks": False,
        }
    )
    database = Database(settings.database)
    try:
        database.create_schema()
        repository = ProxyRepository(database)
        source_ids = repository.sync_sources(
            [SourceDefinition(name="large-feed", type="url", url="https://example.com/large")]
        )
        verdicts = {item.fingerprint: PolicyVerdict(True) for item in discovered}
        with count_statements(database) as upsert_statements:
            summary = repository.upsert_discovered(
                discovered, verdicts=verdicts, source_ids=source_ids, now=now
            )
        assert summary.new == UNIQUE
        # one SELECT per 500-proxy batch plus batched INSERTs - never one statement per proxy
        assert sum(upsert_statements.values()) < UNIQUE // 20, upsert_statements

        results = [check_result(item.fingerprint, index, now) for index, item in enumerate(discovered)]
        with count_statements(database) as persist_statements:
            repository.save_test_results(results, QualityScorer(ScoringSettings()), now=now)
        batches = -(-UNIQUE // 500)
        assert persist_statements["UPDATE"] == batches, persist_statements
        assert persist_statements["SELECT"] == 2 * batches, persist_statements
        assert repository.count_by_status() == {"working": UNIQUE - UNIQUE // 3, "offline": UNIQUE // 3}

        publisher = Publisher(settings, repository, registry)
        with count_statements(database) as publish_statements:
            publisher.publish(now + timedelta(minutes=1))
        assert sum(publish_statements.values()) < 60, publish_statements  # independent of UNIQUE
    finally:
        database.dispose()

    out = current_generation(Path(settings.publishing.output_dir))
    working = (out / "working-configs.txt").read_text(encoding="utf-8").splitlines()
    assert len(working) == len(set(working)) == UNIQUE - UNIQUE // 3
    published = {registry.fingerprint(registry.parse(line)) for line in working}
    expected = {item.fingerprint for index, item in enumerate(discovered) if index % 3 != 2}
    assert published == expected  # exactly the working ones, offline ones never published
    subscription = base64.b64decode((out / "subscription.txt").read_text(encoding="ascii")).decode()
    wanted = set(settings.publishing.subscription_protocols)  # V2Ray-client protocols only
    assert subscription.splitlines() == [line for line in working if registry.parse(line).protocol in wanted]
    per_protocol = sum(
        len((out / name).read_text(encoding="utf-8").splitlines())
        for name in ("vless.txt", "trojan.txt", "shadowsocks.txt", "socks5.txt")
    )
    assert per_protocol == len(working)
    document_json = json.loads((out / "working-configs.json").read_text(encoding="utf-8"))
    assert document_json["count"] == len(working)
    assert [entry["uri"] for entry in document_json["configs"]] == working
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    for name, meta in manifest["files"].items():
        data = (out / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == meta["sha256"], name
    assert manifest["files"]["working-configs.txt"]["entries"] == len(working)
