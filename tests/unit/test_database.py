from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from proxyhunter.core.config import DatabaseSettings, ScoringSettings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.models import (
    CheckResult,
    FailureKind,
    Protocol,
    ProxyStatus,
    QualityCategory,
    TestStage,
    ValidationLevel,
)
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.validator import PolicyVerdict
from proxyhunter.database.engine import Database
from proxyhunter.database.models import SCHEMA_VERSION, ProxyRecord
from proxyhunter.database.repository import ProxyQuery, ProxyRepository, SourcePolicy
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.sources.collector import SourceRunResult

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


@pytest.fixture
def repo(database_url: str) -> Iterator[ProxyRepository]:
    database = Database(DatabaseSettings(url=database_url))
    database.create_schema()
    yield ProxyRepository(database)
    database.dispose()


def discover(registry: ProtocolRegistry, items: list[tuple[str, str]], when: datetime = NOW) -> list:
    dedup = Deduplicator(registry)
    for uri, source in items:
        dedup.add(registry.parse(uri), source, when)
    return dedup.results()


def result(fingerprint: str, success: bool, when: datetime, latency: float = 250.0) -> CheckResult:
    return CheckResult(
        fingerprint=fingerprint,
        status=ProxyStatus.WORKING if success else ProxyStatus.OFFLINE,
        success=success,
        stage=TestStage.COMPLETE if success else TestStage.TCP,
        level=ValidationLevel.PROTOCOL if success else ValidationLevel.DNS,
        tested_at=when,
        latency_ms=latency if success else None,
        jitter_ms=5.0 if success else None,
        attempts=3,
        successes=3 if success else 0,
        error=None if success else "ConnectionError: refused",
    )


def test_schema_version(repo: ProxyRepository) -> None:
    assert repo.db.schema_version() == SCHEMA_VERSION
    assert repo.db.ping()


def test_sources_sync_and_run_statistics(repo: ProxyRepository) -> None:
    definitions = [
        SourceDefinition(name="a", type="url", url="https://example.com/a", trust="trusted"),
        SourceDefinition(name="b", type="url", url="https://example.com/b", enabled=False),
    ]
    ids = repo.sync_sources(definitions, {"a": "example.com/a"})
    assert set(ids) == {"a", "b"}
    repo.record_source_runs(
        [
            SourceRunResult(
                name="a", type="url", ok=True, started_at=NOW, duration_ms=12.5, configs=10, invalid=2
            ),
            SourceRunResult(name="b", type="url", ok=False, started_at=NOW, error="FetchError: HTTP 500"),
        ]
    )
    repo.record_source_runs([SourceRunResult(name="b", type="url", ok=False, started_at=NOW, error="again")])
    rows = {row["name"]: row for row in repo.source_rows()}
    assert rows["a"]["fetch_success_count"] == 1 and rows["a"]["last_config_count"] == 10
    assert rows["b"]["consecutive_failures"] == 2 and rows["b"]["last_error"] == "again"
    assert rows["b"]["enabled"] is False
    repo.sync_sources(definitions[:1])
    assert {row["name"]: row for row in repo.source_rows()}["b"]["enabled"] is False


def test_upsert_links_verdicts_and_expiry(repo: ProxyRepository, registry: ProtocolRegistry) -> None:
    repo.sync_sources([SourceDefinition(name=n, type="url", url="https://x") for n in ("s1", "s2")])
    found = discover(
        registry,
        [
            ("socks5://1.2.3.4:1080", "s1"),
            ("socks5://1.2.3.4:1080#dup", "s2"),
            ("trojan://pw@9.9.9.9:443", "s1"),
        ],
    )
    found[1].expires_at = NOW - timedelta(days=1)
    verdicts = {found[0].fingerprint: PolicyVerdict(True)}
    summary = repo.upsert_discovered(found, verdicts=verdicts, now=NOW)
    assert (summary.new, summary.updated, summary.expired) == (2, 0, 1)
    socks = repo.get(found[0].fingerprint)
    assert socks is not None and sorted(socks.source_names) == ["s1", "s2"]
    assert repo.get(found[1].fingerprint).status is ProxyStatus.EXPIRED

    blocked = {found[0].fingerprint: PolicyVerdict(False, "blocked by policy: port", "policy")}
    summary = repo.upsert_discovered(found[:1], verdicts=blocked, now=NOW + timedelta(hours=1))
    assert summary.updated == 1 and summary.invalid == 1
    assert repo.get(found[0].fingerprint).status is ProxyStatus.INVALID
    repo.upsert_discovered(
        found[:1], verdicts={found[0].fingerprint: PolicyVerdict(True)}, now=NOW + timedelta(hours=2)
    )
    assert repo.get(found[0].fingerprint).status is ProxyStatus.PENDING


def test_selection_priorities_and_backoff(repo: ProxyRepository, registry: ProtocolRegistry) -> None:
    uris = [f"socks5://1.2.3.{i}:1080" for i in range(1, 7)]
    found = discover(registry, [(uri, "s") for uri in uris])
    repo.upsert_discovered(found, now=NOW)
    scorer = QualityScorer(ScoringSettings())
    fps = [item.fingerprint for item in found]
    repo.save_test_results([result(fps[0], True, NOW - timedelta(hours=2))], scorer, now=NOW)
    repo.save_test_results([result(fps[1], True, NOW - timedelta(minutes=5))], scorer, now=NOW)
    repo.save_test_results([result(fps[2], False, NOW - timedelta(hours=2))], scorer, now=NOW)
    for _ in range(5):
        repo.save_test_results([result(fps[3], False, NOW - timedelta(hours=2))], scorer, now=NOW)

    selected = repo.select_for_testing(
        limit=10,
        retest_working_after=timedelta(minutes=30),
        offline_backoff=timedelta(minutes=60),
        offline_backoff_max=timedelta(hours=24),
        now=NOW,
    )
    order = [candidate.fingerprint for candidate in selected]
    assert order[:2] == [fps[5], fps[4]]  # never tested, newest first
    assert fps[0] in order  # working, stale
    assert fps[1] not in order  # working, recently checked
    assert fps[2] in order  # offline once, backoff 1h elapsed
    assert fps[3] not in order  # offline 5 times -> 16h backoff
    limited = repo.select_for_testing(
        limit=1,
        retest_working_after=timedelta(0),
        offline_backoff=timedelta(0),
        offline_backoff_max=timedelta(0),
        now=NOW,
    )
    assert len(limited) == 1


def test_pending_selection_is_fair_across_protocols(
    repo: ProxyRepository, registry: ProtocolRegistry
) -> None:
    secret = "dd0123456789abcdef0123456789abcdef"
    items = [(f"tg://proxy?server=1.0.0.{i}&port=443&secret={secret}", "big") for i in range(1, 21)]
    items += [(f"socks5://2.0.0.{i}:1080", "small") for i in range(1, 3)]
    items += [(f"trojan://pw{i}@3.0.0.{i}:443", "small") for i in range(1, 3)]
    repo.upsert_discovered(discover(registry, items), now=NOW)
    selected = repo.select_for_testing(
        limit=6,
        retest_working_after=timedelta(minutes=30),
        offline_backoff=timedelta(hours=1),
        offline_backoff_max=timedelta(hours=24),
        now=NOW,
    )
    protocols = [candidate.protocol for candidate in selected]
    assert len(selected) == 6
    assert protocols.count(Protocol.SOCKS5) == 2
    assert protocols.count(Protocol.TROJAN) == 2
    assert protocols.count(Protocol.MTPROTO) == 2


def test_interleave_helper() -> None:
    from proxyhunter.database.repository import interleave

    assert interleave([[1, 2, 3], ["a"], [10, 20]], 10) == [1, "a", 10, 2, 20, 3]
    assert interleave([[1, 2, 3], ["a"]], 2) == [1, "a"]
    assert interleave([], 5) == []


def test_results_update_state_scores_and_history(repo: ProxyRepository, registry: ProtocolRegistry) -> None:
    found = discover(registry, [("socks5://1.2.3.4:1080", "s"), ("socks5://5.6.7.8:1080", "s")])
    repo.upsert_discovered(found, now=NOW)
    scorer = QualityScorer(ScoringSettings())
    good, bad = found[0].fingerprint, found[1].fingerprint
    for hours in (3, 2, 1):
        repo.save_test_results(
            [
                result(good, True, NOW - timedelta(hours=hours)),
                result(bad, False, NOW - timedelta(hours=hours)),
            ],
            scorer,
            now=NOW,
        )
    working = repo.get(good)
    assert working.status is ProxyStatus.WORKING
    assert working.quality_score > 60
    assert working.quality_category in {QualityCategory.EXCELLENT, QualityCategory.GOOD}
    assert working.success_count == 3 and working.latency_ms == 250.0
    offline = repo.get(bad)
    assert offline.status is ProxyStatus.OFFLINE and offline.quality_score == 0
    assert offline.status_reason == "ConnectionError: refused"
    assert len(repo.proxy_history(good)) == 3
    history = repo.history(7, now=NOW)
    assert history and history[-1]["tests"] >= 2 and 0 < history[-1]["success_rate"] < 1

    invalid = CheckResult(
        bad,
        ProxyStatus.INVALID,
        False,
        TestStage.POLICY,
        ValidationLevel.NONE,
        NOW,
        error="blocked by policy",
    )
    repo.save_test_results([invalid], scorer, now=NOW)
    assert repo.get(bad).status is ProxyStatus.INVALID
    assert len(repo.proxy_history(bad)) == 3  # policy rejections are not connectivity history


def test_query_filters_sorting_and_source_policy(repo: ProxyRepository, registry: ProtocolRegistry) -> None:
    from proxyhunter.core.models import Trust

    repo.sync_sources(
        [
            SourceDefinition(name="good", type="url", url="https://x", trust=Trust.TRUSTED),
            SourceDefinition(name="shady", type="url", url="https://y", trust=Trust.UNTRUSTED),
        ]
    )
    found = discover(
        registry,
        [
            ("socks5://1.0.0.1:1080", "good"),
            ("socks5://1.0.0.2:1080", "shady"),
            ("trojan://pw@1.0.0.3:443", "good"),
            ("tg://proxy?server=1.0.0.4&port=443&secret=dd0123456789abcdef0123456789abcdef", "good"),
        ],
    )
    repo.upsert_discovered(found, now=NOW)
    scorer = QualityScorer(ScoringSettings())
    repo.save_test_results(
        [
            result(found[0].fingerprint, True, NOW, 900),
            result(found[1].fingerprint, True, NOW, 100),
            result(found[2].fingerprint, True, NOW, 300),
            result(found[3].fingerprint, True, NOW, 200),
        ],
        scorer,
        now=NOW,
    )
    items, total = repo.query(
        ProxyQuery(statuses=[ProxyStatus.WORKING], sort="latency", descending=False, limit=2)
    )
    assert total == 4 and [item.latency_ms for item in items] == [100, 200]
    items, total = repo.query(
        ProxyQuery(statuses=[ProxyStatus.WORKING], source_policy=SourcePolicy(exclude_untrusted=True))
    )
    assert total == 3
    items, _ = repo.query(ProxyQuery(protocols=[Protocol.SOCKS5], source="good"))
    assert [item.host for item in items] == ["1.0.0.1"]
    items, _ = repo.query(ProxyQuery(telegram=True))
    assert [item.protocol for item in items] == [Protocol.MTPROTO]
    items, total = repo.query(ProxyQuery(max_latency_ms=250))
    assert total == 2
    items, total = repo.query(
        ProxyQuery(verified_since=NOW + timedelta(hours=1), statuses=[ProxyStatus.WORKING])
    )
    assert total == 0
    stats_rows = repo.protocol_breakdown()
    assert {row["protocol"]: row["working"] for row in stats_rows} == {"socks5": 2, "trojan": 1, "mtproto": 1}
    assert repo.count_by_status() == {"working": 4}
    assert sorted(repo.working_latencies()) == [100, 200, 300, 900]
    assert repo.protocol_breakdown(telegram_only=True)[0]["protocol"] == "mtproto"


def test_prune_and_runs(repo: ProxyRepository, registry: ProtocolRegistry) -> None:
    old = NOW - timedelta(days=40)
    found = discover(registry, [("socks5://1.2.3.4:1080", "s"), ("socks5://5.6.7.8:1080", "s")], when=old)
    repo.upsert_discovered(found, now=old)
    scorer = QualityScorer(ScoringSettings())
    repo.save_test_results([result(found[0].fingerprint, False, old)], scorer, now=old)
    repo.save_test_results([result(found[1].fingerprint, True, NOW)], scorer, now=NOW)
    counts = repo.prune(history_days=30, offline_days=14, invalid_days=3, now=NOW)
    assert counts["proxies"] == 1
    assert repo.get(found[0].fingerprint) is None
    assert repo.get(found[1].fingerprint) is not None

    run_id = repo.start_run("collect")
    repo.finish_run(run_id, "success", {"new": 2})
    last = repo.last_run(["collect"])
    assert last is not None and last["details"] == {"new": 2}
    failed = repo.start_run("test")
    repo.finish_run(failed, "failed", {})
    assert repo.last_run(["test"]) is None


def test_private_sources_never_store_their_location(repo: ProxyRepository) -> None:
    url = "https://example.com/sub/t0ken"
    public = SourceDefinition(name="pub", type="url", url="https://example.com/a")
    repo.sync_sources(
        [public, SourceDefinition(name="hidden", type="url", url=url)],
        {"pub": public.url or "", "hidden": url},
    )
    assert {row["name"]: row["location"] for row in repo.source_rows()}["hidden"] == url
    # switching a source to private replaces the stored location even without a new one
    repo.sync_sources([public, SourceDefinition(name="hidden", type="url", url=url, private=True)])
    locations = {row["name"]: row["location"] for row in repo.source_rows()}
    assert locations == {"pub": "https://example.com/a", "hidden": "private"}


def test_failure_kinds_and_telegram_verification_are_persisted(
    repo: ProxyRepository, registry: ProtocolRegistry
) -> None:
    found = discover(registry, [("socks5://1.2.3.4:1080", "s"), ("trojan://pw@9.9.9.9:443", "s")])
    found[1].expires_at = NOW - timedelta(minutes=1)
    blocked = {found[0].fingerprint: PolicyVerdict(False, "blocked by policy: port", "policy")}
    repo.upsert_discovered(found, verdicts=blocked, now=NOW)
    assert repo.get(found[0].fingerprint).failure_kind == "blocked"
    assert repo.get(found[1].fingerprint).failure_kind == "expired"

    repo.upsert_discovered(found[:1], verdicts={found[0].fingerprint: PolicyVerdict(True)}, now=NOW)
    assert repo.get(found[0].fingerprint).failure_kind is None  # back to pending
    scorer = QualityScorer(ScoringSettings())
    failed = result(found[0].fingerprint, False, NOW)
    failed.failure = FailureKind.TIMEOUT
    repo.save_test_results([failed], scorer, now=NOW)
    view = repo.get(found[0].fingerprint)
    assert view.failure_kind == "timeout" and view.telegram_verified_at is None
    assert repo.proxy_history(found[0].fingerprint)[0]["failure_kind"] == "timeout"

    verified = result(found[0].fingerprint, True, NOW + timedelta(minutes=5))
    verified.telegram_verified = True
    repo.save_test_results([verified], scorer, now=NOW + timedelta(minutes=5))
    view = repo.get(found[0].fingerprint)
    assert view.failure_kind is None and view.telegram_verified_at == NOW + timedelta(minutes=5)
    details = view.score_details or {}
    assert details["score"] == view.quality_score and details["confidence"] in {"low", "medium", "high"}
    assert details["components"]["reliability"]["value"] == round(2 / 4, 4)  # 1 of 2 runs succeeded


def test_working_configs_keep_a_share_of_the_test_budget(
    repo: ProxyRepository, registry: ProtocolRegistry
) -> None:
    working = discover(
        registry, [(f"socks5://1.2.4.{i}:1080", "s") for i in range(1, 5)], NOW - timedelta(days=1)
    )
    repo.upsert_discovered(working, now=NOW - timedelta(days=1))
    scorer = QualityScorer(ScoringSettings())
    repo.save_test_results(
        [result(item.fingerprint, True, NOW - timedelta(hours=3)) for item in working], scorer, now=NOW
    )
    backlog = discover(registry, [(f"socks5://1.2.5.{i}:1080", "s") for i in range(1, 21)])
    repo.upsert_discovered(backlog, now=NOW)
    working_fps = {item.fingerprint for item in working}
    options = {
        "limit": 8,
        "retest_working_after": timedelta(minutes=30),
        "offline_backoff": timedelta(minutes=60),
        "offline_backoff_max": timedelta(hours=24),
        "now": NOW,
    }
    starved = repo.select_for_testing(**options)  # v1 behaviour: the backlog takes everything
    assert not working_fps & {candidate.fingerprint for candidate in starved}
    shared = repo.select_for_testing(**options, working_share=0.25)
    chosen = [candidate.fingerprint for candidate in shared]
    assert len(chosen) == 8 and len(set(chosen)) == 8
    assert set(chosen[:2]) <= working_fps  # ceil(8 * 0.25) = 2 slots re-verify working configs first
    assert len(working_fps & set(chosen)) == 2


def test_offline_backoff_finds_due_configurations_behind_long_dead_ones(
    repo: ProxyRepository, registry: ProtocolRegistry
) -> None:
    from sqlalchemy import update

    from proxyhunter.database.models import ProxyRecord

    dead = discover(registry, [(f"socks5://198.51.100.{i}:1080", "s") for i in range(1, 61)])
    due = discover(registry, [(f"socks5://203.0.113.{i}:1080", "s") for i in range(1, 6)])
    edge = discover(registry, [("socks5://192.0.2.77:1080", "s")])
    repo.upsert_discovered([*dead, *due, *edge], now=NOW)
    groups = [
        (dead, 10, NOW - timedelta(days=3)),  # waits min(6h * 2**9, 7d) = 7d: not due yet
        (due, 1, NOW - timedelta(days=1)),  # waits 6h: due
        (edge, 3, NOW - timedelta(hours=24)),  # waits exactly 24h: due (inclusive)
    ]
    with repo.db.session() as session:
        for items, failures, checked in groups:
            session.execute(
                update(ProxyRecord)
                .where(ProxyRecord.fingerprint.in_([item.fingerprint for item in items]))
                .values(status="offline", consecutive_failures=failures, last_checked_at=checked)
            )
    selected = repo.select_for_testing(
        limit=6,
        retest_working_after=timedelta(minutes=30),
        offline_backoff=timedelta(hours=6),
        offline_backoff_max=timedelta(days=7),
        now=NOW,
    )
    # the 60 long-dead configurations were checked earlier but are not due; they must not hide
    # the due ones (a fixed-size window of the oldest rows selected none of them)
    expected = {item.fingerprint for item in [*due, *edge]}
    assert {candidate.fingerprint for candidate in selected} == expected
    capped = repo.select_for_testing(
        limit=100,
        retest_working_after=timedelta(minutes=30),
        offline_backoff=timedelta(hours=6),
        offline_backoff_max=timedelta(days=2),  # cap below 3 days: the dead ones are due as well
        now=NOW,
    )
    assert len(capped) == 66


def _mixed_results(found: list, when: datetime, round_index: int) -> list[CheckResult]:
    results = []
    for index, item in enumerate(found):
        kind = (index + round_index) % 5
        if kind == 4:
            results.append(
                CheckResult(
                    fingerprint=item.fingerprint,
                    status=ProxyStatus.UNTESTABLE,
                    success=False,
                    stage=TestStage.POLICY,
                    level=ValidationLevel.SYNTAX,
                    tested_at=when,
                    error="udp transport",
                    failure=FailureKind.UNSUPPORTED,
                )
            )
        else:
            results.append(result(item.fingerprint, kind != 0, when, latency=100.0 + 37 * index))
    return results


def test_saved_scores_match_the_stored_history(repo: ProxyRepository, registry: ProtocolRegistry) -> None:
    """Scores computed in memory during the batched write equal a recomputation from the database."""
    found = discover(registry, [(f"socks5://198.51.100.{i}:1080", "s") for i in range(1, 31)])
    repo.upsert_discovered(found, now=NOW)
    scorer = QualityScorer(ScoringSettings())
    # rounds out of chronological order: the newest stored samples must win the history window
    for round_index, hours_ago in enumerate((5, 1, 3, 0)):
        repo.save_test_results(
            _mixed_results(found, NOW - timedelta(hours=hours_ago), round_index), scorer, now=NOW
        )
    window = scorer.settings.history_window
    since = NOW - timedelta(days=repo.history_days)
    with repo.db.session() as session:
        records = session.scalars(select(ProxyRecord).order_by(ProxyRecord.id)).all()
        history = repo._recent_samples(session, [record.id for record in records], since, window)
        for record in records:
            expected = scorer.score(
                history.get(record.id, []),
                now=NOW,
                working=record.status == ProxyStatus.WORKING.value,
                lifetime=(record.success_count or 0, record.check_count or 0),
                expires_at=record.expires_at,
            )
            assert record.quality_score == expected.score, record.host
            assert record.quality_category == expected.category.value
            assert record.score_details == expected.explain(computed_at=NOW)
            assert record.check_count == sum(1 for sample in history.get(record.id, []))


def test_saving_results_uses_a_constant_number_of_statements_per_batch(
    repo: ProxyRepository, registry: ProtocolRegistry
) -> None:
    """Performance regression guard: 1 200 results = 3 batches x 4 statements, not ~2 per row."""
    from sqlalchemy import event

    found = discover(
        registry, [(f"socks5://198.51.100.{i % 250 + 1}:{1080 + i // 250}", "s") for i in range(1200)]
    )
    repo.upsert_discovered(found, now=NOW)
    statements: list[str] = []

    def count(conn, cursor, statement, parameters, context, executemany):  # type: ignore[no-untyped-def]
        statements.append(statement.split(None, 1)[0].upper())

    event.listen(repo.db.engine, "before_cursor_execute", count)
    try:
        repo.save_test_results(_mixed_results(found, NOW, 0), QualityScorer(ScoringSettings()), now=NOW)
    finally:
        event.remove(repo.db.engine, "before_cursor_execute", count)
    data_statements = [name for name in statements if name in {"SELECT", "INSERT", "UPDATE"}]
    assert data_statements.count("UPDATE") == 3 and data_statements.count("SELECT") == 6
    assert len(data_statements) <= 3 * 4 + 6  # INSERT batches may be split by the driver


def test_unconfigured_sources_with_a_private_location_stay_private(repo: ProxyRepository) -> None:
    """1.0.0 marked private sources only by the location "private" (it has no private column).

    A private source created by 1.0.0 (for example after rolling the application back) and
    no longer configured when 2.0 runs again must not be named publicly.
    """
    from sqlalchemy import update

    from proxyhunter.database.models import SourceRecord

    repo.sync_sources(
        [
            SourceDefinition(name="feed", type="url", url="https://example.com/a"),
            SourceDefinition(name="old-private", type="url", url="https://example.com/b"),
        ]
    )
    with repo.db.session() as session:  # what 1.0.0 writes for a private source
        session.execute(
            update(SourceRecord)
            .where(SourceRecord.name == "old-private")
            .values(location="private", private=False)
        )
    repo.sync_sources([SourceDefinition(name="feed", type="url", url="https://example.com/a")])
    assert repo.disclosed_source_names(SourcePolicy()) == {"feed"}
