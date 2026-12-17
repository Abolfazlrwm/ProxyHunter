"""Data access layer.

All SQL lives here so the rest of the application stays database agnostic. Queries
use portable SQLAlchemy constructs (no SQLite-specific upserts) so the same code runs
on PostgreSQL. Methods return plain dataclasses (:class:`ProxyView`, ...) instead of
ORM instances to avoid detached-instance surprises in async code and the API.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, cast

from sqlalchemy import (
    ColumnElement,
    Select,
    Table,
    and_,
    bindparam,
    case,
    delete,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.orm import Session, selectinload

from proxyhunter.core.config import SourceDefinition
from proxyhunter.core.models import (
    CheckResult,
    DiscoveredConfig,
    FailureKind,
    Protocol,
    ProxyConfig,
    ProxyStatus,
    QualityCategory,
    Trust,
    ValidationLevel,
)
from proxyhunter.core.scoring import QualityScorer, Sample
from proxyhunter.core.utils import chunked, ensure_utc, truncate, utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.models import (
    ProxyRecord,
    ProxySourceLink,
    RunRecord,
    SourceRecord,
    TestResultRecord,
)

if TYPE_CHECKING:
    from proxyhunter.core.validator import PolicyVerdict
    from proxyhunter.sources.collector import SourceRunResult

BATCH_SIZE = 500
TESTABLE_STATUSES = (ProxyStatus.PENDING, ProxyStatus.WORKING, ProxyStatus.OFFLINE)


@dataclass(slots=True)
class SourceRef:
    """Source attribution attached to a proxy."""

    name: str
    trust: str
    publish: bool
    private: bool = False


@dataclass(slots=True)
class ProxyView:
    """Read model of a stored proxy."""

    id: int
    fingerprint: str
    protocol: Protocol
    host: str
    port: int
    uri: str
    remark: str | None
    network: str
    security: str
    is_telegram: bool
    status: ProxyStatus
    status_reason: str | None
    validation_level: str | None
    first_seen_at: datetime | None
    last_seen_at: datetime | None
    last_checked_at: datetime | None
    last_success_at: datetime | None
    latency_ms: float | None
    jitter_ms: float | None
    throughput_kbps: float | None
    quality_score: float
    quality_category: QualityCategory
    check_count: int
    success_count: int
    failure_count: int
    expires_at: datetime | None
    extra: dict[str, Any] = field(default_factory=dict)
    sources: list[SourceRef] = field(default_factory=list)
    failure_kind: str | None = None
    score_details: dict[str, Any] | None = None
    telegram_verified_at: datetime | None = None

    @property
    def source_names(self) -> list[str]:
        """Names of *all* sources listing this proxy (internal use only, includes private ones)."""
        return [source.name for source in self.sources]

    def public_source_names(self, policy: SourcePolicy) -> list[str]:
        """Sources that may be named in public outputs (never private sources)."""
        return [source.name for source in self.sources if policy.discloses(source)]


@dataclass(slots=True)
class SourcePolicy:
    """Publication rules based on source attribution."""

    excluded: Sequence[str] = ()
    exclude_untrusted: bool = True

    def allows(self, source: SourceRef) -> bool:
        """Whether configurations listed by ``source`` may be published."""
        if not source.publish or source.name in self.excluded:
            return False
        return not (self.exclude_untrusted and source.trust == Trust.UNTRUSTED.value)

    def discloses(self, source: SourceRef) -> bool:
        """Whether ``source`` may be *named* publicly: private sources never are."""
        return not source.private and self.allows(source)


@dataclass(slots=True)
class ProxyQuery:
    """Filtering, sorting and pagination options for :meth:`ProxyRepository.query`."""

    statuses: Sequence[ProxyStatus] | None = None
    protocols: Sequence[Protocol] | None = None
    category: QualityCategory | None = None
    min_score: float | None = None
    max_latency_ms: float | None = None
    source: str | None = None
    telegram: bool | None = None
    telegram_verified: bool | None = None
    search: str | None = None
    source_policy: SourcePolicy | None = None
    verified_since: datetime | None = None
    min_level: ValidationLevel | None = None  # working configurations need at least this level
    partial_only: bool = False  # only working configurations *without* end-to-end protocol evidence
    not_expired_at: datetime | None = None
    sort: str = "score"
    descending: bool = True
    offset: int = 0
    limit: int = 50


@dataclass(slots=True)
class UpsertSummary:
    """Counts produced by :meth:`ProxyRepository.upsert_discovered`."""

    new: int = 0
    updated: int = 0
    invalid: int = 0
    expired: int = 0


@dataclass(slots=True)
class TestCandidate:
    """A stored configuration selected for testing."""

    __test__ = False

    fingerprint: str
    uri: str
    protocol: Protocol
    is_telegram: bool
    status: ProxyStatus
    host: str = ""  # stored endpoint host, for pre-DNS authorization filters


def _config_metadata(config: ProxyConfig) -> dict[str, Any]:
    """Non-sensitive metadata kept alongside the URI."""
    data: dict[str, Any] = {}
    if config.protocol in {Protocol.SHADOWSOCKS, Protocol.VMESS} and config.method:
        data["method"] = config.method
    if config.flow:
        data["flow"] = config.flow
    if config.sni:
        data["sni"] = config.sni
    if config.protocol is Protocol.MTPROTO:
        for key in ("secret_type", "fake_tls_domain"):
            if key in config.extra:
                data[key] = config.extra[key]
    return data


def _offline_retest_due(now: datetime, backoff: timedelta, backoff_max: timedelta) -> ColumnElement[bool]:
    """SQL condition: an offline configuration's exponential retest backoff has elapsed.

    The wait after ``n`` consecutive failures is ``min(backoff * 2**(n - 1), backoff_max)``.
    It only takes a handful of distinct values before reaching the cap, so it is expressed
    as a ``CASE`` over failure counts and evaluated by the database: the oldest *due*
    configurations are selected directly, however many long-dead ones were checked earlier.
    """
    last_checked = ProxyRecord.last_checked_at
    if backoff <= timedelta(0):
        return or_(last_checked.is_(None), last_checked <= literal(now, last_checked.type))
    failures = func.coalesce(ProxyRecord.consecutive_failures, 1)
    whens: list[tuple[ColumnElement[bool], Any]] = []
    level = 1
    while level <= 17:  # the exponent is capped at 16, as in the original formula
        wait = backoff * (2 ** (level - 1))
        if wait >= backoff_max:
            break
        whens.append((failures <= level, literal(now - wait, last_checked.type)))
        level += 1
    final_wait = min(backoff * (2**16), backoff_max) if level > 17 else backoff_max
    cutoff = literal(now - final_wait, last_checked.type)
    if whens:
        return or_(last_checked.is_(None), last_checked <= case(*whens, else_=cutoff))
    return or_(last_checked.is_(None), last_checked <= cutoff)


# Proxy columns read and written by save_test_results (no ORM objects: one executemany UPDATE).
_UPDATED = (
    "status",
    "status_reason",
    "validation_level",
    "last_checked_at",
    "last_success_at",
    "latency_ms",
    "connect_ms",
    "jitter_ms",
    "throughput_kbps",
    "quality_score",
    "quality_category",
    "check_count",
    "success_count",
    "failure_count",
    "consecutive_failures",
    "failure_kind",
    "score_details",
    "telegram_verified_at",
)
_STATE_COLUMNS = ("id", "fingerprint", "expires_at", *_UPDATED)


def _sample(row: Mapping[str, Any]) -> Sample:
    """Scoring sample for a test-history row that is about to be inserted."""
    try:
        level = ValidationLevel(row["validation_level"])
    except ValueError:
        level = ValidationLevel.NONE
    return Sample(
        tested_at=ensure_utc(row["tested_at"]) or row["tested_at"],
        success=bool(row["success"]),
        latency_ms=row["latency_ms"],
        jitter_ms=row["jitter_ms"],
        level=level,
        attempts=int(row["attempts"] or 0),
        successes=int(row["successes"] or 0),
    )


def interleave(groups: Sequence[Sequence[Any]], limit: int) -> list[Any]:
    """Round-robin merge of ``groups`` (each keeps its own order), at most ``limit`` items."""
    result: list[Any] = []
    index = 0
    while len(result) < limit:
        progressed = False
        for group in groups:
            if index < len(group):
                result.append(group[index])
                progressed = True
                if len(result) >= limit:
                    break
        if not progressed:
            break
        index += 1
    return result


class ProxyRepository:
    """Persistence operations for sources, proxies, test history and runs."""

    def __init__(self, database: Database, *, history_days: int = 30) -> None:
        self.db = database
        self.history_days = history_days

    # ------------------------------------------------------------------ sources

    def sync_sources(
        self, definitions: Sequence[SourceDefinition], locations: Mapping[str, str] | None = None
    ) -> dict[str, int]:
        """Create/update source rows from configuration; returns ``name -> id``."""
        locations = locations or {}
        with self.db.session() as session:
            existing = {record.name: record for record in session.scalars(select(SourceRecord))}
            configured = set()
            for definition in definitions:
                configured.add(definition.name)
                record = existing.get(definition.name)
                if record is None:
                    record = SourceRecord(name=definition.name)
                    session.add(record)
                    existing[definition.name] = record
                record.type = definition.type
                record.trust = definition.trust.value
                record.publish = definition.publish
                record.enabled = definition.enabled
                record.private = definition.private
                location = (
                    "private"
                    if definition.private
                    else locations.get(definition.name) or record.location or ""
                )
                record.location = truncate(location, 500)
            for name, record in existing.items():
                if name not in configured:
                    record.enabled = False
                    if record.location == "private":  # written by 1.0.0, which had no private flag
                        record.private = True
            session.flush()
            return {name: record.id for name, record in existing.items()}

    def record_source_runs(self, results: Iterable[SourceRunResult]) -> None:
        """Update source reliability statistics after a collection run."""
        with self.db.session() as session:
            records = {record.name: record for record in session.scalars(select(SourceRecord))}
            for result in results:
                record = records.get(result.name)
                if record is None:
                    record = SourceRecord(name=result.name, type=result.type)
                    session.add(record)
                    records[result.name] = record
                if result.location:
                    record.location = truncate(result.location, 500)
                record.fetch_count = (record.fetch_count or 0) + 1
                record.last_fetch_at = result.started_at
                record.last_duration_ms = round(result.duration_ms, 1)
                if result.ok:
                    record.fetch_success_count = (record.fetch_success_count or 0) + 1
                    record.consecutive_failures = 0
                    record.last_success_at = result.started_at
                    record.last_error = None
                    record.last_config_count = result.configs
                    record.last_invalid_count = result.invalid
                    record.last_rejected = dict(sorted(result.rejected.items())) or None
                    record.total_configs_found = (record.total_configs_found or 0) + result.configs
                else:
                    record.fetch_failure_count = (record.fetch_failure_count or 0) + 1
                    record.consecutive_failures = (record.consecutive_failures or 0) + 1
                    record.last_error = truncate(result.error or "unknown error", 500)

    def source_fetch_state(self) -> dict[str, tuple[int, datetime | None]]:
        """``name -> (consecutive_failures, last_fetch_at)`` for every source."""
        with self.db.session() as session:
            rows = session.execute(
                select(SourceRecord.name, SourceRecord.consecutive_failures, SourceRecord.last_fetch_at)
            ).all()
        return {str(name): (int(failures or 0), ensure_utc(last)) for name, failures, last in rows}

    def source_rows(self) -> list[dict[str, Any]]:
        """Raw source statistics joined with proxy counts."""
        with self.db.session() as session:
            counts = session.execute(
                select(
                    ProxySourceLink.source_id,
                    func.count(ProxySourceLink.proxy_id),
                    func.sum(case((self._verified_working(), 1), else_=0)),
                )
                .join(ProxyRecord, ProxyRecord.id == ProxySourceLink.proxy_id)
                .group_by(ProxySourceLink.source_id)
            ).all()
            by_source = {row[0]: (int(row[1] or 0), int(row[2] or 0)) for row in counts}
            rows = []
            for record in session.scalars(select(SourceRecord).order_by(SourceRecord.name)):
                total, working = by_source.get(record.id, (0, 0))
                rows.append(
                    {
                        "name": record.name,
                        "type": record.type,
                        "location": record.location,
                        "trust": record.trust,
                        "publish": record.publish,
                        "private": bool(record.private),
                        "enabled": record.enabled,
                        "fetch_count": record.fetch_count or 0,
                        "fetch_success_count": record.fetch_success_count or 0,
                        "fetch_failure_count": record.fetch_failure_count or 0,
                        "consecutive_failures": record.consecutive_failures or 0,
                        "last_fetch_at": record.last_fetch_at,
                        "last_success_at": record.last_success_at,
                        "last_error": record.last_error,
                        "last_duration_ms": record.last_duration_ms,
                        "last_config_count": record.last_config_count or 0,
                        "last_invalid_count": record.last_invalid_count or 0,
                        "last_rejected": dict(record.last_rejected or {}),
                        "configs": total,
                        "working": working,
                    }
                )
            return rows

    def disclosed_source_names(self, policy: SourcePolicy) -> set[str]:
        """Names of the configured sources that may be named publicly under ``policy``."""
        with self.db.session() as session:
            records = session.scalars(select(SourceRecord)).all()
            return {
                record.name
                for record in records
                if policy.discloses(
                    SourceRef(
                        name=record.name,
                        trust=record.trust,
                        publish=record.publish,
                        private=bool(record.private),
                    )
                )
            }

    # ------------------------------------------------------------------ proxies

    def upsert_discovered(
        self,
        discovered: Sequence[DiscoveredConfig],
        *,
        verdicts: Mapping[str, PolicyVerdict] | None = None,
        source_ids: Mapping[str, int] | None = None,
        now: datetime | None = None,
    ) -> UpsertSummary:
        """Insert new configurations, refresh existing ones and link sources."""
        now = now or utcnow()
        verdicts = verdicts or {}
        summary = UpsertSummary()
        with self.db.session() as session:
            if source_ids is None:
                rows = session.execute(select(SourceRecord.name, SourceRecord.id)).all()
                source_ids = {str(row[0]): int(row[1]) for row in rows}
            for batch in chunked(discovered, BATCH_SIZE):
                fingerprints = [item.fingerprint for item in batch]
                existing = {
                    record.fingerprint: record
                    for record in session.scalars(
                        select(ProxyRecord).where(ProxyRecord.fingerprint.in_(fingerprints))
                    )
                }
                for item in batch:
                    record = existing.get(item.fingerprint)
                    config = item.config
                    if record is None:
                        record = ProxyRecord(
                            fingerprint=item.fingerprint,
                            protocol=config.protocol.value,
                            host=config.host,
                            port=config.port,
                            uri=item.uri,
                            remark=truncate(config.remark, 150) or None,
                            network=config.network,
                            security=config.security,
                            is_telegram=config.is_telegram,
                            status=ProxyStatus.PENDING.value,
                            first_seen_at=item.first_seen or now,
                            last_seen_at=now,
                            expires_at=item.expires_at,
                            quality_score=0.0,
                            quality_category=QualityCategory.OFFLINE.value,
                            check_count=0,
                            success_count=0,
                            failure_count=0,
                            consecutive_failures=0,
                            extra=_config_metadata(config),
                        )
                        session.add(record)
                        existing[item.fingerprint] = record
                        summary.new += 1
                    else:
                        record.last_seen_at = now
                        record.uri = item.uri
                        record.is_telegram = bool(record.is_telegram or config.is_telegram)
                        if item.expires_at is not None:
                            record.expires_at = item.expires_at
                        summary.updated += 1
                    verdict = verdicts.get(item.fingerprint)
                    if verdict is not None and not verdict.ok:
                        record.status = ProxyStatus.INVALID.value
                        record.status_reason = truncate(verdict.reason or "invalid", 290)
                        record.failure_kind = (
                            FailureKind.BLOCKED.value
                            if verdict.kind == "policy"
                            else FailureKind.INVALID.value
                        )
                        record.quality_score = 0.0
                        record.quality_category = QualityCategory.OFFLINE.value
                        summary.invalid += 1
                    elif record.status == ProxyStatus.INVALID.value:
                        record.status = ProxyStatus.PENDING.value
                        record.status_reason = None
                        record.failure_kind = None
                    expires = ensure_utc(record.expires_at)
                    if expires is not None and expires <= now and record.status != ProxyStatus.INVALID.value:
                        record.status = ProxyStatus.EXPIRED.value
                        record.status_reason = "expired according to source"
                        record.failure_kind = FailureKind.EXPIRED.value
                        record.quality_score = 0.0
                        record.quality_category = QualityCategory.OFFLINE.value
                        summary.expired += 1
                    elif record.status == ProxyStatus.EXPIRED.value and (expires is None or expires > now):
                        record.status = ProxyStatus.PENDING.value
                        record.status_reason = None
                        record.failure_kind = None
                session.flush()
                proxy_ids = [existing[item.fingerprint].id for item in batch]
                links = {
                    (link.proxy_id, link.source_id): link
                    for link in session.scalars(
                        select(ProxySourceLink).where(ProxySourceLink.proxy_id.in_(proxy_ids))
                    )
                }
                for item in batch:
                    proxy_id = existing[item.fingerprint].id
                    for source_name in sorted(item.sources):
                        source_id = source_ids.get(source_name)
                        if source_id is None:
                            continue
                        link = links.get((proxy_id, source_id))
                        if link is None:
                            link = ProxySourceLink(
                                proxy_id=proxy_id,
                                source_id=source_id,
                                first_seen_at=now,
                                last_seen_at=now,
                                seen_count=1,
                            )
                            session.add(link)
                            links[(proxy_id, source_id)] = link
                        else:
                            link.last_seen_at = now
                            link.seen_count = (link.seen_count or 0) + 1
        return summary

    def expire_due(self, now: datetime | None = None) -> int:
        """Mark configurations whose expiration date passed as expired."""
        now = now or utcnow()
        with self.db.session() as session:
            result = session.execute(
                update(ProxyRecord)
                .where(
                    ProxyRecord.expires_at.is_not(None),
                    ProxyRecord.expires_at <= now,
                    ProxyRecord.status.in_([status.value for status in TESTABLE_STATUSES]),
                )
                .values(
                    status=ProxyStatus.EXPIRED.value,
                    status_reason="expired according to source",
                    failure_kind=FailureKind.EXPIRED.value,
                    quality_score=0.0,
                    quality_category=QualityCategory.OFFLINE.value,
                )
            )
            return int(getattr(result, "rowcount", 0) or 0)

    def select_for_testing(
        self,
        *,
        limit: int,
        retest_working_after: timedelta,
        offline_backoff: timedelta,
        offline_backoff_max: timedelta,
        protocols: Sequence[Protocol] | None = None,
        now: datetime | None = None,
        working_share: float = 0.0,
    ) -> list[TestCandidate]:
        """Choose configurations to test.

        Order: up to ``working_share`` of the budget for working configurations that are
        due for re-verification (so published lists stay fresh while a large backlog of
        new configurations is processed), then untested configurations (round-robin across
        protocols), then the remaining due working ones, then offline ones. Offline
        configurations are retried with exponential backoff based on their consecutive
        failures, so dead endpoints are contacted less and less often.
        """
        now = now or utcnow()
        self.expire_due(now)
        candidates: list[TestCandidate] = []

        def base() -> Any:  # Select[...] generics differ between SQLAlchemy 2.0 and 2.1
            stmt = select(ProxyRecord)
            if protocols:
                stmt = stmt.where(ProxyRecord.protocol.in_([protocol.value for protocol in protocols]))
            return stmt

        def to_candidate(record: ProxyRecord) -> TestCandidate:
            return TestCandidate(
                fingerprint=record.fingerprint,
                uri=record.uri,
                protocol=Protocol(record.protocol),
                is_telegram=record.is_telegram,
                status=ProxyStatus(record.status),
                host=record.host,
            )

        with self.db.session() as session:
            cutoff = now - retest_working_after
            due_working = session.scalars(
                base()
                .where(
                    ProxyRecord.status == ProxyStatus.WORKING.value,
                    or_(ProxyRecord.last_checked_at.is_(None), ProxyRecord.last_checked_at <= cutoff),
                )
                .order_by(ProxyRecord.last_checked_at.asc())
                .limit(limit)
            ).all()
            reserved = min(len(due_working), math.ceil(limit * working_share)) if working_share > 0 else 0
            candidates.extend(to_candidate(record) for record in due_working[:reserved])

            # Untested configurations: newest first *within each protocol*, interleaved
            # round-robin so one large source cannot consume the whole test budget.
            pending_by_protocol: list[list[ProxyRecord]] = []
            for protocol_value in session.scalars(
                base()
                .with_only_columns(ProxyRecord.protocol)
                .where(ProxyRecord.status == ProxyStatus.PENDING.value)
                .distinct()
            ).all():
                pending_by_protocol.append(
                    list(
                        session.scalars(
                            base()
                            .where(
                                ProxyRecord.status == ProxyStatus.PENDING.value,
                                ProxyRecord.protocol == protocol_value,
                            )
                            .order_by(ProxyRecord.first_seen_at.desc(), ProxyRecord.id.desc())
                            .limit(limit)
                        ).all()
                    )
                )
            candidates.extend(
                to_candidate(record) for record in interleave(pending_by_protocol, limit - len(candidates))
            )
            remaining = limit - len(candidates)
            if remaining > 0:
                candidates.extend(to_candidate(record) for record in due_working[reserved:][:remaining])
            remaining = limit - len(candidates)
            if remaining > 0:
                offline = session.scalars(
                    base()
                    .where(
                        ProxyRecord.status == ProxyStatus.OFFLINE.value,
                        _offline_retest_due(now, offline_backoff, offline_backoff_max),
                    )
                    .order_by(ProxyRecord.last_checked_at.asc(), ProxyRecord.id.asc())
                    .limit(remaining)
                ).all()
                candidates.extend(to_candidate(record) for record in offline)
        return candidates

    def save_test_results(
        self, results: Sequence[CheckResult], scorer: QualityScorer, *, now: datetime | None = None
    ) -> None:
        """Store test history, update proxy state and recompute quality scores.

        Batched with Core statements: per batch of up to ``BATCH_SIZE`` results one query
        for the proxies' state, one for their recent history, one multi-row INSERT for the
        new history rows and one executemany UPDATE that writes every proxy once (scores
        are computed in memory from the stored history plus the new results). The ORM
        unit of work used to emit two UPDATEs per proxy, grouped into tiny batches whenever
        working and failing proxies alternated.
        """
        now = now or utcnow()
        since = now - timedelta(days=self.history_days)
        window = scorer.settings.history_window
        proxies = cast(Table, ProxyRecord.__table__)
        history_table = cast(Table, TestResultRecord.__table__)
        state_columns = [proxies.c[name] for name in _STATE_COLUMNS]
        new_values = {
            proxies.c[name]: bindparam(f"p_{name}", type_=proxies.c[name].type) for name in _UPDATED
        }
        write_state = update(proxies).where(proxies.c.id == bindparam("p_id")).values(new_values)
        with self.db.session() as session:
            for batch in chunked(results, BATCH_SIZE):
                fingerprints = [result.fingerprint for result in batch]
                states = {
                    row["fingerprint"]: dict(row)
                    for row in session.execute(
                        select(*state_columns).where(proxies.c.fingerprint.in_(fingerprints))
                    ).mappings()
                }
                if not states:
                    continue
                ids = [state["id"] for state in states.values()]
                history = self._recent_samples(session, ids, since, window)
                new_rows: list[dict[str, Any]] = []
                for result in batch:
                    state = states.get(result.fingerprint)
                    if state is None:
                        continue
                    row = self._apply_result(state, result)
                    if row is None:
                        continue
                    new_rows.append(row)
                    if result.tested_at >= since:
                        merged = [_sample(row), *history.get(state["id"], [])]
                        merged.sort(key=lambda sample: sample.tested_at, reverse=True)
                        history[state["id"]] = merged[:window]
                if new_rows:
                    session.execute(history_table.insert(), new_rows)
                updates = []
                for state in states.values():
                    breakdown = scorer.score(
                        history.get(state["id"], []),
                        now=now,
                        working=state["status"] == ProxyStatus.WORKING.value,
                        lifetime=(state["success_count"] or 0, state["check_count"] or 0),
                        expires_at=state["expires_at"],
                    )
                    state["quality_score"] = breakdown.score
                    state["quality_category"] = breakdown.category.value
                    state["score_details"] = breakdown.explain(computed_at=now)
                    updates.append({"p_id": state["id"], **{f"p_{name}": state[name] for name in _UPDATED}})
                session.execute(write_state, updates)

    @staticmethod
    def _apply_result(state: dict[str, Any], result: CheckResult) -> dict[str, Any] | None:
        """Update a proxy ``state`` from ``result``; returns the history row to insert, if any."""
        state["last_checked_at"] = result.tested_at
        state["validation_level"] = result.level.value
        failure = None if result.success else (result.failure or FailureKind.ERROR).value
        state["failure_kind"] = failure
        if result.status in (ProxyStatus.INVALID, ProxyStatus.UNTESTABLE):
            state["status"] = result.status.value
            state["status_reason"] = truncate(result.error or result.status.value, 290)
            return None
        row: dict[str, Any] = {
            "proxy_id": state["id"],
            "tested_at": result.tested_at,
            "success": result.success,
            "status": result.status.value,
            "stage": result.stage.value,
            "validation_level": result.level.value,
            "latency_ms": result.latency_ms,
            "connect_ms": result.connect_ms,
            "jitter_ms": result.jitter_ms,
            "throughput_kbps": result.throughput_kbps,
            "attempts": result.attempts,
            "successes": result.successes,
            "error": truncate(result.error, 290) if result.error else None,
            "failure_kind": failure,
        }
        state["check_count"] = (state["check_count"] or 0) + 1
        if result.success:
            state["success_count"] = (state["success_count"] or 0) + 1
            state["consecutive_failures"] = 0
            state["last_success_at"] = result.tested_at
            state["status"] = ProxyStatus.WORKING.value
            state["status_reason"] = None
            state["latency_ms"] = result.latency_ms
            state["connect_ms"] = result.connect_ms
            state["jitter_ms"] = result.jitter_ms
            if result.throughput_kbps is not None:
                state["throughput_kbps"] = result.throughput_kbps
            if result.telegram_verified:
                state["telegram_verified_at"] = result.tested_at
        else:
            state["failure_count"] = (state["failure_count"] or 0) + 1
            state["consecutive_failures"] = (state["consecutive_failures"] or 0) + 1
            state["status"] = ProxyStatus.OFFLINE.value
            state["status_reason"] = truncate(result.error or "connectivity test failed", 290)
        return row

    @staticmethod
    def _recent_samples(
        session: Session, ids: Sequence[int], since: datetime, window: int
    ) -> dict[int, list[Sample]]:
        history: dict[int, list[Sample]] = defaultdict(list)
        if not ids:
            return history
        rows = session.execute(
            select(
                TestResultRecord.proxy_id,
                TestResultRecord.tested_at,
                TestResultRecord.success,
                TestResultRecord.latency_ms,
                TestResultRecord.jitter_ms,
                TestResultRecord.validation_level,
                TestResultRecord.attempts,
                TestResultRecord.successes,
            )
            .where(TestResultRecord.proxy_id.in_(list(ids)), TestResultRecord.tested_at >= since)
            .order_by(TestResultRecord.proxy_id, TestResultRecord.tested_at.desc())
        ).all()
        for row in rows:
            samples = history[row[0]]
            if len(samples) >= window:
                continue
            try:
                level = ValidationLevel(row[5])
            except ValueError:
                level = ValidationLevel.NONE
            samples.append(
                Sample(
                    tested_at=row[1],
                    success=bool(row[2]),
                    latency_ms=row[3],
                    jitter_ms=row[4],
                    level=level,
                    attempts=int(row[6] or 0),
                    successes=int(row[7] or 0),
                )
            )
        return history

    # ------------------------------------------------------------------- queries

    @staticmethod
    def _view(record: ProxyRecord) -> ProxyView:
        return ProxyView(
            id=record.id,
            fingerprint=record.fingerprint,
            protocol=Protocol(record.protocol),
            host=record.host,
            port=record.port,
            uri=record.uri,
            remark=record.remark,
            network=record.network,
            security=record.security,
            is_telegram=bool(record.is_telegram),
            status=ProxyStatus(record.status),
            status_reason=record.status_reason,
            validation_level=record.validation_level,
            first_seen_at=record.first_seen_at,
            last_seen_at=record.last_seen_at,
            last_checked_at=record.last_checked_at,
            last_success_at=record.last_success_at,
            latency_ms=record.latency_ms,
            jitter_ms=record.jitter_ms,
            throughput_kbps=record.throughput_kbps,
            quality_score=float(record.quality_score or 0.0),
            quality_category=QualityCategory(record.quality_category or "offline"),
            check_count=record.check_count or 0,
            success_count=record.success_count or 0,
            failure_count=record.failure_count or 0,
            expires_at=record.expires_at,
            extra=dict(record.extra or {}),
            failure_kind=record.failure_kind,
            score_details=dict(record.score_details) if record.score_details else None,
            telegram_verified_at=record.telegram_verified_at,
            sources=[
                SourceRef(
                    name=link.source.name,
                    trust=link.source.trust,
                    publish=link.source.publish,
                    private=bool(link.source.private),
                )
                for link in record.links
                if link.source is not None
            ],
        )

    @staticmethod
    def _apply_filters(stmt: Select[Any], query: ProxyQuery) -> Select[Any]:
        if query.statuses:
            stmt = stmt.where(ProxyRecord.status.in_([status.value for status in query.statuses]))
        if query.protocols:
            stmt = stmt.where(ProxyRecord.protocol.in_([protocol.value for protocol in query.protocols]))
        if query.category is not None:
            stmt = stmt.where(ProxyRecord.quality_category == query.category.value)
        if query.min_score is not None:
            stmt = stmt.where(ProxyRecord.quality_score >= query.min_score)
        if query.max_latency_ms is not None:
            stmt = stmt.where(
                ProxyRecord.latency_ms.is_not(None), ProxyRecord.latency_ms <= query.max_latency_ms
            )
        if query.telegram is not None:
            stmt = stmt.where(ProxyRecord.is_telegram.is_(query.telegram))
        if query.search:
            # host substring only (never credentials); LIKE wildcards are escaped
            escaped = query.search.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            stmt = stmt.where(func.lower(ProxyRecord.host).like(f"%{escaped}%", escape="\\"))
        if query.telegram_verified:
            # MTProto checks always go through Telegram; SOCKS5 needs a data-center check
            # that is at least as recent as the latest success.
            stmt = stmt.where(
                or_(
                    ProxyRecord.protocol == Protocol.MTPROTO.value,
                    and_(
                        ProxyRecord.telegram_verified_at.is_not(None),
                        ProxyRecord.telegram_verified_at >= ProxyRecord.last_success_at,
                    ),
                )
            )
        if query.source:
            stmt = stmt.where(
                ProxyRecord.id.in_(
                    select(ProxySourceLink.proxy_id)
                    .join(SourceRecord, SourceRecord.id == ProxySourceLink.source_id)
                    .where(SourceRecord.name == query.source)
                )
            )
        if query.source_policy is not None:
            allowed = (
                select(ProxySourceLink.proxy_id)
                .join(SourceRecord, SourceRecord.id == ProxySourceLink.source_id)
                .where(SourceRecord.publish.is_(True))
            )
            if query.source_policy.excluded:
                allowed = allowed.where(SourceRecord.name.not_in(list(query.source_policy.excluded)))
            if query.source_policy.exclude_untrusted:
                allowed = allowed.where(SourceRecord.trust != "untrusted")
            stmt = stmt.where(ProxyRecord.id.in_(allowed))
        working = ProxyStatus.WORKING.value
        if query.verified_since is not None:
            stmt = stmt.where(
                or_(ProxyRecord.status != working, ProxyRecord.last_success_at >= query.verified_since)
            )
        if query.min_level is not None:
            accepted = [level.value for level in ValidationLevel if level.at_least(query.min_level)]
            stmt = stmt.where(or_(ProxyRecord.status != working, ProxyRecord.validation_level.in_(accepted)))
        if query.not_expired_at is not None:
            stmt = stmt.where(
                or_(ProxyRecord.expires_at.is_(None), ProxyRecord.expires_at > query.not_expired_at)
            )
        if query.partial_only:  # the "reachable" bucket of count_by_status
            stmt = stmt.where(
                ProxyRecord.status == working,
                or_(
                    ProxyRecord.validation_level.is_(None),
                    ProxyRecord.validation_level != ValidationLevel.PROTOCOL.value,
                ),
            )
        return stmt

    @staticmethod
    def _apply_sort(stmt: Select[Any], query: ProxyQuery) -> Select[Any]:
        if query.sort == "latency":
            column = ProxyRecord.latency_ms
            nulls_last = case((column.is_(None), 1), else_=0)
            return stmt.order_by(
                nulls_last, column.desc() if query.descending else column.asc(), ProxyRecord.id
            )
        sort_column: Any = {
            "score": ProxyRecord.quality_score,
            "last_checked": ProxyRecord.last_checked_at,
            "first_seen": ProxyRecord.first_seen_at,
        }.get(query.sort, ProxyRecord.quality_score)
        secondary = case((ProxyRecord.latency_ms.is_(None), 1), else_=0)
        return stmt.order_by(
            sort_column.desc() if query.descending else sort_column.asc(),
            secondary,
            ProxyRecord.latency_ms.asc(),
            ProxyRecord.id,
        )

    def query(self, query: ProxyQuery) -> tuple[list[ProxyView], int]:
        """Filtered, sorted and paginated proxies plus the total count."""
        with self.db.session() as session:
            filtered = self._apply_filters(select(ProxyRecord), query)
            total = session.scalar(select(func.count()).select_from(filtered.order_by(None).subquery())) or 0
            stmt = self._apply_sort(filtered, query).offset(max(0, query.offset)).limit(max(1, query.limit))
            items = self._load_views(session, stmt)
        return items, int(total)

    def bounded_selection(self, query: ProxyQuery, limit: int) -> list[ProxyView] | None:
        """Sorted, complete selection for export. None means too large; no full records were loaded.

        Sort narrow IDs once, not every page of full rows. Read identities, fields and source
        associations from one snapshot even if another connection commits during the export.
        """
        with self.db.session() as session:
            if self.db.engine.dialect.name == "sqlite":
                connection = session.connection()
                # sqlite3's legacy transaction control doesn't start a transaction on SELECT.
                if not connection.connection.driver_connection.in_transaction:  # type: ignore[union-attr]
                    connection.exec_driver_sql("BEGIN")
            else:  # PostgreSQL
                session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            stmt = self._apply_sort(self._apply_filters(select(ProxyRecord.id), query), query)
            ids = session.scalars(stmt.limit(limit + 1)).all()
            if len(ids) > limit:
                return None
            views: list[ProxyView] = []
            for batch in chunked(ids, 5000):
                rows = self._load_views(session, select(ProxyRecord).where(ProxyRecord.id.in_(batch)))
                by_id = {row.id: row for row in rows}
                views.extend(by_id[row_id] for row_id in batch)
            return views

    def list_proxies(
        self, statuses: Sequence[ProxyStatus], *, protocols: Sequence[Protocol] | None = None
    ) -> list[ProxyView]:
        """All proxies with ``statuses`` ordered by score (desc) then latency."""
        query = ProxyQuery(statuses=statuses, protocols=protocols, limit=10**9)
        with self.db.session() as session:
            stmt = self._apply_sort(self._apply_filters(select(ProxyRecord), query), query)
            return self._load_views(session, stmt)

    @staticmethod
    def _load_views(session: Session, stmt: Any) -> list[ProxyView]:
        """Build views from plain rows (two Core queries instead of ORM objects).

        Publishing and API listings read thousands of proxies; loading ORM instances with
        eagerly loaded source links dominated their run time.
        """
        proxies = cast(Table, ProxyRecord.__table__)
        rows = session.execute(stmt.with_only_columns(*proxies.c)).mappings().all()
        sources: dict[int, list[SourceRef]] = defaultdict(list)
        ids = [row["id"] for row in rows]
        for chunk in chunked(ids, 5000):
            links = session.execute(
                select(
                    ProxySourceLink.proxy_id,
                    SourceRecord.name,
                    SourceRecord.trust,
                    SourceRecord.publish,
                    SourceRecord.private,
                )
                .join(SourceRecord, SourceRecord.id == ProxySourceLink.source_id)
                .where(ProxySourceLink.proxy_id.in_(chunk))
                .order_by(ProxySourceLink.proxy_id, ProxySourceLink.source_id)
            )
            for proxy_id, name, trust, publish, private in links:
                sources[proxy_id].append(
                    SourceRef(name=name, trust=trust, publish=publish, private=bool(private))
                )
        return [ProxyRepository._view_from_row(row, sources.get(row["id"], [])) for row in rows]

    @staticmethod
    def _view_from_row(row: Mapping[Any, Any], sources: list[SourceRef]) -> ProxyView:
        return ProxyView(
            id=row["id"],
            fingerprint=row["fingerprint"],
            protocol=Protocol(row["protocol"]),
            host=row["host"],
            port=row["port"],
            uri=row["uri"],
            remark=row["remark"],
            network=row["network"],
            security=row["security"],
            is_telegram=bool(row["is_telegram"]),
            status=ProxyStatus(row["status"]),
            status_reason=row["status_reason"],
            validation_level=row["validation_level"],
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            last_checked_at=row["last_checked_at"],
            last_success_at=row["last_success_at"],
            latency_ms=row["latency_ms"],
            jitter_ms=row["jitter_ms"],
            throughput_kbps=row["throughput_kbps"],
            quality_score=float(row["quality_score"] or 0.0),
            quality_category=QualityCategory(row["quality_category"] or "offline"),
            check_count=row["check_count"] or 0,
            success_count=row["success_count"] or 0,
            failure_count=row["failure_count"] or 0,
            expires_at=row["expires_at"],
            extra=dict(row["extra"] or {}),
            failure_kind=row["failure_kind"],
            score_details=dict(row["score_details"]) if row["score_details"] else None,
            telegram_verified_at=row["telegram_verified_at"],
            sources=sources,
        )

    def get(self, fingerprint: str) -> ProxyView | None:
        """Look up one proxy by fingerprint."""
        with self.db.session() as session:
            record = session.scalar(
                select(ProxyRecord)
                .where(ProxyRecord.fingerprint == fingerprint)
                .options(selectinload(ProxyRecord.links).selectinload(ProxySourceLink.source))
            )
            return self._view(record) if record is not None else None

    # ---------------------------------------------------------------- statistics

    def find_by_public_id(self, public_id: str) -> ProxyView | None:
        """Look up a proxy by its public id (the first 16 hex digits of the fingerprint).

        Uses a range condition instead of ``LIKE`` so the unique fingerprint index is used.
        Returns ``None`` when nothing - or, in theory, more than one proxy - matches.
        """
        prefix = public_id.lower()
        if not prefix or any(char not in "0123456789abcdef" for char in prefix):
            return None
        with self.db.session() as session:
            records = session.scalars(
                select(ProxyRecord)
                .where(ProxyRecord.fingerprint >= prefix, ProxyRecord.fingerprint < prefix + "g")
                .options(selectinload(ProxyRecord.links).selectinload(ProxySourceLink.source))
                .limit(2)
            ).all()
            return self._view(records[0]) if len(records) == 1 else None

    @staticmethod
    def _verified_working(*, telegram: bool = False) -> ColumnElement[bool]:
        full = and_(
            ProxyRecord.status == ProxyStatus.WORKING.value,
            ProxyRecord.validation_level == ValidationLevel.PROTOCOL.value,
        )
        if telegram:
            return and_(
                full,
                or_(
                    ProxyRecord.protocol == Protocol.MTPROTO.value,
                    ProxyRecord.telegram_verified_at >= ProxyRecord.last_success_at,
                ),
            )
        return full

    def count_by_status(self) -> dict[str, int]:
        """Public totals: a shallow successful check is reachable, not verified working."""
        status = case(
            (
                and_(
                    ProxyRecord.status == ProxyStatus.WORKING.value,
                    or_(
                        ProxyRecord.validation_level.is_(None),
                        ProxyRecord.validation_level != ValidationLevel.PROTOCOL.value,
                    ),
                ),
                "reachable",
            ),
            else_=ProxyRecord.status,
        )
        with self.db.session() as session:
            rows = session.execute(
                select(status.label("public_status"), func.count()).group_by("public_status")
            ).all()
        return {str(key): int(count) for key, count in rows}

    def protocol_breakdown(self, *, telegram_only: bool = False) -> list[dict[str, Any]]:
        """Totals, working counts and average latency per protocol."""
        working = self._verified_working(telegram=telegram_only)
        stmt = select(
            ProxyRecord.protocol,
            func.count(),
            func.sum(case((working, 1), else_=0)),
            func.avg(case((working, ProxyRecord.latency_ms), else_=None)),
        ).group_by(ProxyRecord.protocol)
        if telegram_only:
            stmt = stmt.where(ProxyRecord.is_telegram.is_(True))
        with self.db.session() as session:
            rows = session.execute(stmt).all()
        return [
            {
                "protocol": protocol,
                "total": int(total or 0),
                "working": int(working_count or 0),
                "average_latency_ms": round(float(avg), 1) if avg is not None else None,
            }
            for protocol, total, working_count, avg in sorted(rows, key=lambda row: -int(row[1] or 0))
        ]

    def quality_distribution(self) -> dict[str, int]:
        """Number of working proxies per quality category."""
        with self.db.session() as session:
            rows = session.execute(
                select(ProxyRecord.quality_category, func.count())
                .where(self._verified_working())
                .group_by(ProxyRecord.quality_category)
            ).all()
        return {str(category): int(count) for category, count in rows}

    def working_latencies(self, *, telegram_only: bool = False) -> list[float]:
        """Latencies of all working proxies."""
        stmt = select(ProxyRecord.latency_ms).where(
            self._verified_working(telegram=telegram_only), ProxyRecord.latency_ms.is_not(None)
        )
        if telegram_only:
            stmt = stmt.where(ProxyRecord.is_telegram.is_(True))
        with self.db.session() as session:
            return [float(value) for value in session.scalars(stmt) if value is not None]

    def history(self, days: int, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """Daily aggregates of connectivity tests for the last ``days`` days."""
        now = now or utcnow()
        since = now - timedelta(days=days)
        day = func.date(TestResultRecord.tested_at)
        with self.db.session() as session:
            rows = session.execute(
                select(
                    day,
                    func.count(),
                    func.sum(case((TestResultRecord.success.is_(True), 1), else_=0)),
                    func.avg(
                        case((TestResultRecord.success.is_(True), TestResultRecord.latency_ms), else_=None)
                    ),
                    func.count(func.distinct(TestResultRecord.proxy_id)),
                )
                .where(TestResultRecord.tested_at >= since)
                .group_by(day)
                .order_by(day)
            ).all()
        history = []
        for date_value, tests, successes, avg_latency, proxies in rows:
            tests = int(tests or 0)
            successes = int(successes or 0)
            history.append(
                {
                    "date": str(date_value),
                    "tests": tests,
                    "successes": successes,
                    "success_rate": round(successes / tests, 4) if tests else 0.0,
                    "average_latency_ms": round(float(avg_latency), 1) if avg_latency is not None else None,
                    "unique_configs": int(proxies or 0),
                }
            )
        return history

    def proxy_history(self, fingerprint: str, limit: int = 50) -> list[dict[str, Any]]:
        """Recent test results for one proxy (newest first)."""
        with self.db.session() as session:
            rows = session.execute(
                select(TestResultRecord)
                .join(ProxyRecord, ProxyRecord.id == TestResultRecord.proxy_id)
                .where(ProxyRecord.fingerprint == fingerprint)
                .order_by(TestResultRecord.tested_at.desc())
                .limit(limit)
            ).scalars()
            return [
                {
                    "tested_at": row.tested_at,
                    "success": row.success,
                    "stage": row.stage,
                    "validation_level": row.validation_level,
                    "latency_ms": row.latency_ms,
                    "jitter_ms": row.jitter_ms,
                    "attempts": row.attempts,
                    "successes": row.successes,
                    "error": row.error,
                    "failure_kind": row.failure_kind,
                }
                for row in rows
            ]

    def failure_breakdown(self) -> dict[str, dict[str, int]]:
        """Current failure kind of every non-working configuration, counted per protocol."""
        with self.db.session() as session:
            rows = session.execute(
                select(ProxyRecord.protocol, ProxyRecord.failure_kind, func.count())
                .where(ProxyRecord.failure_kind.is_not(None))
                .group_by(ProxyRecord.protocol, ProxyRecord.failure_kind)
            ).all()
        breakdown: dict[str, dict[str, int]] = {}
        for protocol, kind, count in rows:
            breakdown.setdefault(str(protocol), {})[str(kind)] = int(count)
        return {protocol: dict(sorted(kinds.items())) for protocol, kinds in sorted(breakdown.items())}

    # ------------------------------------------------------------------- runs

    def start_run(self, kind: str) -> int:
        """Record the start of a pipeline run."""
        with self.db.session() as session:
            run = RunRecord(kind=kind, started_at=utcnow(), status="running", details={})
            session.add(run)
            session.flush()
            return run.id

    def finish_run(self, run_id: int, status: str, details: Mapping[str, Any]) -> None:
        """Record the end of a pipeline run."""
        with self.db.session() as session:
            run = session.get(RunRecord, run_id)
            if run is not None:
                run.finished_at = utcnow()
                run.status = status
                run.details = dict(details)

    def last_run(self, kinds: Sequence[str], *, successful_only: bool = True) -> dict[str, Any] | None:
        """Most recent run of one of ``kinds``."""
        with self.db.session() as session:
            stmt = select(RunRecord).where(RunRecord.kind.in_(list(kinds)))
            if successful_only:
                stmt = stmt.where(RunRecord.status.in_(["success", "partial"]))
            run = session.scalar(stmt.order_by(RunRecord.started_at.desc()).limit(1))
            if run is None:
                return None
            return {
                "kind": run.kind,
                "started_at": run.started_at,
                "finished_at": run.finished_at,
                "status": run.status,
                "details": dict(run.details or {}),
            }

    def recent_runs(self, kinds: Sequence[str], *, limit: int = 20) -> list[dict[str, Any]]:
        """Most recent runs of ``kinds`` (newest first, any status)."""
        with self.db.session() as session:
            runs = session.scalars(
                select(RunRecord)
                .where(RunRecord.kind.in_(list(kinds)))
                .order_by(RunRecord.started_at.desc(), RunRecord.id.desc())
                .limit(limit)
            ).all()
            return [
                {
                    "kind": run.kind,
                    "started_at": run.started_at,
                    "finished_at": run.finished_at,
                    "status": run.status,
                    "details": dict(run.details or {}),
                }
                for run in runs
            ]

    # ------------------------------------------------------------------ pruning

    def prune(
        self,
        *,
        history_days: int,
        offline_days: int,
        invalid_days: int,
        now: datetime | None = None,
    ) -> dict[str, int]:
        """Delete old history and long-dead configurations."""
        now = now or utcnow()
        counts: dict[str, int] = {}
        with self.db.session() as session:
            result = session.execute(
                delete(TestResultRecord).where(
                    TestResultRecord.tested_at < now - timedelta(days=history_days)
                )
            )
            counts["test_results"] = int(getattr(result, "rowcount", 0) or 0)
            offline_cutoff = now - timedelta(days=offline_days)
            dead_ids = session.scalars(
                select(ProxyRecord.id).where(
                    ProxyRecord.status.in_(
                        [ProxyStatus.OFFLINE.value, ProxyStatus.EXPIRED.value, ProxyStatus.UNTESTABLE.value]
                    ),
                    ProxyRecord.last_seen_at < offline_cutoff,
                    or_(ProxyRecord.last_success_at.is_(None), ProxyRecord.last_success_at < offline_cutoff),
                )
            ).all()
            invalid_ids = session.scalars(
                select(ProxyRecord.id).where(
                    ProxyRecord.status == ProxyStatus.INVALID.value,
                    ProxyRecord.last_seen_at < now - timedelta(days=invalid_days),
                )
            ).all()
            ids = list(dead_ids) + list(invalid_ids)
            for batch in chunked(ids, BATCH_SIZE):
                session.execute(delete(TestResultRecord).where(TestResultRecord.proxy_id.in_(batch)))
                session.execute(delete(ProxySourceLink).where(ProxySourceLink.proxy_id.in_(batch)))
                session.execute(delete(ProxyRecord).where(ProxyRecord.id.in_(batch)))
            counts["proxies"] = len(ids)
            runs = session.execute(
                delete(RunRecord).where(RunRecord.started_at < now - timedelta(days=history_days))
            )
            counts["runs"] = int(getattr(runs, "rowcount", 0) or 0)
        return counts
