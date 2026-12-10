"""Pipeline orchestration: collect -> validate/deduplicate -> test -> score -> store -> publish."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import timedelta
from typing import Any

from proxyhunter.core.config import Settings
from proxyhunter.core.exceptions import ProxyHunterError
from proxyhunter.core.logging import StructuredLogger, get_logger
from proxyhunter.core.models import (
    CheckResult,
    FailureKind,
    Protocol,
    ProxyStatus,
    TestStage,
    ValidationLevel,
)
from proxyhunter.core.publisher import Publisher, PublishReport
from proxyhunter.core.redaction import describe_exception
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.security import EndpointPolicy
from proxyhunter.core.stats import StatisticsService
from proxyhunter.core.tester import ConnectivityTester, TestItem
from proxyhunter.core.utils import isoformat, utcnow
from proxyhunter.core.validator import ConfigValidator, PolicyVerdict
from proxyhunter.database.engine import Database
from proxyhunter.database.repository import ProxyRepository, TestCandidate
from proxyhunter.protocols.registry import ProtocolRegistry, create_default_registry
from proxyhunter.sources.collector import CollectionReport, Collector
from proxyhunter.sources.cooldown import SourceCooldown
from proxyhunter.sources.registry import create_source


@dataclass(slots=True)
class CollectSummary:
    """Result of the collect stage."""

    sources: int = 0
    failed_sources: int = 0
    discovered: int = 0
    duplicates: int = 0
    new: int = 0
    updated: int = 0
    invalid: int = 0
    expired: int = 0
    errors: dict[str, str] = field(default_factory=dict)
    cooling_down: dict[str, str] = field(default_factory=dict)  # paused source -> pause end (UTC)
    truncated: list[str] = field(default_factory=list)  # sources whose configurations hit a size limit


@dataclass(slots=True)
class TestSummary:
    """Result of the test stage."""

    __test__ = False

    selected: int = 0
    tested: int = 0
    working: int = 0
    reachable: int = 0
    verification_levels: dict[str, int] = field(default_factory=dict)
    offline: int = 0
    invalid: int = 0
    untestable: int = 0
    duration_s: float = 0.0
    by_protocol: dict[str, dict[str, int]] = field(default_factory=dict)
    failures: dict[str, int] = field(default_factory=dict)


class Pipeline:
    """High level operations used by the CLI, the scheduler and GitHub Actions."""

    def __init__(
        self,
        settings: Settings,
        *,
        database: Database | None = None,
        registry: ProtocolRegistry | None = None,
        logger: StructuredLogger | None = None,
    ) -> None:
        self.settings = settings
        self.log = logger or get_logger("proxyhunter.pipeline")
        self.registry = registry or create_default_registry()
        self.db = database or Database(settings.database)
        self.db.create_schema()
        self.repository = ProxyRepository(self.db, history_days=settings.database.history_retention_days)
        self.scorer = QualityScorer(settings.scoring)
        self.validator = ConfigValidator(
            self.registry, EndpointPolicy.from_settings(settings.security, settings.testing.policy)
        )

    # ------------------------------------------------------------------ sources

    def sync_sources(self) -> dict[str, int]:
        """Store the configured source definitions (trust, publish and private flags).

        Runs before every command so a source that was marked private or unpublished in
        the configuration is treated accordingly even without a new collection.
        """
        locations: dict[str, str] = {}
        for definition in self.settings.sources:
            try:
                locations[definition.name] = create_source(definition, self.settings).public_location()
            except ProxyHunterError:
                locations[definition.name] = "private" if definition.private else ""
        return self.repository.sync_sources(self.settings.sources, locations)

    # ------------------------------------------------------------------ collect

    async def collect(
        self, collector: Collector | None = None, *, only: list[str] | None = None
    ) -> CollectSummary:
        """Collect from all enabled sources (or only the named ones) and store the results."""
        run_id = self.repository.start_run("collect")
        try:
            summary, _report = await self._collect(collector, only=only)
        except asyncio.CancelledError:
            self.repository.finish_run(run_id, "cancelled", {})
            raise
        except Exception as exc:
            self.repository.finish_run(run_id, "failed", {"error": describe_exception(exc)})
            raise
        status = (
            "success"
            if summary.failed_sources == 0
            else ("partial" if summary.sources > summary.failed_sources else "failed")
        )
        self.repository.finish_run(run_id, status, asdict(summary))
        return summary

    async def _collect(
        self, collector: Collector | None, *, only: list[str] | None = None
    ) -> tuple[CollectSummary, CollectionReport]:
        definitions = self.settings.enabled_sources()
        if only:
            definitions = [definition for definition in self.settings.sources if definition.name in set(only)]
        source_ids = self.sync_sources()
        cooling_down: dict[str, str] = {}
        if not only:  # sources requested by name are always fetched
            cooldown = SourceCooldown.from_settings(self.settings.collection)
            state = self.repository.source_fetch_state()
            now = utcnow()
            for definition in definitions:
                failures, last_fetch = state.get(definition.name, (0, None))
                until = cooldown.active_until(failures, last_fetch, now)
                if until is not None:
                    cooling_down[definition.name] = isoformat(until) or ""
                    self.log.info(
                        "source.cooldown",
                        source=definition.name,
                        consecutive_failures=failures,
                        until=cooling_down[definition.name],
                    )
            definitions = [definition for definition in definitions if definition.name not in cooling_down]
        collector = collector or Collector(self.settings, self.registry, logger=self.log)
        report = await collector.collect(definitions)
        self.repository.record_source_runs(report.sources)
        verdicts: dict[str, PolicyVerdict] = {
            item.fingerprint: self.validator.check_static(item.config) for item in report.discovered
        }
        upsert = await asyncio.to_thread(
            self.repository.upsert_discovered, report.discovered, verdicts=verdicts, source_ids=source_ids
        )
        summary = CollectSummary(
            sources=len(report.sources),
            failed_sources=report.failed_sources,
            discovered=len(report.discovered),
            duplicates=report.duplicates,
            new=upsert.new,
            updated=upsert.updated,
            invalid=upsert.invalid,
            expired=upsert.expired,
            errors={result.name: result.error or "" for result in report.sources if not result.ok},
            cooling_down=cooling_down,
            truncated=sorted(result.name for result in report.sources if result.truncated),
        )
        self.log.info("pipeline.collect", **{k: v for k, v in asdict(summary).items() if k != "errors"})
        return summary, report

    # --------------------------------------------------------------------- test

    async def test(
        self,
        *,
        limit: int | None = None,
        protocols: list[Protocol] | None = None,
        tester: ConnectivityTester | None = None,
        candidates: Sequence[TestCandidate] | None = None,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> TestSummary:
        """Test stored configurations according to the retest policy.

        Args:
            candidates: Test exactly these stored configurations instead of selecting them
                with the retest policy (callers such as the desktop app pre-filter them to an
                authorized scope). ``limit`` still caps how many are tested.
            on_progress: Called with ``(finished, total)`` after every result.

        Cancelling the task stores the results gathered so far and records the run as
        ``cancelled``.
        """
        self.sync_sources()
        run_id = self.repository.start_run("test")
        try:
            summary = await self._test(
                limit=limit,
                protocols=protocols,
                tester=tester,
                candidates=candidates,
                on_progress=on_progress,
            )
        except asyncio.CancelledError:
            self.repository.finish_run(run_id, "cancelled", {})
            raise
        except Exception as exc:
            self.repository.finish_run(run_id, "failed", {"error": describe_exception(exc)})
            raise
        self.repository.finish_run(run_id, "success", asdict(summary))
        return summary

    async def _test(
        self,
        *,
        limit: int | None,
        protocols: list[Protocol] | None,
        tester: ConnectivityTester | None,
        candidates: Sequence[TestCandidate] | None = None,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> TestSummary:
        testing = self.settings.testing
        started = time.monotonic()
        budget = limit or testing.max_tests_per_run
        if candidates is None:
            candidates = self.repository.select_for_testing(
                limit=budget,
                retest_working_after=timedelta(minutes=testing.retest_working_after_minutes),
                offline_backoff=timedelta(minutes=testing.offline_backoff_minutes),
                offline_backoff_max=timedelta(hours=testing.offline_backoff_max_hours),
                protocols=protocols,
                working_share=testing.working_retest_share,
            )
        else:
            candidates = list(candidates)[:budget]
        items: list[TestItem] = []
        unparsable: list[CheckResult] = []
        for candidate in candidates:
            try:
                config = self.registry.parse(candidate.uri)
            except ProxyHunterError as exc:
                unparsable.append(
                    CheckResult(
                        fingerprint=candidate.fingerprint,
                        status=ProxyStatus.INVALID,
                        success=False,
                        stage=TestStage.POLICY,
                        level=ValidationLevel.NONE,
                        tested_at=utcnow(),
                        error=describe_exception(exc),
                        failure=FailureKind.INVALID,
                    )
                )
                continue
            config.is_telegram = config.is_telegram or candidate.is_telegram
            items.append(TestItem(candidate.fingerprint, config))

        summary = TestSummary(selected=len(candidates))
        tester = tester or ConnectivityTester(self.settings, self.registry, logger=self.log)
        buffer: list[CheckResult] = list(unparsable)
        lock = asyncio.Lock()

        async def flush(force: bool = False) -> None:
            async with lock:
                if not buffer or (len(buffer) < 200 and not force):
                    return
                batch = list(buffer)
                buffer.clear()
            await asyncio.to_thread(self.repository.save_test_results, batch, self.scorer)

        async def on_result(result: CheckResult) -> None:
            buffer.append(result)
            self._count(summary, result, items_by_fp.get(result.fingerprint))
            if on_progress is not None:
                on_progress(summary.tested, summary.selected)
            if len(buffer) >= 200:
                await flush()

        items_by_fp = {item.fingerprint: item.config.protocol.value for item in items}
        for result in unparsable:
            self._count(summary, result, None)
        self.log.info("pipeline.test.start", selected=len(items), concurrency=testing.concurrency)
        deadline = time.monotonic() + testing.max_runtime_seconds
        try:
            await tester.test_many(items, on_result=on_result, deadline=deadline)
        except asyncio.CancelledError:
            await flush(force=True)  # keep the results that were already measured
            raise
        await flush(force=True)
        summary.duration_s = round(time.monotonic() - started, 2)
        self.log.info(
            "pipeline.test",
            tested=summary.tested,
            working=summary.working,
            offline=summary.offline,
            invalid=summary.invalid,
            untestable=summary.untestable,
            seconds=summary.duration_s,
        )
        return summary

    @staticmethod
    def _count(summary: TestSummary, result: CheckResult, protocol: str | None) -> None:
        summary.tested += 1
        key = {
            ProxyStatus.WORKING: "working",
            ProxyStatus.OFFLINE: "offline",
            ProxyStatus.INVALID: "invalid",
            ProxyStatus.UNTESTABLE: "untestable",
        }.get(result.status, "offline")
        if result.success:
            level = result.level.value
            summary.verification_levels[level] = summary.verification_levels.get(level, 0) + 1
            if result.level != ValidationLevel.PROTOCOL:
                key = "reachable"
        setattr(summary, key, getattr(summary, key) + 1)
        if not result.success:
            kind = (result.failure or FailureKind.ERROR).value
            summary.failures[kind] = summary.failures.get(kind, 0) + 1
        if protocol:
            bucket = summary.by_protocol.setdefault(protocol, {"tested": 0, "working": 0})
            bucket["tested"] += 1
            if result.success and result.level == ValidationLevel.PROTOCOL:
                bucket["working"] += 1

    # ------------------------------------------------------------------ publish

    def publish(self) -> PublishReport:
        """Write the output files."""
        self.sync_sources()
        run_id = self.repository.start_run("publish")
        try:
            report = Publisher(self.settings, self.repository, self.registry, logger=self.log).publish()
        except Exception as exc:
            self.repository.finish_run(run_id, "failed", {"error": describe_exception(exc)})
            raise
        self.repository.finish_run(run_id, "success", {"files": report.files})
        return report

    def stats(self) -> dict[str, Any]:
        """Current statistics document."""
        return StatisticsService.for_settings(self.repository, self.settings).compute()

    # ---------------------------------------------------------------------- run

    async def run(
        self, *, skip_collect: bool = False, skip_test: bool = False, limit: int | None = None
    ) -> dict[str, Any]:
        """Full pipeline: collect, test, publish."""
        self.sync_sources()
        run_id = self.repository.start_run("run")
        result: dict[str, Any] = {}
        status = "success"
        try:
            if not skip_collect:
                collect, _ = await self._collect(None)
                result["collect"] = asdict(collect)
                if collect.failed_sources and collect.failed_sources == collect.sources:
                    status = "partial"
            if not skip_test:
                result["test"] = asdict(await self._test(limit=limit, protocols=None, tester=None))
            report = Publisher(self.settings, self.repository, self.registry, logger=self.log).publish()
            result["publish"] = {"files": report.files}
        except Exception as exc:
            self.repository.finish_run(run_id, "failed", {"error": describe_exception(exc), **result})
            raise
        self.repository.finish_run(run_id, status, result)
        return result

    def prune(self) -> dict[str, int]:
        """Apply retention rules."""
        database = self.settings.database
        return self.repository.prune(
            history_days=database.history_retention_days,
            offline_days=database.prune_offline_after_days,
            invalid_days=database.prune_invalid_after_days,
        )

    async def check_uri(self, uri: str) -> tuple[CheckResult, str]:
        """Validate and test a single share link without storing anything."""
        config = self.registry.parse(uri)
        tester = ConnectivityTester(self.settings, self.registry, logger=self.log)
        result = await tester.check_config(config)
        return result, config.safe_label()

    def close(self) -> None:
        """Release database resources."""
        self.db.dispose()
