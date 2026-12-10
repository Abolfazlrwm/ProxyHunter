"""Concurrent multi-source collector.

Runs every enabled source independently (one failing source never affects the
others) with bounded concurrency and per-source timeouts, extracts and validates
configurations, attaches source attribution and collection timestamps, and merges
duplicates. HTTP retries, backoff, rate limiting and SSRF checks are applied by the
shared :class:`~proxyhunter.core.http.SafeHttpClient`.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from proxyhunter.core.config import Settings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.expiry import expiry_from_remark
from proxyhunter.core.extractor import ConfigExtractor
from proxyhunter.core.http import SafeHttpClient
from proxyhunter.core.logging import StructuredLogger, get_logger
from proxyhunter.core.models import DiscoveredConfig, ProxyConfig
from proxyhunter.core.redaction import describe_exception
from proxyhunter.core.utils import utcnow
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.sources.base import BaseSource, SourceContext
from proxyhunter.sources.registry import create_source


@dataclass(slots=True)
class SourceRunResult:
    """Outcome of collecting one source."""

    name: str
    type: str
    ok: bool
    started_at: datetime
    duration_ms: float = 0.0
    documents: int = 0
    candidates: int = 0
    configs: int = 0
    invalid: int = 0
    unsupported: int = 0
    truncated: bool = False
    failed_documents: int = 0
    location: str = ""
    error: str | None = None
    rejected: dict[str, int] = field(default_factory=dict)  # invalid candidates per category


@dataclass(slots=True)
class CollectionReport:
    """Result of a collection run."""

    started_at: datetime
    finished_at: datetime
    sources: list[SourceRunResult] = field(default_factory=list)
    discovered: list[DiscoveredConfig] = field(default_factory=list)
    duplicates: int = 0

    @property
    def successful_sources(self) -> int:
        """Number of sources fetched successfully."""
        return sum(1 for result in self.sources if result.ok)

    @property
    def failed_sources(self) -> int:
        """Number of failed sources."""
        return sum(1 for result in self.sources if not result.ok)


class Collector:
    """Collects configurations from every enabled source."""

    def __init__(
        self,
        settings: Settings,
        registry: ProtocolRegistry,
        *,
        http_client: SafeHttpClient | None = None,
        logger: StructuredLogger | None = None,
        on_source_finished: Callable[[SourceRunResult], None] | None = None,
    ) -> None:
        self.settings = settings
        self.registry = registry
        self._http_client = http_client
        self.log = logger or get_logger(__name__)
        # Progress hook (e.g. the desktop UI); called once per fetched source, never with documents.
        self.on_source_finished = on_source_finished

    def build_sources(
        self, definitions: list[SourceDefinition]
    ) -> tuple[list[BaseSource], list[SourceRunResult]]:
        """Instantiate sources, reporting configuration errors as failed results."""
        sources: list[BaseSource] = []
        failures: list[SourceRunResult] = []
        for definition in definitions:
            try:
                sources.append(create_source(definition, self.settings))
            except ConfigurationError as exc:
                self.log.error("source.invalid", source=definition.name, error=str(exc))
                failures.append(
                    SourceRunResult(
                        name=definition.name,
                        type=definition.type,
                        ok=False,
                        started_at=utcnow(),
                        error=describe_exception(exc),
                    )
                )
        return sources, failures

    async def collect(self, definitions: list[SourceDefinition] | None = None) -> CollectionReport:
        """Collect from ``definitions`` (default: every enabled source)."""
        started_at = utcnow()
        definitions = self.settings.enabled_sources() if definitions is None else definitions
        sources, results = self.build_sources(definitions)
        extractor = ConfigExtractor(
            self.registry, max_configs=self.settings.collection.max_configs_per_source
        )
        semaphore = asyncio.Semaphore(self.settings.collection.concurrency)
        token = os.environ.get("PROXYHUNTER_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or None

        client = self._http_client or SafeHttpClient(self.settings.http, self.settings.security)
        manager = contextlib.nullcontext(client) if self._http_client else client
        async with manager as http:
            ctx = SourceContext(http=http, settings=self.settings, github_token=token, logger=self.log)

            async def run(
                source: BaseSource,
            ) -> tuple[SourceRunResult, list[tuple[ProxyConfig, datetime | None]]]:
                async with semaphore:
                    outcome = await self._run_source(source, ctx, extractor)
                if self.on_source_finished is not None:
                    self.on_source_finished(outcome[0])
                return outcome

            outcomes = await asyncio.gather(*(run(source) for source in sources))

        dedup = Deduplicator(self.registry)
        limit = self.settings.collection.max_total_configs
        seen_at = utcnow()
        for result, configs in outcomes:
            results.append(result)
            for config, expires_at in configs:
                if len(dedup) >= limit:
                    self.log.warning("collect.total_limit_reached", limit=limit)
                    result.truncated = True  # reported to callers instead of dropping silently
                    break
                try:
                    dedup.add(config, result.name, seen_at, expires_at)
                except Exception as exc:  # one configuration that cannot be rendered never aborts the run
                    result.configs -= 1
                    result.invalid += 1
                    result.rejected["invalid"] = result.rejected.get("invalid", 0) + 1
                    self.log.warning("collect.config_rejected", source=result.name, error=type(exc).__name__)
        report = CollectionReport(
            started_at=started_at,
            finished_at=utcnow(),
            sources=results,
            discovered=dedup.results(),
            duplicates=dedup.duplicates,
        )
        self.log.info(
            "collect.finished",
            sources=len(results),
            failed=report.failed_sources,
            unique=len(report.discovered),
            duplicates=report.duplicates,
        )
        return report

    async def _run_source(
        self, source: BaseSource, ctx: SourceContext, extractor: ConfigExtractor
    ) -> tuple[SourceRunResult, list[tuple[ProxyConfig, datetime | None]]]:
        definition = source.definition
        result = SourceRunResult(
            name=source.name,
            type=definition.type,
            ok=False,
            started_at=utcnow(),
            location=source.public_location(),
        )
        started = time.perf_counter()
        collected: list[tuple[ProxyConfig, datetime | None]] = []
        limit = definition.max_configs or self.settings.collection.max_configs_per_source
        try:
            timeout = definition.timeout or self.settings.collection.source_timeout
            documents = await asyncio.wait_for(source.fetch(ctx), timeout=timeout)
            documents = documents[: self.settings.collection.max_documents_per_source]
            result.documents = len(documents)
            for document in documents:
                try:
                    extraction = await asyncio.to_thread(
                        extractor.extract,
                        document.content,
                        format_hint=document.format_hint,
                        default_protocol=document.default_protocol,
                        telegram=document.telegram,
                        allow_web_uris=document.allow_web_uris,
                    )
                except Exception as exc:  # one hostile document must not discard the others
                    result.failed_documents += 1
                    self.log.warning("source.document_failed", source=source.name, error=type(exc).__name__)
                    continue
                result.candidates += extraction.candidates
                result.invalid += extraction.invalid
                result.unsupported += extraction.unsupported
                for category, count in extraction.rejected.items():
                    result.rejected[category] = result.rejected.get(category, 0) + count
                result.truncated = result.truncated or extraction.truncated
                for config in extraction.configs:
                    if len(collected) >= limit:
                        result.truncated = True
                        break
                    expires = document.expires_at or expiry_from_remark(config.remark)
                    collected.append((config, expires))
            result.configs = len(collected)
            result.ok = True
            self.log.info(
                "source.collected",
                source=source.name,
                type=definition.type,
                documents=result.documents,
                configs=result.configs,
                invalid=result.invalid,
                unsupported=result.unsupported,
            )
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            result.error = (
                f"source timed out after {definition.timeout or self.settings.collection.source_timeout}s"
            )
            self.log.warning("source.failed", source=source.name, error=result.error)
        except Exception as exc:
            result.error = (
                f"{type(exc).__name__} (details hidden for private source)"
                if definition.private
                else describe_exception(exc)
            )
            self.log.warning("source.failed", source=source.name, error=result.error)
        finally:
            result.duration_ms = (time.perf_counter() - started) * 1000.0
        return result, collected
