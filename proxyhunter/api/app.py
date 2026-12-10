"""FastAPI application factory.

Only configurations that satisfy the publication policy are exposed: configurations
that failed validation are never returned, and sources excluded from publication
(or untrusted, when configured) are filtered out.

Note: this module intentionally does not use ``from __future__ import annotations``;
endpoint signatures reference run-time settings (page size limits) that FastAPI must
be able to evaluate.
"""

import hmac
import math
import os
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path as FilePath
from typing import Annotated, Any

from fastapi import APIRouter, FastAPI, HTTPException, Path, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from proxyhunter import __version__
from proxyhunter.api.metrics import (
    CONTENT_TYPE,
    RUN_KINDS,
    MetricsMiddleware,
    ProcessMetrics,
    render,
    run_families,
    service_families,
    statistics_families,
)
from proxyhunter.api.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from proxyhunter.api.schemas import (
    ConfigOut,
    ConfigPage,
    HealthOut,
    HistoryPointOut,
    ListedStatus,
    ProxyDetailOut,
    ReadyOut,
    RunStatusOut,
    ScoreExplanationOut,
    SortField,
    SortOrder,
    StatusOut,
    TelegramPage,
    TelegramProxyOut,
)
from proxyhunter.core.config import Settings, load_settings
from proxyhunter.core.logging import get_logger
from proxyhunter.core.models import Protocol, ProxyStatus, QualityCategory, ValidationLevel
from proxyhunter.core.publisher import Publisher
from proxyhunter.core.ratelimit import KeyedRateLimiter
from proxyhunter.core.scoring import DISCLAIMER
from proxyhunter.core.stats import StatisticsService
from proxyhunter.core.utils import utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.migrations import LATEST_VERSION
from proxyhunter.database.repository import ProxyQuery, ProxyRepository, ProxyView, SourcePolicy
from proxyhunter.protocols.registry import create_default_registry

log = get_logger(__name__)
DASHBOARD_DIR = FilePath(__file__).resolve().parent.parent / "dashboard" / "static"
STATS_TTL_SECONDS = 15.0


class _TTLCache:
    """Tiny cache for expensive aggregate queries."""

    def __init__(self, ttl: float) -> None:
        self.ttl = ttl
        self._values: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> Any | None:
        entry = self._values.get(key)
        if entry and time.monotonic() - entry[0] < self.ttl:
            return entry[1]
        return None

    def set(self, key: str, value: Any) -> None:
        self._values[key] = (time.monotonic(), value)


def create_app(settings: Settings | None = None, *, database: Database | None = None) -> FastAPI:
    """Build the FastAPI application."""
    settings = settings or load_settings()
    db = database or Database(settings.database)
    owns_db = database is None
    repository = ProxyRepository(db, history_days=settings.database.history_retention_days)
    statistics = StatisticsService.for_settings(repository, settings)
    registry = create_default_registry()
    publisher = Publisher(settings, repository, registry)
    cache = _TTLCache(STATS_TTL_SECONDS)
    api = settings.api
    metrics_token = os.environ.get("PROXYHUNTER_METRICS_TOKEN", "") if api.enable_metrics else ""
    if api.enable_metrics and not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", metrics_token):
        raise ValueError("metrics require PROXYHUNTER_METRICS_TOKEN (32-256 URL-safe characters)")
    policy = settings.publishing

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        db.create_schema()
        yield
        if owns_db:
            db.dispose()

    app = FastAPI(
        title="ProxyHunter API",
        version=__version__,
        description="Read-only access to validated proxy configurations and statistics.",
        lifespan=lifespan,
        docs_url="/docs" if api.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json",
    )
    app.add_middleware(
        RateLimitMiddleware,
        limiter=KeyedRateLimiter(api.rate_limit_per_minute / 60.0, api.rate_limit_burst),
    )
    app.add_middleware(SecurityHeadersMiddleware)
    process_metrics = ProcessMetrics()
    if api.enable_metrics:
        process_metrics.instrument(db.engine)
        app.add_middleware(MetricsMiddleware, metrics=process_metrics)  # sees 429s and errors too
    if api.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=api.cors_origins,
            allow_methods=["GET"],
            allow_headers=["*"],
            max_age=600,
        )
    if api.trust_forwarded_headers:
        # Added last = outermost: the client address is resolved before rate limiting. Only
        # peers listed in api.trusted_proxies may set X-Forwarded-For / X-Forwarded-Proto;
        # the client is the right-most address that is not a trusted proxy.
        app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=api.trusted_proxies)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("api.unhandled_error", path=request.url.path)
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    router = APIRouter(prefix="/api/v1")

    def source_policy() -> SourcePolicy:
        return SourcePolicy(
            excluded=policy.excluded_sources, exclude_untrusted=policy.exclude_untrusted_sources
        )

    def base_query(statuses: list[ProxyStatus]) -> ProxyQuery:
        now = utcnow()
        return ProxyQuery(
            statuses=statuses,
            source_policy=source_policy(),
            verified_since=now - timedelta(hours=policy.max_age_hours),
            min_level=ValidationLevel.PROTOCOL,
            not_expired_at=now,
        )

    def to_config(view: ProxyView, index: int) -> ConfigOut:
        return ConfigOut(
            id=view.fingerprint[:16],
            protocol=view.protocol,
            uri=publisher.render_uri(view, index) if api.expose_config_uris else None,
            host=view.host,
            port=view.port,
            network=view.network,
            security=view.security,
            telegram=view.is_telegram,
            status=view.status,
            quality_score=round(view.quality_score, 2),
            quality_category=view.quality_category,
            validation_level=view.validation_level,
            latency_ms=view.latency_ms,
            jitter_ms=view.jitter_ms,
            throughput_kbps=view.throughput_kbps,
            first_seen_at=view.first_seen_at,
            last_checked_at=view.last_checked_at,
            last_success_at=view.last_success_at,
            sources=view.public_source_names(source_policy()),
            confidence=(view.score_details or {}).get("confidence"),
        )

    def paginate(query: ProxyQuery, page: int, page_size: int) -> tuple[list[ProxyView], int, int]:
        query.offset = (page - 1) * page_size
        query.limit = page_size
        items, total = repository.query(query)
        return items, total, max(1, math.ceil(total / page_size)) if total else 0

    PageParam = Annotated[int, Query(ge=1, le=100_000, description="1-based page number")]
    SizeParam = Annotated[int, Query(ge=1, le=api.max_page_size, description="items per page")]
    SearchParam = Annotated[
        str | None, Query(min_length=1, max_length=64, description="host contains (case-insensitive)")
    ]

    def list_configs(
        statuses: list[ProxyStatus],
        *,
        protocol: list[Protocol] | None,
        category: QualityCategory | None,
        min_score: float | None,
        max_latency_ms: float | None,
        source: str | None,
        telegram: bool | None,
        sort: SortField,
        order: SortOrder,
        page: int,
        page_size: int,
        search: str | None = None,
    ) -> ConfigPage:
        if source is not None and source not in repository.disclosed_source_names(source_policy()):
            return ConfigPage(items=[], total=0, page=page, page_size=page_size, pages=0)
        query = base_query(statuses)
        query.protocols = protocol
        query.category = category
        query.min_score = min_score
        query.max_latency_ms = max_latency_ms
        query.source = source
        query.telegram = telegram
        query.search = search
        query.sort = sort.value
        query.descending = order is SortOrder.DESC
        items, total, pages = paginate(query, page, page_size)
        offset = (page - 1) * page_size
        return ConfigPage(
            items=[to_config(view, offset + index) for index, view in enumerate(items, start=1)],
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )

    @router.get("/health", response_model=HealthOut, tags=["system"])
    def health() -> HealthOut:
        """Liveness and database health (always 200 while the process serves requests)."""
        database_ok = db.ping()
        last_collect = repository.last_run(["collect", "run"]) if database_ok else None
        last_test = repository.last_run(["test", "run"]) if database_ok else None
        return HealthOut(
            status="ok" if database_ok else "degraded",
            version=__version__,
            database=database_ok,
            time=utcnow(),
            last_collection_at=last_collect["finished_at"].isoformat()
            if last_collect and last_collect["finished_at"]
            else None,
            last_test_at=last_test["finished_at"].isoformat()
            if last_test and last_test["finished_at"]
            else None,
        )

    @router.get(
        "/ready",
        response_model=ReadyOut,
        tags=["system"],
        responses={503: {"model": ReadyOut, "description": "not ready"}},
    )
    def ready() -> JSONResponse:
        """Readiness: 200 when the database answers and its schema is current, else 503."""
        database_ok = db.ping()
        version: int | None = None
        if database_ok:
            try:
                version = db.schema_version()
            except Exception:  # the database went away between the two queries
                database_ok = False
        ok = database_ok and version == LATEST_VERSION
        if ok:
            reason = None
        elif not database_ok:
            reason = "database unavailable"
        else:
            reason = f"schema version {version}, expected {LATEST_VERSION} (run init-db)"
        body = ReadyOut(
            status="ready" if ok else "not_ready",
            database=database_ok,
            schema_version=version,
            expected_schema_version=LATEST_VERSION,
            reason=reason,
        )
        return JSONResponse(status_code=200 if ok else 503, content=body.model_dump())

    @router.get("/stats", tags=["statistics"])
    def stats() -> dict[str, Any]:
        """Aggregated statistics (same document as ``results/statistics.json``)."""
        cached = cache.get("stats")
        if cached is None:
            cached = statistics.compute()
            cache.set("stats", cached)
        return cached

    @router.get("/sources", tags=["statistics"])
    def sources() -> list[dict[str, Any]]:
        """Source reliability statistics."""
        return stats()["sources"]

    @router.get("/history", tags=["statistics"])
    def history(days: Annotated[int, Query(ge=1, le=365)] = 30) -> list[dict[str, Any]]:
        """Daily connectivity test aggregates."""
        return repository.history(days)

    @router.get("/configs", response_model=ConfigPage, tags=["configs"])
    def configs(
        status: Annotated[list[ListedStatus] | None, Query(description="working and/or pending")] = None,
        protocol: Annotated[list[Protocol] | None, Query()] = None,
        category: QualityCategory | None = None,
        min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
        max_latency_ms: Annotated[float | None, Query(gt=0)] = None,
        source: Annotated[str | None, Query(max_length=64)] = None,
        telegram: bool | None = None,
        q: SearchParam = None,
        sort: SortField = SortField.SCORE,
        order: SortOrder = SortOrder.DESC,
        page: PageParam = 1,
        page_size: SizeParam = api.default_page_size,
    ) -> ConfigPage:
        """Published configurations (working, plus untested ones when allowed by policy)."""
        allowed = [ProxyStatus.WORKING] + ([ProxyStatus.PENDING] if policy.include_untested_in_all else [])
        requested = [ProxyStatus(value.value) for value in status] if status else allowed
        statuses = [value for value in requested if value in allowed]
        if not statuses:
            raise HTTPException(status_code=400, detail="requested status is not published by this instance")
        return list_configs(
            statuses,
            protocol=protocol,
            category=category,
            min_score=min_score,
            max_latency_ms=max_latency_ms,
            source=source,
            telegram=telegram,
            sort=sort,
            order=order,
            page=page,
            page_size=page_size,
            search=q,
        )

    @router.get("/configs/working", response_model=ConfigPage, tags=["configs"])
    def working_configs(
        protocol: Annotated[list[Protocol] | None, Query()] = None,
        category: QualityCategory | None = None,
        min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
        max_latency_ms: Annotated[float | None, Query(gt=0)] = None,
        source: Annotated[str | None, Query(max_length=64)] = None,
        telegram: bool | None = None,
        q: SearchParam = None,
        sort: SortField = SortField.SCORE,
        order: SortOrder = SortOrder.DESC,
        page: PageParam = 1,
        page_size: SizeParam = api.default_page_size,
    ) -> ConfigPage:
        """Configurations whose latest connectivity test succeeded."""
        effective_min = max(min_score or 0.0, policy.min_quality_score) or None
        return list_configs(
            [ProxyStatus.WORKING],
            protocol=protocol,
            category=category,
            min_score=effective_min,
            max_latency_ms=max_latency_ms,
            source=source,
            telegram=telegram,
            sort=sort,
            order=order,
            page=page,
            page_size=page_size,
            search=q,
        )

    @router.get("/configs/{protocol}", response_model=ConfigPage, tags=["configs"])
    def configs_by_protocol(
        protocol: Protocol,
        category: QualityCategory | None = None,
        min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
        max_latency_ms: Annotated[float | None, Query(gt=0)] = None,
        q: SearchParam = None,
        sort: SortField = SortField.SCORE,
        order: SortOrder = SortOrder.DESC,
        page: PageParam = 1,
        page_size: SizeParam = api.default_page_size,
    ) -> ConfigPage:
        """Working configurations of one protocol."""
        effective_min = max(min_score or 0.0, policy.min_quality_score) or None
        return list_configs(
            [ProxyStatus.WORKING],
            protocol=[protocol],
            category=category,
            min_score=effective_min,
            max_latency_ms=max_latency_ms,
            source=None,
            telegram=None,
            sort=sort,
            order=order,
            page=page,
            page_size=page_size,
            search=q,
        )

    @router.get("/telegram-proxies", response_model=TelegramPage, tags=["telegram"])
    def telegram_proxies(
        type: Annotated[str | None, Query(pattern="^(mtproto|socks5)$")] = None,
        max_latency_ms: Annotated[float | None, Query(gt=0)] = None,
        sort: SortField = SortField.SCORE,
        order: SortOrder = SortOrder.DESC,
        page: PageParam = 1,
        page_size: SizeParam = api.default_page_size,
    ) -> TelegramPage:
        """Working Telegram MTProto and SOCKS5 proxies."""
        query = base_query([ProxyStatus.WORKING])
        query.telegram = True
        query.telegram_verified = True
        query.protocols = [Protocol(type)] if type else [Protocol.MTPROTO, Protocol.SOCKS5]
        query.max_latency_ms = max_latency_ms
        query.sort = sort.value
        query.descending = order is SortOrder.DESC
        items, total, pages = paginate(query, page, page_size)
        return TelegramPage(
            items=[
                TelegramProxyOut(
                    id=view.fingerprint[:16],
                    type=view.protocol.value,
                    link=publisher.telegram_link(view) if api.expose_config_uris else None,
                    host=view.host,
                    port=view.port,
                    secret_type=view.extra.get("secret_type"),
                    latency_ms=view.latency_ms,
                    quality_score=round(view.quality_score, 2),
                    quality_category=view.quality_category,
                    last_checked_at=view.last_checked_at,
                    last_success_at=view.last_success_at,
                    sources=view.public_source_names(source_policy()),
                )
                for view in items
            ],
            total=total,
            page=page,
            page_size=page_size,
            pages=pages,
        )

    # ------------------------------------------------------------ details / status

    ProxyIdParam = Annotated[
        str, Path(pattern="^[0-9a-f]{16}$", description="proxy id: first 16 hex digits of the fingerprint")
    ]
    LISTABLE = (ProxyStatus.WORKING, ProxyStatus.PENDING, ProxyStatus.OFFLINE)

    def visible_proxy(proxy_id: str) -> ProxyView:
        view = repository.find_by_public_id(proxy_id)
        if view is None or view.status not in LISTABLE or not publisher.source_allowed(view):
            raise HTTPException(status_code=404, detail="proxy not found")
        return view

    def history_points(view: ProxyView, limit: int) -> list[HistoryPointOut]:
        if limit <= 0:
            return []
        return [
            HistoryPointOut(
                tested_at=row["tested_at"],
                success=bool(row["success"]),
                stage=row["stage"],
                validation_level=row["validation_level"],
                failure_kind=row.get("failure_kind"),
                latency_ms=row["latency_ms"],
                jitter_ms=row["jitter_ms"],
                attempts=int(row["attempts"] or 0),
                successes=int(row["successes"] or 0),
            )
            for row in repository.proxy_history(view.fingerprint, limit)
        ]

    @router.get("/proxies/{proxy_id}", response_model=ProxyDetailOut, tags=["configs"])
    def proxy_detail(
        proxy_id: ProxyIdParam,
        history_limit: Annotated[int, Query(ge=0, le=100, description="recent tests to include")] = 20,
    ) -> ProxyDetailOut:
        """One configuration with its score explanation and recent test history."""
        view = visible_proxy(proxy_id)
        now = utcnow()
        exposable = api.expose_config_uris and (
            (view.status is ProxyStatus.WORKING and publisher.is_publishable_working(view, now))
            or (view.status is ProxyStatus.PENDING and publisher.source_allowed(view))
        )
        listed = to_config(view, 1).model_dump()
        listed["uri"] = publisher.render_uri(view, 1) if exposable else None
        details = view.score_details
        return ProxyDetailOut(
            **listed,
            failure_kind=view.failure_kind,
            telegram_verified=publisher.telegram_verified(view),
            expires_at=view.expires_at,
            check_count=view.check_count,
            success_count=view.success_count,
            score=ScoreExplanationOut.model_validate(details) if details else None,
            history=history_points(view, history_limit),
            disclaimer=DISCLAIMER,
        )

    @router.get("/proxies/{proxy_id}/history", response_model=list[HistoryPointOut], tags=["configs"])
    def proxy_history(
        proxy_id: ProxyIdParam, limit: Annotated[int, Query(ge=1, le=500)] = 100
    ) -> list[HistoryPointOut]:
        """Recent connectivity tests of one configuration (newest first)."""
        return history_points(visible_proxy(proxy_id), limit)

    RUN_SUMMARY_KEYS = {
        "collect": (
            "sources",
            "failed_sources",
            "discovered",
            "duplicates",
            "new",
            "updated",
            "invalid",
            "expired",
        ),
        "test": (
            "selected",
            "tested",
            "working",
            "offline",
            "invalid",
            "untestable",
            "duration_s",
            "failures",
        ),
        "publish": ("files",),
    }

    def stage_status(section: str) -> RunStatusOut | None:
        """Latest run that performed ``section`` (stand-alone command or a full ``run``)."""
        for run in repository.recent_runs([section, "run"]):
            details = run["details"]
            if run["kind"] == "run":
                if section not in details and run["status"] != "running":
                    continue
                details = details.get(section) or {}
            # counts only: per-source error maps could name private sources
            summary = {key: details[key] for key in RUN_SUMMARY_KEYS[section] if key in details}
            return RunStatusOut(
                kind=run["kind"],
                status=run["status"],
                started_at=run["started_at"],
                finished_at=run["finished_at"],
                summary=summary,
            )
        return None

    @router.get("/status", response_model=StatusOut, tags=["system"])
    def status() -> StatusOut:
        """Latest collection, validation and publication runs."""
        counts = repository.count_by_status()
        totals = {state.value: int(counts.get(state.value, 0)) for state in ProxyStatus}
        totals["reachable"] = int(counts.get("reachable", 0))
        totals["discovered"] = sum(totals.values())
        return StatusOut(
            version=__version__,
            schema_version=db.schema_version(),
            totals=totals,
            collection=stage_status("collect"),
            validation=stage_status("test"),
            publication=stage_status("publish"),
        )

    app.include_router(router)

    if api.enable_metrics:

        @app.get("/metrics", include_in_schema=False)
        def metrics(request: Request) -> PlainTextResponse:
            """Prometheus metrics; database-derived values are cached like /api/v1/stats."""
            headers = request.headers.getlist("authorization")
            scheme, _, credential = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
            if not (
                scheme.lower() == "bearer"
                and credential.isascii()
                and hmac.compare_digest(credential, metrics_token)
            ):
                raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})
            snapshot = cache.get("metrics")
            if snapshot is None:
                try:
                    families = statistics_families(stats())
                    families += run_families(
                        {kind: repository.last_run([kind], successful_only=False) for kind in RUN_KINDS}
                    )
                    database_up, version = True, db.schema_version()
                except Exception as exc:  # report the outage instead of failing the scrape
                    log.warning("metrics.database_unavailable", error=type(exc).__name__)
                    families, database_up, version = [], False, None
                families = [
                    *service_families(
                        version=__version__,
                        database_up=database_up,
                        schema_version=version,
                        latest=LATEST_VERSION,
                    ),
                    *families,
                ]
                snapshot = render(families)
                cache.set("metrics", snapshot)
            body = snapshot + render(process_metrics.families())
            return PlainTextResponse(body, media_type=CONTENT_TYPE)

    if api.enable_dashboard and DASHBOARD_DIR.is_dir():
        app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")

        @app.get("/", include_in_schema=False)
        def index() -> RedirectResponse:
            return RedirectResponse(url="/dashboard/")

    return app
