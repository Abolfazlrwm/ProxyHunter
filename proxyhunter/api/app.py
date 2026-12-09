"""FastAPI application factory.

Only configurations that satisfy the publication policy are exposed: configurations
that failed validation are never returned, and sources excluded from publication
(or untrusted, when configured) are filtered out.

Note: this module intentionally does not use ``from __future__ import annotations``;
endpoint signatures reference run-time settings (page size limits) that FastAPI must
be able to evaluate.
"""

import math
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from proxyhunter import __version__
from proxyhunter.api.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from proxyhunter.api.schemas import (
    ConfigOut,
    ConfigPage,
    HealthOut,
    ListedStatus,
    SortField,
    SortOrder,
    TelegramPage,
    TelegramProxyOut,
)
from proxyhunter.core.config import Settings, load_settings
from proxyhunter.core.logging import get_logger
from proxyhunter.core.models import Protocol, ProxyStatus, QualityCategory, ValidationLevel
from proxyhunter.core.publisher import Publisher
from proxyhunter.core.ratelimit import KeyedRateLimiter
from proxyhunter.core.stats import StatisticsService
from proxyhunter.core.utils import utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.repository import ProxyQuery, ProxyRepository, ProxyView, SourcePolicy
from proxyhunter.protocols.registry import create_default_registry

log = get_logger(__name__)
DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard" / "static"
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
    statistics = StatisticsService(repository, history_days=settings.database.history_retention_days)
    registry = create_default_registry()
    publisher = Publisher(settings, repository, registry)
    cache = _TTLCache(STATS_TTL_SECONDS)
    api = settings.api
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
        docs_url="/docs",
        redoc_url=None,
        openapi_url="/openapi.json",
    )
    app.add_middleware(
        RateLimitMiddleware,
        limiter=KeyedRateLimiter(api.rate_limit_per_minute / 60.0, api.rate_limit_burst),
        trust_forwarded=api.trust_forwarded_headers,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    if api.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=api.cors_origins,
            allow_methods=["GET"],
            allow_headers=["*"],
            max_age=600,
        )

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
            require_level=ValidationLevel.PROTOCOL.value if policy.require_protocol_verification else None,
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
        )

    def paginate(query: ProxyQuery, page: int, page_size: int) -> tuple[list[ProxyView], int, int]:
        query.offset = (page - 1) * page_size
        query.limit = page_size
        items, total = repository.query(query)
        return items, total, max(1, math.ceil(total / page_size)) if total else 0

    PageParam = Annotated[int, Query(ge=1, le=100_000, description="1-based page number")]
    SizeParam = Annotated[int, Query(ge=1, le=api.max_page_size, description="items per page")]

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
        """Service and database health."""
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
        )

    @router.get("/configs/working", response_model=ConfigPage, tags=["configs"])
    def working_configs(
        protocol: Annotated[list[Protocol] | None, Query()] = None,
        category: QualityCategory | None = None,
        min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
        max_latency_ms: Annotated[float | None, Query(gt=0)] = None,
        source: Annotated[str | None, Query(max_length=64)] = None,
        telegram: bool | None = None,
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
        )

    @router.get("/configs/{protocol}", response_model=ConfigPage, tags=["configs"])
    def configs_by_protocol(
        protocol: Protocol,
        category: QualityCategory | None = None,
        min_score: Annotated[float | None, Query(ge=0, le=100)] = None,
        max_latency_ms: Annotated[float | None, Query(gt=0)] = None,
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

    app.include_router(router)

    if api.enable_dashboard and DASHBOARD_DIR.is_dir():
        app.mount("/dashboard", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")

        @app.get("/", include_in_schema=False)
        def index() -> RedirectResponse:
            return RedirectResponse(url="/dashboard/")

    return app
