"""Pydantic response models for the REST API."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from proxyhunter.core.models import Protocol, ProxyStatus, QualityCategory


class SortField(StrEnum):
    """Sortable fields for configuration listings."""

    SCORE = "score"
    LATENCY = "latency"
    LAST_CHECKED = "last_checked"
    FIRST_SEEN = "first_seen"


class SortOrder(StrEnum):
    """Sort direction."""

    ASC = "asc"
    DESC = "desc"


class ListedStatus(StrEnum):
    """Statuses that may be listed through the API (failed configs are never exposed)."""

    WORKING = "working"
    PENDING = "pending"


class ConfigOut(BaseModel):
    """A published configuration."""

    id: str = Field(description="first 16 hex characters of the configuration fingerprint")
    protocol: Protocol
    uri: str | None = Field(
        default=None, description="share link (omitted when api.expose_config_uris is false)"
    )
    host: str
    port: int
    network: str
    security: str
    telegram: bool
    status: ProxyStatus
    quality_score: float
    quality_category: QualityCategory
    validation_level: str | None
    latency_ms: float | None
    jitter_ms: float | None
    throughput_kbps: float | None
    first_seen_at: datetime | None
    last_checked_at: datetime | None
    last_success_at: datetime | None
    sources: list[str] = Field(description="public sources listing the configuration (never private ones)")
    confidence: str | None = Field(default=None, description="confidence of the score: low, medium or high")


class ConfigPage(BaseModel):
    """Paginated list of configurations."""

    items: list[ConfigOut]
    total: int
    page: int
    page_size: int
    pages: int


class TelegramProxyOut(BaseModel):
    """A working Telegram proxy."""

    id: str
    type: str = Field(description="mtproto or socks5")
    link: str | None
    host: str
    port: int
    secret_type: str | None = Field(default=None, description="simple, secure or fake_tls (MTProto only)")
    latency_ms: float | None
    quality_score: float
    quality_category: QualityCategory
    last_checked_at: datetime | None
    last_success_at: datetime | None
    sources: list[str]


class TelegramPage(BaseModel):
    """Paginated list of Telegram proxies."""

    items: list[TelegramProxyOut]
    total: int
    page: int
    page_size: int
    pages: int


class HealthOut(BaseModel):
    """Service health."""

    status: str
    version: str
    database: bool
    time: datetime
    last_collection_at: str | None
    last_test_at: str | None


class ReadyOut(BaseModel):
    """Readiness: database reachable and its schema at the version this code expects."""

    status: str  # "ready" | "not_ready"
    database: bool
    schema_version: int | None
    expected_schema_version: int
    reason: str | None = None


class ScoreComponentOut(BaseModel):
    """One score component: value in 0..1, normalised weight and contributed points."""

    value: float
    weight: float
    points: float


class ScoreExplanationOut(BaseModel):
    """How a quality score was computed (component points add up to the score)."""

    model: int
    score: float
    category: str
    confidence: str | None = None
    samples: int = 0
    computed_at: str | None = None
    components: dict[str, ScoreComponentOut] | None = None
    expiry_factor: float | None = None
    reason: str | None = None


class HistoryPointOut(BaseModel):
    """One historical connectivity test (no error text or addresses are exposed)."""

    tested_at: datetime
    success: bool
    stage: str
    validation_level: str
    failure_kind: str | None
    latency_ms: float | None
    jitter_ms: float | None
    attempts: int
    successes: int


class ProxyDetailOut(ConfigOut):
    """A configuration with its score explanation and recent test history."""

    failure_kind: str | None = Field(description="why the latest test failed (null while working)")
    telegram_verified: bool = Field(description="the latest success came from a Telegram data-center check")
    expires_at: datetime | None
    check_count: int
    success_count: int
    score: ScoreExplanationOut | None
    history: list[HistoryPointOut]
    disclaimer: str


class RunStatusOut(BaseModel):
    """Most recent run of a pipeline stage (counts only)."""

    kind: str
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    summary: dict[str, Any]


class StatusOut(BaseModel):
    """Collection, validation and publication status."""

    version: str
    schema_version: int | None
    totals: dict[str, int]
    collection: RunStatusOut | None
    validation: RunStatusOut | None
    publication: RunStatusOut | None


class ErrorOut(BaseModel):
    """Error payload."""

    detail: Any
