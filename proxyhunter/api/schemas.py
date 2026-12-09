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
    sources: list[str]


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


class ErrorOut(BaseModel):
    """Error payload."""

    detail: Any
