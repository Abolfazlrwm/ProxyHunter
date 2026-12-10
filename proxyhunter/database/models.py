"""SQLAlchemy ORM models.

Only portable column types are used so the schema works on SQLite (default) and
PostgreSQL. Datetimes are stored as naive UTC and returned as aware UTC values.
Stored data is limited to what is needed to re-test and publish configurations:
no raw source documents, HTTP headers, tokens or resolved client addresses.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

SCHEMA_VERSION = 3  # see proxyhunter.database.migrations


class UTCDateTime(TypeDecorator[datetime]):
    """Stores naive UTC datetimes and returns timezone-aware UTC datetimes."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(UTC).replace(tzinfo=None)
        return value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base class."""


class SourceRecord(Base):
    """A configured source and its reliability statistics."""

    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    type: Mapped[str] = mapped_column(String(32))
    location: Mapped[str | None] = mapped_column(String(512), nullable=True)
    trust: Mapped[str] = mapped_column(String(16), default="community")
    publish: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    private: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, onupdate=_now)
    fetch_count: Mapped[int] = mapped_column(Integer, default=0)
    fetch_success_count: Mapped[int] = mapped_column(Integer, default=0)
    fetch_failure_count: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_fetch_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_config_count: Mapped[int] = mapped_column(Integer, default=0)
    last_invalid_count: Mapped[int] = mapped_column(Integer, default=0)
    # rejected candidates of the last successful fetch per category (no input data)
    last_rejected: Mapped[dict[str, int] | None] = mapped_column(JSON, nullable=True)
    total_configs_found: Mapped[int] = mapped_column(Integer, default=0)

    links: Mapped[list[ProxySourceLink]] = relationship(back_populates="source", cascade="all, delete-orphan")


class ProxyRecord(Base):
    """A unique proxy configuration."""

    __tablename__ = "proxies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # insert_sentinel: the unique, client-generated fingerprint lets SQLAlchemy batch the
    # INSERTs of new proxies (INSERT .. RETURNING id) on SQLite instead of one per row.
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True, insert_sentinel=True)
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer)
    uri: Mapped[str] = mapped_column(Text)
    remark: Mapped[str | None] = mapped_column(String(160), nullable=True)
    network: Mapped[str] = mapped_column(String(24), default="tcp")
    security: Mapped[str] = mapped_column(String(16), default="none")
    is_telegram: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    status_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)
    validation_level: Mapped[str | None] = mapped_column(String(16), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    last_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True, index=True)
    last_success_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    connect_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    jitter_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    throughput_kbps: Mapped[float | None] = mapped_column(Float, nullable=True)
    quality_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    quality_category: Mapped[str] = mapped_column(String(16), default="offline")
    check_count: Mapped[int] = mapped_column(Integer, default=0)
    success_count: Mapped[int] = mapped_column(Integer, default=0)
    failure_count: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    # schema v2
    failure_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    score_details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    telegram_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    links: Mapped[list[ProxySourceLink]] = relationship(back_populates="proxy", cascade="all, delete-orphan")
    results: Mapped[list[TestResultRecord]] = relationship(
        back_populates="proxy", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        Index("ix_proxies_status_score", "status", "quality_score"),
        Index("ix_proxies_protocol_status", "protocol", "status"),
    )


class ProxySourceLink(Base):
    """Many-to-many association between proxies and the sources listing them."""

    __tablename__ = "proxy_sources"

    proxy_id: Mapped[int] = mapped_column(ForeignKey("proxies.id", ondelete="CASCADE"), primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), primary_key=True)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now)
    seen_count: Mapped[int] = mapped_column(Integer, default=1)

    proxy: Mapped[ProxyRecord] = relationship(back_populates="links")
    source: Mapped[SourceRecord] = relationship(back_populates="links")


class TestResultRecord(Base):
    """Historical connectivity test result."""

    __test__ = False
    __tablename__ = "test_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    proxy_id: Mapped[int] = mapped_column(ForeignKey("proxies.id", ondelete="CASCADE"), index=True)
    tested_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)
    success: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16))
    stage: Mapped[str] = mapped_column(String(16))
    validation_level: Mapped[str] = mapped_column(String(16))
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    connect_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    jitter_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    throughput_kbps: Mapped[float | None] = mapped_column(Float, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    successes: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    failure_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)  # schema v2

    proxy: Mapped[ProxyRecord] = relationship(back_populates="results")

    __table_args__ = (
        Index("ix_test_results_proxy_time", "proxy_id", "tested_at"),
        Index("ix_test_results_failure_kind", "failure_kind"),
    )


class RunRecord(Base):
    """Pipeline run bookkeeping (collect / test / publish / run)."""

    __tablename__ = "runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)
    started_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=_now, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="running")
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class MetaRecord(Base):
    """Key/value metadata (schema version)."""

    __tablename__ = "meta"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))
