"""Aggregated statistics used by ``statistics.json``, the API and the dashboard.

The output intentionally contains no share links, credentials or secrets.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from proxyhunter import __version__
from proxyhunter.core.config import Settings
from proxyhunter.core.models import Protocol, ProxyStatus, QualityCategory
from proxyhunter.core.utils import isoformat, median, utcnow
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.sources.cooldown import SourceCooldown


def _iso_fields(row: dict[str, Any]) -> dict[str, Any]:
    return {key: isoformat(value) if isinstance(value, datetime) else value for key, value in row.items()}


class StatisticsService:
    """Builds the statistics document from the repository."""

    def __init__(
        self,
        repository: ProxyRepository,
        *,
        history_days: int = 30,
        cooldown: SourceCooldown | None = None,
    ) -> None:
        self.repository = repository
        self.history_days = history_days
        self.cooldown = cooldown or SourceCooldown()

    @classmethod
    def for_settings(cls, repository: ProxyRepository, settings: Settings) -> StatisticsService:
        """Service using the history retention and source cooldown of ``settings``."""
        return cls(
            repository,
            history_days=settings.database.history_retention_days,
            cooldown=SourceCooldown.from_settings(settings.collection),
        )

    def compute(self, now: datetime | None = None) -> dict[str, Any]:
        """Return the complete statistics document."""
        now = now or utcnow()
        counts = self.repository.count_by_status()
        totals = {status.value: counts.get(status.value, 0) for status in ProxyStatus}
        totals["reachable"] = int(counts.get("reachable", 0))
        totals["discovered"] = sum(counts.values())

        latencies = self.repository.working_latencies()
        telegram_rows = self.repository.protocol_breakdown(telegram_only=True)
        telegram_latencies = self.repository.working_latencies(telegram_only=True)
        quality = self.repository.quality_distribution()

        sources = []
        private_sources = 0
        for row in self.repository.source_rows():
            if not row["enabled"] and not row["fetch_count"]:
                continue  # configured-but-unused examples are not part of the public statistics
            if row.pop("private", False):
                private_sources += 1  # private sources are only ever reported as a count
                continue
            fetches = row["fetch_count"]
            row["fetch_success_rate"] = round(row["fetch_success_count"] / fetches, 4) if fetches else None
            row["cooldown_until"] = (
                self.cooldown.active_until(row["consecutive_failures"], row["last_fetch_at"], now)
                if row["enabled"]
                else None
            )
            row["reliability"] = round(row["working"] / row["configs"], 4) if row["configs"] else None
            if row.get("type") == "file":
                row.pop("location", None)  # local paths are not useful (or appropriate) to publish
            sources.append(_iso_fields(row))

        last_collection = self.repository.last_run(["collect", "run"])
        last_test = self.repository.last_run(["test", "run"])
        failures_by_protocol = self.repository.failure_breakdown()
        failure_totals: dict[str, int] = {}
        for kinds in failures_by_protocol.values():
            for kind, count in kinds.items():
                failure_totals[kind] = failure_totals.get(kind, 0) + count
        return {
            "generated_at": isoformat(now),
            "version": __version__,
            "totals": totals,
            "average_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
            "median_latency_ms": round(median(latencies) or 0.0, 1) if latencies else None,
            "protocols": self.repository.protocol_breakdown(),
            "failures": {
                "total": dict(sorted(failure_totals.items())),
                "by_protocol": failures_by_protocol,
            },
            "quality": {
                category.value: quality.get(category.value, 0)
                for category in QualityCategory
                if category is not QualityCategory.OFFLINE
            },
            "telegram": {
                "total": sum(row["total"] for row in telegram_rows),
                "working": sum(row["working"] for row in telegram_rows),
                "mtproto": next(
                    (row for row in telegram_rows if row["protocol"] == Protocol.MTPROTO.value),
                    {
                        "protocol": Protocol.MTPROTO.value,
                        "total": 0,
                        "working": 0,
                        "average_latency_ms": None,
                    },
                ),
                "socks5": next(
                    (row for row in telegram_rows if row["protocol"] == Protocol.SOCKS5.value),
                    {"protocol": Protocol.SOCKS5.value, "total": 0, "working": 0, "average_latency_ms": None},
                ),
                "average_latency_ms": round(sum(telegram_latencies) / len(telegram_latencies), 1)
                if telegram_latencies
                else None,
            },
            "sources": sources,
            "private_sources": private_sources,
            "last_collection_at": isoformat(last_collection["finished_at"]) if last_collection else None,
            "last_test_at": isoformat(last_test["finished_at"]) if last_test else None,
            "history": self.repository.history(self.history_days, now=now),
        }
