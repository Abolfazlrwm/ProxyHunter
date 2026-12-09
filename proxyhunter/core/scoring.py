"""Configurable quality scoring.

The score (0-100) is a weighted average of five components computed over the most
recent ``history_window`` test runs:

* **success_rate** - Laplace-smoothed ratio of successful connection attempts
  ``(successes + 1) / (attempts + 2)``.
* **latency** - median of recent successful end-to-end latencies, mapped
  logarithmically from 1.0 (<= ``latency_excellent_ms``) to 0.0 (>= ``latency_max_ms``).
* **stability** - ``0.6 * run consistency + 0.4 * (1 - jitter/latency)``.
* **recency** - exponential decay since the last successful verification
  (``0.5 ** (hours / recency_half_life_hours)``).
* **validation** - depth of the latest successful verification (protocol=1.0,
  handshake=0.8, transport=0.6, tls=0.5, tcp=0.3).

A configuration that is not currently working is always ``offline`` with score 0.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from proxyhunter.core.config import ScoringSettings
from proxyhunter.core.models import QualityCategory, ValidationLevel
from proxyhunter.core.utils import ensure_utc, median

LEVEL_SCORES: dict[ValidationLevel, float] = {
    ValidationLevel.PROTOCOL: 1.0,
    ValidationLevel.HANDSHAKE: 0.8,
    ValidationLevel.TRANSPORT: 0.6,
    ValidationLevel.TLS: 0.5,
    ValidationLevel.TCP: 0.3,
    ValidationLevel.DNS: 0.0,
    ValidationLevel.SYNTAX: 0.0,
    ValidationLevel.NONE: 0.0,
}


@dataclass(frozen=True, slots=True)
class Sample:
    """One historical test run."""

    tested_at: datetime
    success: bool
    latency_ms: float | None = None
    jitter_ms: float | None = None
    level: ValidationLevel = ValidationLevel.NONE
    attempts: int = 1
    successes: int = 0


@dataclass(frozen=True, slots=True)
class ScoreBreakdown:
    """Score with its individual components (each 0..1)."""

    score: float
    category: QualityCategory
    success_rate: float = 0.0
    latency: float = 0.0
    stability: float = 0.0
    recency: float = 0.0
    validation: float = 0.0


OFFLINE_SCORE = ScoreBreakdown(0.0, QualityCategory.OFFLINE)


def _sample_time(sample: Sample) -> datetime:
    """Sort key: sample time as aware UTC (naive values are treated as UTC)."""
    return ensure_utc(sample.tested_at) or datetime.min.replace(tzinfo=UTC)


class QualityScorer:
    """Computes :class:`ScoreBreakdown` values from test history."""

    def __init__(self, settings: ScoringSettings) -> None:
        self.settings = settings

    def latency_component(self, latency_ms: float | None) -> float:
        """Map a latency to 0..1 on a logarithmic scale."""
        if latency_ms is None or latency_ms <= 0:
            return 0.0
        best = self.settings.latency_excellent_ms
        worst = self.settings.latency_max_ms
        if latency_ms <= best:
            return 1.0
        if latency_ms >= worst:
            return 0.0
        return 1.0 - (math.log(latency_ms) - math.log(best)) / (math.log(worst) - math.log(best))

    def categorize(self, score: float) -> QualityCategory:
        """Category for a working configuration with ``score``."""
        thresholds = self.settings.thresholds
        if score >= thresholds.excellent:
            return QualityCategory.EXCELLENT
        if score >= thresholds.good:
            return QualityCategory.GOOD
        if score >= thresholds.average:
            return QualityCategory.AVERAGE
        return QualityCategory.POOR

    def score(self, samples: Sequence[Sample], *, now: datetime, working: bool) -> ScoreBreakdown:
        """Score a configuration from its history (newest samples first or any order)."""
        if not working or not samples:
            return OFFLINE_SCORE
        window = sorted(samples, key=_sample_time, reverse=True)[: self.settings.history_window]
        successful = [sample for sample in window if sample.success]
        if not successful:
            return OFFLINE_SCORE

        attempts = sum(max(sample.attempts, 1) for sample in window)
        successes = sum(min(sample.successes, max(sample.attempts, 1)) for sample in window)
        success_rate = (successes + 1) / (attempts + 2)

        recent_latencies = [s.latency_ms for s in successful[:5] if s.latency_ms is not None]
        latency = self.latency_component(median(recent_latencies))

        consistency = len(successful) / len(window)
        jitter_ratios = [
            min(1.0, s.jitter_ms / s.latency_ms)
            for s in successful
            if s.jitter_ms is not None and s.latency_ms
        ]
        jitter_factor = 1.0 - (median(jitter_ratios) or 0.0)
        stability = 0.6 * consistency + 0.4 * jitter_factor

        last_success = ensure_utc(successful[0].tested_at)
        hours = max(0.0, (ensure_utc(now) - last_success).total_seconds() / 3600.0)  # type: ignore[operator]
        recency = 0.5 ** (hours / self.settings.recency_half_life_hours)

        validation = LEVEL_SCORES.get(successful[0].level, 0.0)

        weights = self.settings.weights
        total_weight = (
            weights.success_rate + weights.latency + weights.stability + weights.recency + weights.validation
        )
        value = (
            weights.success_rate * success_rate
            + weights.latency * latency
            + weights.stability * stability
            + weights.recency * recency
            + weights.validation * validation
        ) / total_weight
        score = round(100.0 * value, 2)
        return ScoreBreakdown(
            score=score,
            category=self.categorize(score),
            success_rate=round(success_rate, 4),
            latency=round(latency, 4),
            stability=round(stability, 4),
            recency=round(recency, 4),
            validation=round(validation, 4),
        )
