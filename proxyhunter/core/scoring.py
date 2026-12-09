"""Transparent, configurable quality scoring (model v2).

The score (0-100) is a weighted average of six components, each in ``0..1``, computed
over the most recent ``history_window`` test runs, multiplied by an expiry factor:

* **success_rate** - recent availability: Laplace-smoothed ratio of successful
  connection attempts ``(successes + 1) / (attempts + 2)``.
* **latency** - median of recent successful end-to-end latencies, mapped
  logarithmically from 1.0 (<= ``latency_excellent_ms``) to 0.0 (>= ``latency_max_ms``).
* **stability** - ``0.6 * run consistency + 0.4 * (1 - jitter/latency)``.
* **recency** - exponential decay since the last successful verification
  (``0.5 ** (hours / recency_half_life_hours)``).
* **validation** - depth of the latest successful verification (protocol=1.0,
  handshake=0.8, transport=0.6, tls=0.5, tcp=0.3).
* **reliability** - historical reliability over the configuration's whole life:
  ``(successful runs + 1) / (runs + 2)``.

``expiry_factor`` is 1.0 unless the source announced an expiry date within
``expiry_warning_hours``; it then fades linearly to 0.5 at the expiry time.

Every score comes with an explanation (:meth:`ScoreBreakdown.explain`): the points each
component contributed (they add up to the score) and a **confidence** level derived
from how many runs back the score and how fresh the last check is.

A configuration that is not currently working is always ``offline`` with score 0. A
score describes reachability and performance only; it says nothing about the privacy,
anonymity or security of a proxy.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from proxyhunter.core.config import ScoringSettings
from proxyhunter.core.models import QualityCategory, ValidationLevel
from proxyhunter.core.utils import ensure_utc, isoformat, median

MODEL_VERSION = 2
COMPONENTS = ("success_rate", "latency", "stability", "recency", "validation", "reliability")
DISCLAIMER = "Measures reachability and performance only; not an indication of privacy or security."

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


class Confidence:
    """Confidence levels attached to a score."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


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
    """Score with its individual components (each 0..1) and how it was derived."""

    score: float
    category: QualityCategory
    success_rate: float = 0.0
    latency: float = 0.0
    stability: float = 0.0
    recency: float = 0.0
    validation: float = 0.0
    reliability: float = 0.0
    expiry_factor: float = 1.0
    confidence: str = Confidence.LOW
    samples: int = 0
    weights: dict[str, float] = field(default_factory=dict)

    def components(self) -> dict[str, float]:
        """Component values keyed by name."""
        return {name: getattr(self, name) for name in COMPONENTS}

    def explain(self, *, computed_at: datetime | None = None) -> dict[str, Any]:
        """JSON-friendly explanation; component ``points`` add up to ``score``."""
        explanation: dict[str, Any] = {
            "model": MODEL_VERSION,
            "score": self.score,
            "category": self.category.value,
            "confidence": self.confidence,
            "samples": self.samples,
        }
        if computed_at is not None:
            explanation["computed_at"] = isoformat(computed_at)
        if self.category is QualityCategory.OFFLINE:
            explanation["reason"] = (
                "the latest connectivity test failed or the configuration was never verified"
            )
            return explanation
        total = sum(self.weights.values()) or 1.0
        explanation["components"] = {
            name: {
                "value": value,
                "weight": round(self.weights.get(name, 0.0) / total, 4),
                "points": round(100.0 * self.weights.get(name, 0.0) / total * value * self.expiry_factor, 2),
            }
            for name, value in self.components().items()
        }
        explanation["expiry_factor"] = self.expiry_factor
        return explanation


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

    def expiry_factor(self, expires_at: datetime | None, now: datetime) -> float:
        """1.0, fading linearly to 0.5 during the last ``expiry_warning_hours`` before expiry."""
        expires = ensure_utc(expires_at)
        warning = self.settings.expiry_warning_hours
        if expires is None or warning <= 0:
            return 1.0
        hours_left = (expires - ensure_utc(now)).total_seconds() / 3600.0  # type: ignore[operator]
        if hours_left >= warning:
            return 1.0
        return round(0.5 + 0.5 * max(0.0, hours_left) / warning, 4)

    def confidence(self, samples: int, last_check: datetime | None, now: datetime) -> str:
        """``high`` / ``medium`` / ``low`` from the number of runs and the age of the last one."""
        settings = self.settings
        if samples >= settings.confidence_high_samples:
            level = 2
        elif samples >= settings.confidence_medium_samples:
            level = 1
        else:
            level = 0
        last = ensure_utc(last_check)
        if last is not None:
            age_hours = (ensure_utc(now) - last).total_seconds() / 3600.0  # type: ignore[operator]
            if age_hours > settings.confidence_max_age_hours:
                level = max(0, level - 1)
        return (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)[level]

    def score(
        self,
        samples: Sequence[Sample],
        *,
        now: datetime,
        working: bool,
        lifetime: tuple[int, int] | None = None,
        expires_at: datetime | None = None,
    ) -> ScoreBreakdown:
        """Score a configuration from its history (samples in any order).

        Args:
            samples: Recent test runs.
            now: Reference time.
            working: Whether the latest test succeeded.
            lifetime: ``(successful runs, total runs)`` over the configuration's whole
                life; defaults to the window when unknown.
            expires_at: Expiry announced by the source, if any.
        """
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

        good_runs, runs = lifetime if lifetime is not None else (len(successful), len(window))
        runs = max(runs, len(window))
        good_runs = min(max(good_runs, len(successful)), runs)
        reliability = (good_runs + 1) / (runs + 2)

        values = {
            "success_rate": round(success_rate, 4),
            "latency": round(latency, 4),
            "stability": round(stability, 4),
            "recency": round(recency, 4),
            "validation": round(validation, 4),
            "reliability": round(reliability, 4),
        }
        weights = self.settings.weights.as_dict()
        total_weight = sum(weights.values())
        factor = self.expiry_factor(expires_at, now)
        value = sum(weights[name] * values[name] for name in COMPONENTS) / total_weight
        score = round(100.0 * value * factor, 2)
        return ScoreBreakdown(
            score=score,
            category=self.categorize(score),
            expiry_factor=factor,
            confidence=self.confidence(len(window), window[0].tested_at, now),
            samples=len(window),
            weights=weights,
            **values,
        )
