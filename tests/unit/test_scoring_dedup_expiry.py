from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from proxyhunter.core.config import ScoringSettings
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.expiry import expiry_from_remark, expiry_from_userinfo, parse_subscription_userinfo
from proxyhunter.core.models import QualityCategory, ValidationLevel
from proxyhunter.core.scoring import QualityScorer, Sample
from proxyhunter.protocols.registry import ProtocolRegistry

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


def sample(
    hours_ago: float,
    success: bool = True,
    latency: float | None = 200,
    jitter: float | None = 5,
    level: ValidationLevel = ValidationLevel.PROTOCOL,
    attempts: int = 3,
    successes: int | None = None,
) -> Sample:
    return Sample(
        tested_at=NOW - timedelta(hours=hours_ago),
        success=success,
        latency_ms=latency if success else None,
        jitter_ms=jitter if success else None,
        level=level if success else ValidationLevel.TCP,
        attempts=attempts,
        successes=(attempts if success else 0) if successes is None else successes,
    )


@pytest.fixture
def scorer() -> QualityScorer:
    return QualityScorer(ScoringSettings())


def test_offline_is_zero(scorer: QualityScorer) -> None:
    assert scorer.score([sample(1)], now=NOW, working=False).category is QualityCategory.OFFLINE
    assert scorer.score([], now=NOW, working=True).score == 0


def test_perfect_history_is_excellent(scorer: QualityScorer) -> None:
    result = scorer.score([sample(h) for h in range(10)], now=NOW, working=True)
    assert result.category is QualityCategory.EXCELLENT
    assert result.score > 90
    assert result.latency == 1.0
    assert result.validation == 1.0


def test_latency_reduces_score(scorer: QualityScorer) -> None:
    fast = scorer.score([sample(0, latency=200)], now=NOW, working=True)
    slow = scorer.score([sample(0, latency=3000)], now=NOW, working=True)
    assert slow.score < fast.score
    assert scorer.latency_component(300) == 1.0
    assert scorer.latency_component(5000) == 0.0
    assert 0 < scorer.latency_component(1200) < 1


def test_unstable_history_reduces_score(scorer: QualityScorer) -> None:
    stable = scorer.score([sample(h) for h in range(6)], now=NOW, working=True)
    flaky_history = [sample(h, success=h % 2 == 0, jitter=150) for h in range(6)]
    flaky = scorer.score(flaky_history, now=NOW, working=True)
    assert flaky.stability < stable.stability
    assert flaky.success_rate < stable.success_rate
    assert flaky.score < stable.score


def test_recency_decay(scorer: QualityScorer) -> None:
    fresh = scorer.score([sample(0)], now=NOW, working=True)
    stale = scorer.score([sample(48)], now=NOW, working=True)
    assert fresh.recency == pytest.approx(1.0)
    assert stale.recency == pytest.approx(0.25)
    assert stale.score < fresh.score


def test_partial_validation_scores_lower(scorer: QualityScorer) -> None:
    full = scorer.score([sample(0)], now=NOW, working=True)
    tls_only = scorer.score([sample(0, level=ValidationLevel.TLS)], now=NOW, working=True)
    assert tls_only.validation == 0.5
    assert tls_only.score < full.score


def test_categories_follow_thresholds() -> None:
    scorer = QualityScorer(
        ScoringSettings.model_validate({"thresholds": {"excellent": 90, "good": 70, "average": 50}})
    )
    assert scorer.categorize(95) is QualityCategory.EXCELLENT
    assert scorer.categorize(75) is QualityCategory.GOOD
    assert scorer.categorize(55) is QualityCategory.AVERAGE
    assert scorer.categorize(10) is QualityCategory.POOR


def test_custom_weights() -> None:
    latency_only = QualityScorer(
        ScoringSettings.model_validate(
            {
                "weights": {
                    "success_rate": 0,
                    "latency": 1,
                    "stability": 0,
                    "recency": 0,
                    "validation": 0,
                    "reliability": 0,
                }
            }
        )
    )
    assert latency_only.score([sample(0, latency=200)], now=NOW, working=True).score == 100.0


def test_deduplicator_merges_sources(registry: ProtocolRegistry) -> None:
    dedup = Deduplicator(registry)
    first = registry.parse("socks5://1.2.3.4:1080#a")
    second = registry.parse("tg://socks?server=1.2.3.4&port=1080")
    expiry = NOW + timedelta(days=3)
    assert dedup.add(first, "list-a", NOW)
    assert not dedup.add(second, "tg-channel", NOW, expiry)
    (item,) = dedup.results()
    assert item.sources == {"list-a", "tg-channel"}
    assert item.config.is_telegram
    assert item.expires_at == expiry
    assert dedup.duplicates == 1
    assert item.uri.startswith("socks5://1.2.3.4:1080")


def test_subscription_userinfo() -> None:
    header = "upload=455727941; download=6174315083; total=1073741824000; expire=1767225600"
    assert parse_subscription_userinfo(header)["total"] == 1073741824000
    assert expiry_from_userinfo(header) == datetime(2026, 1, 1, tzinfo=UTC)
    assert expiry_from_userinfo("upload=1; expire=0") is None
    assert expiry_from_userinfo(None) is None


def test_expiry_from_remark() -> None:
    assert expiry_from_remark("DE | exp: 2026-02-03 | fast") == datetime(2026, 2, 3, 23, 59, 59, tzinfo=UTC)
    assert expiry_from_remark("Expires 2026/12/31") is not None
    assert expiry_from_remark("valid until 2026.5.4") == datetime(2026, 5, 4, 23, 59, 59, tzinfo=UTC)
    assert expiry_from_remark("node 2026-02-03") is None  # no keyword -> not treated as expiry
    assert expiry_from_remark("exp 2026-13-40") is None


def test_explanation_points_add_up_to_the_score() -> None:
    scorer = QualityScorer(ScoringSettings())
    history = [sample(hours) for hours in (0, 1, 2)] + [sample(3, success=False)]
    breakdown = scorer.score(history, now=NOW, working=True, lifetime=(8, 10))
    explanation = breakdown.explain(computed_at=NOW)
    points = sum(component["points"] for component in explanation["components"].values())
    assert abs(points - breakdown.score) <= 0.05
    assert explanation["model"] == 2 and explanation["score"] == breakdown.score
    assert set(explanation["components"]) == {
        "success_rate",
        "latency",
        "stability",
        "recency",
        "validation",
        "reliability",
    }
    assert abs(sum(c["weight"] for c in explanation["components"].values()) - 1.0) < 0.001
    assert explanation["computed_at"].startswith("2026-01-15T12:00")
    offline = scorer.score([sample(0, success=False)], now=NOW, working=False).explain()
    assert offline["category"] == "offline" and "components" not in offline and offline["reason"]


def test_reliability_uses_lifetime_history() -> None:
    scorer = QualityScorer(ScoringSettings())
    history = [sample(0), sample(1)]
    reliable = scorer.score(history, now=NOW, working=True, lifetime=(40, 40))
    flaky = scorer.score(history, now=NOW, working=True, lifetime=(10, 40))
    assert reliable.reliability > 0.95 and flaky.reliability < 0.3
    assert reliable.score > flaky.score
    unknown = scorer.score(history, now=NOW, working=True)  # defaults to the window
    assert unknown.reliability == round(3 / 4, 4)


def test_confidence_levels() -> None:
    scorer = QualityScorer(ScoringSettings())
    assert scorer.score([sample(0)], now=NOW, working=True).confidence == "low"
    assert scorer.score([sample(0), sample(1)], now=NOW, working=True).confidence == "medium"
    five = [sample(hours) for hours in range(5)]
    assert scorer.score(five, now=NOW, working=True).confidence == "high"
    stale = [sample(hours + 30) for hours in range(5)]
    assert scorer.score(stale, now=NOW, working=True).confidence == "medium"  # last check > 24 h ago


def test_expiry_factor_fades_scores_before_expiry() -> None:
    scorer = QualityScorer(ScoringSettings(expiry_warning_hours=72))
    history = [sample(0), sample(1)]
    base = scorer.score(history, now=NOW, working=True)
    soon = scorer.score(history, now=NOW, working=True, expires_at=NOW + timedelta(hours=36))
    assert soon.expiry_factor == 0.75 and soon.score == pytest.approx(base.score * 0.75, abs=0.02)
    assert scorer.expiry_factor(NOW + timedelta(days=10), NOW) == 1.0
    assert scorer.expiry_factor(NOW - timedelta(hours=1), NOW) == 0.5
    assert scorer.expiry_factor(None, NOW) == 1.0
