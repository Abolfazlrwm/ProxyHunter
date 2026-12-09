from __future__ import annotations

import pytest

from proxyhunter.core.exceptions import FetchError
from proxyhunter.core.ratelimit import KeyedRateLimiter, TokenBucket
from proxyhunter.core.retry import RetryPolicy, retry_async


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_token_bucket_burst_and_refill() -> None:
    clock = FakeClock()
    bucket = TokenBucket(rate=2, capacity=3, clock=clock)
    assert [bucket.try_acquire()[0] for _ in range(3)] == [True, True, True]
    allowed, retry_after = bucket.try_acquire()
    assert not allowed
    assert retry_after == pytest.approx(0.5)
    clock.now = 0.5
    assert bucket.try_acquire()[0]
    clock.now = 100
    assert bucket.tokens == pytest.approx(3)


def test_token_bucket_reservations_queue_fairly() -> None:
    clock = FakeClock()
    bucket = TokenBucket(rate=10, capacity=1, clock=clock)
    assert bucket.reserve() == 0
    assert bucket.reserve() == pytest.approx(0.1)
    assert bucket.reserve() == pytest.approx(0.2)


async def test_token_bucket_async_acquire_waits() -> None:
    import time

    bucket = TokenBucket(rate=50, capacity=1)
    started = time.perf_counter()
    for _ in range(4):
        await bucket.acquire()
    assert time.perf_counter() - started >= 0.05


def test_keyed_limiter_isolation_and_eviction() -> None:
    clock = FakeClock()
    limiter = KeyedRateLimiter(rate=1, capacity=1, max_keys=2, clock=clock)
    assert limiter.check("a").allowed
    assert not limiter.check("a").allowed
    assert limiter.check("b").allowed
    limiter.check("c")
    assert len(limiter) == 2
    decision = limiter.check("a")  # evicted -> fresh bucket
    assert decision.allowed
    assert decision.limit == 1


def test_invalid_bucket_parameters() -> None:
    with pytest.raises(ValueError):
        TokenBucket(rate=0, capacity=1)
    with pytest.raises(ValueError):
        TokenBucket(rate=1, capacity=0)


async def test_retry_succeeds_after_transient_failures() -> None:
    calls = 0
    delays: list[float] = []

    async def operation() -> str:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise FetchError("busy", retryable=True, retry_after=2.0)
        return "ok"

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    result = await retry_async(
        operation,
        RetryPolicy(attempts=3, base_delay=0.1, max_delay=5),
        should_retry=lambda exc: getattr(exc, "retryable", False),
        sleep=fake_sleep,
    )
    assert result == "ok"
    assert calls == 3
    assert all(delay >= 2.0 for delay in delays)  # Retry-After honoured


async def test_retry_stops_on_non_retryable_and_exhaustion() -> None:
    async def not_found() -> None:
        raise FetchError("HTTP 404", status=404)

    async def noop(_: float) -> None:
        return None

    with pytest.raises(FetchError):
        await retry_async(
            not_found,
            RetryPolicy(attempts=5),
            should_retry=lambda e: getattr(e, "retryable", False),
            sleep=noop,
        )

    attempts = 0

    async def always_busy() -> None:
        nonlocal attempts
        attempts += 1
        raise FetchError("busy", retryable=True)

    with pytest.raises(FetchError):
        await retry_async(always_busy, RetryPolicy(attempts=4), should_retry=lambda e: True, sleep=noop)
    assert attempts == 4


def test_retry_policy_delay_bounds() -> None:
    policy = RetryPolicy(attempts=5, base_delay=1, max_delay=4, jitter=False)
    assert [policy.delay_for(i) for i in range(1, 5)] == [1, 2, 4, 4]
    assert policy.delay_for(1, retry_after=100) == 4


@pytest.mark.parametrize(
    ("headers", "trust", "proxies", "expected"),
    [
        pytest.param([(b"x-forwarded-for", b"203.0.113.7")], False, 1, "192.0.2.10", id="not-trusted"),
        pytest.param(
            [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.7")], True, 1, "203.0.113.7", id="right-most"
        ),
        pytest.param(
            [(b"x-forwarded-for", b"6.6.6.6"), (b"x-forwarded-for", b"203.0.113.7, 198.51.100.1")],
            True,
            2,
            "203.0.113.7",
            id="two-proxies-two-headers",
        ),
        pytest.param([(b"x-forwarded-for", b"203.0.113.7")], True, 3, "203.0.113.7", id="short-chain"),
        pytest.param([(b"x-forwarded-for", b"203.0.113.7:4711")], True, 1, "203.0.113.7", id="ipv4-port"),
        pytest.param([(b"x-forwarded-for", b"[2001:db8::1]:443")], True, 1, "2001:db8::1", id="ipv6-port"),
        pytest.param([(b"x-forwarded-for", b"unknown")], True, 1, "192.0.2.10", id="garbage-falls-back"),
        pytest.param([(b"x-forwarded-for", b" , ")], True, 1, "192.0.2.10", id="empty-entries"),
        pytest.param([], True, 1, "192.0.2.10", id="no-header"),
    ],
)
def test_rate_limit_client_key(
    headers: list[tuple[bytes, bytes]], trust: bool, proxies: int, expected: str
) -> None:
    from proxyhunter.api.middleware import RateLimitMiddleware

    async def app(scope: object, receive: object, send: object) -> None:  # pragma: no cover - not called
        return None

    middleware = RateLimitMiddleware(
        app, limiter=KeyedRateLimiter(1, 1), trust_forwarded=trust, trusted_proxies=proxies
    )
    scope = {"type": "http", "path": "/api/v1/health", "client": ("192.0.2.10", 5555), "headers": headers}
    assert middleware.client_key(scope) == expected
    with pytest.raises(ValueError):
        RateLimitMiddleware(app, limiter=KeyedRateLimiter(1, 1), trusted_proxies=0)
