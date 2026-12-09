"""Token-bucket rate limiters for asyncio code and the HTTP API.

:class:`TokenBucket` uses *reservation* semantics: a caller atomically reserves a
token (the balance may go negative) and sleeps for exactly the time needed for the
balance to recover. This keeps fairness without locks in single-threaded asyncio
code while a small :class:`threading.Lock` makes it safe for thread pools too.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass


class TokenBucket:
    """Classic token bucket.

    Args:
        rate: Tokens added per second.
        capacity: Maximum burst size.
        clock: Monotonic clock (injectable for tests).
    """

    def __init__(self, rate: float, capacity: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        self.rate = float(rate)
        self.capacity = float(capacity)
        self._clock = clock
        self._tokens = float(capacity)
        self._updated = clock()
        self._lock = threading.Lock()

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._updated)
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
        self._updated = now

    @property
    def tokens(self) -> float:
        """Currently available tokens (may be negative while reservations are pending)."""
        with self._lock:
            self._refill(self._clock())
            return self._tokens

    def try_acquire(self, tokens: float = 1.0) -> tuple[bool, float]:
        """Take ``tokens`` if available.

        Returns:
            ``(allowed, retry_after_seconds)``; ``retry_after`` is ``0`` when allowed.
        """
        with self._lock:
            self._refill(self._clock())
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True, 0.0
            return False, (tokens - self._tokens) / self.rate

    def reserve(self, tokens: float = 1.0) -> float:
        """Reserve ``tokens`` and return how long the caller must wait before using them."""
        with self._lock:
            self._refill(self._clock())
            self._tokens -= tokens
            if self._tokens >= 0:
                return 0.0
            return -self._tokens / self.rate

    async def acquire(self, tokens: float = 1.0) -> None:
        """Wait until ``tokens`` are available (asyncio)."""
        delay = self.reserve(tokens)
        if delay > 0:
            await asyncio.sleep(delay)


@dataclass(slots=True)
class RateDecision:
    """Result of a keyed rate-limit check."""

    allowed: bool
    retry_after: float
    remaining: int
    limit: int


class KeyedRateLimiter:
    """A bounded collection of token buckets keyed by host, client IP, etc."""

    def __init__(
        self,
        rate: float,
        capacity: float,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate = rate
        self.capacity = capacity
        self.max_keys = max_keys
        self._clock = clock
        self._buckets: OrderedDict[str, TokenBucket] = OrderedDict()
        self._lock = threading.Lock()

    def _bucket(self, key: str) -> TokenBucket:
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = TokenBucket(self.rate, self.capacity, clock=self._clock)
                self._buckets[key] = bucket
                while len(self._buckets) > self.max_keys:
                    self._buckets.popitem(last=False)
            else:
                self._buckets.move_to_end(key)
            return bucket

    def check(self, key: str, tokens: float = 1.0) -> RateDecision:
        """Non-blocking check used by the HTTP API middleware."""
        bucket = self._bucket(key)
        allowed, retry_after = bucket.try_acquire(tokens)
        remaining = max(0, int(bucket.tokens))
        return RateDecision(allowed, retry_after, remaining, int(self.capacity))

    async def acquire(self, key: str, tokens: float = 1.0) -> None:
        """Wait for a token for ``key`` (asyncio)."""
        await self._bucket(key).acquire(tokens)

    def __len__(self) -> int:
        return len(self._buckets)
