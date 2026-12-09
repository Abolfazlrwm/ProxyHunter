"""Retry helper with exponential backoff and full jitter."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Retry configuration.

    Attributes:
        attempts: Total attempts including the first one.
        base_delay: Initial backoff in seconds.
        max_delay: Upper bound for a single backoff.
        jitter: Apply "full jitter" (uniform between 0 and the computed delay).
    """

    attempts: int = 3
    base_delay: float = 1.0
    max_delay: float = 30.0
    jitter: bool = True

    def delay_for(self, attempt: int, retry_after: float | None = None) -> float:
        """Backoff before attempt ``attempt + 1`` (``attempt`` starts at 1)."""
        computed = min(self.max_delay, self.base_delay * (2 ** (attempt - 1)))
        if self.jitter:
            computed = random.uniform(0, computed)
        if retry_after is not None:
            computed = max(computed, min(retry_after, self.max_delay))
        return computed


async def retry_async[T](
    operation: Callable[[], Awaitable[T]],
    policy: RetryPolicy,
    *,
    should_retry: Callable[[BaseException], bool],
    on_retry: Callable[[int, BaseException, float], None] | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> T:
    """Run ``operation`` until it succeeds, retrying failures accepted by ``should_retry``.

    The ``retry_after`` attribute of an exception (if present) is honoured, capped at
    ``policy.max_delay``. Non-retryable exceptions propagate immediately.
    """
    attempt = 1
    while True:
        try:
            return await operation()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if attempt >= policy.attempts or not should_retry(exc):
                raise
            delay = policy.delay_for(attempt, getattr(exc, "retry_after", None))
            if on_retry is not None:
                on_retry(attempt, exc, delay)
            await sleep(delay)
            attempt += 1
