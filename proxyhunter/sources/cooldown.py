"""Cooldown for sources that keep failing.

A source that failed ``after`` times in a row is paused instead of being fetched on
every run: the pause starts at ``base`` and doubles with every further failure, up to
``cap``. The first fetch after the pause decides - success resets the failure counter,
another failure lengthens the next pause. Explicitly requested collections
(``collect --source NAME``) ignore the cooldown.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from proxyhunter.core.config import CollectionSettings
from proxyhunter.core.utils import ensure_utc

_MAX_DOUBLINGS = 16


@dataclass(frozen=True, slots=True)
class SourceCooldown:
    """Exponential pause for repeatedly failing sources."""

    after: int = 3
    base: timedelta = timedelta(hours=6)
    cap: timedelta = timedelta(hours=48)

    @classmethod
    def from_settings(cls, settings: CollectionSettings) -> SourceCooldown:
        """Build the policy from ``collection.failure_cooldown_*`` settings."""
        return cls(
            after=settings.failure_cooldown_after,
            base=timedelta(hours=settings.failure_cooldown_hours),
            cap=timedelta(hours=settings.failure_cooldown_max_hours),
        )

    @property
    def enabled(self) -> bool:
        """Whether failing sources are ever paused."""
        return self.after > 0 and self.base > timedelta(0) and self.cap > timedelta(0)

    def pause(self, consecutive_failures: int) -> timedelta | None:
        """Length of the pause after ``consecutive_failures`` failures (``None``: no pause)."""
        if not self.enabled or consecutive_failures < self.after:
            return None
        doublings = min(consecutive_failures - self.after, _MAX_DOUBLINGS)
        return min(self.base * (2**doublings), self.cap)

    def until(self, consecutive_failures: int, last_fetch_at: datetime | None) -> datetime | None:
        """End of the pause that follows the latest fetch, if one applies."""
        pause = self.pause(consecutive_failures)
        last = ensure_utc(last_fetch_at)
        if pause is None or last is None:
            return None
        return last + pause

    def active_until(
        self, consecutive_failures: int, last_fetch_at: datetime | None, now: datetime
    ) -> datetime | None:
        """End of the pause if the source is paused at ``now``, else ``None``."""
        until = self.until(consecutive_failures, last_fetch_at)
        return until if until is not None and until > now else None
