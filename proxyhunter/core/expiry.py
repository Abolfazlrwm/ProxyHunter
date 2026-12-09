"""Expiration detection.

Two sources of information are used:

* ``Subscription-Userinfo`` response headers sent by subscription panels
  (``upload=..; download=..; total=..; expire=<unix time>``) - authoritative.
* Dates written in remarks such as ``exp: 2025-01-31`` - heuristic; only explicit
  ``exp``/``expire``/``valid until`` keywords followed by an ISO-like date are used.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

_REMARK_DATE_RE = re.compile(
    r"(?i)\b(?:exp(?:ire[sd]?|iry|iration)?|valid\s+until|until)\b\s*[:=\-]?\s*"
    r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})"
)


def parse_subscription_userinfo(value: str | None) -> dict[str, int]:
    """Parse a ``Subscription-Userinfo`` header into integer fields."""
    result: dict[str, int] = {}
    if not value:
        return result
    for part in value.split(";"):
        key, sep, raw = part.strip().partition("=")
        if not sep:
            continue
        try:
            result[key.strip().lower()] = int(float(raw.strip()))
        except ValueError:
            continue
    return result


def expiry_from_userinfo(value: str | None) -> datetime | None:
    """Expiration timestamp announced by a subscription, if any."""
    expire = parse_subscription_userinfo(value).get("expire")
    if not expire or expire <= 0:
        return None
    try:
        return datetime.fromtimestamp(expire, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def expiry_from_remark(remark: str | None) -> datetime | None:
    """Expiration date explicitly written in a remark, if any (end of that day, UTC)."""
    if not remark:
        return None
    match = _REMARK_DATE_RE.search(remark)
    if not match:
        return None
    year, month, day = (int(group) for group in match.groups())
    try:
        return datetime(year, month, day, 23, 59, 59, tzinfo=UTC)
    except ValueError:
        return None
