"""Small, dependency-free helpers shared by several modules."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime

_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=_\-\s]+$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e]")


def utcnow() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)


def ensure_utc(value: datetime | None) -> datetime | None:
    """Return ``value`` as an aware UTC datetime (naive values are assumed to be UTC)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def isoformat(value: datetime | None) -> str | None:
    """Serialise a datetime as an ISO-8601 UTC string with a ``Z`` suffix."""
    value = ensure_utc(value)
    if value is None:
        return None
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def b64decode_any(data: str | bytes) -> bytes:
    """Decode standard or URL-safe base64, tolerating whitespace and missing padding.

    Raises:
        ValueError: if ``data`` is not valid base64.
    """
    text = data.decode("ascii", errors="strict") if isinstance(data, bytes) else data
    text = re.sub(r"\s+", "", text)
    if not text:
        raise ValueError("empty base64 payload")
    text = text.replace("-", "+").replace("_", "/")
    text = text.rstrip("=")
    text += "=" * (-len(text) % 4)
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64 payload: {exc}") from exc


def b64decode_text(data: str) -> str:
    """Decode base64 into UTF-8 text (invalid sequences are replaced)."""
    return b64decode_any(data).decode("utf-8", errors="replace")


def b64encode_text(text: str, *, urlsafe: bool = False, padding: bool = True) -> str:
    """Encode UTF-8 text as base64."""
    raw = text.encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
    result = encoded.decode("ascii")
    return result if padding else result.rstrip("=")


def looks_like_base64(text: str, *, min_length: int = 16) -> bool:
    """Heuristically decide whether ``text`` is a base64 blob (not a URI list)."""
    stripped = text.strip()
    if len(stripped) < min_length or "://" in stripped:
        return False
    return bool(_BASE64_RE.match(stripped))


def sanitize_text(value: str | None, *, max_length: int = 120) -> str:
    """Remove control characters, normalise whitespace and truncate untrusted text."""
    if not value:
        return ""
    text = unicodedata.normalize("NFC", value)
    text = _CONTROL_CHARS_RE.sub("", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_length:
        text = text[: max_length - 1].rstrip() + "\u2026"
    return text


def truncate(value: str, max_length: int) -> str:
    """Truncate ``value`` to ``max_length`` characters, appending an ellipsis if cut."""
    if len(value) <= max_length:
        return value
    return value[: max(0, max_length - 3)] + "..."


def chunked[T](items: Iterable[T], size: int) -> Iterator[list[T]]:
    """Yield successive lists of at most ``size`` items."""
    if size <= 0:
        raise ValueError("size must be positive")
    batch: list[T] = []
    for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def median(values: Iterable[float]) -> float | None:
    """Return the median of ``values`` or ``None`` for an empty input."""
    ordered = sorted(values)
    if not ordered:
        return None
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def pstdev(values: Iterable[float]) -> float | None:
    """Population standard deviation, ``None`` for fewer than two values."""
    data = list(values)
    if len(data) < 2:
        return None
    mean = sum(data) / len(data)
    return (sum((x - mean) ** 2 for x in data) / len(data)) ** 0.5
