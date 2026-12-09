"""Secret redaction for logs, error messages and diagnostic reports.

Proxy share links embed credentials (UUIDs, passwords, MTProto secrets). They must
never appear in logs or diagnostics. :func:`redact` scrubs free-form text and is
applied by the logging filter to every record; :func:`safe_endpoint` produces a
credential-free ``scheme://host:port`` label for a URI.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

REDACTED = "***"

_SENSITIVE_QUERY_KEYS = (
    "secret",
    "pass",
    "password",
    "pwd",
    "passwd",
    "user",
    "username",
    "token",
    "access_token",
    "key",
    "auth",
    "pbk",
    "sid",
    "id",
    "uuid",
    "psk",
)

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # VMess links are base64 JSON blobs: hide entirely.
    (re.compile(r"(?i)\bvmess://[A-Za-z0-9+/=_\-]+"), f"vmess://{REDACTED}"),
    # Credentials in authority section: scheme://user:pass@host -> scheme://***@host
    (
        re.compile(
            r"(?i)\b((?:vless|trojan|ss|ssr|socks5?h?|socks|https?|hysteria2?|tuic|wireguard)://)"
            r"[^\s/@?#\"'<>]+@"
        ),
        rf"\1{REDACTED}@",
    ),
    # Legacy base64 shadowsocks links without '@'
    (re.compile(r"(?i)\b(ss|ssr)://[A-Za-z0-9+/=_\-]{16,}(?=[\s#\"'<>]|$)"), rf"\1://{REDACTED}"),
    # Sensitive query parameters (tg://proxy?secret=..., ?pass=..., ?token=...)
    (
        re.compile(r"(?i)([?&;](?:" + "|".join(_SENSITIVE_QUERY_KEYS) + r")=)[^&\s#\"'<>]+"),
        rf"\1{REDACTED}",
    ),
    # HTTP authorization schemes (must run before the generic key/value rule)
    (re.compile(r"(?i)\b(Bearer|Basic|token)\s+[A-Za-z0-9._~+/=\-]{8,}"), rf"\1 {REDACTED}"),
    # JSON / key-value secrets: "password": "x", password=x, secret: x
    (
        re.compile(
            r"(?i)(\"?(?:password|passwd|secret|token|api[_-]?key|authorization|uuid)\"?\s*[:=]\s*)"
            r"(\"[^\"]*\"|'[^']*'|[^\s,;}&]+)"
        ),
        rf"\1{REDACTED}",
    ),
    # GitHub tokens
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"), REDACTED),
    # Telegram bot tokens
    (re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{30,}\b"), REDACTED),
    # UUIDs (VMess / VLESS identities)
    (
        re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
        REDACTED,
    ),
    # Long hex strings (MTProto secrets are 32+ hex characters)
    (re.compile(r"\b(?:dd|ee)?[0-9a-fA-F]{32,}\b"), REDACTED),
]


def redact(text: object) -> str:
    """Return ``text`` with every known credential pattern replaced by ``***``."""
    if text is None:
        return ""
    result = str(text)
    if not result:
        return result
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def safe_endpoint(uri: str) -> str:
    """Return ``scheme://host:port`` for ``uri`` without any credential material.

    Falls back to a fully redacted string when the URI cannot be parsed (for example
    VMess links whose endpoint lives inside an encoded payload).
    """
    try:
        parts = urlsplit(uri.strip())
        scheme = parts.scheme.lower()
        if scheme in {"tg"} or (parts.hostname or "").lower() in {"t.me", "telegram.me"}:
            return f"{scheme}://{parts.hostname or ''}{parts.path}?{REDACTED}"
        host = parts.hostname
        port = parts.port
        if not scheme or not host or scheme == "vmess":
            return f"{scheme or 'unknown'}://{REDACTED}"
        host_part = f"[{host}]" if ":" in host else host
        return f"{scheme}://{host_part}:{port}" if port else f"{scheme}://{host_part}"
    except ValueError:
        return f"unparseable://{REDACTED}"


def safe_url(url: str) -> str:
    """``scheme://host[:port]/…`` - the path and query are elided.

    Subscription URLs often carry access tokens in their path, so error messages and
    logs only ever mention the host of a URL.
    """
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return f"unparseable-url://{REDACTED}"
    if not parts.scheme or not host:
        return f"unparseable-url://{REDACTED}"
    host_part = f"[{host}]" if ":" in host else host
    authority = f"{host_part}:{port}" if port else host_part
    has_path = bool(parts.path.strip("/") or parts.query)
    return f"{parts.scheme.lower()}://{authority}/{'…' if has_path else ''}"


def redact_mapping(data: dict[str, object]) -> dict[str, object]:
    """Redact values of a flat mapping (used for structured log fields)."""
    return {key: redact(value) if isinstance(value, str) else value for key, value in data.items()}


def describe_exception(exc: BaseException, *, max_length: int = 300) -> str:
    """Short, credential-free description of an exception for logs and the database."""
    message = str(exc).strip()
    name = type(exc).__name__
    if isinstance(exc, TimeoutError) and not message:
        message = "operation timed out"
    text = f"{name}: {redact(message)}" if message else name
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text
