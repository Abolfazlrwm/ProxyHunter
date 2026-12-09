"""Pure ASGI middleware: per-client rate limiting and security headers."""

from __future__ import annotations

import json
import math
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from proxyhunter.core.ratelimit import KeyedRateLimiter

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

_DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'none'"
)


class RateLimitMiddleware:
    """Token bucket rate limiting per client IP for paths under ``path_prefix``.

    Responds with ``429 Too Many Requests`` and ``Retry-After`` when exceeded and adds
    ``X-RateLimit-Limit`` / ``X-RateLimit-Remaining`` headers to allowed responses.
    ``X-Forwarded-For`` is only honoured when ``trust_forwarded`` is enabled (use it
    exclusively behind a trusted reverse proxy).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        limiter: KeyedRateLimiter,
        trust_forwarded: bool = False,
        path_prefix: str = "/api/",
    ) -> None:
        self.app = app
        self.limiter = limiter
        self.trust_forwarded = trust_forwarded
        self.path_prefix = path_prefix

    def client_key(self, scope: Scope) -> str:
        """Identify the client for rate limiting."""
        if self.trust_forwarded:
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-for":
                    first = value.decode("latin-1").split(",")[0].strip()
                    if first:
                        return first
        client = scope.get("client")
        return str(client[0]) if client else "unknown"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not str(scope.get("path", "")).startswith(self.path_prefix):
            await self.app(scope, receive, send)
            return
        decision = self.limiter.check(self.client_key(scope))
        limit_headers = [
            (b"x-ratelimit-limit", str(decision.limit).encode()),
            (b"x-ratelimit-remaining", str(decision.remaining).encode()),
        ]
        if not decision.allowed:
            retry_after = max(1, math.ceil(decision.retry_after))
            body = json.dumps({"detail": "rate limit exceeded", "retry_after": retry_after}).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 429,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"retry-after", str(retry_after).encode()),
                        (b"content-length", str(len(body)).encode()),
                        *limit_headers,
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = dict(message)
                message["headers"] = [*message.get("headers", []), *limit_headers]
            await send(message)

        await self.app(scope, receive, send_with_headers)


class SecurityHeadersMiddleware:
    """Adds defensive HTTP headers (and a strict CSP for the dashboard)."""

    def __init__(self, app: ASGIApp, *, dashboard_prefix: str = "/dashboard") -> None:
        self.app = app
        self.dashboard_prefix = dashboard_prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = dict(message)
                headers = list(message.get("headers", []))
                headers += [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"permissions-policy", b"geolocation=(), camera=(), microphone=()"),
                ]
                if path.startswith(self.dashboard_prefix):
                    headers.append((b"content-security-policy", _DASHBOARD_CSP.encode()))
                    # always revalidate (ETag) so upgraded dashboard assets are never served stale
                    headers.append((b"cache-control", b"no-cache"))
                if path.startswith("/api/"):
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)
