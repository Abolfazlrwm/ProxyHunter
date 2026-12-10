"""Pure ASGI middleware: per-client rate limiting and security headers."""

from __future__ import annotations

import ipaddress
import json
import math
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from proxyhunter.core.ratelimit import KeyedRateLimiter
from proxyhunter.core.security import parse_ip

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
    """Token bucket rate limiting per client for paths under ``path_prefix``.

    Responds with ``429 Too Many Requests`` and ``Retry-After`` when exceeded and adds
    ``X-RateLimit-Limit`` / ``X-RateLimit-Remaining`` headers to allowed responses.

    The client is ``scope["client"]``: the socket peer, or - when the application is
    configured with trusted reverse proxies - the address resolved from
    ``X-Forwarded-For`` by :class:`uvicorn.middleware.proxy_headers.ProxyHeadersMiddleware`,
    which only accepts the header from those proxies. IPv6 clients are limited per /64
    network, the smallest block a single subscriber usually controls, so rotating
    addresses inside it does not create new buckets.
    """

    def __init__(self, app: ASGIApp, *, limiter: KeyedRateLimiter, path_prefix: str = "/api/") -> None:
        self.app = app
        self.limiter = limiter
        self.path_prefix = path_prefix

    @staticmethod
    def client_key(scope: Scope) -> str:
        """Identify the client for rate limiting."""
        client = scope.get("client")
        host = str(client[0]) if client else "unknown"
        ip = parse_ip(host)
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                return str(ip.ipv4_mapped)
            return str(ipaddress.IPv6Network((ip, 64), strict=False))
        return str(ip) if ip is not None else host

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = str(scope.get("path", ""))
        if scope["type"] != "http" or not (path.startswith(self.path_prefix) or path == "/metrics"):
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
