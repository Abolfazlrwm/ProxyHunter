"""Hardened asynchronous HTTP client for source collection.

Protections applied to every request:

* URL validation (scheme, credentials, port, domain allowlist) for the initial URL
  **and every redirect hop** (redirects are followed manually).
* :class:`SafeResolver` validates every resolved address inside the aiohttp
  connector, so the connection is made to the address that was checked
  (DNS-rebinding protection). IP-literal URLs are validated by the URL policy.
* Environment proxies are ignored (``trust_env=False``) so they cannot bypass checks.
* Response bodies are streamed with a hard size cap (protects against huge files
  and decompression bombs, since the cap applies to decompressed bytes).
* Per-host token-bucket rate limiting and retries with exponential backoff.
* ``Authorization`` headers are dropped when a redirect changes the host.
"""

from __future__ import annotations

import asyncio
import email.utils
import re
import socket
import ssl
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import TracebackType
from typing import Any

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult
from yarl import URL

from proxyhunter.core.config import HttpSettings, SecuritySettings
from proxyhunter.core.exceptions import (
    BlockedAddressError,
    FetchError,
    ResponseTooLargeError,
    SecurityPolicyError,
)
from proxyhunter.core.logging import get_logger
from proxyhunter.core.ratelimit import KeyedRateLimiter
from proxyhunter.core.redaction import redact, safe_url
from proxyhunter.core.retry import RetryPolicy, retry_async
from proxyhunter.core.security import NetworkPolicy, UrlPolicy

log = get_logger(__name__)

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization"}


class SafeResolver(AbstractResolver):
    """aiohttp resolver that drops addresses forbidden by the :class:`NetworkPolicy`."""

    def __init__(self, policy: NetworkPolicy, *, prefer_ipv4: bool = True) -> None:
        self._policy = policy
        self._prefer_ipv4 = prefer_ipv4
        self._inner = aiohttp.ThreadedResolver()

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        results = await self._inner.resolve(host, port, family)
        allowed = [item for item in results if self._policy.is_ip_allowed(item["host"])]
        if not allowed:
            raise BlockedAddressError(f"{host} resolves only to non-public addresses")
        if self._prefer_ipv4:
            allowed.sort(key=lambda item: item["family"] != socket.AF_INET)
        return allowed

    async def close(self) -> None:
        await self._inner.close()


@dataclass(slots=True)
class FetchResponse:
    """A fully read HTTP response."""

    url: str
    status: int
    headers: dict[str, str]
    content: bytes
    elapsed_ms: float
    fetched_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def charset(self) -> str:
        """Charset from ``Content-Type`` (defaults to UTF-8)."""
        content_type = self.headers.get("content-type", "")
        for part in content_type.split(";"):
            key, _, value = part.strip().partition("=")
            if key.lower() == "charset" and value:
                return value.strip("\"'")
        return "utf-8"

    def text(self) -> str:
        """Decode the body, replacing undecodable bytes."""
        try:
            return self.content.decode(self.charset, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>()]+")


def _scrub_urls(text: str) -> str:
    """Replace URLs inside free text (e.g. library exception messages) by their host only."""
    return _URL_IN_TEXT_RE.sub(lambda match: safe_url(match.group(0)), text)


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return max(0.0, (parsed - datetime.now(UTC)).total_seconds())


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, SecurityPolicyError):
        return False
    if isinstance(exc, FetchError):
        return exc.retryable
    return isinstance(exc, aiohttp.ClientError | asyncio.TimeoutError | ConnectionError)


class SafeHttpClient:
    """Async HTTP client with SSRF protection, rate limiting, retries and size caps.

    Use as an async context manager::

        async with SafeHttpClient(settings.http, settings.security) as client:
            response = await client.get("https://raw.githubusercontent.com/...")
    """

    def __init__(
        self,
        http_settings: HttpSettings,
        security_settings: SecuritySettings,
        *,
        url_policy: UrlPolicy | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.settings = http_settings
        self.url_policy = url_policy or UrlPolicy.from_settings(security_settings)
        self._ssl_context = ssl_context
        self._session: aiohttp.ClientSession | None = None
        self._limiter = KeyedRateLimiter(http_settings.per_host_rate, http_settings.per_host_burst)
        self._retry = RetryPolicy(
            attempts=http_settings.max_retries,
            base_delay=http_settings.backoff_base,
            max_delay=http_settings.backoff_max,
        )

    async def __aenter__(self) -> SafeHttpClient:
        await self.open()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def open(self) -> None:
        """Create the underlying aiohttp session."""
        if self._session is not None:
            return
        connector = aiohttp.TCPConnector(
            resolver=SafeResolver(self.url_policy.network_policy, prefer_ipv4=self.settings.prefer_ipv4),
            limit=self.settings.max_connections,
            limit_per_host=self.settings.max_connections_per_host,
            ttl_dns_cache=300,
            ssl=self._ssl_context if self._ssl_context is not None else True,
        )
        timeout = aiohttp.ClientTimeout(
            total=self.settings.total_timeout,
            connect=self.settings.connect_timeout,
            sock_read=self.settings.read_timeout,
        )
        self._session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            trust_env=False,
            headers={"User-Agent": self.settings.user_agent, "Accept": "*/*"},
            auto_decompress=True,
        )

    async def close(self) -> None:
        """Close the session and release connections."""
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> FetchResponse:
        """GET ``url`` with retries.

        Raises:
            SecurityPolicyError: the URL (or a redirect) violates the security policy.
            ResponseTooLargeError: the body exceeds ``max_bytes``.
            FetchError: network/HTTP failure after retries.
        """
        limit = max_bytes or self.settings.max_response_bytes

        def _on_retry(attempt: int, exc: BaseException, delay: float) -> None:
            log.debug(
                "http.retry",
                url=safe_url(url),
                attempt=attempt,
                delay=round(delay, 2),
                error=_scrub_urls(redact(f"{type(exc).__name__}: {exc}")),
            )

        try:
            return await retry_async(
                lambda: self._get_once(url, dict(headers or {}), limit),
                self._retry,
                should_retry=_is_retryable,
                on_retry=_on_retry,
            )
        except (SecurityPolicyError, FetchError):
            raise
        except TimeoutError as exc:
            raise FetchError(f"request timed out: {safe_url(url)}", retryable=True) from exc
        except aiohttp.ClientError as exc:
            raise FetchError(f"request failed: {_scrub_urls(redact(str(exc)))}", retryable=True) from exc

    async def _get_once(self, url: str, headers: dict[str, Any], limit: int) -> FetchResponse:
        if self._session is None:
            raise RuntimeError("SafeHttpClient is not open; use 'async with'")
        current = url
        current_headers = dict(headers)
        started = time.perf_counter()
        for _hop in range(self.settings.max_redirects + 1):
            validated = self.url_policy.validate(current)
            await self._limiter.acquire(validated.host)
            try:
                async with self._session.get(
                    current, headers=current_headers, allow_redirects=False
                ) as response:
                    if response.status in _REDIRECT_STATUSES:
                        location = response.headers.get("Location")
                        if not location:
                            raise FetchError(f"redirect without Location from {safe_url(current)}")
                        next_url = str(URL(current).join(URL(location)))
                        next_host = URL(next_url).host or ""
                        if next_host.lower() != validated.host:
                            current_headers = {
                                k: v
                                for k, v in current_headers.items()
                                if k.lower() not in _SENSITIVE_HEADERS
                            }
                        current = next_url
                        continue
                    if response.status == 429 or response.status >= 500:
                        raise FetchError(
                            f"HTTP {response.status} from {safe_url(current)}",
                            status=response.status,
                            retryable=True,
                            retry_after=_parse_retry_after(response.headers.get("Retry-After")),
                        )
                    if response.status >= 400:
                        raise FetchError(
                            f"HTTP {response.status} from {safe_url(current)}", status=response.status
                        )
                    declared = response.content_length
                    if declared is not None and declared > limit:
                        raise ResponseTooLargeError(
                            f"response from {safe_url(current)} declares {declared} bytes (limit {limit})"
                        )
                    body = bytearray()
                    async for chunk in response.content.iter_chunked(65536):
                        body.extend(chunk)
                        if len(body) > limit:
                            raise ResponseTooLargeError(
                                f"response from {safe_url(current)} exceeds {limit} bytes"
                            )
                    return FetchResponse(
                        url=current,
                        status=response.status,
                        headers={k.lower(): v for k, v in response.headers.items()},
                        content=bytes(body),
                        elapsed_ms=(time.perf_counter() - started) * 1000.0,
                    )
            except aiohttp.ClientConnectorError as exc:
                if isinstance(exc.os_error, BlockedAddressError):
                    raise SecurityPolicyError(str(exc.os_error)) from exc
                raise
        raise FetchError(f"too many redirects starting at {safe_url(url)}")
