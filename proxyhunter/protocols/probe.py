"""HTTP(S) requests sent *through* an established proxy tunnel.

A configuration is only considered fully verified when a request to the operator's
configured test URL (default: a ``generate_204`` connectivity-check endpoint)
travels through the proxy and the expected status code comes back. HTTPS test URLs
are verified with the system trust store, which also detects intercepting proxies.
"""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from proxyhunter import __version__
from proxyhunter.core.exceptions import ConfigurationError, HandshakeError
from proxyhunter.protocols.streams import Stream, TLSStream, client_ssl_context

MAX_RESPONSE_HEAD = 32 * 1024
USER_AGENT = f"Mozilla/5.0 (compatible; ProxyHunter/{__version__}; +connectivity-check)"


@dataclass(frozen=True, slots=True)
class ProbeTarget:
    """Parsed test URL."""

    url: str
    scheme: str
    host: str
    port: int
    request_path: str
    expected_status: frozenset[int]

    @classmethod
    def from_url(cls, url: str, expected_status: list[int] | tuple[int, ...] = (204,)) -> ProbeTarget:
        """Parse ``url``.

        Raises:
            ConfigurationError: if the URL is not an absolute http(s) URL.
        """
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ConfigurationError(f"invalid test URL: {url}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        return cls(
            url=url,
            scheme=parts.scheme,
            host=parts.hostname,
            port=port,
            request_path=path,
            expected_status=frozenset(expected_status or (200,)),
        )

    @property
    def host_header(self) -> str:
        """Value for the ``Host`` header."""
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"


def build_get_request(
    target: ProbeTarget, *, absolute_form: bool = False, extra: dict[str, str] | None = None
) -> bytes:
    """Build a minimal HTTP/1.1 GET request for ``target``."""
    request_target = target.url if absolute_form else target.request_path
    lines = [
        f"GET {request_target} HTTP/1.1",
        f"Host: {target.host_header}",
        f"User-Agent: {USER_AGENT}",
        "Accept: */*",
        "Connection: close",
    ]
    for name, value in (extra or {}).items():
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def parse_http_head(head: bytes) -> tuple[int, str, dict[str, str]]:
    """Parse an HTTP response head into ``(status, reason, headers)``.

    Raises:
        HandshakeError: if the status line is malformed.
    """
    text = head.decode("latin-1")
    lines = text.split("\r\n")
    status_line = lines[0].strip()
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        raise HandshakeError("malformed HTTP status line")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if sep:
            headers.setdefault(name.strip().lower(), value.strip())
    return int(parts[1]), parts[2] if len(parts) > 2 else "", headers


def target_ssl_context() -> ssl.SSLContext:
    """SSL context used to verify the test URL host (system trust store)."""
    return client_ssl_context(True, ("http/1.1",))


async def wrap_tls_for_target(stream: Stream, target: ProbeTarget) -> Stream:
    """Start TLS to the test URL host through the tunnel when the URL is HTTPS."""
    if target.scheme != "https":
        return stream
    tls = TLSStream(stream, target_ssl_context(), server_hostname=target.host)
    await tls.handshake()
    return tls


async def http_probe(stream: Stream, target: ProbeTarget, *, absolute_form: bool = False) -> int:
    """Send a GET to ``target`` over ``stream`` and validate the status code.

    Returns:
        The HTTP status code.

    Raises:
        HandshakeError: if the response is malformed or the status is unexpected.
    """
    if not absolute_form:
        stream = await wrap_tls_for_target(stream, target)
    await stream.write(build_get_request(target, absolute_form=absolute_form))
    head = await stream.read_until(b"\r\n\r\n", MAX_RESPONSE_HEAD)
    status, _reason, _headers = parse_http_head(head)
    if status not in target.expected_status:
        raise HandshakeError(f"test URL returned unexpected HTTP status {status}")
    return status


async def http_download(stream: Stream, target: ProbeTarget, *, max_bytes: int) -> tuple[int, float]:
    """Download up to ``max_bytes`` of ``target`` through ``stream``.

    Returns:
        ``(bytes_received, seconds)`` measured from the first body byte request.
    """
    stream = await wrap_tls_for_target(stream, target)
    started = time.perf_counter()
    await stream.write(build_get_request(target))
    head = await stream.read_until(b"\r\n\r\n", MAX_RESPONSE_HEAD)
    status, _reason, _headers = parse_http_head(head)
    if status != 200:
        raise HandshakeError(f"throughput URL returned HTTP {status}")
    received = 0
    while received < max_bytes:
        chunk = await stream.read(min(65536, max_bytes - received))
        if not chunk:
            break
        received += len(chunk)
    return received, max(time.perf_counter() - started, 1e-6)
