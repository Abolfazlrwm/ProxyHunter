"""Domain models shared by every layer.

The models are plain dataclasses (fast to create in large numbers) and enums with
string values so they serialise naturally to JSON, YAML and the database.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from typing import Any


class Protocol(StrEnum):
    """Supported proxy protocols."""

    VMESS = "vmess"
    VLESS = "vless"
    TROJAN = "trojan"
    SHADOWSOCKS = "shadowsocks"
    SOCKS5 = "socks5"
    HTTP = "http"
    HTTPS = "https"
    MTPROTO = "mtproto"


class ProxyStatus(StrEnum):
    """Lifecycle status of a stored configuration."""

    PENDING = "pending"  # discovered, not tested yet
    WORKING = "working"  # passed the latest connectivity test
    OFFLINE = "offline"  # failed the latest connectivity test
    INVALID = "invalid"  # failed syntax or security-policy validation
    EXPIRED = "expired"  # the source reported an expiration date in the past
    UNTESTABLE = "untestable"  # transport cannot be verified safely (e.g. UDP-only)


class QualityCategory(StrEnum):
    """Human friendly quality buckets derived from the quality score."""

    EXCELLENT = "excellent"
    GOOD = "good"
    AVERAGE = "average"
    POOR = "poor"
    OFFLINE = "offline"


class ValidationLevel(StrEnum):
    """How deep a configuration was verified, from weakest to strongest."""

    NONE = "none"
    SYNTAX = "syntax"
    DNS = "dns"
    TCP = "tcp"
    TLS = "tls"
    TRANSPORT = "transport"
    HANDSHAKE = "handshake"
    PROTOCOL = "protocol"

    @property
    def rank(self) -> int:
        """Numeric rank usable for comparisons (higher is stronger)."""
        return _LEVEL_ORDER.index(self)

    def at_least(self, other: ValidationLevel) -> bool:
        """Return ``True`` if this level is equal to or stronger than ``other``."""
        return self.rank >= other.rank


_LEVEL_ORDER = list(ValidationLevel)


class TestStage(StrEnum):
    """Pipeline stage at which a connectivity test stopped."""

    __test__ = False  # not a pytest test class

    POLICY = "policy"
    DNS = "dns"
    TCP = "tcp"
    TLS = "tls"
    TRANSPORT = "transport"
    HANDSHAKE = "handshake"
    TUNNEL = "tunnel"
    COMPLETE = "complete"


class FailureKind(StrEnum):
    """Why a configuration is not working (``None`` while it works).

    Derived from the exception and the stage at which a test stopped, so statistics can
    separate dead endpoints (``unreachable``) from slow ones (``timeout``), broken TLS
    (``tls`` / ``certificate``), rejected credentials or transports (``handshake``) and
    proxies that accept connections but do not forward traffic (``tunnel``).
    """

    INVALID = "invalid"  # failed syntax or structural validation
    BLOCKED = "blocked"  # endpoint not permitted by the security / testing policy
    EXPIRED = "expired"  # past the expiry date announced by its source
    UNSUPPORTED = "unsupported"  # transport that cannot be verified safely
    DNS = "dns"  # the hostname did not resolve
    TIMEOUT = "timeout"  # no answer within the configured timeout
    UNREACHABLE = "unreachable"  # connection refused, reset or no route
    TLS = "tls"  # TLS handshake failed
    CERTIFICATE = "certificate"  # certificate verification failed
    HANDSHAKE = "handshake"  # proxy or transport (WebSocket / HTTP upgrade) handshake rejected
    TUNNEL = "tunnel"  # handshake accepted, but traffic through the proxy failed
    UNSTABLE = "unstable"  # some attempts succeeded, fewer than the required ratio
    ERROR = "error"  # anything else


class Trust(StrEnum):
    """Trust level assigned to a source by the operator."""

    TRUSTED = "trusted"
    COMMUNITY = "community"
    UNTRUSTED = "untrusted"


@dataclass(slots=True)
class ProxyConfig:
    """A parsed, protocol-agnostic proxy configuration.

    Only the fields relevant for a protocol are populated. ``extra`` keeps unknown
    share-link parameters so that re-generated URIs stay faithful to the original.
    """

    protocol: Protocol
    host: str
    port: int
    # Credentials / identity
    uuid: str | None = None
    password: str | None = None
    username: str | None = None
    method: str | None = None
    secret: str | None = None
    alter_id: int = 0
    # Transport
    network: str = "tcp"
    security: str = "none"
    sni: str | None = None
    alpn: tuple[str, ...] = ()
    fingerprint: str | None = None
    allow_insecure: bool = False
    path: str | None = None
    host_header: str | None = None
    service_name: str | None = None
    header_type: str | None = None
    flow: str | None = None
    encryption: str | None = None
    reality_public_key: str | None = None
    reality_short_id: str | None = None
    reality_spider_x: str | None = None
    plugin: str | None = None
    plugin_opts: str | None = None
    # Metadata
    remark: str = ""
    is_telegram: bool = False
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def endpoint(self) -> str:
        """``host:port`` with IPv6 hosts wrapped in brackets."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    @property
    def uses_tls(self) -> bool:
        """Whether the outer transport uses TLS (or REALITY, which looks like TLS)."""
        return self.security in {"tls", "reality", "xtls"}

    def with_remark(self, remark: str) -> ProxyConfig:
        """Return a copy with a different remark."""
        return replace(self, remark=remark)

    def safe_label(self) -> str:
        """Log-safe description that never contains credentials."""
        return f"{self.protocol.value}://{self.endpoint}"

    def type_errors(self) -> list[str]:
        """Names of fields whose run-time type does not match the declaration.

        Parsers build configurations from untrusted documents; a list or mapping where a
        string belongs must be rejected before the value is rendered, hashed or stored.
        """
        errors = [name for name in _TEXT_FIELDS if not isinstance(getattr(self, name), str)]
        errors += [
            name
            for name in _OPTIONAL_TEXT_FIELDS
            if getattr(self, name) is not None and not isinstance(getattr(self, name), str)
        ]
        errors += [
            name
            for name in ("port", "alter_id")
            if not isinstance(getattr(self, name), int) or isinstance(getattr(self, name), bool)
        ]
        errors += [
            name for name in ("allow_insecure", "is_telegram") if not isinstance(getattr(self, name), bool)
        ]
        if not isinstance(self.protocol, Protocol):
            errors.append("protocol")
        if not isinstance(self.alpn, tuple) or not all(isinstance(item, str) for item in self.alpn):
            errors.append("alpn")
        if not isinstance(self.extra, dict) or not all(
            isinstance(key, str) and isinstance(value, str) for key, value in self.extra.items()
        ):
            errors.append("extra")
        return errors


_TEXT_FIELDS = ("host", "network", "security", "remark")
_OPTIONAL_TEXT_FIELDS = (
    "uuid",
    "password",
    "username",
    "method",
    "secret",
    "sni",
    "fingerprint",
    "path",
    "host_header",
    "service_name",
    "header_type",
    "flow",
    "encryption",
    "reality_public_key",
    "reality_short_id",
    "reality_spider_x",
    "plugin",
    "plugin_opts",
)


@dataclass(slots=True)
class DiscoveredConfig:
    """A configuration found during collection, with source attribution."""

    config: ProxyConfig
    fingerprint: str
    uri: str
    sources: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    expires_at: datetime | None = None


@dataclass(slots=True)
class AttemptResult:
    """Outcome of a single connectivity attempt."""

    success: bool
    stage: TestStage
    level: ValidationLevel
    latency_ms: float | None = None
    connect_ms: float | None = None
    error: str | None = None
    failure: FailureKind | None = None
    telegram_verified: bool = False


@dataclass(slots=True)
class CheckResult:
    """Aggregated outcome of testing one configuration during a test run."""

    fingerprint: str
    status: ProxyStatus
    success: bool
    stage: TestStage
    level: ValidationLevel
    tested_at: datetime
    latency_ms: float | None = None
    connect_ms: float | None = None
    jitter_ms: float | None = None
    throughput_kbps: float | None = None
    attempts: int = 0
    successes: int = 0
    error: str | None = None
    resolved_ip: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    failure: FailureKind | None = None
    telegram_verified: bool = False  # success came from a Telegram data-center check

    @property
    def success_ratio(self) -> float:
        """Fraction of successful attempts (0 when nothing was attempted)."""
        return self.successes / self.attempts if self.attempts else 0.0
