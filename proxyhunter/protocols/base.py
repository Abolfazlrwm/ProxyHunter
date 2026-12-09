"""Protocol handler interface and the context passed to connectivity checks.

Every protocol implements :class:`ProtocolHandler`:

* ``parse`` / ``to_uri`` convert between share links and :class:`ProxyConfig`.
* ``identity`` returns the fields that make two configurations *the same proxy*
  (used for duplicate detection; remarks are deliberately excluded).
* ``validate`` performs structural checks beyond syntax.
* ``capability`` reports how deeply the built-in client can verify the config.
* ``check`` performs the safe connectivity check through ``CheckContext.dial``,
  which only ever connects to the pre-validated IP address of the proxy.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import ClassVar
from typing import Protocol as TypingProtocol

from proxyhunter.core.config import TelegramTestSettings
from proxyhunter.core.exceptions import ConfigValidationError, UnsupportedFeatureError
from proxyhunter.core.models import Protocol, ProxyConfig, TestStage, ValidationLevel
from proxyhunter.core.security import normalize_hostname
from proxyhunter.protocols.common import check_header_value
from proxyhunter.protocols.probe import ProbeTarget, http_probe
from proxyhunter.protocols.streams import Stream

UDP_NETWORKS = frozenset({"kcp", "mkcp", "quic", "hysteria", "wireguard"})
STREAMING_NETWORKS = frozenset({"tcp", "raw", "ws", "httpupgrade"})


class Capability(StrEnum):
    """How deeply a configuration can be verified by the built-in clients."""

    FULL = "full"  # complete protocol handshake + request through the tunnel
    TLS = "tls"  # TCP + TLS handshake only
    TCP = "tcp"  # TCP connect only
    UNTESTABLE = "untestable"  # e.g. UDP-only transports


@dataclass(frozen=True, slots=True)
class CapabilityInfo:
    """Capability with an explanation for partial verification."""

    capability: Capability
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class TLSOptions:
    """TLS parameters for connecting to a proxy endpoint."""

    server_hostname: str | None
    verify: bool
    alpn: tuple[str, ...] = ()


class DialFunc(TypingProtocol):
    """Callable that opens a (TLS-wrapped when requested) connection to the validated proxy address."""

    def __call__(self, tls: TLSOptions | None = None) -> Awaitable[Stream]: ...


@dataclass(slots=True)
class CheckProgress:
    """Tracks the stage being attempted and the strongest validation level reached."""

    stage: TestStage = TestStage.TCP
    level: ValidationLevel = ValidationLevel.DNS
    connect_ms: float | None = None
    started: float = field(default_factory=time.perf_counter)

    def enter(self, stage: TestStage) -> None:
        """Record that ``stage`` is being attempted."""
        self.stage = stage

    def reach(self, level: ValidationLevel) -> None:
        """Record that ``level`` was verified."""
        if level.rank > self.level.rank:
            self.level = level

    @property
    def elapsed_ms(self) -> float:
        """Milliseconds since the attempt started."""
        return (time.perf_counter() - self.started) * 1000.0


@dataclass(slots=True)
class CheckContext:
    """Everything a handler needs to run a connectivity check safely."""

    dial: DialFunc
    progress: CheckProgress
    probe: ProbeTarget
    tunnel_test: bool = True
    tls_verify: str = "config"
    handshake_timeout: float = 8.0
    telegram: TelegramTestSettings = field(default_factory=TelegramTestSettings)

    def verify_tls_for(self, config: ProxyConfig) -> bool:
        """Whether to verify the proxy's TLS certificate for ``config``."""
        if self.tls_verify == "always":
            return True
        if self.tls_verify == "never":
            return False
        return not config.allow_insecure


@dataclass(slots=True)
class CheckOutcome:
    """Successful check result (failures are raised as exceptions)."""

    level: ValidationLevel
    detail: str | None = None


class ProtocolHandler(ABC):
    """Base class for protocol parsers/clients."""

    protocol: ClassVar[Protocol]
    schemes: ClassVar[tuple[str, ...]]

    @abstractmethod
    def parse(self, uri: str) -> ProxyConfig:
        """Parse a share link.

        Raises:
            ParseError: if the link is malformed.
        """

    @abstractmethod
    def to_uri(self, config: ProxyConfig) -> str:
        """Render ``config`` as a canonical share link."""

    @abstractmethod
    def identity(self, config: ProxyConfig) -> tuple[object, ...]:
        """Fields identifying the proxy for duplicate detection."""

    def validate(self, config: ProxyConfig) -> None:
        """Structural validation shared by all protocols.

        Raises:
            ConfigValidationError: if the configuration is invalid.
        """
        invalid_types = config.type_errors()
        if invalid_types:
            raise ConfigValidationError(f"invalid value type for {', '.join(invalid_types)}", category="type")
        if not config.host:
            raise ConfigValidationError("missing host", category="host")
        if not 1 <= config.port <= 65535:
            raise ConfigValidationError("port out of range", category="port")
        for name in ("path", "host_header", "sni", "service_name"):
            check_header_value(getattr(config, name), name)
        if config.sni and config.uses_tls:
            try:
                normalize_hostname(config.sni)
            except Exception as exc:
                raise ConfigValidationError("invalid SNI", category="transport") from exc

    def capability(self, config: ProxyConfig) -> CapabilityInfo:
        """Verification depth available for ``config``."""
        return CapabilityInfo(Capability.FULL)

    async def open_tunnel(self, config: ProxyConfig, ctx: CheckContext, host: str, port: int) -> Stream:
        """Open a stream to ``host:port`` through the proxy."""
        raise UnsupportedFeatureError(f"{self.protocol.value} does not support tunnelling")

    async def open_partial(self, config: ProxyConfig, ctx: CheckContext) -> Stream:
        """Open the deepest layer that can be verified without the full protocol."""
        from proxyhunter.protocols.transport import open_transport

        info = self.capability(config)
        if info.capability is Capability.TCP:
            return await ctx.dial(None)
        return await open_transport(config, ctx, upgrade=False)

    async def check(self, config: ProxyConfig, ctx: CheckContext) -> CheckOutcome:
        """Run the connectivity check.

        Raises:
            Exception: any failure; the caller records ``ctx.progress`` as the failure stage.
        """
        info = self.capability(config)
        if info.capability is Capability.UNTESTABLE:
            raise UnsupportedFeatureError(info.reason or "configuration cannot be tested")
        if info.capability is Capability.FULL and ctx.tunnel_test:
            stream = await self.open_tunnel(config, ctx, ctx.probe.host, ctx.probe.port)
            try:
                ctx.progress.enter(TestStage.TUNNEL)
                await http_probe(stream, ctx.probe)
            finally:
                await stream.close()
            ctx.progress.reach(ValidationLevel.PROTOCOL)
            return CheckOutcome(ValidationLevel.PROTOCOL)
        stream = await self.open_partial(config, ctx)
        await stream.close()
        return CheckOutcome(ctx.progress.level, detail=info.reason)


HandlerFactory = Callable[[], ProtocolHandler]
