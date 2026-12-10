"""Connectivity testing engine.

For every configuration the tester:

1. re-validates structure and the endpoint authorization policy (no network),
2. resolves DNS once and validates every address (DNS-rebinding protection),
3. runs up to ``attempts`` protocol checks against the validated IP only, each
   bounded by ``attempt_timeout``; unreachable endpoints fail fast,
4. aggregates success ratio, median latency and jitter (stability),
5. optionally measures throughput with a byte-capped download.

Safety limits: global worker concurrency, per-IP concurrency, a token-bucket cap on
new connections per second, per-run test budget and deadline. Only the proxy
endpoint itself and the operator-configured test URL / Telegram DC are contacted.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from proxyhunter.core.config import Settings
from proxyhunter.core.exceptions import SecurityPolicyError
from proxyhunter.core.failures import classify_failure
from proxyhunter.core.logging import StructuredLogger, get_logger
from proxyhunter.core.models import (
    AttemptResult,
    CheckResult,
    FailureKind,
    Protocol,
    ProxyConfig,
    ProxyStatus,
    TestStage,
    ValidationLevel,
)
from proxyhunter.core.ratelimit import TokenBucket
from proxyhunter.core.redaction import describe_exception
from proxyhunter.core.security import EndpointPolicy
from proxyhunter.core.utils import median, pstdev, utcnow
from proxyhunter.core.validator import ConfigValidator
from proxyhunter.protocols.base import (
    Capability,
    CheckContext,
    CheckProgress,
    ProtocolHandler,
    TLSOptions,
)
from proxyhunter.protocols.probe import ProbeTarget, http_download
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.protocols.streams import Stream, TCPStream, TLSStream, client_ssl_context
from proxyhunter.telegram_proxy.checker import TelegramProxyChecker


@dataclass(slots=True)
class TestItem:
    """A configuration scheduled for testing."""

    __test__ = False

    fingerprint: str
    config: ProxyConfig


class SafeDialer:
    """Opens TCP (+TLS) connections to pre-validated addresses only."""

    def __init__(
        self,
        addresses: Sequence[str],
        port: int,
        *,
        connect_timeout: float,
        tls_timeout: float,
        progress: CheckProgress,
        limiter: TokenBucket | None = None,
    ) -> None:
        self._addresses = list(addresses)
        self._port = port
        self._connect_timeout = connect_timeout
        self._tls_timeout = tls_timeout
        self._progress = progress
        self._limiter = limiter
        self._streams: list[TCPStream] = []
        self.address_used: str | None = None

    async def open(self, tls: TLSOptions | None = None) -> Stream:
        """Connect (and optionally start TLS) to the first reachable validated address.

        TLS is implemented with memory BIOs (:class:`TLSStream`) rather than asyncio's
        SSL transport: failed handshakes then leave no half-closed transports behind and
        do not flood logs with asyncio "SSL handshake failed" errors during mass testing.
        """
        self._progress.enter(TestStage.TCP)
        if self._limiter is not None:
            await self._limiter.acquire()
        last_error: BaseException | None = None
        for address in self._addresses:
            started = time.perf_counter()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, self._port), timeout=self._connect_timeout
                )
            except (OSError, TimeoutError) as exc:
                last_error = exc
                continue
            elapsed = (time.perf_counter() - started) * 1000.0
            if self._progress.connect_ms is None:
                self._progress.connect_ms = round(elapsed, 2)
            stream = TCPStream(reader, writer)
            self._streams.append(stream)
            self.address_used = address
            self._progress.reach(ValidationLevel.TCP)
            if tls is None:
                return stream
            self._progress.enter(TestStage.TLS)
            tls_stream = TLSStream(stream, client_ssl_context(tls.verify, tls.alpn), tls.server_hostname)
            await asyncio.wait_for(tls_stream.handshake(), timeout=self._tls_timeout)
            self._progress.reach(ValidationLevel.TLS)
            return tls_stream
        if isinstance(last_error, TimeoutError):
            raise ConnectionError("TCP connect timed out") from last_error
        raise ConnectionError(
            f"TCP connect failed: {describe_exception(last_error) if last_error else 'no address'}"
        ) from last_error

    async def close_all(self) -> None:
        """Close every connection opened by this dialer."""
        for stream in self._streams:
            with contextlib.suppress(Exception):
                await stream.close()
        self._streams.clear()


class ConnectivityTester:
    """Runs safe, bounded connectivity tests."""

    def __init__(
        self,
        settings: Settings,
        registry: ProtocolRegistry,
        *,
        logger: StructuredLogger | None = None,
    ) -> None:
        self.settings = settings
        self.testing = settings.testing
        self.registry = registry
        self.log = logger or get_logger(__name__)
        self.validator = ConfigValidator(
            registry, EndpointPolicy.from_settings(settings.security, settings.testing.policy)
        )
        self.telegram = TelegramProxyChecker(settings.testing.telegram)
        self.probe = ProbeTarget.from_url(self.testing.test_url, self.testing.expected_status)
        self.throughput_target = (
            ProbeTarget.from_url(self.testing.throughput.url, (200,))
            if self.testing.throughput.enabled
            else None
        )
        rate = self.testing.connections_per_second
        self._connection_limiter = TokenBucket(rate, max(1.0, rate))
        self._ip_slots: dict[str, asyncio.Semaphore] = {}
        self._dns_cache: dict[str, list[str] | BaseException] = {}

    # ----------------------------------------------------------------- helpers

    def _ip_slot(self, address: str) -> asyncio.Semaphore:
        slot = self._ip_slots.get(address)
        if slot is None:
            slot = asyncio.Semaphore(self.testing.per_ip_concurrency)
            self._ip_slots[address] = slot
        return slot

    async def _resolve(self, config: ProxyConfig) -> list[str]:
        cached = self._dns_cache.get(config.host)
        if isinstance(cached, BaseException):
            # drop the previous traceback: re-raising the same object would otherwise grow
            # it (and keep every earlier frame alive) for each configuration on this host
            raise cached.with_traceback(None)
        if cached is not None:
            return cached
        try:
            addresses = await self.validator.resolve(
                config,
                timeout=self.testing.dns_timeout,
                prefer_ipv4=self.settings.http.prefer_ipv4,
                max_addresses=self.testing.max_ips_per_host,
            )
        except (OSError, SecurityPolicyError) as exc:
            self._dns_cache[config.host] = exc
            raise
        self._dns_cache[config.host] = addresses
        return addresses

    def _result(
        self,
        item: TestItem,
        status: ProxyStatus,
        stage: TestStage,
        level: ValidationLevel,
        error: str | None = None,
        failure: FailureKind | None = None,
    ) -> CheckResult:
        return CheckResult(
            fingerprint=item.fingerprint,
            status=status,
            success=False,
            stage=stage,
            level=level,
            tested_at=utcnow(),
            error=error,
            failure=failure,
        )

    # ------------------------------------------------------------------ public

    async def test_many(
        self,
        items: Sequence[TestItem],
        *,
        on_result: Callable[[CheckResult], Awaitable[None]] | None = None,
        deadline: float | None = None,
    ) -> list[CheckResult]:
        """Test ``items`` with a bounded worker pool.

        Args:
            items: Configurations to test.
            on_result: Optional async callback invoked for every result.
            deadline: ``time.monotonic()`` value after which no new test starts.
        """
        queue: asyncio.Queue[TestItem] = asyncio.Queue()
        for item in items:
            queue.put_nowait(item)
        results: list[CheckResult] = []

        async def worker() -> None:
            while True:
                if deadline is not None and time.monotonic() >= deadline:
                    return
                try:
                    item = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                result = await self.test_one(item)
                results.append(result)
                if on_result is not None:
                    await on_result(result)

        workers = [asyncio.create_task(worker()) for _ in range(min(self.testing.concurrency, len(items)))]
        try:
            await asyncio.gather(*workers)
        finally:
            for task in workers:
                task.cancel()
        return results

    async def test_one(self, item: TestItem) -> CheckResult:
        """Test one configuration and return the aggregated result."""
        config = item.config
        verdict = self.validator.check_static(config)
        if not verdict.ok:
            kind = FailureKind.BLOCKED if verdict.kind == "policy" else FailureKind.INVALID
            return self._result(
                item, ProxyStatus.INVALID, TestStage.POLICY, ValidationLevel.NONE, verdict.reason, kind
            )
        if config.protocol is Protocol.MTPROTO and not self.testing.telegram.allow_dc_checks:
            return self._result(
                item,
                ProxyStatus.UNTESTABLE,
                TestStage.POLICY,
                ValidationLevel.SYNTAX,
                "Telegram data-center checks are not authorized",
                FailureKind.BLOCKED,
            )
        handler = self.registry.handler(config.protocol)
        capability = handler.capability(config)
        if capability.capability is Capability.UNTESTABLE and not self.telegram.handles(config):
            return self._result(
                item,
                ProxyStatus.UNTESTABLE,
                TestStage.POLICY,
                ValidationLevel.SYNTAX,
                capability.reason,
                FailureKind.UNSUPPORTED,
            )
        try:
            addresses = await self._resolve(config)
        except SecurityPolicyError as exc:
            return self._result(
                item,
                ProxyStatus.INVALID,
                TestStage.DNS,
                ValidationLevel.SYNTAX,
                f"blocked by policy: {exc}",
                FailureKind.BLOCKED,
            )
        except OSError as exc:
            return self._result(
                item,
                ProxyStatus.OFFLINE,
                TestStage.DNS,
                ValidationLevel.SYNTAX,
                describe_exception(exc),
                FailureKind.DNS,
            )

        attempts: list[AttemptResult] = []
        async with self._ip_slot(addresses[0]):
            for index in range(self.testing.attempts):
                if index:
                    await asyncio.sleep(self.testing.attempt_interval)
                attempt = await self._attempt(config, handler, addresses)
                attempts.append(attempt)
                if not attempt.success:
                    unreachable = attempt.level.rank < ValidationLevel.TCP.rank
                    consecutive = len(attempts) >= 2 and not attempts[-2].success
                    if unreachable or consecutive:
                        break
        result = self._aggregate(item, attempts)
        if result.success and self.throughput_target is not None:
            result.throughput_kbps = await self._throughput(config, handler, addresses)
        result.resolved_ip = None  # never persisted; kept out of reports on purpose
        return result

    # -------------------------------------------------------------- internals

    def _context(self, dialer: SafeDialer, progress: CheckProgress) -> CheckContext:
        return CheckContext(
            dial=dialer.open,
            progress=progress,
            probe=self.probe,
            tunnel_test=self.testing.tunnel_test,
            tls_verify=self.testing.tls_verify,
            handshake_timeout=self.testing.handshake_timeout,
            telegram=self.testing.telegram,
        )

    async def _attempt(
        self, config: ProxyConfig, handler: ProtocolHandler, addresses: Sequence[str]
    ) -> AttemptResult:
        progress = CheckProgress()
        dialer = SafeDialer(
            addresses,
            config.port,
            connect_timeout=self.testing.connect_timeout,
            tls_timeout=self.testing.handshake_timeout,
            progress=progress,
            limiter=self._connection_limiter,
        )
        ctx = self._context(dialer, progress)
        via_telegram = self.telegram.handles(config)
        try:
            if via_telegram:
                outcome = await asyncio.wait_for(
                    self.telegram.check(config, ctx), self.testing.attempt_timeout
                )
            else:
                outcome = await asyncio.wait_for(handler.check(config, ctx), self.testing.attempt_timeout)
        except TimeoutError as exc:
            return AttemptResult(
                success=False,
                stage=progress.stage,
                level=progress.level,
                connect_ms=progress.connect_ms,
                error=f"timeout during {progress.stage.value} stage",
                failure=classify_failure(exc, progress.stage),
            )
        except Exception as exc:
            return AttemptResult(
                success=False,
                stage=progress.stage,
                level=progress.level,
                connect_ms=progress.connect_ms,
                error=describe_exception(exc),
                failure=classify_failure(exc, progress.stage),
            )
        finally:
            await dialer.close_all()
        return AttemptResult(
            success=True,
            stage=TestStage.COMPLETE,
            level=outcome.level,
            latency_ms=round(progress.elapsed_ms, 2),
            connect_ms=progress.connect_ms,
            telegram_verified=via_telegram,
        )

    def _aggregate(self, item: TestItem, attempts: Sequence[AttemptResult]) -> CheckResult:
        successes = [attempt for attempt in attempts if attempt.success]
        total = len(attempts)
        ratio = len(successes) / total if total else 0.0
        now = utcnow()
        if successes and ratio >= self.testing.min_success_ratio:
            latencies = [attempt.latency_ms for attempt in successes if attempt.latency_ms is not None]
            connects = [attempt.connect_ms for attempt in successes if attempt.connect_ms is not None]
            level = max((attempt.level for attempt in successes), key=lambda value: value.rank)
            jitter = pstdev(latencies)
            return CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING,
                success=True,
                stage=TestStage.COMPLETE,
                level=level,
                tested_at=now,
                latency_ms=round(median(latencies) or 0.0, 2) if latencies else None,
                connect_ms=round(median(connects) or 0.0, 2) if connects else None,
                jitter_ms=round(jitter, 2) if jitter is not None else None,
                attempts=total,
                successes=len(successes),
                telegram_verified=any(attempt.telegram_verified for attempt in successes),
            )
        failed = next((attempt for attempt in reversed(attempts) if not attempt.success), None)
        best_level = max(
            (attempt.level for attempt in attempts), key=lambda value: value.rank, default=ValidationLevel.DNS
        )
        error = failed.error if failed else "no attempts executed"
        failure = (failed.failure if failed else None) or FailureKind.ERROR
        if successes:
            error = f"unstable: {len(successes)}/{total} attempts succeeded; last error: {error}"
            failure = FailureKind.UNSTABLE
        return CheckResult(
            fingerprint=item.fingerprint,
            status=ProxyStatus.OFFLINE,
            success=False,
            stage=failed.stage if failed else TestStage.TCP,
            level=best_level,
            tested_at=now,
            connect_ms=failed.connect_ms if failed else None,
            attempts=total,
            successes=len(successes),
            error=error,
            failure=failure,
        )

    async def _throughput(
        self, config: ProxyConfig, handler: ProtocolHandler, addresses: Sequence[str]
    ) -> float | None:
        target = self.throughput_target
        if target is None or self.telegram.handles(config):
            return None
        if handler.capability(config).capability is not Capability.FULL:
            return None
        progress = CheckProgress()
        dialer = SafeDialer(
            addresses,
            config.port,
            connect_timeout=self.testing.connect_timeout,
            tls_timeout=self.testing.handshake_timeout,
            progress=progress,
            limiter=self._connection_limiter,
        )
        ctx = self._context(dialer, progress)
        try:

            async def measure() -> tuple[int, float]:
                stream = await handler.open_tunnel(config, ctx, target.host, target.port)
                try:
                    return await http_download(stream, target, max_bytes=self.testing.throughput.max_bytes)
                finally:
                    await stream.close()

            received, seconds = await asyncio.wait_for(measure(), self.testing.throughput.timeout)
        except Exception as exc:
            self.log.debug(
                "test.throughput_failed", target=config.safe_label(), error=describe_exception(exc)
            )
            return None
        finally:
            await dialer.close_all()
        if received <= 0:
            return None
        return round(received * 8 / 1000.0 / seconds, 1)

    async def check_config(self, config: ProxyConfig) -> CheckResult:
        """Convenience wrapper for ad-hoc checks (``proxyhunter check <uri>``)."""
        return await self.test_one(TestItem(self.registry.fingerprint(config), config))
