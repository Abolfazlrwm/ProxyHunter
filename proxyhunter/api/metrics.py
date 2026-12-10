"""Prometheus metrics for the API process (text exposition format 0.0.4).

Hand-written instead of ``prometheus_client``: a few gauges, one counter and two histograms
do not justify another runtime dependency.

Where the values come from:

* the statistics document - the same one published as ``statistics.json``, so the metrics
  expose nothing that is not public already: proxies per status and protocol, failure kinds,
  quality categories, Telegram proxies, latency, and the health of every source that may be
  named publicly (private sources only as a count);
* the ``runs`` table: time, duration and status of the latest collect / test / publish / run
  and the counts of the latest test and collection (the pipeline runs as separate, short-lived
  processes; the database is where their results meet);
* this process: HTTP requests per endpoint group and status code, request durations and
  database statement durations.

Never included: share links, hosts, ports, credentials, source URLs or error messages. Label
values are protocol names, status words, failure kinds, endpoint groups and the names of
public sources (letters, digits, ``.``, ``_`` and ``-`` only).
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
REQUEST_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
STATEMENT_BUCKETS = (0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0)
RUN_KINDS = ("collect", "test", "publish", "run")
RUN_STATUSES = ("running", "success", "partial", "failed")
_API_ENDPOINTS = frozenset(
    {"health", "ready", "stats", "sources", "history", "configs", "telegram-proxies", "proxies", "status"}
)
_STATEMENTS = frozenset({"select", "insert", "update", "delete"})


def endpoint_group(path: str) -> str:
    """Bounded label for a request path (never the raw path: ids would explode cardinality)."""
    if path.startswith("/api/v1/"):
        head = path[len("/api/v1/") :].split("/", 1)[0]
        return head if head in _API_ENDPOINTS else "unknown"
    if path == "/metrics":
        return "metrics"
    if path in ("/", "/dashboard") or path.startswith("/dashboard/"):
        return "dashboard"
    if path in ("/docs", "/openapi.json") or path.startswith("/docs/"):
        return "docs"
    return "other"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _number(value: float) -> str:
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if math.isnan(value):
        return "NaN"
    return repr(float(value)) if not float(value).is_integer() else str(int(value))


@dataclass(slots=True)
class Family:
    """One metric family: name, type, help text and its samples."""

    name: str
    kind: str  # gauge | counter | histogram
    help: str
    samples: list[tuple[str, dict[str, str], float]] = field(default_factory=list)

    def add(self, value: float | None, suffix: str = "", **labels: str) -> None:
        if value is not None:
            self.samples.append((suffix, labels, float(value)))

    def render(self) -> str:
        lines = [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} {self.kind}"]
        for suffix, labels, value in self.samples:
            label_text = ",".join(f'{key}="{_escape(str(item))}"' for key, item in labels.items())
            name = f"{self.name}{suffix}"
            lines.append(f"{name}{{{label_text}}} {_number(value)}" if labels else f"{name} {_number(value)}")
        return "\n".join(lines) + "\n"


def render(families: Iterable[Family]) -> str:
    """Exposition text of ``families``."""
    return "".join(family.render() for family in families)


class Histogram:
    """Cumulative histogram with a fixed set of buckets per label value."""

    def __init__(self, buckets: tuple[float, ...]) -> None:
        self.buckets = buckets
        self._counts: dict[str, list[int]] = {}
        self._sums: dict[str, float] = {}

    def observe(self, label: str, value: float) -> None:
        counts = self._counts.setdefault(label, [0] * (len(self.buckets) + 1))
        for index, bound in enumerate(self.buckets):
            if value <= bound:
                counts[index] += 1
        counts[-1] += 1  # +Inf
        self._sums[label] = self._sums.get(label, 0.0) + value

    def family(self, name: str, help_text: str, label_name: str) -> Family:
        family = Family(name, "histogram", help_text)
        for label in sorted(self._counts):
            counts = self._counts[label]
            for bound, count in zip((*self.buckets, math.inf), counts, strict=True):
                family.add(count, "_bucket", **{label_name: label, "le": _number(bound)})
            family.add(self._sums[label], "_sum", **{label_name: label})
            family.add(counts[-1], "_count", **{label_name: label})
        return family


class ProcessMetrics:
    """Counters of this API process (each uvicorn worker process has its own)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: Counter[tuple[str, str]] = Counter()
        self._request_seconds = Histogram(REQUEST_BUCKETS)
        self._statement_seconds = Histogram(STATEMENT_BUCKETS)

    def observe_request(self, path: str, status: int, seconds: float) -> None:
        group = endpoint_group(path)
        with self._lock:
            self._requests[(group, str(status))] += 1
            self._request_seconds.observe(group, seconds)

    def observe_statement(self, statement: str, seconds: float) -> None:
        operation = statement.lstrip().split(None, 1)[0].lower() if statement.strip() else "other"
        with self._lock:
            self._statement_seconds.observe(operation if operation in _STATEMENTS else "other", seconds)

    def instrument(self, engine: Engine) -> None:
        """Time every statement executed through ``engine``."""

        def before(conn: Any, _cursor: Any, _statement: str, *_args: Any) -> None:
            conn.info.setdefault("proxyhunter_metrics_started", []).append(time.perf_counter())

        def after(conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
            started = conn.info.get("proxyhunter_metrics_started")
            if started:
                self.observe_statement(statement, time.perf_counter() - started.pop())

        event.listen(engine, "before_cursor_execute", before)
        event.listen(engine, "after_cursor_execute", after)

    def families(self) -> list[Family]:
        with self._lock:
            requests = Family(
                "proxyhunter_http_requests_total",
                "counter",
                "HTTP requests handled by this API process, by endpoint group and status code.",
            )
            for (group, code), count in sorted(self._requests.items()):
                requests.add(count, endpoint=group, code=code)
            return [
                requests,
                self._request_seconds.family(
                    "proxyhunter_http_request_duration_seconds",
                    "Time to answer HTTP requests in this API process.",
                    "endpoint",
                ),
                self._statement_seconds.family(
                    "proxyhunter_db_statement_duration_seconds",
                    "Duration of database statements executed by this API process.",
                    "operation",
                ),
            ]


class MetricsMiddleware:
    """Counts requests and their durations (pure ASGI, no per-path labels)."""

    def __init__(self, app: ASGIApp, *, metrics: ProcessMetrics) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status = 500

        async def record_status(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, record_status)
        finally:
            self.metrics.observe_request(str(scope.get("path", "")), status, time.perf_counter() - started)


def _timestamp(value: Any) -> float | None:
    if isinstance(value, datetime):
        return value.timestamp()
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _count(value: Any) -> float | None:
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def statistics_families(stats: Mapping[str, Any]) -> list[Family]:
    """Gauges derived from the public statistics document."""
    proxies = Family("proxyhunter_proxies", "gauge", "Stored configurations by status.")
    for status, count in sorted((stats.get("totals") or {}).items()):
        if status != "discovered":
            proxies.add(_count(count), status=status)

    by_protocol = Family("proxyhunter_protocol_proxies", "gauge", "Stored configurations by protocol.")
    working = Family("proxyhunter_protocol_working", "gauge", "Working configurations by protocol.")
    latency = Family(
        "proxyhunter_protocol_latency_average_ms",
        "gauge",
        "Average latency of working configurations by protocol.",
    )
    for row in stats.get("protocols") or []:
        protocol = str(row.get("protocol"))
        by_protocol.add(_count(row.get("total")), protocol=protocol)
        working.add(_count(row.get("working")), protocol=protocol)
        latency.add(_count(row.get("average_latency_ms")), protocol=protocol)

    failures = Family(
        "proxyhunter_failures", "gauge", "Configurations that are not working, by protocol and failure kind."
    )
    for protocol, kinds in sorted(((stats.get("failures") or {}).get("by_protocol") or {}).items()):
        for kind, count in sorted(kinds.items()):
            failures.add(_count(count), protocol=str(protocol), kind=str(kind))

    quality = Family("proxyhunter_quality", "gauge", "Working configurations by quality category.")
    for category, count in sorted((stats.get("quality") or {}).items()):
        quality.add(_count(count), category=category)

    telegram = Family("proxyhunter_telegram_proxies", "gauge", "Telegram proxies (MTProto and SOCKS5).")
    for kind in ("mtproto", "socks5"):
        row = (stats.get("telegram") or {}).get(kind) or {}
        telegram.add(_count(row.get("total")), type=kind, state="total")
        telegram.add(_count(row.get("working")), type=kind, state="working")

    average = Family(
        "proxyhunter_working_latency_average_ms", "gauge", "Average latency of working configurations."
    )
    average.add(_count(stats.get("average_latency_ms")))
    median = Family(
        "proxyhunter_working_latency_median_ms", "gauge", "Median latency of working configurations."
    )
    median.add(_count(stats.get("median_latency_ms")))

    source_families = {
        "enabled": Family("proxyhunter_source_enabled", "gauge", "Whether a public source is enabled."),
        "failures": Family(
            "proxyhunter_source_consecutive_failures",
            "gauge",
            "Consecutive failed fetches of a public source.",
        ),
        "cooldown": Family(
            "proxyhunter_source_cooling_down",
            "gauge",
            "1 while a failing public source is paused (cooldown).",
        ),
        "success_ratio": Family(
            "proxyhunter_source_fetch_success_ratio",
            "gauge",
            "Share of successful fetches of a public source.",
        ),
        "configs": Family("proxyhunter_source_configs", "gauge", "Configurations listed by a public source."),
        "working": Family(
            "proxyhunter_source_working", "gauge", "Working configurations listed by a public source."
        ),
        "last_fetch": Family(
            "proxyhunter_source_last_fetch_timestamp_seconds",
            "gauge",
            "Last fetch of a public source (Unix time).",
        ),
        "last_success": Family(
            "proxyhunter_source_last_success_timestamp_seconds",
            "gauge",
            "Last successful fetch of a public source (Unix time).",
        ),
        "duration": Family(
            "proxyhunter_source_last_fetch_duration_seconds",
            "gauge",
            "Duration of the last fetch of a public source.",
        ),
    }
    for row in stats.get("sources") or []:
        name = str(row.get("name"))
        source_families["enabled"].add(1.0 if row.get("enabled") else 0.0, source=name)
        source_families["failures"].add(_count(row.get("consecutive_failures")), source=name)
        source_families["cooldown"].add(1.0 if row.get("cooldown_until") else 0.0, source=name)
        source_families["success_ratio"].add(_count(row.get("fetch_success_rate")), source=name)
        source_families["configs"].add(_count(row.get("configs")), source=name)
        source_families["working"].add(_count(row.get("working")), source=name)
        source_families["last_fetch"].add(_timestamp(row.get("last_fetch_at")), source=name)
        source_families["last_success"].add(_timestamp(row.get("last_success_at")), source=name)
        duration_ms = _count(row.get("last_duration_ms"))
        source_families["duration"].add(duration_ms / 1000 if duration_ms is not None else None, source=name)
    private = Family("proxyhunter_private_sources", "gauge", "Private sources (never named).")
    private.add(_count(stats.get("private_sources")))
    return [
        proxies,
        by_protocol,
        working,
        latency,
        failures,
        quality,
        telegram,
        average,
        median,
        *source_families.values(),
        private,
    ]


def run_families(runs: Mapping[str, dict[str, Any] | None]) -> list[Family]:
    """Latest pipeline runs: time, duration, status and their counts (no error texts)."""
    finished = Family("proxyhunter_last_run_timestamp_seconds", "gauge", "End of the latest run (Unix time).")
    duration = Family("proxyhunter_last_run_duration_seconds", "gauge", "Duration of the latest run.")
    status = Family(
        "proxyhunter_last_run_status", "gauge", "Status of the latest run (1 for the current status)."
    )
    for kind in RUN_KINDS:
        run = runs.get(kind)
        if not run:
            continue
        started_at, finished_at = _timestamp(run.get("started_at")), _timestamp(run.get("finished_at"))
        finished.add(finished_at, kind=kind)
        if started_at is not None and finished_at is not None:
            duration.add(max(0.0, finished_at - started_at), kind=kind)
        current = str(run.get("status"))
        for state in RUN_STATUSES:
            status.add(1.0 if current == state else 0.0, kind=kind, status=state)

    families = [finished, duration, status]
    test = (runs.get("test") or {}).get("details") or {}
    tested = Family(
        "proxyhunter_last_test_tested", "gauge", "Configurations tested in the latest test run, by protocol."
    )
    passed = Family(
        "proxyhunter_last_test_working",
        "gauge",
        "Configurations that passed in the latest test run, by protocol.",
    )
    for protocol, counts in sorted((test.get("by_protocol") or {}).items()):
        tested.add(_count(counts.get("tested")), protocol=str(protocol))
        passed.add(_count(counts.get("working")), protocol=str(protocol))
    failed = Family("proxyhunter_last_test_failures", "gauge", "Failures in the latest test run, by kind.")
    for kind, count in sorted((test.get("failures") or {}).items()):
        failed.add(_count(count), kind=str(kind))
    families += [tested, passed, failed]

    collect = (runs.get("collect") or {}).get("details") or {}
    collected = Family("proxyhunter_last_collect", "gauge", "Counts of the latest collection run.")
    for key in (
        "sources",
        "failed_sources",
        "discovered",
        "duplicates",
        "new",
        "updated",
        "invalid",
        "expired",
    ):
        collected.add(_count(collect.get(key)), count=key)
    families.append(collected)
    return families


def service_families(
    *, version: str, database_up: bool, schema_version: int | None, latest: int
) -> list[Family]:
    """Build information and database state."""
    info = Family("proxyhunter_build_info", "gauge", "ProxyHunter version of this API process.")
    info.add(1.0, version=version)
    database = Family("proxyhunter_database_up", "gauge", "1 if the database answered the last scrape.")
    database.add(1.0 if database_up else 0.0)
    schema = Family("proxyhunter_schema_version", "gauge", "Schema version stored in the database.")
    schema.add(_count(schema_version))
    expected = Family("proxyhunter_schema_version_expected", "gauge", "Schema version this code requires.")
    expected.add(float(latest))
    return [info, database, schema, expected]
