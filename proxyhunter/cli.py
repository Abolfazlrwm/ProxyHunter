"""Command line interface.

Examples::

    python main.py collect
    python main.py test --limit 500 --protocol vless
    python main.py publish
    python main.py run                 # collect + test + publish
    python main.py run --loop --interval 3600
    python main.py stats
    python main.py check "socks5://203.0.113.5:1080"
    python main.py serve --port 8000
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from proxyhunter import __version__
from proxyhunter.core.config import Settings, load_settings
from proxyhunter.core.exceptions import ConfigurationError, ProxyHunterError
from proxyhunter.core.logging import configure_logging, get_logger
from proxyhunter.core.models import Protocol
from proxyhunter.core.redaction import describe_exception

log = get_logger("proxyhunter.cli")

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="proxyhunter",
        description=(
            "ProxyHunter - smart multi-source proxy aggregator, validator and Telegram proxy monitor."
        ),
    )
    parser.add_argument(
        "-c", "--config", help="settings file (default: $PROXYHUNTER_CONFIG or config/settings.yaml)"
    )
    parser.add_argument(
        "--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="override logging.level"
    )
    parser.add_argument("--log-format", choices=["console", "json"], help="override logging.format")
    parser.add_argument("--version", action="version", version=f"ProxyHunter {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    collect = sub.add_parser("collect", help="collect configurations from enabled sources")
    collect.add_argument(
        "--summary-only", action="store_true", help="omit per-source diagnostics; fail when no sources ran"
    )
    collect.add_argument(
        "--source", action="append", metavar="NAME", help="collect only this source (repeatable)"
    )

    test = sub.add_parser("test", help="validate and test stored configurations")
    test.add_argument(
        "--require-evidence",
        action="store_true",
        help="fail if no end-to-end success was observed in this run",
    )
    test.add_argument("--limit", type=int, help="maximum number of configurations to test")
    test.add_argument(
        "--protocol",
        action="append",
        choices=[protocol.value for protocol in Protocol],
        help="restrict to protocol",
    )
    test.add_argument("--concurrency", type=int, help="override testing.concurrency")

    publish = sub.add_parser("publish", help="write result files")
    publish.add_argument("--output", help="override publishing.output_dir")

    snapshot = sub.add_parser("snapshot", help="verify and print a pinned publication directory")
    snapshot.add_argument("--previous", action="store_true", help="select the previous valid generation")
    snapshot.add_argument("--output", help="override publishing.output_dir")

    run = sub.add_parser("run", help="collect, test and publish")
    run.add_argument("--limit", type=int, help="maximum number of configurations to test")
    run.add_argument("--skip-collect", action="store_true", help="skip the collection stage")
    run.add_argument("--skip-test", action="store_true", help="skip the testing stage")
    run.add_argument("--loop", action="store_true", help="run repeatedly (worker mode)")
    run.add_argument("--interval", type=float, default=3600.0, help="seconds between runs with --loop")

    stats = sub.add_parser("stats", help="show statistics")
    stats.add_argument("--json", action="store_true", help="print JSON")

    sources = sub.add_parser("sources", help="list sources and their reliability")
    sources.add_argument("--json", action="store_true", help="print JSON")

    check = sub.add_parser("check", help="validate and test a single share link (nothing is stored)")
    check.add_argument(
        "uri", help="share link (vmess://, vless://, trojan://, ss://, socks5://, http://, tg://...)"
    )
    check.add_argument("--json", action="store_true", help="print JSON")

    serve = sub.add_parser("serve", help="run the REST API and dashboard")
    serve.add_argument("--host", help="bind address (default: api.host)")
    serve.add_argument("--port", type=int, help="port (default: api.port)")

    migrate = sub.add_parser("migrate", help="create or upgrade the database schema")
    migrate.add_argument(
        "--check", action="store_true", help="only report pending migrations (exit code 1 if any)"
    )
    sub.add_parser("init-db", help="create or upgrade the database schema (alias of migrate)")
    sub.add_parser("prune", help="apply data retention rules")
    return parser


def _pipeline(settings: Settings) -> Any:
    from proxyhunter.core.pipeline import Pipeline

    return Pipeline(settings)


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def cmd_collect(settings: Settings, args: argparse.Namespace) -> int:
    pipeline = _pipeline(settings)
    try:
        if args.source:
            unknown = set(args.source) - {source.name for source in settings.sources}
            if unknown:
                print(f"error: unknown source(s): {', '.join(sorted(unknown))}", file=sys.stderr)
                return EXIT_USAGE
        summary = asyncio.run(pipeline.collect(only=args.source))
    finally:
        pipeline.close()
    print(
        f"Collected from {summary.sources} sources ({summary.failed_sources} failed): "
        f"{summary.discovered} unique configs, {summary.new} new, {summary.duplicates} duplicates, "
        f"{summary.invalid} rejected by policy, {summary.expired} expired"
    )
    if args.summary_only:
        return EXIT_OK if summary.sources > summary.failed_sources else EXIT_FAILURE
    for name, error in summary.errors.items():
        print(f"  ! {name}: {error}")
    for name, until in summary.cooling_down.items():
        print(f"  - {name}: paused after repeated failures until {until} (collect --source {name} forces it)")
    return EXIT_OK if summary.sources == 0 or summary.failed_sources < summary.sources else EXIT_FAILURE


def cmd_test(settings: Settings, args: argparse.Namespace) -> int:
    if args.concurrency:
        settings.testing.concurrency = args.concurrency
    pipeline = _pipeline(settings)
    try:
        protocols = [Protocol(value) for value in args.protocol] if args.protocol else None
        summary = asyncio.run(pipeline.test(limit=args.limit, protocols=protocols))
    finally:
        pipeline.close()
    print(
        f"Tested {summary.tested}/{summary.selected} configs in {summary.duration_s}s: "
        f"{summary.working} working, {summary.reachable} reachable, "
        f"{summary.offline} offline, {summary.invalid} invalid, "
        f"{summary.untestable} untestable"
    )
    for protocol, counts in sorted(summary.by_protocol.items()):
        print(f"  {protocol:<12} {counts['working']:>6} / {counts['tested']:<6} working")
    if summary.verification_levels:
        print(
            "  verification levels: "
            + ", ".join(f"{k} {v}" for k, v in sorted(summary.verification_levels.items()))
        )
    if summary.failures:
        failures = ", ".join(f"{kind} {count}" for kind, count in sorted(summary.failures.items()))
        print(f"  failures: {failures}")
    return EXIT_FAILURE if args.require_evidence and summary.working == 0 else EXIT_OK


def cmd_publish(settings: Settings, args: argparse.Namespace) -> int:
    if args.output:
        settings.publishing.output_dir = args.output
    pipeline = _pipeline(settings)
    try:
        report = pipeline.publish()
    finally:
        pipeline.close()
    print(f"Published to {report.output_dir}:")
    for name, count in report.files.items():
        print(f"  {name:<24} {count}")
    return EXIT_OK


def cmd_run(settings: Settings, args: argparse.Namespace) -> int:
    while True:
        pipeline = _pipeline(settings)
        started = time.monotonic()
        try:
            result = asyncio.run(
                pipeline.run(skip_collect=args.skip_collect, skip_test=args.skip_test, limit=args.limit)
            )
            _print_run_summary(result)
        except ProxyHunterError as exc:
            log.error("run.failed", error=describe_exception(exc))
            if not args.loop:
                raise
        finally:
            pipeline.close()
        if not args.loop:
            return EXIT_OK
        delay = max(0.0, args.interval - (time.monotonic() - started))
        log.info("run.sleeping", seconds=round(delay))
        time.sleep(delay)


def _print_run_summary(result: dict[str, Any]) -> None:
    collect = result.get("collect")
    if collect:
        print(
            f"collect: {collect['discovered']} unique ({collect['new']} new) "
            f"from {collect['sources']} sources, {collect['failed_sources']} failed"
        )
    test = result.get("test")
    if test:
        print(f"test:    {test['working']} working / {test['tested']} tested in {test['duration_s']}s")
    publish = result.get("publish")
    if publish:
        files = publish["files"]
        print(
            f"publish: {files.get('working-configs.txt', 0)} working configs, "
            f"{files.get('telegram-proxies.txt', 0)} Telegram proxies"
        )


def cmd_stats(settings: Settings, args: argparse.Namespace) -> int:
    pipeline = _pipeline(settings)
    try:
        stats = pipeline.stats()
    finally:
        pipeline.close()
    if args.json:
        _print_json(stats)
        return EXIT_OK
    totals = stats["totals"]
    print(f"ProxyHunter {stats['version']} statistics ({stats['generated_at']})")
    print(
        f"  discovered {totals['discovered']}  working {totals['working']}  offline {totals['offline']}  "
        f"pending {totals['pending']}  invalid {totals['invalid']}  expired {totals['expired']}  "
        f"untestable {totals['untestable']}"
    )
    if stats["average_latency_ms"] is not None:
        print(f"  latency avg {stats['average_latency_ms']} ms, median {stats['median_latency_ms']} ms")
    print("  protocols:")
    for row in stats["protocols"]:
        latency = f"{row['average_latency_ms']} ms" if row["average_latency_ms"] is not None else "-"
        print(
            f"    {row['protocol']:<12} total {row['total']:>7}  working {row['working']:>6}  avg {latency}"
        )
    telegram = stats["telegram"]
    print(
        f"  telegram: {telegram['working']} working / {telegram['total']} total "
        f"(MTProto {telegram['mtproto']['working']}, SOCKS5 {telegram['socks5']['working']})"
    )
    quality = stats["quality"]
    print("  quality:  " + "  ".join(f"{name} {count}" for name, count in quality.items()))
    failures = (stats.get("failures") or {}).get("total") or {}
    if failures:
        ordered = sorted(failures.items(), key=lambda item: (-item[1], item[0]))
        print("  failures: " + "  ".join(f"{kind} {count}" for kind, count in ordered))
    print(
        f"  last collection: {stats['last_collection_at'] or 'never'}   "
        f"last test: {stats['last_test_at'] or 'never'}"
    )
    return EXIT_OK


def cmd_sources(settings: Settings, args: argparse.Namespace) -> int:
    pipeline = _pipeline(settings)
    try:
        rows = pipeline.stats()["sources"]
    finally:
        pipeline.close()
    configured = {source.name: source for source in settings.sources}
    if args.json:
        _print_json(rows)
        return EXIT_OK
    print(
        f"{'name':<28} {'type':<13} {'trust':<10} {'enabled':<8} "
        f"{'configs':>8} {'working':>8} {'fetch ok':>9}"
    )
    names = sorted({*configured, *(row["name"] for row in rows)})
    by_name = {row["name"]: row for row in rows}
    for name in names:
        row = by_name.get(name, {})
        definition = configured.get(name)
        rate = row.get("fetch_success_rate")
        print(
            f"{name:<28} {(definition.type if definition else row.get('type', '?')):<13} "
            f"{(definition.trust.value if definition else row.get('trust', '?')):<10} "
            f"{('yes' if (definition.enabled if definition else row.get('enabled')) else 'no'):<8} "
            f"{row.get('configs', 0):>8} {row.get('working', 0):>8} "
            f"{(f'{rate * 100:.0f}%' if rate is not None else '-'):>9}"
        )
        if row.get("last_error"):
            print(f"    last error: {row['last_error']}")
        if row.get("cooldown_until"):
            failures = row.get("consecutive_failures", 0)
            print(f"    paused until {row['cooldown_until']} after {failures} failures")
        rejected = row.get("last_rejected") or {}
        if rejected:
            ordered = sorted(rejected.items(), key=lambda item: (-item[1], item[0]))
            print("    rejected: " + ", ".join(f"{category} {count}" for category, count in ordered))
    return EXIT_OK


def cmd_check(settings: Settings, args: argparse.Namespace) -> int:
    from proxyhunter.core.pipeline import Pipeline

    settings.database.url = "sqlite:///:memory:"
    pipeline = Pipeline(settings)
    try:
        result, label = asyncio.run(pipeline.check_uri(args.uri))
    finally:
        pipeline.close()
    payload = {
        "endpoint": label,
        "status": result.status.value,
        "success": result.success,
        "validation_level": result.level.value,
        "stage": result.stage.value,
        "latency_ms": result.latency_ms,
        "connect_ms": result.connect_ms,
        "jitter_ms": result.jitter_ms,
        "attempts": result.attempts,
        "successes": result.successes,
        "failure": result.failure.value if result.failure else None,
        "telegram_verified": result.telegram_verified or None,
        "error": result.error,
    }
    if args.json:
        _print_json(payload)
    else:
        for key, value in payload.items():
            if value is not None:
                print(f"{key:<17} {value}")
    return EXIT_OK if result.success else EXIT_FAILURE


def cmd_serve(settings: Settings, args: argparse.Namespace) -> int:
    import uvicorn

    from proxyhunter.api.app import create_app

    host = args.host or settings.api.host
    port = args.port or settings.api.port
    uvicorn.run(
        create_app(settings),
        host=host,
        port=port,
        log_level=settings.logging.level.lower(),
        # forwarding headers are evaluated by the application itself, only for
        # api.trusted_proxies (uvicorn would otherwise trust 127.0.0.1 implicitly)
        proxy_headers=False,
        server_header=False,
    )
    return EXIT_OK


def cmd_migrate(settings: Settings, args: argparse.Namespace) -> int:
    from proxyhunter.database.engine import Database
    from proxyhunter.database.migrations import LATEST_VERSION, pending_migrations, stored_version

    database = Database(settings.database)
    try:
        if getattr(args, "check", False):
            with database.engine.connect() as connection:
                version = stored_version(connection)
            pending = pending_migrations(version)
            if version is None:
                print(f"empty database; `migrate` will create schema version {LATEST_VERSION}")
                return EXIT_FAILURE
            for migration in pending:
                print(f"pending: v{migration.version} - {migration.description}")
            print(f"schema version {version}, latest {LATEST_VERSION}")
            return EXIT_FAILURE if pending else EXIT_OK
        report = database.create_schema()
    finally:
        database.dispose()
    if report.created:
        print(f"database schema created (version {report.to_version})")
    elif report.applied:
        print(f"database schema upgraded from version {report.from_version} to {report.to_version}")
        if report.backup is not None:
            print(f"backup of the previous database: {report.backup}")
    else:
        print(f"database schema is up to date (version {report.to_version})")
    return EXIT_OK


cmd_init_db = cmd_migrate


def cmd_prune(settings: Settings, args: argparse.Namespace) -> int:
    pipeline = _pipeline(settings)
    try:
        counts = pipeline.prune()
    finally:
        pipeline.close()
    print("pruned: " + ", ".join(f"{name}={count}" for name, count in counts.items()))
    return EXIT_OK


def cmd_snapshot(settings: Settings, args: argparse.Namespace) -> int:
    from proxyhunter.core.generations import current_generation

    print(current_generation(Path(args.output or settings.publishing.output_dir), previous=args.previous))
    return EXIT_OK


COMMANDS: dict[str, Callable[[Settings, argparse.Namespace], int]] = {
    "collect": cmd_collect,
    "test": cmd_test,
    "publish": cmd_publish,
    "snapshot": cmd_snapshot,
    "run": cmd_run,
    "stats": cmd_stats,
    "sources": cmd_sources,
    "check": cmd_check,
    "serve": cmd_serve,
    "migrate": cmd_migrate,
    "init-db": cmd_init_db,
    "prune": cmd_prune,
}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    overrides: dict[str, Any] = {}
    if args.log_level or args.log_format:
        overrides["logging"] = {
            key: value
            for key, value in (("level", args.log_level), ("format", args.log_format))
            if value is not None
        }
    try:
        settings = load_settings(args.config, overrides=overrides or None)
    except ConfigurationError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    configure_logging(settings.logging.level, settings.logging.format)
    try:
        return COMMANDS[args.command](settings, args)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except ConfigurationError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ProxyHunterError as exc:
        print(f"error: {describe_exception(exc)}", file=sys.stderr)
        return EXIT_FAILURE


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
