"""Generate an SQL fixture with the schema and sample data of a released version.

The migration tests upgrade this fixture, so they run against a database that was
created by the *released* code (checked out from a git ref), not a hand-written
approximation of the old schema.

    python scripts/generate_schema_fixture.py --ref v1.0.0 --output tests/fixtures/proxyhunter_v1.sql

The sample configurations use documentation address ranges (RFC 5737) and are never
contacted or published.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")  # no leading '-': never parsed as an option
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
FIXTURE_URIS = [
    (
        "vless://a3482e88-686a-4a58-8126-99c9df64b7bf@192.0.2.10:443"
        "?encryption=none&security=tls&sni=fixture.example&type=tcp#fixture-vless",
        "fixture-public",
    ),
    (
        "trojan://fixture-password@198.51.100.20:443?security=tls&sni=fixture.example#fixture-trojan",
        "fixture-public",
    ),
    ("ss://YWVzLTI1Ni1nY206Zml4dHVyZS1wYXNzd29yZA@203.0.113.30:8388#fixture-ss", "fixture-private"),
    ("socks5://203.0.113.40:1080#fixture-socks", "fixture-public"),
    ("tg://proxy?server=192.0.2.50&port=443&secret=dd00112233445566778899aabbccddeeff", "fixture-public"),
]


def generate(database_path: Path, source_root: Path) -> None:
    """Create the sample database with the package found in ``source_root``."""
    import proxyhunter
    from proxyhunter.core.config import DatabaseSettings, ScoringSettings, SourceDefinition
    from proxyhunter.core.dedup import Deduplicator
    from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, ValidationLevel
    from proxyhunter.core.scoring import QualityScorer
    from proxyhunter.core.validator import PolicyVerdict
    from proxyhunter.database.engine import Database
    from proxyhunter.database.repository import ProxyRepository
    from proxyhunter.protocols.registry import create_default_registry
    from proxyhunter.sources.collector import SourceRunResult

    package_dir = Path(proxyhunter.__file__).resolve().parent
    if source_root.resolve() not in package_dir.parents:
        raise SystemExit(f"imported the wrong package: {package_dir}")

    database = Database(DatabaseSettings(url=f"sqlite:///{database_path.as_posix()}"))
    database.create_schema()
    repository = ProxyRepository(database, history_days=30)
    registry = create_default_registry()
    definitions = [
        SourceDefinition(name="fixture-public", type="url", url="https://example.com/list.txt"),
        SourceDefinition(
            name="fixture-private",
            type="url",
            url="https://example.com/private.txt",
            private=True,
            publish=False,
        ),
    ]
    source_ids = repository.sync_sources(
        definitions, {"fixture-public": "https://example.com/list.txt", "fixture-private": "private"}
    )
    repository.record_source_runs(
        [
            SourceRunResult(name="fixture-public", type="url", ok=True, started_at=NOW, configs=4),
            SourceRunResult(name="fixture-private", type="url", ok=False, started_at=NOW, error="HTTP 503"),
        ]
    )
    first_seen = NOW - timedelta(days=2)
    deduplicator = Deduplicator(registry)
    for uri, source in FIXTURE_URIS:
        deduplicator.add(registry.parse(uri), source, first_seen)
    discovered = deduplicator.results()
    repository.upsert_discovered(
        discovered,
        verdicts={item.fingerprint: PolicyVerdict(ok=True) for item in discovered},
        source_ids=source_ids,
        now=first_seen,
    )
    by_protocol = {item.config.protocol.value: item.fingerprint for item in discovered}
    scorer = QualityScorer(ScoringSettings())

    def check(fingerprint: str, success: bool, when: datetime, latency: float) -> CheckResult:
        return CheckResult(
            fingerprint=fingerprint,
            status=ProxyStatus.WORKING if success else ProxyStatus.OFFLINE,
            success=success,
            stage=TestStage.COMPLETE if success else TestStage.TCP,
            level=ValidationLevel.PROTOCOL if success else ValidationLevel.DNS,
            tested_at=when,
            latency_ms=latency if success else None,
            jitter_ms=4.0 if success else None,
            attempts=3,
            successes=3 if success else 0,
            error=None if success else "ConnectionError: TCP connect timed out",
        )

    for days_ago in (2, 1, 0):
        when = NOW - timedelta(days=days_ago)
        repository.save_test_results(
            [
                check(by_protocol["vless"], True, when, 180.0 + 10 * days_ago),
                check(by_protocol["mtproto"], True, when, 420.0),
                check(by_protocol["trojan"], False, when, 0.0),
                check(by_protocol["socks5"], days_ago == 2, when, 900.0),
            ],
            scorer,
            now=when,
        )
    run_id = repository.start_run("run")
    repository.finish_run(run_id, "success", {"fixture": True})
    database.dispose()


def build(ref: str, output: Path) -> None:
    """Extract ``ref`` from git, generate the database with it and dump it as SQL."""
    git = shutil.which("git")
    if git is None:
        raise SystemExit("git executable not found")
    if not _REF_RE.fullmatch(ref):
        raise SystemExit(f"invalid git ref: {ref!r}")
    # Fixed executable and validated arguments, no shell involved.
    commit = subprocess.run(  # noqa: S603
        [git, "rev-parse", "--verify", f"{ref}^{{commit}}"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="proxyhunter-fixture-") as temp:
        temp_dir = Path(temp)
        archive = temp_dir / "source.zip"
        subprocess.run(  # noqa: S603
            [git, "archive", "--format=zip", "-o", str(archive), commit, "proxyhunter"],
            cwd=REPO_ROOT,
            check=True,
        )
        source_root = temp_dir / "source"
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(source_root)
        database_path = temp_dir / "fixture.db"
        env = {**os.environ, "PYTHONPATH": str(source_root)}
        subprocess.run(  # noqa: S603 - re-runs this script with the interpreter running it
            [
                sys.executable,
                str(Path(__file__).resolve()),
                "--generate",
                str(database_path),
                str(source_root),
            ],
            check=True,
            env=env,
        )
        connection = sqlite3.connect(database_path)
        try:
            statements = list(connection.iterdump())
        finally:
            connection.close()
    header = [
        f"-- ProxyHunter database fixture generated from {ref} ({commit[:12]})",
        "-- by scripts/generate_schema_fixture.py. Documentation addresses only (RFC 5737).",
    ]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join([*header, *statements]) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {output} ({len(statements)} statements) from {ref} ({commit[:12]})")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ref", default="v1.0.0", help="git ref of the release (default: v1.0.0)")
    parser.add_argument("--output", type=Path, default=Path("tests/fixtures/proxyhunter_v1.sql"))
    parser.add_argument("--generate", nargs=2, metavar=("DATABASE", "SOURCE_ROOT"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.generate:
        generate(Path(args.generate[0]), Path(args.generate[1]))
        return
    build(args.ref, args.output)


if __name__ == "__main__":
    main()
