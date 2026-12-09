"""Reproducible performance benchmarks: compare two ProxyHunter versions on one machine.

    python benchmarks/run_benchmarks.py --baseline v1.0.0 --output docs/benchmarks.md

The baseline is extracted from git (``proxyhunter`` and ``tests/helpers``) into a temporary
directory; the candidate is the working tree. Both run the identical workload in separate
processes:

* extract  - parse a plain-text document of N synthetic share links
* dedup    - fingerprint and de-duplicate the parsed configurations
* insert   - store them in a fresh SQLite database (``upsert_discovered``)
* update   - store the same set again (update path)
* results  - persist one successful test result per configuration incl. scoring
* publish  - write every result file
* validate - test M configurations against a *local* SOCKS5 proxy and HTTP target

Inputs are deterministic and use documentation address ranges (RFC 5737); nothing is published
and no third-party host is contacted. Every stage runs ``--repeat`` times and the median is reported.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import platform
import random
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")  # never parsed as a git option
DOC_NETWORKS = ("192.0.2.", "198.51.100.", "203.0.113.")


# --------------------------------------------------------------------------- workload


def synthetic_links(count: int, seed: int = 20261209) -> list[str]:
    """Deterministic, unique share links on documentation addresses."""
    rng = random.Random(seed)
    links: list[str] = []
    for index in range(count):
        host = f"{DOC_NETWORKS[index % 3]}{1 + (index // 3) % 254}"
        port = 1024 + index % 50000
        kind = index % 5
        token = f"{rng.getrandbits(128):032x}"
        uuid = f"{token[:8]}-{token[8:12]}-4{token[13:16]}-a{token[17:20]}-{token[20:32]}"
        if kind == 0:
            links.append(
                f"vless://{uuid}@{host}:{port}?encryption=none&security=tls&sni=example.com&type=ws&path=%2Fws#b{index}"
            )
        elif kind == 1:
            links.append(f"trojan://{token[:16]}@{host}:{port}?security=tls&sni=example.com#b{index}")
        elif kind == 2:
            userinfo = base64.urlsafe_b64encode(f"aes-256-gcm:{token[:12]}".encode()).decode().rstrip("=")
            links.append(f"ss://{userinfo}@{host}:{port}#b{index}")
        elif kind == 3:
            links.append(f"socks5://{token[:6]}:{token[6:12]}@{host}:{port}#b{index}")
        else:
            payload = {
                "v": "2",
                "ps": f"b{index}",
                "add": host,
                "port": str(port),
                "id": uuid,
                "aid": "0",
                "scy": "auto",
                "net": "tcp",
                "type": "none",
                "tls": "",
            }
            links.append("vmess://" + base64.b64encode(json.dumps(payload).encode()).decode())
    return links


def timed(function: Callable[..., Any], *args: Any, **kwargs: Any) -> tuple[float, Any]:
    started = time.perf_counter()
    result = function(*args, **kwargs)
    return time.perf_counter() - started, result


def run_workload(configs: int, validate: int, repeat: int, workdir: Path) -> dict[str, Any]:
    """Executed inside the interpreter whose ``proxyhunter`` package is being measured."""
    import proxyhunter
    from proxyhunter.core.config import ScoringSettings, Settings
    from proxyhunter.core.dedup import Deduplicator
    from proxyhunter.core.extractor import ConfigExtractor
    from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, ValidationLevel
    from proxyhunter.core.publisher import Publisher
    from proxyhunter.core.scoring import QualityScorer
    from proxyhunter.core.validator import PolicyVerdict
    from proxyhunter.database.engine import Database
    from proxyhunter.database.repository import ProxyRepository
    from proxyhunter.protocols.registry import create_default_registry

    registry = create_default_registry()
    document = "\n".join(synthetic_links(configs))
    samples: dict[str, list[float]] = {
        name: [] for name in ("extract", "dedup", "insert", "update", "results", "publish", "validate")
    }
    counts: dict[str, int] = {}
    for round_index in range(repeat):
        extractor = ConfigExtractor(registry, max_configs=configs * 2)
        seconds, extraction = timed(extractor.extract, document)
        samples["extract"].append(seconds)
        counts["parsed"] = len(extraction.configs)

        def deduplicate(extraction: Any = extraction) -> Any:
            deduplicator = Deduplicator(registry)
            now = datetime.now(UTC)
            for config in extraction.configs:
                deduplicator.add(config, "bench", now)
            return deduplicator.results()

        seconds, discovered = timed(deduplicate, extraction)
        samples["dedup"].append(seconds)
        counts["unique"] = len(discovered)

        round_dir = workdir / f"round{round_index}"
        round_dir.mkdir(parents=True, exist_ok=True)
        settings = Settings.model_validate(
            {
                "database": {"url": f"sqlite:///{(round_dir / 'bench.db').as_posix()}"},
                "logging": {"level": "ERROR"},
                "publishing": {
                    "output_dir": str(round_dir / "results"),
                    "max_working": 0,
                    "max_per_protocol": 0,
                },
            }
        )
        database = Database(settings.database)
        database.create_schema()
        repository = ProxyRepository(database)
        from proxyhunter.core.config import SourceDefinition

        source_ids = repository.sync_sources(
            [SourceDefinition(name="bench", type="url", url="https://example.com/b")]
        )
        verdicts = {item.fingerprint: PolicyVerdict(True) for item in discovered}
        upsert = repository.upsert_discovered
        seconds, _ = timed(upsert, discovered, verdicts=verdicts, source_ids=source_ids)
        samples["insert"].append(seconds)
        seconds, _ = timed(upsert, discovered, verdicts=verdicts, source_ids=source_ids)
        samples["update"].append(seconds)

        now = datetime.now(UTC)
        results = [
            CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING,
                success=True,
                stage=TestStage.COMPLETE,
                level=ValidationLevel.PROTOCOL,
                tested_at=now,
                latency_ms=100.0 + index % 900,
                jitter_ms=5.0,
                attempts=3,
                successes=3,
            )
            for index, item in enumerate(discovered)
        ]
        scorer = QualityScorer(ScoringSettings())
        seconds, _ = timed(repository.save_test_results, results, scorer, now=now)
        samples["results"].append(seconds)
        publisher = Publisher(settings, repository, create_default_registry())
        seconds, report = timed(publisher.publish, now)
        samples["publish"].append(seconds)
        counts["published_working"] = report.files.get("working-configs.txt", 0)
        database.dispose()

        seconds, working = timed(asyncio.run, _validate(validate))
        samples["validate"].append(seconds)
        counts["validated_working"] = working
        shutil.rmtree(round_dir, ignore_errors=True)
    return {
        "version": proxyhunter.__version__,
        "counts": counts,
        "median_seconds": {name: statistics.median(values) for name, values in samples.items()},
        "samples": samples,
    }


async def _validate(count: int) -> int:
    from proxyhunter.core.config import Settings
    from proxyhunter.core.tester import ConnectivityTester, TestItem
    from proxyhunter.protocols.registry import create_default_registry
    from tests.helpers.servers import HttpTargetServer, Socks5Server

    target = HttpTargetServer()
    socks = Socks5Server()
    await target.start()
    await socks.start()
    try:
        settings = Settings.model_validate(
            {
                "logging": {"level": "ERROR"},
                "security": {"allow_private_addresses": True},
                "testing": {
                    "test_url": f"http://127.0.0.1:{target.port}/generate_204",
                    "attempts": 1,
                    "concurrency": 64,
                    "per_ip_concurrency": 64,
                    "connections_per_second": 10000,
                },
            }
        )
        registry = create_default_registry()
        tester = ConnectivityTester(settings, registry)
        items = []
        for index in range(count):
            config = registry.parse(f"socks5://user{index}:pw@127.0.0.1:{socks.port}")
            items.append(TestItem(f"bench{index}", config))
        results = await tester.test_many(items)
        return sum(1 for result in results if result.success)
    finally:
        await socks.stop()
        await target.stop()


# ----------------------------------------------------------------------------- driver


def environment() -> dict[str, str]:
    cpu = platform.processor() or "unknown"
    powershell = shutil.which("powershell") if sys.platform == "win32" else None
    if powershell:
        probe = subprocess.run(  # noqa: S603 - fixed command
            [powershell, "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
            capture_output=True,
            text=True,
            check=False,
        )
        cpu = probe.stdout.strip() or cpu
    elif Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    return {
        "os": platform.platform(),
        "cpu": cpu,
        "logical_cpus": str(os.cpu_count()),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "date": datetime.now(UTC).strftime("%Y-%m-%d"),
    }


def run_in(source_root: Path, args: argparse.Namespace, workdir: Path) -> dict[str, Any]:
    env = {**os.environ, "PYTHONPATH": str(source_root), "PYTHONUTF8": "1"}
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--measure",
        "--configs",
        str(args.configs),
        "--validate",
        str(args.validate),
        "--repeat",
        str(args.repeat),
        "--workdir",
        str(workdir),
    ]
    completed = subprocess.run(command, env=env, cwd=source_root, capture_output=True, text=True, check=False)  # noqa: S603
    if completed.returncode != 0:
        raise SystemExit(f"benchmark failed in {source_root}:\n{completed.stderr[-3000:]}")
    return json.loads(completed.stdout.strip().splitlines()[-1])


def combine(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Median per stage over independent rounds (one process per round)."""
    stages = results[0]["median_seconds"].keys()
    return {
        "version": results[-1]["version"],
        "counts": results[-1]["counts"],
        "median_seconds": {
            stage: statistics.median(result["median_seconds"][stage] for result in results)
            for stage in stages
        },
        "rounds": len(results),
    }


def render_markdown(
    baseline: dict[str, Any], candidate: dict[str, Any], args: argparse.Namespace, env: dict[str, str]
) -> str:
    labels = {
        "extract": f"extract {args.configs} links",
        "dedup": "de-duplicate",
        "insert": "store (insert)",
        "update": "store (update)",
        "results": "persist test results + scoring",
        "publish": "publish all files",
        "validate": f"validate {args.validate} configs (local SOCKS5, concurrency 64)",
    }
    lines = [
        "| Stage | {} | {} | Change |".format(baseline["version"], candidate["version"]),
        "| --- | ---: | ---: | ---: |",
    ]
    for key, label in labels.items():
        old = baseline["median_seconds"][key]
        new = candidate["median_seconds"][key]
        change = (new - old) / old * 100 if old else 0.0
        lines.append(f"| {label} | {old:.3f} s | {new:.3f} s | {change:+.0f} % |")
    environment_lines = [f"* {key}: {value}" for key, value in env.items()]
    return "\n".join(
        [
            "# Benchmarks",
            "",
            "Reproduce on your machine (both versions run the identical workload in separate processes):",
            "",
            "```bash",
            f"python benchmarks/run_benchmarks.py --baseline {args.baseline} --configs {args.configs} "
            f"--validate {args.validate} --repeat {args.repeat} --output docs/benchmarks.md",
            "```",
            "",
            "Workload: deterministic synthetic share links (VLESS, Trojan, Shadowsocks, SOCKS5, VMess) on",
            "RFC 5737 documentation addresses; SQLite file database; validation against a local SOCKS5 proxy",
            "and HTTP target (loopback - this measures the engine, not the internet). Every round starts a",
            "fresh process per version with an untimed warm-up; the order of the versions alternates between",
            f"rounds; values are medians of {args.repeat} rounds; lower is better.",
            "",
            *lines,
            "",
            "Counts (candidate): "
            + ", ".join(f"{key} {value}" for key, value in candidate["counts"].items()),
            "",
            "Environment:",
            "",
            *environment_lines,
            "",
            "Interpretation: v2 does more work per stage by design (failure classification, score",
            "explanations, publication validation, manifest with SHA-256). Real-world collection and",
            "validation time is dominated by network latency, not by these CPU-bound stages.",
            "",
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--baseline", default="v1.0.0", help="git ref of the baseline version")
    parser.add_argument("--configs", type=int, default=20000)
    parser.add_argument("--validate", type=int, default=400)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--output", type=Path, help="write a Markdown report")
    parser.add_argument("--measure", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--workdir", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.measure:
        # untimed warm-up: lazy imports, regex compilation and ORM set-up happen here, not in the timings
        run_workload(min(500, args.configs), min(20, args.validate), 1, args.workdir / "warmup")
        print(json.dumps(run_workload(args.configs, args.validate, 1, args.workdir)))
        return
    if not _REF_RE.fullmatch(args.baseline):
        raise SystemExit(f"invalid git ref: {args.baseline!r}")
    git = shutil.which("git")
    if git is None:
        raise SystemExit("git executable not found")
    with tempfile.TemporaryDirectory(prefix="proxyhunter-bench-") as temp:
        temp_dir = Path(temp)
        archive = temp_dir / "baseline.zip"
        subprocess.run(  # noqa: S603 - fixed executable, ref passed as a single argument
            [
                git,
                "archive",
                "--format=zip",
                "-o",
                str(archive),
                args.baseline,
                "proxyhunter",
                "tests/__init__.py",
                "tests/helpers",
            ],
            cwd=REPO_ROOT,
            check=True,
        )
        baseline_root = temp_dir / "baseline"
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(baseline_root)
        rounds: dict[str, list[dict[str, Any]]] = {"baseline": [], "candidate": []}
        for round_index in range(args.repeat):
            # alternate the order so slow drift in machine load cannot favour one version
            order = [("baseline", baseline_root), ("candidate", REPO_ROOT)]
            if round_index % 2:
                order.reverse()
            for label, source_root in order:
                workdir = temp_dir / f"work-{label}-{round_index}"
                rounds[label].append(run_in(source_root, args, workdir))
        baseline = combine(rounds["baseline"])
        candidate = combine(rounds["candidate"])
    report = render_markdown(baseline, candidate, args, environment())
    print(report)
    if args.output:
        args.output.write_text(report, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
