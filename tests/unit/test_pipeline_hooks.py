"""Hooks added for interactive front ends: progress callbacks, explicit candidates, cancellation."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, ValidationLevel
from proxyhunter.core.pipeline import Pipeline
from proxyhunter.core.utils import utcnow
from proxyhunter.sources.collector import Collector, SourceRunResult

LINKS = [f"trojan://pw{index}@h{index}.example.net:443?security=tls#x" for index in range(4)]


@pytest.fixture
def open_pipeline() -> Iterator[Callable[[Any], Pipeline]]:
    """Create pipelines that are closed after the test (no leaked SQLite connections)."""
    created: list[Pipeline] = []

    def factory(settings: Any) -> Pipeline:
        pipeline = Pipeline(settings)
        created.append(pipeline)
        return pipeline

    yield factory
    for pipeline in created:
        pipeline.close()


def _settings(make_settings: Any, tmp_path: Path) -> Any:
    first = tmp_path / "a.txt"
    second = tmp_path / "b.txt"
    first.write_text("\n".join(LINKS[:2]), encoding="utf-8")
    second.write_text("\n".join(LINKS[2:]), encoding="utf-8")
    return make_settings(
        sources=[
            {"name": "file-a", "type": "file", "path": str(first)},
            {"name": "file-b", "type": "file", "path": str(second)},
            {"name": "missing", "type": "file", "path": str(tmp_path / "missing.txt")},
        ]
    )


async def test_collector_reports_each_finished_source(
    make_settings: Any, tmp_path: Path, open_pipeline: Callable[[Any], Pipeline]
) -> None:
    settings = _settings(make_settings, tmp_path)
    finished: list[SourceRunResult] = []
    pipeline = open_pipeline(settings)
    collector = Collector(settings, pipeline.registry, on_source_finished=finished.append)
    summary = await pipeline.collect(collector)
    assert summary.discovered == 4 and summary.failed_sources == 1
    assert sorted((result.name, result.ok, result.configs) for result in finished) == [
        ("file-a", True, 2),
        ("file-b", True, 2),
        ("missing", False, 0),
    ]


class _SlowTester:
    """Reports one result, then blocks until cancelled (stands in for slow network checks)."""

    def __init__(self) -> None:
        self.items: list[Any] = []

    async def test_many(
        self, items: Any, *, on_result: Any = None, deadline: float | None = None
    ) -> list[Any]:
        self.items = list(items)
        first = self.items[0]
        await on_result(
            CheckResult(
                first.fingerprint, ProxyStatus.OFFLINE, False, TestStage.TCP, ValidationLevel.DNS, utcnow()
            )
        )
        await asyncio.sleep(3600)
        return []


async def test_explicit_candidates_progress_and_cancellation(
    make_settings: Any, tmp_path: Path, open_pipeline: Callable[[Any], Pipeline]
) -> None:
    settings = _settings(make_settings, tmp_path)
    pipeline = open_pipeline(settings)
    await pipeline.collect()
    candidates = pipeline.repository.select_for_testing(
        limit=10,
        retest_working_after=__import__("datetime").timedelta(minutes=30),
        offline_backoff=__import__("datetime").timedelta(minutes=60),
        offline_backoff_max=__import__("datetime").timedelta(hours=24),
    )
    assert all(candidate.host.endswith(".example.net") for candidate in candidates)
    chosen = [candidate for candidate in candidates if candidate.host in {"h1.example.net", "h3.example.net"}]
    tester = _SlowTester()
    progress: list[tuple[int, int]] = []
    task = asyncio.create_task(
        pipeline.test(
            candidates=chosen, limit=1, tester=tester, on_progress=lambda *args: progress.append(args)
        )  # type: ignore[arg-type]
    )
    for _ in range(200):
        if progress:
            break
        await asyncio.sleep(0.01)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    else:  # pragma: no cover
        raise AssertionError("the test run was not cancelled")
    assert [item.fingerprint for item in tester.items] == [chosen[0].fingerprint]  # limit applies
    assert progress == [(1, 1)]
    assert pipeline.repository.recent_runs(["test"])[0]["status"] == "cancelled"
    history = pipeline.repository.proxy_history(chosen[0].fingerprint)
    assert len(history) == 1  # the measured result was stored despite the cancellation


async def test_cancelled_collection_is_recorded(
    make_settings: Any, tmp_path: Path, open_pipeline: Callable[[Any], Pipeline]
) -> None:
    settings = _settings(make_settings, tmp_path)
    pipeline = open_pipeline(settings)

    class Blocking(Collector):
        async def collect(self, definitions: Any = None) -> Any:
            await asyncio.sleep(3600)

    task = asyncio.create_task(pipeline.collect(Blocking(settings, pipeline.registry)))
    await asyncio.sleep(0.05)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    assert pipeline.repository.recent_runs(["collect"])[0]["status"] == "cancelled"
