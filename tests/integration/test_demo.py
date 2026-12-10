"""The offline demo (examples/local_demo.py) keeps working end to end."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from examples.local_demo import run_demo
from proxyhunter.core.generations import current_generation

pytestmark = pytest.mark.integration


async def test_offline_demo_runs_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    workdir = tmp_path / "demo"
    codes = await run_demo(workdir)
    assert codes == {"collect": 0, "test": 0, "publish": 0, "stats": 0, "sources": 0}
    output = capsys.readouterr().out
    assert "8 working" in output and "rejected: cipher 1, credentials 1" in output
    stats = json.loads(
        (current_generation(workdir / "results") / "statistics.json").read_text(encoding="utf-8")
    )
    assert stats["totals"]["working"] == 8 and stats["totals"]["invalid"] == 1
    assert stats["telegram"] == {**stats["telegram"], "working": 2, "total": 2}
    working = (
        (current_generation(workdir / "results") / "working-configs.txt")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert len(working) == 8
    assert {line.split("://", 1)[0] for line in working} == {
        "socks5",
        "http",
        "ss",
        "trojan",
        "vless",
        "vmess",
        "tg",
    }
