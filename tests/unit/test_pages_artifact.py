"""The Pages artifact is not the proxy distribution directory."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.build_pages import ASSETS, build, summary


def fixture_tree(root: Path) -> Path:
    static = root / "proxyhunter/dashboard/static"
    static.mkdir(parents=True)
    results = root / "results"
    results.mkdir()
    for name in ASSETS:
        (static / name).write_text("asset", encoding="utf-8")
    (static / "index.html").write_text(
        """<head><meta http-equiv="Content-Security-Policy" content="connect-src 'self'">""", encoding="utf-8"
    )
    (results / "statistics.json").write_text(json.dumps({"totals": {"discovered": 0}}), encoding="utf-8")
    for name in ("config.json", "working-configs.txt", "subscription.txt", "debug.db"):
        (results / name).write_text("non-public fixture", encoding="utf-8")
    (static / "debug.txt").touch()
    return static


def test_exact_artifact(tmp_path: Path) -> None:
    fixture_tree(tmp_path)
    site = tmp_path / "site"
    build(tmp_path, site)
    assert sorted(p.relative_to(site).as_posix() for p in site.rglob("*") if p.is_file()) == sorted(
        [*ASSETS, ".nojekyll", "results/statistics.json"]
    )
    with pytest.raises(FileExistsError):
        build(tmp_path, site)


def test_missing_csp_blocks_artifact(tmp_path: Path) -> None:
    static = fixture_tree(tmp_path)
    (static / "index.html").write_text("ordinary dashboard", encoding="utf-8")
    with pytest.raises(ValueError, match="CSP"):
        build(tmp_path, tmp_path / "site")
    assert not (tmp_path / "site").exists()


def test_stats_are_allowlisted_at_every_depth() -> None:
    marker = "non-public fixture"
    row = dict.fromkeys(
        ("name", "type", "trust", "location", "last_error", "last_fetch_at", "configs"), marker
    )
    raw = {
        "totals": {"discovered": 42, "working": marker},
        "version": marker,
        "median_latency_ms": float("nan"),
        "telegram": {"mtproto": {"total": marker}, "socks5": {"total": 3}},
        "protocols": [{"protocol": marker}, {"protocol": "http", "total": 9, "extra": marker}],
        "history": [{"date": marker}, {"date": "2026-01-01", "tests": 1, "extra": marker}],
        "sources": [{**row, "publish": True}, {**row, "publish": False}],
        "published": marker,
    }
    public = summary(raw)
    assert marker not in json.dumps(public, allow_nan=False)
    assert public["totals"] == {"discovered": 42}
    assert public["protocols"] == [{"protocol": "http", "total": 9}]
    assert public["telegram"]["socks5"] == {"total": 3}
    assert public["history"] == [{"date": "2026-01-01", "tests": 1}]
    assert len(public["sources"]) == 1
    assert summary(public)["sources"] == public["sources"]


def test_invalid_required_count_fails_closed() -> None:
    with pytest.raises(ValueError, match="discovery count"):
        summary({"totals": {"discovered": True}})
