"""Build a statistics-only Pages artifact in a new directory. No runtime dependencies."""

from __future__ import annotations

import json
import math
import re
import shutil
from datetime import date, datetime
from pathlib import Path
from typing import Any

ASSETS = ("index.html", "app.js", "styles.css", "favicon.svg")
PROTOCOLS = frozenset({"http", "https", "socks5", "vmess", "vless", "shadowsocks", "trojan", "mtproto"})
COUNTS = "pending reachable working offline invalid expired untestable discovered"
LATENCY = "average_latency_ms median_latency_ms"
MAX_BYTES = 4 * 1024 * 1024


def numbers(row: dict[str, Any], fields: str) -> dict[str, int | float]:
    """Unknown keys, strings, booleans, non-finite and negative numbers are not public metrics."""
    return {
        key: value
        for key in fields.split()
        if type(value := row.get(key)) in (int, float) and 0 <= value <= 2**53 - 1 and math.isfinite(value)
    }


def stamp(value: Any, *, day: bool = False) -> str | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        if day:
            return date.fromisoformat(value).isoformat()
        return datetime.fromisoformat(value).isoformat()
    except ValueError:
        return None


def summary(raw: dict[str, Any]) -> dict[str, Any]:
    """Project onto a closed schema; never forward arbitrary labels, source locations or error text."""
    totals = numbers(raw["totals"], COUNTS)
    if "discovered" not in totals:
        raise ValueError("missing discovery count")
    telegram = raw.get("telegram", {})
    traffic = "total working average_latency_ms"
    version = raw.get("version", "")
    sources = []
    for index, row in enumerate(raw.get("sources", []), start=1):
        if row.get("publish") is not True:
            continue
        sources.append(
            {
                "name": f"Source {index}",
                "publish": True,
                "enabled": row.get("enabled") is True,
                "type": row.get("type")
                if row.get("type") in ("github", "telegram", "subscription", "website", "url", "file")
                else "other",
                "trust": row.get("trust")
                if row.get("trust") in ("trusted", "neutral", "untrusted")
                else "unknown",
                "last_fetch_at": stamp(row.get("last_fetch_at")),
                **numbers(row, "configs working reliability fetch_success_rate consecutive_failures"),
            }
        )
    return {
        "version": version
        if isinstance(version, str)
        and re.fullmatch(r"[0-9]{1,3}(?:[.][0-9]{1,3}){2}(?:rc[0-9]{1,3})?", version)
        else "",
        **{key: stamp(raw.get(key)) for key in ("last_collection_at", "last_test_at", "generated_at")},
        **numbers(raw, LATENCY),
        "totals": totals,
        "quality": numbers(raw.get("quality", {}), "excellent good average poor"),
        "protocols": [
            {"protocol": row["protocol"], **numbers(row, traffic)}
            for row in raw.get("protocols", [])
            if row.get("protocol") in PROTOCOLS
        ],
        "telegram": {
            **numbers(telegram, traffic),
            **{k: numbers(telegram.get(k, {}), traffic) for k in ("mtproto", "socks5")},
        },
        "sources": sources,
        "history": [
            {"date": when, **numbers(row, "tests success_rate average_latency_ms")}
            for row in raw.get("history", [])
            if (when := stamp(row.get("date"), day=True))
        ],
    }


def build(root: Path, out: Path, generation: Path | None = None) -> None:
    static = root / "proxyhunter/dashboard/static"
    source = (generation or (root / "results")) / "statistics.json"
    paths = [source, *(static / name for name in ASSETS)]
    if any(p.resolve() != p.absolute() or not p.is_file() or p.stat().st_size > MAX_BYTES for p in paths):
        raise ValueError("missing, linked or oversized Pages input")
    html = (static / "index.html").read_text(encoding="utf-8")
    if 'http-equiv="Content-Security-Policy"' not in html or "connect-src 'self'" not in html:
        raise ValueError("dashboard CSP missing; refusing to upload")
    stats = summary(json.loads(source.read_bytes()))
    out.mkdir(exist_ok=False)
    (out / "results").mkdir()
    for name in ASSETS:
        if name == "index.html":
            if "<head>" not in html:
                raise ValueError("missing dashboard head")
            (out / name).write_text(
                html.replace("<head>", '<head><meta name="proxyhunter-view" content="aggregates">', 1),
                encoding="utf-8",
            )
        else:
            shutil.copyfile(static / name, out / name)
    (out / "results/statistics.json").write_text(
        json.dumps(stats, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8"
    )
    (out / ".nojekyll").touch()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--generation", type=Path, help="verified generation from the snapshot CLI")
    build(Path.cwd(), Path.cwd() / "site", parser.parse_args().generation)
