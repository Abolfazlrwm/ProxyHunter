"""Dashboard security regressions, exercised in a real headless browser.

The 1.0.0 dashboard fetched any URL given in ``?data=`` and rendered the response: a crafted
link made the published page display third-party statistics and made the visitor's browser
request an arbitrary URL (client-side request forgery). These tests serve the dashboard from a
local server, load it in headless Chrome / Edge / Chromium and inspect the rendered DOM and the
requests that reached a second ("attacker") server.

A browser is found automatically (``PROXYHUNTER_BROWSER`` overrides the search). Without one the
tests are skipped locally and fail on CI (``CI=true``), so the regression cannot silently vanish.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

STATIC = Path(__file__).resolve().parents[2] / "proxyhunter" / "dashboard" / "static"
_CANDIDATES = [
    os.environ.get("PROXYHUNTER_BROWSER"),
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
    "msedge",
    "microsoft-edge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_browser() -> str | None:
    for candidate in _CANDIDATES:
        if not candidate:
            continue
        found = shutil.which(candidate) or (candidate if Path(candidate).is_file() else None)
        if found:
            return found
    return None


BROWSER = find_browser()
ON_CI = os.environ.get("CI") == "true"
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        BROWSER is None and not ON_CI, reason="no Chrome / Edge / Chromium found (set PROXYHUNTER_BROWSER)"
    ),
]


class _Handler(http.server.SimpleHTTPRequestHandler):
    """Static file handler that records every request path (and optionally allows CORS)."""

    cors = False

    def end_headers(self) -> None:
        if self.cors:
            self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def do_GET(self) -> None:
        self.server.requests.append(self.path)  # type: ignore[attr-defined]
        super().do_GET()

    def log_message(self, *args: Any) -> None:
        pass


class _CorsHandler(_Handler):
    cors = True


@pytest.fixture
def serve() -> Iterator[Any]:
    servers: list[http.server.ThreadingHTTPServer] = []

    def start(directory: Path, *, cors: bool = False) -> http.server.ThreadingHTTPServer:
        handler = functools.partial(_CorsHandler if cors else _Handler, directory=str(directory))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.requests = []  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def statistics(source_name: str, location: str = "https://example.com/list.txt") -> dict[str, Any]:
    """Smallest statistics document the dashboard renders completely."""
    return {
        "generated_at": "2026-12-09T21:00:00Z",
        "version": "test",
        "totals": {
            "discovered": 1,
            "working": 1,
            "offline": 0,
            "pending": 0,
            "invalid": 0,
            "expired": 0,
            "untestable": 0,
        },
        "protocols": [{"protocol": "vless", "total": 1, "working": 1, "average_latency_ms": 120.0}],
        "quality": {"excellent": 1, "good": 0, "average": 0, "poor": 0},
        "telegram": {},
        "history": [],
        "sources": [
            {
                "name": source_name,
                "type": "url",
                "trust": "community",
                "enabled": True,
                "location": location,
                "configs": 1,
                "working": 1,
                "fetch_count": 1,
                "consecutive_failures": 0,
                "last_error": source_name,
                "last_fetch_at": "2026-12-09T21:00:00Z",
            }
        ],
    }


def build_site(directory: Path, stats: dict[str, Any]) -> Path:
    directory.mkdir(parents=True)
    for name in ("index.html", "app.js", "styles.css", "favicon.svg"):
        shutil.copy(STATIC / name, directory / name)
    (directory / "results").mkdir()
    (directory / "results" / "statistics.json").write_text(json.dumps(stats), encoding="utf-8")
    return directory


def dump_dom(url: str, profile: Path) -> str:
    """Render ``url`` in a headless browser and return the serialised DOM."""
    if BROWSER is None:
        pytest.fail("a headless Chrome / Edge / Chromium is required on CI (set PROXYHUNTER_BROWSER)")
    args = [
        BROWSER,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        f"--user-data-dir={profile}",
        "--virtual-time-budget=6000",
        "--dump-dom",
        url,
    ]
    if sys.platform.startswith("linux"):
        args.insert(1, "--no-sandbox")  # CI containers run without a user namespace sandbox
    completed = subprocess.run(  # noqa: S603 - fixed browser binary, local URL
        args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False
    )
    assert "<html" in completed.stdout, completed.stderr[-2000:]
    return completed.stdout


def test_data_parameter_cannot_load_third_party_statistics(tmp_path: Path, serve: Any) -> None:
    site_dir = build_site(tmp_path / "site", statistics("legit-source"))
    # Same origin, different site: every project page of a GitHub account shares one origin
    # (<user>.github.io), so the Content-Security-Policy (connect-src 'self') cannot stop this.
    (site_dir / "other-project").mkdir()
    (site_dir / "other-project" / "statistics.json").write_text(
        json.dumps(statistics("ATTACKER-SOURCE")), encoding="utf-8"
    )
    site = serve(site_dir)
    attacker_dir = tmp_path / "attacker"
    attacker_dir.mkdir()
    (attacker_dir / "stats.json").write_text(json.dumps(statistics("ATTACKER-SOURCE")), encoding="utf-8")
    attacker = serve(attacker_dir, cors=True)
    site_port, attacker_port = site.server_address[1], attacker.server_address[1]
    attacker_url = f"http://127.0.0.1:{attacker_port}/stats.json"
    page = f"http://127.0.0.1:{site_port}/index.html"

    crafted = (
        attacker_url,  # absolute URL of a third party
        f"HTTP://127.0.0.1:{attacker_port}/stats.json",  # scheme in upper case
        f"//127.0.0.1:{attacker_port}/stats.json",  # protocol-relative
        f"/\\127.0.0.1:{attacker_port}/stats.json",  # backslash: browsers treat it as "//"
        f"http://127.0.0.1:{site_port}@127.0.0.1:{attacker_port}/stats.json",  # user-info confusion
        "data:application/json," + json.dumps(statistics("ATTACKER-SOURCE")),  # no request at all
        "javascript:alert(1)",
        "/other-project/statistics.json",  # same origin, another project
        "other-project/statistics.json",
        "./other-project/statistics.json",
        "static/../other-project/statistics.json",  # a selector with a path appended
        " static",  # near misses of the selectors are ignored, not interpreted
        "STATIC",
        "api ",
    )
    queries = [f"data={quote(value, safe='')}" for value in crafted]
    queries.append(f"data={quote(attacker_url, safe='')}&data=static")  # only the first value counts
    for query in queries:
        dom = dump_dom(f"{page}?{query}", tmp_path / "profile")
        assert "ATTACKER-SOURCE" not in dom, query
        assert "legit-source" in dom, query  # the page keeps working with its own data
    assert attacker.requests == []  # the visitor's browser never contacted the third party
    assert not [path for path in site.requests if path.startswith("/other-project/")]

    for selector in ("static", "checkout", "api"):  # the documented selectors still work
        assert "legit-source" in dump_dom(f"{page}?data={selector}", tmp_path / "profile"), selector


def test_untrusted_strings_are_rendered_as_text(tmp_path: Path, serve: Any) -> None:
    beacon_dir = tmp_path / "beacon"
    beacon_dir.mkdir()
    beacon = serve(beacon_dir, cors=True)
    probe = f"http://127.0.0.1:{beacon.server_address[1]}/executed"
    payload = f'<img src="{probe}" onerror="fetch(\'{probe}\')"><script>fetch("{probe}")</script>'
    stats = statistics(f"xss-{payload}", location=f"javascript:fetch('{probe}')")
    site = serve(build_site(tmp_path / "site", stats))

    dom = dump_dom(f"http://127.0.0.1:{site.server_address[1]}/index.html", tmp_path / "profile")
    assert "xss-&lt;img" in dom  # rendered as text ...
    assert f'<img src="{probe}"' not in dom and '<script>fetch("' not in dom  # ... never as markup
    assert beacon.requests == []  # no payload was executed or loaded


def test_built_pages_stays_in_project_and_never_requests_raw_feeds(tmp_path: Path, serve: Any) -> None:
    from scripts.build_pages import build

    project = tmp_path / "checkout"
    shutil.copytree(STATIC, project / "proxyhunter/dashboard/static")
    (project / "results").mkdir()
    (project / "results/statistics.json").write_text(json.dumps({"totals": {"discovered": 17}}))
    public = tmp_path / "public"
    public.mkdir()
    build(project, public / "project")
    server = serve(public)
    dom = dump_dom(f"http://127.0.0.1:{server.server_port}/project/?data=checkout", tmp_path / "profile")
    assert 'id="kpi-total">17<' in dom
    requests = [request.split("?", 1)[0] for request in server.requests]
    assert "/project/results/statistics.json" in requests
    assert not any(path.endswith("working-configs.json") for path in requests)
    assert all(path.startswith("/project/") or path == "/favicon.ico" for path in requests)
