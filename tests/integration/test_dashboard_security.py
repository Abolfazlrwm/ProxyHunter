"""Dashboard security regressions, exercised in a real headless browser.

The 1.0.0 dashboard fetched any URL given in ``?data=`` and rendered the response: a crafted
link made the published page display third-party statistics and made the visitor's browser
request an arbitrary URL (client-side request forgery; fixed for 1.0.1 and in 2.0). These tests
publish real result files, serve them with the dashboard from a local server, load the page in
headless Chrome / Edge / Chromium and inspect the rendered DOM and the requests that reached a
second ("attacker") server. Tampered result files (statistics, working configurations) must be
rendered as text, never as markup.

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

import pytest

from proxyhunter.core.config import ScoringSettings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, Trust, ValidationLevel
from proxyhunter.core.publisher import Publisher
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.utils import utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.protocols.registry import ProtocolRegistry
from tests.conftest import SettingsFactory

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


LINK = "vless://a3482e88-686a-4a58-8126-99c9df64b7bf@192.0.2.10:443?security=tls&sni=a.example#x"


def build_site(
    directory: Path, make_settings: SettingsFactory, registry: ProtocolRegistry, source: str = "legit-source"
) -> Path:
    """Dashboard files plus results/ published by the real pipeline (one working proxy)."""
    directory.mkdir(parents=True)
    for name in ("index.html", "app.js", "styles.css", "favicon.svg"):
        shutil.copy(STATIC / name, directory / name)
    settings = make_settings(publishing={"output_dir": str(directory / "publisher-store")})
    database = Database(settings.database)
    try:
        database.create_schema()
        repository = ProxyRepository(database)
        repository.sync_sources(
            [
                SourceDefinition(
                    name=source, type="url", url="https://example.com/list.txt", trust=Trust.TRUSTED
                )
            ]
        )
        now = utcnow()
        deduplicator = Deduplicator(registry)
        deduplicator.add(registry.parse(LINK), source, now)
        found = deduplicator.results()
        repository.upsert_discovered(found, now=now)
        result = CheckResult(
            fingerprint=found[0].fingerprint,
            status=ProxyStatus.WORKING,
            success=True,
            stage=TestStage.COMPLETE,
            level=ValidationLevel.PROTOCOL,
            tested_at=now,
            latency_ms=120.0,
            attempts=3,
            successes=3,
        )
        repository.save_test_results([result], QualityScorer(ScoringSettings()), now=now)
        generation = Publisher(settings, repository, registry).publish(now).output_dir
        shutil.copytree(generation, directory / "results")
    finally:
        database.dispose()
    return directory


def tamper(path: Path, change: Any) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document), encoding="utf-8")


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


def test_data_parameter_cannot_load_third_party_statistics(
    tmp_path: Path, serve: Any, make_settings: SettingsFactory, registry: ProtocolRegistry
) -> None:
    site_dir = build_site(tmp_path / "site", make_settings, registry)
    attacker_dir = build_site(tmp_path / "attacker", make_settings, registry, source="ATTACKER-SOURCE")
    shutil.copy(attacker_dir / "results" / "statistics.json", attacker_dir / "stats.json")
    # Same origin, different site: every project page of a GitHub account shares one origin
    # (<user>.github.io), so the Content-Security-Policy (connect-src 'self') cannot stop this.
    shutil.copytree(attacker_dir / "results", site_dir / "other-project")
    site = serve(site_dir)
    attacker = serve(attacker_dir, cors=True)
    attacker_url = f"http://127.0.0.1:{attacker.server_address[1]}/stats.json"
    page = f"http://127.0.0.1:{site.server_address[1]}/index.html"

    for crafted in (
        attacker_url,
        f"//127.0.0.1:{attacker.server_address[1]}/stats.json",
        "javascript:alert(1)",
        "/other-project/statistics.json",
        "other-project/statistics.json",
        "api",  # documented selectors: the page falls back to its own files
        "checkout",
    ):
        dom = dump_dom(f"{page}?data={crafted}", tmp_path / "profile")
        assert "ATTACKER-SOURCE" not in dom, crafted
        assert "legit-source" in dom, crafted  # the page keeps working with its own data
    assert attacker.requests == []  # the visitor's browser never contacted the third party
    assert not [path for path in site.requests if path.startswith("/other-project/")]

    selected = dump_dom(f"{page}?data=static", tmp_path / "profile")  # documented selectors still work
    assert "legit-source" in selected


def test_untrusted_strings_are_rendered_as_text(
    tmp_path: Path, serve: Any, make_settings: SettingsFactory, registry: ProtocolRegistry
) -> None:
    beacon_dir = tmp_path / "beacon"
    beacon_dir.mkdir()
    beacon = serve(beacon_dir, cors=True)
    probe = f"http://127.0.0.1:{beacon.server_address[1]}/executed"
    payload = f'<img src="{probe}" onerror="fetch(\'{probe}\')"><script>fetch("{probe}")</script>'
    site_dir = build_site(tmp_path / "site", make_settings, registry)

    def poison_statistics(document: dict[str, Any]) -> None:
        for source in document["sources"]:
            source.update(
                name=f"xss-source-{payload}",
                location=f"javascript:fetch('{probe}')",
                last_error=payload,
                consecutive_failures=1,
            )
        document["protocols"][0]["protocol"] = f"xss-protocol-{payload}"

    def poison_configs(document: dict[str, Any]) -> None:
        for entry in document["configs"]:
            entry.update(
                host=f"xss-host-{payload}",
                network=payload,
                quality_category=f'"><img src="{probe}">',
                confidence=payload,
                sources=[f"xss-attribution-{payload}"],
            )

    tamper(site_dir / "results" / "statistics.json", poison_statistics)
    tamper(site_dir / "results" / "working-configs.json", poison_configs)
    site = serve(site_dir)

    dom = dump_dom(f"http://127.0.0.1:{site.server_address[1]}/index.html", tmp_path / "profile")
    for marker in ("xss-source-&lt;img", "xss-host-&lt;img", "xss-attribution-&lt;img"):
        assert marker in dom, marker  # rendered as text (source table and proxy table) ...
    assert f'<img src="{probe}"' not in dom and '<script>fetch("' not in dom  # ... never as markup
    assert beacon.requests == []  # no payload was executed or loaded
