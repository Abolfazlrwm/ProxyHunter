"""Static safety rules for the dashboard (complements the headless-browser regression tests)."""

from __future__ import annotations

import re
from pathlib import Path

STATIC = Path(__file__).resolve().parents[2] / "proxyhunter" / "dashboard" / "static"


def code_without_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return "\n".join(line.split("//", 1)[0] if "://" not in line else line for line in source.splitlines())


def test_dashboard_script_has_no_html_or_code_sinks() -> None:
    script = code_without_comments((STATIC / "app.js").read_text(encoding="utf-8"))
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in script, sink
    # no element attribute is derived from data except through the fixed svg()/el() helpers
    assert ".href" not in script and ".src" not in script and "window.open" not in script


def test_query_string_only_selects_fixed_data_sources() -> None:
    script = code_without_comments((STATIC / "app.js").read_text(encoding="utf-8"))
    assert script.count("window.location") == 1
    assert 'switch (params.get("data"))' in script
    assert "params.get(" not in script.replace('params.get("data")', "")


def test_page_declares_a_strict_content_security_policy() -> None:
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    policy = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page)
    assert policy is not None
    directives = dict(part.strip().split(" ", 1) for part in policy.group(1).split(";") if part.strip())
    assert directives["default-src"] == "'self'" and directives["script-src"] == "'self'"
    assert directives["connect-src"] == "'self'" and directives["object-src"] == "'none'"
    assert "<script>" not in page  # no inline scripts ...
    assert re.search(r"\son[a-z]+\s*=", page) is None  # ... and no inline event handlers
