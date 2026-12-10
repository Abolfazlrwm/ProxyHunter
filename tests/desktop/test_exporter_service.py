"""Service and exporter behaviour against a real SQLite database (no network access)."""

from __future__ import annotations

import asyncio
import base64
import csv
import json
from pathlib import Path

import pytest

from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.models import (
    CheckResult,
    FailureKind,
    Protocol,
    ProxyStatus,
    TestStage,
    ValidationLevel,
)
from proxyhunter.core.utils import utcnow
from proxyhunter.desktop import exporter as exporter_module
from proxyhunter.desktop.exporter import METADATA_FIELDS, ExportError, ExportFormat, public_status
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.scope import ScopeError
from proxyhunter.desktop.service import DesktopService, ProxyFilter

from .conftest import TROJAN_SECRET


def _record_results(service: DesktopService) -> None:
    """Store genuine core check results: one end-to-end, one TLS-only, one offline."""
    views, _ = service.query(ProxyFilter(status="pending", sort="first_seen", descending=False, limit=10))
    trojans = [view for view in views if view.protocol is Protocol.TROJAN]
    now = utcnow()
    results = [
        CheckResult(
            trojans[0].fingerprint,
            ProxyStatus.WORKING,
            True,
            TestStage.COMPLETE,
            ValidationLevel.PROTOCOL,
            now,
            latency_ms=120.0,
            attempts=2,
            successes=2,
        ),
        CheckResult(
            trojans[1].fingerprint,
            ProxyStatus.WORKING,
            True,
            TestStage.TLS,
            ValidationLevel.TLS,
            now,
            latency_ms=80.0,
            attempts=2,
            successes=2,
        ),
        CheckResult(
            trojans[2].fingerprint,
            ProxyStatus.OFFLINE,
            False,
            TestStage.TCP,
            ValidationLevel.DNS,
            now,
            attempts=2,
            failure=FailureKind.TIMEOUT,
            error="timeout",
        ),
    ]
    service.repository.save_test_results(results, service.pipeline.scorer)


def test_import_classifies_and_never_publishes(imported: DesktopService) -> None:
    data = imported.dashboard()
    assert data.total == 9 and data.pending == 8 and data.invalid == 1
    assert {row["protocol"] for row in data.protocols} == {"trojan", "vless", "socks5"}
    source = next(view.sources for view in imported.query(ProxyFilter(limit=1))[0])
    assert source[0].private and not source[0].publish
    assert data.recent_runs[0]["kind"] == "collect" and data.recent_runs[0]["status"] == "success"


def test_import_rejects_missing_and_oversized_files(service: DesktopService, tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="not found"):
        asyncio.run(service.import_file(tmp_path / "missing.txt"))
    big = tmp_path / "big.txt"
    with big.open("wb") as handle:
        handle.truncate(21 * 1024 * 1024)
    with pytest.raises(ConfigurationError, match="larger than"):
        asyncio.run(service.import_file(big))


def test_filters_search_and_paging(imported: DesktopService) -> None:
    _record_results(imported)
    assert imported.query(ProxyFilter(search="t1.example"))[1] == 1
    assert imported.query(ProxyFilter(protocol=Protocol.VLESS))[1] == 4
    verified, total = imported.query(ProxyFilter(status="verified"))
    assert total == 1 and public_status(verified[0]) == "verified"
    reachable, total = imported.query(ProxyFilter(status="reachable"))
    assert total == 1 and public_status(reachable[0]) == "reachable"
    assert imported.query(ProxyFilter(status="offline"))[1] == 1
    assert imported.query(ProxyFilter(status="invalid"))[1] == 1
    assert imported.query(ProxyFilter(sort="latency", descending=False, limit=1))[0][0].latency_ms == 80.0
    page_one, total = imported.query(ProxyFilter(limit=4, sort="first_seen"))
    page_two, _ = imported.query(ProxyFilter(limit=4, offset=4, sort="first_seen"))
    assert total == 9 and not {v.id for v in page_one} & {v.id for v in page_two}
    assert len(imported.select_all(ProxyFilter())) == 9
    assert imported.query(ProxyFilter(search="%"))[1] == 0  # LIKE wildcards are escaped
    dashboard = imported.dashboard()
    assert dashboard.verified == 1 and dashboard.reachable == 1 and dashboard.failed == 2


def test_search_never_matches_credentials(imported: DesktopService) -> None:
    assert imported.query(ProxyFilter(search=TROJAN_SECRET))[1] == 0


def test_metadata_exports_contain_no_credentials(imported: DesktopService, tmp_path: Path) -> None:
    _record_results(imported)
    for fmt in (ExportFormat.METADATA_JSON, ExportFormat.METADATA_CSV, ExportFormat.ENDPOINTS_TXT):
        result = imported.export(ProxyFilter(), fmt, tmp_path / f"out-{fmt.value}")
        content = result.paths[0].read_text(encoding="utf-8")
        assert result.verified and result.items == 9
        assert TROJAN_SECRET not in content and "trojan://" not in content and "vless://" not in content
    document = json.loads((tmp_path / "out-metadata-json").read_text(encoding="utf-8"))
    assert document["count"] == 9 and all(set(item) == set(METADATA_FIELDS) for item in document["items"])
    statuses = {item["status"] for item in document["items"]}
    assert {"verified", "reachable", "offline", "pending", "invalid"} <= statuses
    with (tmp_path / "out-metadata-csv").open(encoding="utf-8", newline="") as handle:
        assert len(list(csv.DictReader(handle))) == 9


def test_credential_exports_require_explicit_consent(imported: DesktopService, tmp_path: Path) -> None:
    for fmt in (ExportFormat.SHARE_LINKS_TXT, ExportFormat.SUBSCRIPTION_BASE64, ExportFormat.PER_PROTOCOL):
        with pytest.raises(ExportError, match="credentials"):
            imported.export(ProxyFilter(), fmt, tmp_path / fmt.value)
        assert not (tmp_path / fmt.value).exists()


def test_share_link_exports_are_verified(imported: DesktopService, tmp_path: Path) -> None:
    pending = ProxyFilter(status="pending")
    links = imported.export(
        pending, ExportFormat.SHARE_LINKS_TXT, tmp_path / "links.txt", include_credentials=True
    )
    lines = (tmp_path / "links.txt").read_text(encoding="utf-8").splitlines()
    assert links.items == 8 and len(lines) == 8
    assert all(imported.registry.parse(line) for line in lines)
    sub = imported.export(
        pending, ExportFormat.SUBSCRIPTION_BASE64, tmp_path / "sub.txt", include_credentials=True
    )
    decoded = base64.b64decode((tmp_path / "sub.txt").read_text(encoding="ascii")).decode()
    assert sub.items == 8 and decoded.split("\n") == lines
    folder = imported.export(pending, ExportFormat.PER_PROTOCOL, tmp_path / "split", include_credentials=True)
    assert sorted(path.name for path in folder.paths) == ["trojan.txt", "vless.txt"]


def test_verified_only_export_and_empty_selection(imported: DesktopService, tmp_path: Path) -> None:
    with pytest.raises(ExportError, match="nothing to export"):
        imported.export(ProxyFilter(status="verified"), ExportFormat.METADATA_JSON, tmp_path / "x.json")
    _record_results(imported)
    result = imported.export(
        ProxyFilter(status="verified"),
        ExportFormat.SHARE_LINKS_TXT,
        tmp_path / "v.txt",
        include_credentials=True,
    )
    assert result.items == 1  # the TLS-only ("reachable") configuration is not exported as verified


def test_export_verification_detects_corruption(
    imported: DesktopService, tmp_path: Path, monkeypatch
) -> None:
    real_write = exporter_module.atomic_write

    def truncated_write(path: Path, content: str) -> None:
        real_write(path, content[: len(content) // 2])

    monkeypatch.setattr(exporter_module, "atomic_write", truncated_write)
    for fmt in (ExportFormat.METADATA_CSV, ExportFormat.SHARE_LINKS_TXT, ExportFormat.ENDPOINTS_TXT):
        with pytest.raises((ExportError, ValueError)):
            imported.export(ProxyFilter(), fmt, tmp_path / f"c-{fmt.value}", include_credentials=True)


def test_csv_cells_cannot_inject_formulas(imported: DesktopService, tmp_path: Path, monkeypatch) -> None:
    views = imported.select_all(ProxyFilter())
    views[0].host = "=HYPERLINK(1)"
    result = imported.exporter.export(views, ExportFormat.METADATA_CSV, tmp_path / "f.csv")
    assert result.verified
    assert "'=HYPERLINK(1)" in (tmp_path / "f.csv").read_text(encoding="utf-8")


def test_sources_toggle_and_listing(app_paths, tmp_path: Path) -> None:
    sources = tmp_path / "s.yaml"
    sources.write_text(
        "sources:\n  - name: one\n    type: github\n    repo: a/b\n    paths: [x]\n", encoding="utf-8"
    )
    preferences = Preferences()
    service = DesktopService(app_paths, preferences, sources_file=sources)
    try:
        assert [(s.name, s.enabled) for s in service.sources()] == [("one", True)]
        preferences.collection.disabled_sources = ["one"]
        service.apply_preferences(preferences)
        assert [(s.name, s.enabled) for s in service.sources()] == [("one", False)]
        with pytest.raises(ConfigurationError, match="No sources are enabled"):
            asyncio.run(service.collect())
    finally:
        service.close()


def test_storage_location_change_and_clear(imported: DesktopService, tmp_path: Path) -> None:
    preferences = imported.preferences.model_copy(deep=True)
    preferences.storage.data_dir = str(tmp_path / "other")
    imported.apply_preferences(preferences)
    assert imported.database_path == tmp_path / "other" / "proxyhunter.db"
    assert imported.dashboard().total == 0
    preferences.storage.data_dir = ""
    imported.apply_preferences(preferences)
    assert imported.dashboard().total == 9
    imported.clear_data()
    assert imported.dashboard().total == 0


# --------------------------------------------------------------- validation gate


def test_collection_pipeline_refuses_active_tests(service: DesktopService) -> None:
    with pytest.raises(ScopeError):
        asyncio.run(service.pipeline.test())
    with pytest.raises(ScopeError):
        asyncio.run(service.pipeline.run())


def test_validation_disabled_without_authorization(imported: DesktopService) -> None:
    with pytest.raises(ScopeError, match="disabled"):
        imported.plan_validation()


def _authorize(service: DesktopService, entries: list[str]) -> None:
    preferences = service.preferences.model_copy(deep=True)
    preferences.validation.authorized_endpoints = entries
    preferences.validation.test_url = "https://check.example.net/"
    preferences.validation.authorization_confirmed = True
    preferences.validation.max_tests_per_run = 2
    service.apply_preferences(preferences)


def test_plan_only_contains_in_scope_candidates(imported: DesktopService) -> None:
    _authorize(imported, ["example.org"])
    plan = imported.plan_validation()
    assert plan.eligible == 4 and plan.out_of_scope == 4  # trojans (example.net) are excluded
    assert len(plan.candidates) == 2  # max_tests_per_run
    assert all(candidate.host.endswith(".example.org") for candidate in plan.candidates)
    _authorize(imported, ["8.8.8.8"])
    assert imported.plan_validation().eligible == 0  # hostnames never match an IP-only scope


def test_validate_runs_core_tests_with_scoped_policy(imported: DesktopService, monkeypatch) -> None:
    from proxyhunter.core import pipeline as pipeline_module

    _authorize(imported, ["example.org"])
    plan = imported.plan_validation()
    captured = {}

    async def fake_test(self, **kwargs):
        captured["settings"] = self.settings
        captured["kwargs"] = kwargs
        return pipeline_module.TestSummary(selected=len(kwargs["candidates"]))

    monkeypatch.setattr(pipeline_module.Pipeline, "test", fake_test)
    summary = asyncio.run(imported.validate(plan))
    testing = captured["settings"].testing
    assert summary.selected == 2
    assert captured["kwargs"]["candidates"] == plan.candidates
    assert testing.policy.endpoint_allowlist == ["example.org"]
    assert testing.policy.literal_endpoints_only is False
    assert testing.test_url == "https://check.example.net/"
    assert testing.telegram.allow_dc_checks is False
    assert testing.throughput.enabled is False
    assert testing.tunnel_test is True
    assert testing.tls_verify == "always"  # certificates are verified unless the user opts out


def test_validate_refuses_empty_plan(imported: DesktopService) -> None:
    _authorize(imported, ["8.8.8.8"])
    plan = imported.plan_validation()
    with pytest.raises(ScopeError):
        asyncio.run(imported.validate(plan))


def test_collect_reports_progress_through_the_core_collector(app_paths, tmp_path: Path) -> None:
    good = tmp_path / "good.txt"
    good.write_text(
        "trojan://p@c1.example.net:443?security=tls#a\ntrojan://p@c2.example.net:443?security=tls#b\n"
    )
    sources = tmp_path / "s.yaml"
    sources.write_text(
        "sources:\n"
        f"  - name: local-good\n    type: file\n    path: '{good.as_posix()}'\n"
        f"  - name: local-missing\n    type: file\n    path: '{(tmp_path / 'nope.txt').as_posix()}'\n",
        encoding="utf-8",
    )
    service = DesktopService(app_paths, Preferences(), sources_file=sources)
    try:
        events = []
        summary = asyncio.run(service.collect(on_source=events.append))
        assert summary.discovered == 2 and summary.failed_sources == 1
        assert sorted((event.name, event.ok, event.configs) for event in events) == [
            ("local-good", True, 2),
            ("local-missing", False, 0),
        ]
        assert {event.total for event in events} == {2} and max(event.finished for event in events) == 2
        listed = {info.name: info for info in service.sources()}
        assert listed["local-good"].configs == 2 and listed["local-missing"].consecutive_failures == 1
        assert service.dashboard().recent_runs[0]["status"] == "partial"
    finally:
        service.close()
