from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path

import pytest

from proxyhunter.core.config import SecuritySettings, Settings, SourceDefinition
from proxyhunter.core.exceptions import ConfigurationError, FetchError, PluginError
from proxyhunter.core.http import FetchResponse
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext
from proxyhunter.sources.collector import Collector
from proxyhunter.sources.github import GitHubSource
from proxyhunter.sources.local import FileSource
from proxyhunter.sources.plugin import PluginSource, load_plugin_class
from proxyhunter.sources.registry import available_source_types, create_source
from proxyhunter.sources.telegram import TelegramChannelSource, normalize_channel
from proxyhunter.sources.web import SubscriptionSource

UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"


class FakeHttp:
    """Stand-in for SafeHttpClient returning canned responses."""

    def __init__(self, routes: Mapping[str, object]) -> None:
        self.routes = dict(routes)
        self.calls: list[tuple[str, dict[str, str]]] = []

    async def get(
        self, url: str, *, headers: Mapping[str, str] | None = None, max_bytes: int | None = None
    ) -> FetchResponse:
        self.calls.append((url, dict(headers or {})))
        route = self.routes.get(url)
        if isinstance(route, Exception):
            raise route
        if route is None:
            raise FetchError(f"HTTP 404 from {url}", status=404)
        if isinstance(route, tuple):
            body, response_headers = route
        else:
            body, response_headers = route, {}
        return FetchResponse(
            url=url, status=200, headers=dict(response_headers), content=str(body).encode(), elapsed_ms=1.0
        )

    async def __aenter__(self) -> FakeHttp:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


def ctx(http: FakeHttp, settings: Settings | None = None, token: str | None = None) -> SourceContext:
    return SourceContext(http=http, settings=settings or Settings(), github_token=token)  # type: ignore[arg-type]


def test_registry_and_validation_errors() -> None:
    assert {"github", "telegram", "subscription", "website", "url", "file", "plugin"} <= set(
        available_source_types()
    )
    settings = Settings()
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="nope"), settings)
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="github", repo="not a repo", paths=["a.txt"]), settings)
    with pytest.raises(ConfigurationError):
        create_source(
            SourceDefinition(name="x", type="github", repo="o/r", paths=["../etc/passwd"]), settings
        )
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="github", repo="o/r"), settings)
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="url"), settings)
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="url", url="ftp://x"), settings)
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="url", url="https://x", format="ip_port"), settings)
    with pytest.raises(ConfigurationError):
        create_source(SourceDefinition(name="x", type="telegram", channel="bad name"), settings)


async def test_github_paths_and_pattern_listing() -> None:
    source = GitHubSource(
        SourceDefinition(
            name="gh", type="github", repo="owner/repo", ref="HEAD", paths=["a.txt"], pattern="subs/*.txt"
        )
    )
    raw = "https://raw.githubusercontent.com/owner/repo"
    http = FakeHttp(
        {
            "https://api.github.com/repos/owner/repo": '{"default_branch": "dev"}',
            "https://api.github.com/repos/owner/repo/git/trees/dev?recursive=1": '{"tree": [{"path": "subs/1.txt", "type": "blob"}, {"path": "subs/x.md", "type": "blob"}, {"path": "subs", "type": "tree"}]}',
            f"{raw}/dev/a.txt": "trojan://pw@1.2.3.4:443",
            f"{raw}/dev/subs/1.txt": "socks5://1.2.3.4:1080",
        }
    )
    documents = await source.fetch(ctx(http, token="ghp_testtoken"))
    assert [doc.origin for doc in documents] == [f"{raw}/dev/a.txt", f"{raw}/dev/subs/1.txt"]
    api_calls = [headers for url, headers in http.calls if "api.github.com" in url]
    raw_calls = [headers for url, headers in http.calls if "raw.githubusercontent.com" in url]
    assert all(headers.get("Authorization") == "Bearer ghp_testtoken" for headers in api_calls)
    assert all("Authorization" not in headers for headers in raw_calls)


async def test_github_partial_failures() -> None:
    source = GitHubSource(
        SourceDefinition(name="gh", type="github", repo="o/r", ref="main", paths=["ok.txt", "missing.txt"])
    )
    http = FakeHttp({"https://raw.githubusercontent.com/o/r/main/ok.txt": "x"})
    assert len(await source.fetch(ctx(http))) == 1
    failing = GitHubSource(
        SourceDefinition(name="gh", type="github", repo="o/r", ref="main", paths=["missing.txt"])
    )
    with pytest.raises(Exception, match="404"):
        await failing.fetch(ctx(http))


async def test_telegram_channel_pagination() -> None:
    assert normalize_channel("https://t.me/s/MyChannel") == "MyChannel"
    assert normalize_channel("@MyChannel") == "MyChannel"
    source = TelegramChannelSource(
        SourceDefinition(name="tg", type="telegram", channel="@MyChannel", pages=3)
    )
    http = FakeHttp(
        {
            "https://t.me/s/MyChannel": '<div data-post="MyChannel/120"></div><div data-post="MyChannel/118">trojan://a@1.2.3.4:443</div>',
            "https://t.me/s/MyChannel?before=118": '<div data-post="MyChannel/117">socks5://1.2.3.4:1080</div>',
            "https://t.me/s/MyChannel?before=117": "<html>no posts</html>",
        }
    )
    documents = await source.fetch(ctx(http))
    assert [doc.origin for doc in documents] == [
        "https://t.me/s/MyChannel",
        "https://t.me/s/MyChannel?before=118",
        "https://t.me/s/MyChannel?before=117",
    ]
    assert all(doc.format_hint == "html" for doc in documents)
    assert source.location() == "t.me/s/MyChannel"


async def test_subscription_expiry_header() -> None:
    source = SubscriptionSource(
        SourceDefinition(name="sub", type="subscription", url="https://example.com/sub")
    )
    http = FakeHttp(
        {
            "https://example.com/sub": (
                "trojan://a@1.2.3.4:443",
                {"subscription-userinfo": "upload=1; expire=1767225600"},
            )
        }
    )
    (document,) = await source.fetch(ctx(http))
    assert document.expires_at is not None and document.expires_at.year == 2026


async def test_file_source(tmp_path: Path) -> None:
    path = tmp_path / "list.txt"
    path.write_text("socks5://1.2.3.4:1080\n", encoding="utf-8")
    source = FileSource(SourceDefinition(name="f", type="file", path=str(path)))
    (document,) = await source.fetch(ctx(FakeHttp({})))
    assert "socks5" in document.content
    missing = FileSource(SourceDefinition(name="f", type="file", path=str(tmp_path / "missing.txt")))
    with pytest.raises(Exception, match="not found"):
        await missing.fetch(ctx(FakeHttp({})))


async def test_plugin_loading_is_gated() -> None:
    definition = SourceDefinition(
        name="plug",
        type="plugin",
        plugin="examples.plugins.static_source:StaticListSource",
        options={"uris": ["socks5://1.2.3.4:1080"]},
    )
    with pytest.raises(PluginError):
        PluginSource(definition, SecuritySettings(allow_plugins=False))
    with pytest.raises(PluginError):
        PluginSource(definition, SecuritySettings(allow_plugins=True, allowed_plugin_modules=["mycompany"]))
    with pytest.raises(PluginError):
        load_plugin_class("os:path", SecuritySettings(allow_plugins=True))
    with pytest.raises(PluginError):
        load_plugin_class("not a reference", SecuritySettings(allow_plugins=True))
    source = PluginSource(
        definition, SecuritySettings(allow_plugins=True, allowed_plugin_modules=["examples.plugins"])
    )
    (document,) = await source.fetch(ctx(FakeHttp({})))
    assert document.content == "socks5://1.2.3.4:1080"


async def test_collector_isolates_failures_and_deduplicates(registry: ProtocolRegistry) -> None:
    settings = Settings.model_validate(
        {
            "sources": [
                {"name": "one", "type": "url", "url": "https://example.com/one"},
                {"name": "two", "type": "url", "url": "https://example.com/two"},
                {"name": "broken", "type": "url", "url": "https://example.com/broken"},
                {"name": "capped", "type": "url", "url": "https://example.com/capped", "max_configs": 1},
                {"name": "misconfigured", "type": "github", "repo": "bad"},
                {"name": "disabled", "type": "url", "url": "https://example.com/disabled", "enabled": False},
            ]
        }
    )
    vless = f"vless://{UUID}@1.2.3.4:443?security=tls&sni=a.example"
    http = FakeHttp(
        {
            "https://example.com/one": f"{vless}#a\ntrojan://pw@5.6.7.8:443",
            "https://example.com/two": f"{vless}#b\nexp: 2020-01-01 trojan://old@9.9.9.9:443#exp%3A%202020-01-01",
            "https://example.com/broken": FetchError("HTTP 500", status=500),
            "https://example.com/capped": "socks5://1.1.1.1:1080\nsocks5://1.1.1.2:1080",
        }
    )
    report = await Collector(settings, registry, http_client=http).collect()  # type: ignore[arg-type]
    by_name = {result.name: result for result in report.sources}
    assert set(by_name) == {"one", "two", "broken", "capped", "misconfigured"}
    assert by_name["one"].ok and by_name["one"].configs == 2
    assert not by_name["broken"].ok and "500" in (by_name["broken"].error or "")
    assert not by_name["misconfigured"].ok
    assert by_name["capped"].configs == 1 and by_name["capped"].truncated
    assert report.duplicates == 1
    shared = next(item for item in report.discovered if item.config.protocol.value == "vless")
    assert shared.sources == {"one", "two"}
    expired = next(item for item in report.discovered if item.config.password == "old")
    assert expired.expires_at is not None and expired.expires_at.year == 2020


async def test_collector_timeout(registry: ProtocolRegistry) -> None:
    class SlowHttp(FakeHttp):
        async def get(self, url: str, **kwargs: object) -> FetchResponse:
            await asyncio.sleep(5)
            raise AssertionError("unreachable")

    settings = Settings.model_validate(
        {"sources": [{"name": "slow", "type": "url", "url": "https://example.com/slow", "timeout": 0.05}]}
    )
    report = await Collector(settings, registry, http_client=SlowHttp({})).collect()  # type: ignore[arg-type]
    assert not report.sources[0].ok
    assert "timed out" in (report.sources[0].error or "")


async def test_private_source_hides_location_and_error_details(registry: ProtocolRegistry) -> None:
    secret_url = "https://example.com/sub/s3cr3t-t0ken"
    settings = Settings.model_validate(
        {
            "sources": [
                {"name": "hidden", "type": "url", "url": secret_url, "private": True},
                {"name": "visible", "type": "url", "url": "https://example.com/public"},
            ]
        }
    )
    http = FakeHttp({})  # every request fails with "HTTP 404 from <full url>"
    report = await Collector(settings, registry, http_client=http).collect()  # type: ignore[arg-type]
    by_name = {result.name: result for result in report.sources}
    hidden = by_name["hidden"]
    assert hidden.location == "private"
    assert hidden.error == "FetchError (details hidden for private source)"
    assert "s3cr3t" not in repr(hidden)
    visible = by_name["visible"]
    assert visible.location == "https://example.com/public"
    assert "404" in (visible.error or "")
    assert create_source(settings.sources[0], settings).public_location() == "private"


async def test_one_failing_document_does_not_discard_the_others(
    registry: ProtocolRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    from proxyhunter.core.extractor import ConfigExtractor

    class TwoDocuments(BaseSource):
        async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
            return [self.document("boom", "first"), self.document("trojan://pw@1.2.3.4:443", "second")]

    original = ConfigExtractor.extract

    def extract(self: ConfigExtractor, content: str, **kwargs: object) -> object:
        if content == "boom":
            raise RuntimeError("parser bug")
        return original(self, content, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(ConfigExtractor, "extract", extract)
    monkeypatch.setattr(
        "proxyhunter.sources.collector.create_source",
        lambda definition, settings: TwoDocuments(definition),
    )
    settings = Settings.model_validate(
        {"sources": [{"name": "two", "type": "url", "url": "https://example.com/x"}]}
    )
    report = await Collector(settings, registry, http_client=FakeHttp({})).collect()  # type: ignore[arg-type]
    result = report.sources[0]
    assert result.ok and result.failed_documents == 1 and result.configs == 1


async def test_collection_survives_configurations_that_cannot_be_rendered(
    registry: ProtocolRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings.model_validate(
        {"sources": [{"name": "mixed", "type": "url", "url": "https://example.com/mixed"}]}
    )
    clash = (
        "proxies:\n"
        "  - {name: list-sni, type: trojan, server: 192.0.2.1, port: 443, password: pw, sni: [a, b]}\n"
        "  - {name: list-user, type: http, server: 192.0.2.2, port: 8080, username: [x], password: p}\n"
        "  - {name: render-bug, type: trojan, server: 192.0.2.66, port: 443, password: pw}\n"
        "  - {name: fine, type: trojan, server: 192.0.2.3, port: 443, password: pw}\n"
    )
    original = registry.to_uri

    def to_uri(config: object) -> str:
        if getattr(config, "host", None) == "192.0.2.66":
            raise TypeError("simulated renderer bug")
        return original(config)  # type: ignore[arg-type]

    monkeypatch.setattr(registry, "to_uri", to_uri)
    http = FakeHttp({"https://example.com/mixed": clash})
    report = await Collector(settings, registry, http_client=http).collect()  # type: ignore[arg-type]
    result = report.sources[0]
    assert result.ok
    assert [item.config.host for item in report.discovered] == ["192.0.2.3"]
    assert result.configs == 1 and result.invalid == 3


class EntryPointSource(BaseSource):
    """Source class published through the ``proxyhunter.sources`` entry-point group."""

    type_name = "entry-point-demo"

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        return [self.document("socks5://192.0.2.7:1080", "entry-point")]


NOT_A_SOURCE = object()


def test_custom_source_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    import proxyhunter.sources.registry as source_registry

    monkeypatch.setattr(source_registry, "_SOURCE_TYPES", dict(source_registry._SOURCE_TYPES))
    assert source_registry.register_source_type(EntryPointSource) is EntryPointSource
    assert "entry-point-demo" in available_source_types()
    source = create_source(SourceDefinition(name="custom", type="entry-point-demo"), Settings())
    assert isinstance(source, EntryPointSource)

    class Nameless(EntryPointSource):
        type_name = ""

    with pytest.raises(ValueError, match="type_name"):
        source_registry.register_source_type(Nameless)


def test_entry_point_sources_require_allow_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    from importlib.metadata import EntryPoint

    import proxyhunter.sources.registry as source_registry

    points = [
        EntryPoint("entry-point-demo", "tests.unit.test_sources:EntryPointSource", "proxyhunter.sources"),
        EntryPoint("not-a-source", "tests.unit.test_sources:NOT_A_SOURCE", "proxyhunter.sources"),
    ]
    monkeypatch.setattr(
        source_registry.metadata, "entry_points", lambda group: [p for p in points if p.group == group]
    )
    definition = SourceDefinition(name="ep", type="entry-point-demo")
    with pytest.raises(ConfigurationError, match="unknown type"):  # plugins disabled by default
        create_source(definition, Settings())
    allowed = Settings.model_validate({"security": {"allow_plugins": True}})
    assert isinstance(create_source(definition, allowed), EntryPointSource)
    with pytest.raises(PluginError, match="BaseSource"):
        create_source(SourceDefinition(name="bad", type="not-a-source"), allowed)
    with pytest.raises(ConfigurationError, match="unknown type"):
        create_source(SourceDefinition(name="missing", type="nowhere"), allowed)


def test_source_cooldown_policy() -> None:
    from datetime import UTC, datetime, timedelta

    from proxyhunter.core.config import CollectionSettings
    from proxyhunter.sources.cooldown import SourceCooldown

    policy = SourceCooldown(after=3, base=timedelta(hours=6), cap=timedelta(hours=48))
    assert [policy.pause(failures) for failures in (0, 2)] == [None, None]
    assert [policy.pause(failures) for failures in (3, 4, 5, 6, 40)] == [
        timedelta(hours=6),
        timedelta(hours=12),
        timedelta(hours=24),
        timedelta(hours=48),
        timedelta(hours=48),
    ]
    last = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    assert policy.until(4, last) == last + timedelta(hours=12)
    assert policy.until(4, None) is None  # never fetched: nothing to pause
    assert policy.active_until(4, last, last + timedelta(hours=11)) == last + timedelta(hours=12)
    assert policy.active_until(4, last, last + timedelta(hours=12)) is None  # pause over
    naive = datetime(2026, 12, 1, 12, 0)  # stored values without tzinfo are UTC
    assert policy.until(3, naive) == last + timedelta(hours=6)
    assert not SourceCooldown(after=0).enabled and SourceCooldown(after=0).pause(99) is None
    assert SourceCooldown(base=timedelta(hours=10), cap=timedelta(hours=2)).pause(3) == timedelta(hours=2)
    defaults = SourceCooldown.from_settings(CollectionSettings())
    assert (defaults.after, defaults.base, defaults.cap) == (3, timedelta(hours=6), timedelta(hours=48))


async def test_rejected_categories_reach_source_statistics(
    registry: ProtocolRegistry, tmp_path: Path
) -> None:
    from proxyhunter.core.config import DatabaseSettings
    from proxyhunter.core.stats import StatisticsService
    from proxyhunter.database.engine import Database
    from proxyhunter.database.repository import ProxyRepository

    secret_link = "trojan://Q7-super-secret@bad_host!.example:443"
    settings = Settings.model_validate(
        {"sources": [{"name": "mixed", "type": "url", "url": "https://example.com/mixed"}]}
    )
    document = "\n".join(
        [f"vless://{UUID}@192.0.2.1:443?security=reality", secret_link, "socks5://192.0.2.9:1080"]
    )
    report = await Collector(
        settings, registry, http_client=FakeHttp({"https://example.com/mixed": document})
    ).collect()  # type: ignore[arg-type]
    result = report.sources[0]
    assert result.configs == 1 and result.rejected == {"host": 1, "transport": 1}

    database = Database(DatabaseSettings(url=f"sqlite:///{(tmp_path / 'stats.db').as_posix()}"))
    database.create_schema()
    try:
        repository = ProxyRepository(database)
        repository.sync_sources(settings.sources)
        repository.record_source_runs(report.sources)
        (row,) = StatisticsService(repository).compute()["sources"]
        assert row["last_rejected"] == {"host": 1, "transport": 1} and row["last_invalid_count"] == 2
        assert "Q7-super-secret" not in json.dumps(row) and "bad_host" not in json.dumps(row)
    finally:
        database.dispose()


async def test_collector_reports_sources_cut_by_the_total_limit(registry: ProtocolRegistry) -> None:
    """Regression: hitting max_total_configs dropped configurations without telling the caller."""
    settings = Settings.model_validate(
        {
            "collection": {"max_total_configs": 2},
            "sources": [{"name": "big", "type": "url", "url": "https://example.com/big"}],
        }
    )
    http = FakeHttp(
        {"https://example.com/big": "socks5://1.1.1.1:1080\nsocks5://1.1.1.2:1080\nsocks5://1.1.1.3:1080"}
    )
    report = await Collector(settings, registry, http_client=http).collect()  # type: ignore[arg-type]
    (result,) = report.sources
    assert result.truncated and len(report.discovered) == 2
