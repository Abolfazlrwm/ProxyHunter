"""Full pipeline: file source -> collect -> test -> publish."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from proxyhunter.core.generations import current_generation
from proxyhunter.core.models import ProxyStatus
from proxyhunter.core.pipeline import Pipeline
from tests.conftest import SettingsFactory
from tests.helpers.servers import (
    HttpTargetServer,
    MTProxyServer,
    ShadowsocksServer,
    Socks5Server,
    TelegramDCServer,
)

pytestmark = pytest.mark.integration
KEY_HEX = "0123456789abcdef0123456789abcdef"


async def test_full_pipeline(
    make_settings: SettingsFactory, tmp_path: Path, target: HttpTargetServer, test_url: str
) -> None:
    socks = Socks5Server()
    shadowsocks = ShadowsocksServer("aes-256-gcm", "pw")
    mtproxy = MTProxyServer("dd" + KEY_HEX)
    data_center = TelegramDCServer()
    for server in (socks, shadowsocks, mtproxy, data_center):
        await server.start()
    try:
        ss_userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=")
        list_file = tmp_path / "configs.txt"
        list_file.write_text(
            "\n".join(
                [
                    f"socks5://127.0.0.1:{socks.port}#local socks",
                    f"ss://{ss_userinfo}@127.0.0.1:{shadowsocks.port}#local ss",
                    f"https://t.me/proxy?server=127.0.0.1&port={mtproxy.port}&secret=dd{KEY_HEX}",
                    "socks5://127.0.0.1:1#dead proxy",
                    "socks5://127.0.0.1:25#blocked port",
                    "trojan://pw@127.0.0.1:443?type=kcp#udp only",
                    "vless://not-valid",
                ]
            ),
            encoding="utf-8",
        )
        second_file = tmp_path / "more.txt"
        second_file.write_text(f"tg://socks?server=127.0.0.1&port={socks.port}\n", encoding="utf-8")
        settings = make_settings(
            testing={
                "test_url": test_url,
                "retest_working_after_minutes": 0,
                # The SOCKS5 proxy is also shared as a tg://socks link, so it is verified via Telegram.
                "telegram": {"dc_id": 2, "dc_addresses": {2: "127.0.0.1"}, "dc_port": data_center.port},
            },
            sources=[
                {"name": "local-list", "type": "file", "path": str(list_file), "trust": "trusted"},
                {"name": "telegram-list", "type": "file", "path": str(second_file)},
                {"name": "missing", "type": "file", "path": str(tmp_path / "nope.txt")},
            ],
        )
        pipeline = Pipeline(settings)
        try:
            collected = await pipeline.collect()
            assert collected.sources == 3 and collected.failed_sources == 1
            assert collected.discovered == 6  # tg://socks duplicates the SOCKS5 entry
            assert collected.duplicates == 1
            assert collected.invalid == 1  # port 25 rejected by policy before testing

            tested = await pipeline.test()
            assert tested.working == 3
            assert tested.untestable == 1
            assert tested.offline == 1

            report = pipeline.publish()
            out = current_generation(Path(settings.publishing.output_dir))
            working = (out / "working-configs.txt").read_text(encoding="utf-8").splitlines()
            assert len(working) == 3
            assert all("127.0.0.1:1#" not in line and ":25" not in line for line in working)
            telegram = (out / "telegram-proxies.txt").read_text(encoding="utf-8").splitlines()
            assert len(telegram) == 2  # MTProto + Telegram SOCKS5 (same server as the generic SOCKS5)
            assert report.files["socks5.txt"] == 1

            stats = pipeline.stats()
            assert stats["totals"]["working"] == 3
            assert stats["totals"]["invalid"] == 1
            assert stats["telegram"]["working"] == 2
            assert stats["last_collection_at"] and stats["last_test_at"]
            sources = {row["name"]: row for row in stats["sources"]}
            assert sources["missing"]["consecutive_failures"] == 1
            assert sources["local-list"]["working"] == 3
            assert sources["telegram-list"]["working"] == 1
            # 4 connectivity tests: the UDP-only config is classified as untestable without contacting it
            assert stats["history"] and stats["history"][-1]["tests"] == 4
            assert data_center.requests >= 1

            rerun = await pipeline.run(skip_collect=True)
            assert rerun["test"]["working"] == 3
            published = json.loads((out / "working-configs.json").read_text(encoding="utf-8"))
            assert all(entry["quality_score"] > 0 for entry in published["configs"])
            views = pipeline.repository.list_proxies([ProxyStatus.WORKING])
            assert all(view.check_count == 2 for view in views)
            assert pipeline.prune()["proxies"] == 0
        finally:
            pipeline.close()
    finally:
        for server in (socks, shadowsocks, mtproxy, data_center):
            await server.stop()


async def test_publish_applies_source_flags_without_collecting(
    make_settings: SettingsFactory, tmp_path: Path
) -> None:
    list_file = tmp_path / "configs.txt"
    list_file.write_text("socks5://192.0.2.1:1080\n", encoding="utf-8")
    settings = make_settings(
        sources=[
            {"name": "visible-list", "type": "file", "path": str(list_file)},
            {"name": "hidden-feed", "type": "file", "path": str(list_file), "private": True},
        ]
    )
    pipeline = Pipeline(settings)
    try:
        pipeline.publish()  # never collected: the private flag still comes from the configuration
        output = current_generation(Path(settings.publishing.output_dir))
        statistics = json.loads((output / "statistics.json").read_text(encoding="utf-8"))
        assert statistics["private_sources"] == 1
        assert all("hidden-feed" not in path.read_text(encoding="utf-8") for path in output.iterdir())
        rows = {row["name"]: row for row in pipeline.repository.source_rows()}
        assert rows["hidden-feed"]["private"] is True and rows["hidden-feed"]["location"] == "private"
    finally:
        pipeline.close()


async def test_repeatedly_failing_sources_are_paused(make_settings: SettingsFactory, tmp_path: Path) -> None:
    from datetime import timedelta

    from proxyhunter.core.utils import utcnow

    good = tmp_path / "good.txt"
    good.write_text("socks5://192.0.2.10:1080\n", encoding="utf-8")
    settings = make_settings(
        collection={
            "failure_cooldown_after": 2,
            "failure_cooldown_hours": 1,
            "failure_cooldown_max_hours": 4,
        },
        sources=[
            {"name": "good", "type": "file", "path": str(good)},
            {"name": "broken", "type": "file", "path": str(tmp_path / "missing.txt")},
        ],
    )
    pipeline = Pipeline(settings)
    try:
        for _ in range(2):  # two failures in a row: paused afterwards
            summary = await pipeline.collect()
            assert summary.failed_sources == 1 and summary.cooling_down == {}
        paused = await pipeline.collect()
        assert paused.sources == 1 and paused.failed_sources == 0  # "broken" was not fetched
        assert list(paused.cooling_down) == ["broken"]
        until = paused.cooling_down["broken"]
        assert until > utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

        stats = {row["name"]: row for row in pipeline.stats()["sources"]}
        assert stats["broken"]["cooldown_until"] == until
        assert stats["broken"]["consecutive_failures"] == 2  # skipped runs are not failures
        assert stats["good"]["cooldown_until"] is None

        forced = await pipeline.collect(only=["broken"])  # explicit requests ignore the pause
        assert forced.failed_sources == 1 and forced.cooling_down == {}
        third = {row["name"]: row for row in pipeline.stats()["sources"]}["broken"]
        assert third["consecutive_failures"] == 3

        # the source is repaired: once the (doubled) pause is over it is fetched and recovers
        good.replace(tmp_path / "missing.txt")
        good.write_text("socks5://192.0.2.10:1080\n", encoding="utf-8")
        later = utcnow() + timedelta(hours=3)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr("proxyhunter.core.pipeline.utcnow", lambda: later)
            recovered = await pipeline.collect()
        assert recovered.cooling_down == {} and recovered.failed_sources == 0 and recovered.sources == 2
        assert {row["name"]: row for row in pipeline.stats()["sources"]}["broken"][
            "consecutive_failures"
        ] == 0
    finally:
        pipeline.close()
