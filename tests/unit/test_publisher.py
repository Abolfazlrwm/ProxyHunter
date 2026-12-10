from __future__ import annotations

import base64
import hashlib
import json
import os
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from proxyhunter.core.config import ScoringSettings, SourceDefinition
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.generations import current_generation
from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, Trust, ValidationLevel
from proxyhunter.core.publisher import Publisher, atomic_write
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.utils import utcnow
from proxyhunter.core.validator import PolicyVerdict
from proxyhunter.database.engine import Database
from proxyhunter.database.repository import ProxyRepository
from proxyhunter.protocols.registry import ProtocolRegistry
from tests.conftest import SettingsFactory

UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
SECRET = "dd0123456789abcdef0123456789abcdef"
LINKS = {
    "vless": (
        f"vless://{UUID}@1.0.0.1:443?security=tls&sni=a.example&type=ws&path=%2Fws#orig",
        "trusted-src",
    ),
    "trojan": ("trojan://topsecret@1.0.0.2:443#orig", "trusted-src"),
    "socks": ("socks5://1.0.0.3:1080", "trusted-src"),
    "tg-socks": ("tg://socks?server=1.0.0.4&port=1080", "trusted-src"),
    "mtproto": (f"tg://proxy?server=1.0.0.5&port=443&secret={SECRET}", "trusted-src"),
    "http": ("http://1.0.0.6:8080", "trusted-src"),
    "offline": ("trojan://offlinepw@1.0.0.7:443", "trusted-src"),
    "untrusted": ("trojan://shadypw@1.0.0.8:443", "shady-src"),
    "excluded": ("trojan://excludedpw@1.0.0.9:443", "excluded-src"),
    "pending": ("trojan://pendingpw@1.0.0.10:443", "trusted-src"),
    "invalid": ("trojan://invalidpw@1.0.0.11:25", "trusted-src"),
    "stale": ("trojan://stalepw@1.0.0.12:443", "trusted-src"),
}


_OPEN_DATABASES: list[Database] = []


@pytest.fixture(autouse=True)
def _dispose_databases() -> Iterator[None]:
    yield
    while _OPEN_DATABASES:
        _OPEN_DATABASES.pop().dispose()


def seed(settings_factory: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path, **publishing: object):
    settings = settings_factory(
        publishing={"output_dir": str(tmp_path / "out"), "excluded_sources": ["excluded-src"], **publishing}
    )
    database = Database(settings.database)
    database.create_schema()
    _OPEN_DATABASES.append(database)
    repo = ProxyRepository(database)
    repo.sync_sources(
        [
            SourceDefinition(name="trusted-src", type="url", url="https://x", trust=Trust.TRUSTED),
            SourceDefinition(name="shady-src", type="url", url="https://y", trust=Trust.UNTRUSTED),
            SourceDefinition(name="excluded-src", type="url", url="https://z"),
        ]
    )
    dedup = Deduplicator(registry)
    now = utcnow()
    for uri, source in LINKS.values():
        dedup.add(registry.parse(uri), source, now)
    found = dict(zip(LINKS, dedup.results(), strict=True))
    verdicts = {found["invalid"].fingerprint: PolicyVerdict(False, "blocked by policy: port 25", "policy")}
    repo.upsert_discovered(list(found.values()), verdicts=verdicts, now=now)
    scorer = QualityScorer(ScoringSettings())
    results = []
    for key, item in found.items():
        if key in {"pending", "invalid"}:
            continue
        success = key != "offline"
        tested_at = now - timedelta(hours=48) if key == "stale" else now
        results.append(
            CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING if success else ProxyStatus.OFFLINE,
                success=success,
                stage=TestStage.COMPLETE if success else TestStage.TCP,
                level=ValidationLevel.PROTOCOL if success else ValidationLevel.DNS,
                tested_at=tested_at,
                latency_ms=150.0 if success else None,
                attempts=3,
                successes=3 if success else 0,
                # the Telegram SOCKS5 proxy (and every MTProto proxy) was checked via a Telegram DC
                telegram_verified=success and key in {"tg-socks", "mtproto"},
            )
        )
    repo.save_test_results(results, scorer, now=now)
    return settings, repo, found


def read(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line]


def test_publish_respects_policy(
    make_settings: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path
) -> None:
    settings, repo, found = seed(make_settings, registry, tmp_path)
    report = Publisher(settings, repo, registry).publish()
    out = current_generation(Path(settings.publishing.output_dir))
    expected_files = {
        "all-configs.txt",
        "working-configs.txt",
        "telegram-proxies.txt",
        "vmess.txt",
        "vless.txt",
        "trojan.txt",
        "shadowsocks.txt",
        "socks5.txt",
        "http.txt",
        "statistics.json",
        "subscription.txt",
        "working-configs.json",
        "telegram-proxies.json",
    }
    assert expected_files <= {path.name for path in out.iterdir()}
    working = "\n".join(read(out / "working-configs.txt"))
    everything = "\n".join(read(out / "all-configs.txt"))
    for never in ("offlinepw", "shadypw", "excludedpw", "invalidpw", "stalepw"):
        assert never not in working and never not in everything, never
    assert "pendingpw" in everything and "pendingpw" not in working
    assert report.files["working-configs.txt"] == 6
    assert len(read(out / "trojan.txt")) == 1
    assert len(read(out / "socks5.txt")) == 2  # generic + Telegram SOCKS5
    assert len(read(out / "http.txt")) == 1
    assert read(out / "vmess.txt") == [] and read(out / "shadowsocks.txt") == []

    telegram = read(out / "telegram-proxies.txt")
    assert sorted(link.split("?")[0] for link in telegram) == ["https://t.me/proxy", "https://t.me/socks"]
    telegram_json = json.loads((out / "telegram-proxies.json").read_text(encoding="utf-8"))
    assert telegram_json["count"] == 2
    assert {entry["secret_type"] for entry in telegram_json["proxies"]} == {"secure", None}

    subscription = base64.b64decode((out / "subscription.txt").read_text().strip()).decode()
    assert sorted(line.split("://")[0] for line in subscription.splitlines()) == ["trojan", "vless"]

    vless_line = read(out / "vless.txt")[0]
    assert vless_line.endswith("#VLESS%20%7C%20150ms%20%7C%20Excellent%20%7C%20ProxyHunter")

    stats_text = (out / "statistics.json").read_text(encoding="utf-8")
    stats = json.loads(stats_text)
    assert stats["totals"]["working"] == 9  # includes stale/untrusted/excluded (stats are not publication)
    assert stats["published"]["working-configs.txt"] == 6
    for secret in (UUID, SECRET[2:], "topsecret", "pendingpw"):
        assert secret not in stats_text
    working_json = json.loads((out / "working-configs.json").read_text(encoding="utf-8"))
    assert working_json["count"] == 6 and all(
        entry["status"] == "working" for entry in working_json["configs"]
    )


def test_publish_thresholds_and_toggles(
    make_settings: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path
) -> None:
    settings, repo, _ = seed(
        make_settings,
        registry,
        tmp_path,
        min_quality_score=100,
        include_untested_in_all=False,
        rename_remarks=False,
        telegram_link_style="tg",
    )
    Publisher(settings, repo, registry).publish()
    out = current_generation(Path(settings.publishing.output_dir))
    assert read(out / "working-configs.txt") == []
    assert read(out / "telegram-proxies.txt") == []
    everything = read(out / "all-configs.txt")
    assert everything and all("pendingpw" not in line for line in everything)
    assert any(line.endswith("#orig") for line in everything)


def test_atomic_write(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "file.txt"
    atomic_write(target, "a\nb\n")
    atomic_write(target, "c\n")
    assert target.read_text() == "c\n"
    assert [p.name for p in target.parent.iterdir()] == ["file.txt"]


def snapshot(directory: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


@pytest.mark.parametrize("failing_file", range(1, 16))
def test_a_failed_publish_keeps_the_previous_outputs(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failing_file: int,
) -> None:
    """Disk full / I/O error while writing: nothing is replaced, no temporary files remain."""
    settings, repo, _found = seed(make_settings, registry, tmp_path)
    publisher = Publisher(settings, repo, registry)
    publisher.publish(utcnow() - timedelta(hours=1))
    out = current_generation(Path(settings.publishing.output_dir))
    before = snapshot(out)
    assert len(before) == 15  # includes reachability.json; the last file staged is the manifest

    real_fsync = os.fsync
    calls = 0

    def failing_fsync(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == failing_file:
            raise OSError(28, "No space left on device")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", failing_fsync)
    with pytest.raises(OSError, match="No space left"):
        publisher.publish()
    assert snapshot(current_generation(Path(settings.publishing.output_dir))) == before
    assert snapshot(out) == before

    monkeypatch.setattr(os, "fsync", real_fsync)
    publisher.publish()  # the next run succeeds and replaces everything
    after = snapshot(current_generation(Path(settings.publishing.output_dir)))
    assert after.keys() == before.keys() and after != before


def test_an_interrupted_replacement_is_detectable_and_repaired(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed directory seal cannot expose a partially updated publication."""
    settings, repo, found = seed(make_settings, registry, tmp_path)
    publisher = Publisher(settings, repo, registry)
    publisher.publish(utcnow() - timedelta(hours=1))
    out = current_generation(Path(settings.publishing.output_dir))
    before = snapshot(out)
    offline = CheckResult(  # the next publish has different content
        fingerprint=found["trojan"].fingerprint,
        status=ProxyStatus.OFFLINE,
        success=False,
        stage=TestStage.TCP,
        level=ValidationLevel.DNS,
        tested_at=utcnow(),
        attempts=3,
        successes=0,
    )
    repo.save_test_results([offline], QualityScorer(ScoringSettings()))

    real_rename = Path.rename

    def failing_rename(self: Path, target: Path) -> Path:
        raise PermissionError("cannot seal generation")

    monkeypatch.setattr(Path, "rename", failing_rename)
    with pytest.raises(PermissionError):
        publisher.publish()
    assert snapshot(current_generation(Path(settings.publishing.output_dir))) == before
    monkeypatch.setattr(Path, "rename", real_rename)
    publisher.publish()
    assert snapshot(out) == before  # old pinned reader remains valid
    repaired = snapshot(current_generation(Path(settings.publishing.output_dir)))
    assert repaired != before
    manifest = json.loads(repaired["manifest.json"])
    for name, meta in manifest["files"].items():
        assert hashlib.sha256(repaired[name]).hexdigest() == meta["sha256"], name


def test_private_sources_are_never_named_or_published_by_default(
    make_settings: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path
) -> None:
    settings = make_settings(publishing={"output_dir": str(tmp_path / "private-out")})
    database = Database(settings.database)
    database.create_schema()
    _OPEN_DATABASES.append(database)
    repo = ProxyRepository(database)
    repo.sync_sources(
        [
            SourceDefinition(name="public-src", type="url", url="https://x"),
            SourceDefinition(name="my-private-feed", type="url", url="https://p", private=True),
        ]
    )
    shared = "trojan://sharedpw@1.0.1.1:443"
    private_only = "trojan://privatepw@1.0.1.2:443"
    dedup = Deduplicator(registry)
    now = utcnow()
    dedup.add(registry.parse(shared), "public-src", now)
    dedup.add(registry.parse(shared), "my-private-feed", now)
    dedup.add(registry.parse(private_only), "my-private-feed", now)
    found = dedup.results()
    repo.upsert_discovered(found, now=now)
    repo.save_test_results(
        [
            CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING,
                success=True,
                stage=TestStage.COMPLETE,
                level=ValidationLevel.PROTOCOL,
                tested_at=now,
                latency_ms=200.0,
                attempts=3,
                successes=3,
            )
            for item in found
        ],
        QualityScorer(ScoringSettings()),
        now=now,
    )
    Publisher(settings, repo, registry).publish(now)
    output = current_generation(tmp_path / "private-out")
    working = (output / "working-configs.txt").read_text(encoding="utf-8")
    assert "sharedpw" in working  # also listed by a public source
    assert "privatepw" not in working  # only in a private source: not published by default
    for path in output.iterdir():
        assert "my-private-feed" not in path.read_text(encoding="utf-8"), path.name
    entry = json.loads((output / "working-configs.json").read_text(encoding="utf-8"))["configs"][0]
    assert entry["sources"] == ["public-src"]
    statistics = json.loads((output / "statistics.json").read_text(encoding="utf-8"))
    assert statistics["private_sources"] == 1


def test_telegram_outputs_require_a_data_center_check(
    make_settings: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path
) -> None:
    settings, repo, found = seed(make_settings, registry, tmp_path)
    tg_socks = found["tg-socks"]
    later = utcnow() + timedelta(minutes=1)
    repo.save_test_results(  # a newer success that came from a plain HTTP probe
        [
            CheckResult(
                fingerprint=tg_socks.fingerprint,
                status=ProxyStatus.WORKING,
                success=True,
                stage=TestStage.COMPLETE,
                level=ValidationLevel.PROTOCOL,
                tested_at=later,
                latency_ms=150.0,
                attempts=3,
                successes=3,
            )
        ],
        QualityScorer(ScoringSettings()),
        now=later,
    )
    Publisher(settings, repo, registry).publish(later)
    out = current_generation(Path(settings.publishing.output_dir))
    telegram = read(out / "telegram-proxies.txt")
    assert [link.split("?")[0] for link in telegram] == ["https://t.me/proxy"]  # MTProto only
    document = json.loads((out / "telegram-proxies.json").read_text(encoding="utf-8"))
    entry = document["proxies"][0]
    assert entry["telegram_verified"] is True and entry["type"] == "mtproto"
    assert entry["links"]["tg"].startswith("tg://proxy?") and entry["links"]["https"].startswith(
        "https://t.me/"
    )


def test_manifest_and_validation(
    make_settings: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path
) -> None:
    import hashlib

    from proxyhunter.core.exceptions import PublishValidationError

    settings, repo, _found = seed(make_settings, registry, tmp_path)
    publisher = Publisher(settings, repo, registry)
    publisher.publish()
    out = current_generation(Path(settings.publishing.output_dir))
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 1 and "untrusted" in manifest["notice"]
    assert manifest["sources"] == ["trusted-src"]
    for name, meta in manifest["files"].items():
        data = (out / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == meta["sha256"] and len(data) == meta["bytes"], name
    assert manifest["files"]["working-configs.txt"]["entries"] == len(read(out / "working-configs.txt"))
    working = json.loads((out / "working-configs.json").read_text(encoding="utf-8"))
    assert all(len(entry["id"]) == 16 and entry["confidence"] for entry in working["configs"])

    # a corrupted rendering is rejected and nothing is written
    before = {path.name: path.read_bytes() for path in out.iterdir()}
    rendered = publisher.render()
    rendered.lists["vmess.txt"] = ["trojan://pw@1.2.3.4:443"]
    with pytest.raises(PublishValidationError, match="trojan link in a vmess.txt list"):
        publisher.validate(rendered)
    rendered = publisher.render()
    rendered.documents["working-configs.json"]["configs"][0]["sources"] = ["secret-feed"]
    with pytest.raises(PublishValidationError, match="non-public source"):
        publisher.validate(rendered)
    rendered = publisher.render()
    rendered.lists["working-configs.txt"].append("not a link")
    with pytest.raises(PublishValidationError):
        publisher.validate(rendered)
    assert {path.name: path.read_bytes() for path in out.iterdir()} == before


def seed_levels(
    settings_factory: SettingsFactory, registry: ProtocolRegistry, tmp_path: Path, **publishing: object
):
    """Three working proxies whose checks stopped at TCP, TLS and protocol level."""
    settings = settings_factory(publishing={"output_dir": str(tmp_path / "out"), **publishing})
    database = Database(settings.database)
    database.create_schema()
    _OPEN_DATABASES.append(database)
    repo = ProxyRepository(database)
    repo.sync_sources([SourceDefinition(name="src", type="url", url="https://x", trust=Trust.TRUSTED)])
    links = {
        ValidationLevel.TCP: "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206YWJj@1.0.0.21:8388",
        ValidationLevel.TLS: f"vless://{UUID}@1.0.0.22:443?security=tls&sni=a.example&type=grpc&serviceName=g",
        ValidationLevel.PROTOCOL: f"vless://{UUID}@1.0.0.23:443?security=tls&sni=a.example&type=ws&path=%2Fws",
    }
    dedup = Deduplicator(registry)
    now = utcnow()
    for link in links.values():
        dedup.add(registry.parse(link), "src", now)
    found = dict(zip(links, dedup.results(), strict=True))
    repo.upsert_discovered(list(found.values()), now=now)
    repo.save_test_results(
        [
            CheckResult(
                fingerprint=item.fingerprint,
                status=ProxyStatus.WORKING,
                success=True,
                stage=TestStage.COMPLETE,
                level=level,
                tested_at=now,
                latency_ms=100.0,
                attempts=2,
                successes=2,
            )
            for level, item in found.items()
        ],
        QualityScorer(ScoringSettings()),
        now=now,
    )
    return settings, repo, {level: link.split("@")[1].split("?")[0] for level, link in links.items()}


@pytest.mark.parametrize(
    ("publishing", "minimum", "published"),
    [
        pytest.param({}, "tls", {ValidationLevel.TLS, ValidationLevel.PROTOCOL}, id="default-tls"),
        pytest.param(
            {"min_validation_level": "tcp"},
            "tcp",
            {ValidationLevel.TCP, ValidationLevel.TLS, ValidationLevel.PROTOCOL},
            id="tcp",
        ),
        pytest.param(
            {"require_protocol_verification": True}, "protocol", {ValidationLevel.PROTOCOL}, id="protocol"
        ),
    ],
)
def test_working_outputs_require_a_minimum_verification_level(
    make_settings: SettingsFactory,
    registry: ProtocolRegistry,
    tmp_path: Path,
    publishing: dict[str, object],
    minimum: str,
    published: set[ValidationLevel],
) -> None:
    settings, repo, endpoints = seed_levels(make_settings, registry, tmp_path, **publishing)
    Publisher(settings, repo, registry).publish()
    out = current_generation(Path(settings.publishing.output_dir))
    working = "\n".join(read(out / "working-configs.txt"))
    stats = json.loads((out / "statistics.json").read_text(encoding="utf-8"))
    assert stats["totals"]["working"] == 1 and stats["totals"]["reachable"] == 2
    assert sum(row["working"] for row in stats["protocols"]) == 1
    partial = json.loads((out / "reachability.json").read_text(encoding="utf-8"))["configs"]
    assert all(set(row) == {"id", "protocol", "validation_level", "last_checked_at"} for row in partial)
    assert {row["validation_level"] for row in partial} == {
        level.value for level in published if level != ValidationLevel.PROTOCOL
    }
    for level, endpoint in endpoints.items():
        assert (endpoint in working) is (level == ValidationLevel.PROTOCOL), level
    everything = "\n".join(read(out / "all-configs.txt"))
    assert all(endpoint in everything for endpoint in endpoints.values())  # still listed as alive
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["policy"]["min_validation_level"] == minimum


def test_min_validation_level_must_include_a_connection(make_settings: SettingsFactory) -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="min_validation_level"):
        make_settings(publishing={"min_validation_level": "dns"})
