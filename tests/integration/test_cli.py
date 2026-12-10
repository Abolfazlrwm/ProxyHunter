"""Command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from proxyhunter.cli import main
from proxyhunter.core.generations import current_generation
from proxyhunter.database.migrations import LATEST_VERSION
from tests.helpers.servers import HttpTargetServer, Socks5Server

pytestmark = pytest.mark.integration


def write_config(tmp_path: Path, test_url: str, list_file: Path) -> Path:
    config = {
        "database": {"url": f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"},
        "logging": {"level": "WARNING"},
        "security": {
            "allow_private_addresses": True,
            "enforce_source_allowlist": False,
            "allowed_source_ports": [],
        },
        "testing": {
            "attempts": 1,
            "connect_timeout": 2,
            "attempt_timeout": 5,
            "test_url": test_url,
            "per_ip_concurrency": 8,
        },
        "publishing": {"output_dir": str(tmp_path / "results")},
        "sources": [{"name": "local", "type": "file", "path": str(list_file)}],
    }
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return path


async def run_cli(*args: str) -> int:
    import asyncio

    return await asyncio.to_thread(main, list(args))


async def test_cli_workflow(
    tmp_path: Path, target: HttpTargetServer, test_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    socks = Socks5Server("cliuser", "clipass")
    await socks.start()
    try:
        import socket

        with socket.socket() as probe:  # a port with nothing listening: the second proxy is dead
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        list_file = tmp_path / "list.txt"
        list_file.write_text(
            f"socks5://cliuser:clipass@127.0.0.1:{socks.port}\nsocks5://127.0.0.1:{closed_port}\n",
            encoding="utf-8",
        )
        config = str(write_config(tmp_path, test_url, list_file))

        assert await run_cli("--config", config, "init-db") == 0
        assert await run_cli("--config", config, "collect") == 0
        assert "2 unique configs" in capsys.readouterr().out
        assert await run_cli("--config", config, "test") == 0
        assert "1 working" in capsys.readouterr().out
        assert await run_cli("--config", config, "publish") == 0
        assert "working-configs.txt" in capsys.readouterr().out
        assert (current_generation(tmp_path / "results") / "socks5.txt").read_text().count("socks5://") == 1

        assert await run_cli("--config", config, "stats", "--json") == 0
        stats = json.loads(capsys.readouterr().out)
        assert stats["totals"]["working"] == 1
        assert await run_cli("--config", config, "stats") == 0
        output = capsys.readouterr().out
        assert "working 1" in output
        # refused at once on Linux; Windows retries SYNs to a closed port until the timeout
        assert "failures: unreachable 1" in output or "failures: timeout 1" in output
        assert await run_cli("--config", config, "sources") == 0
        assert "local" in capsys.readouterr().out
        assert await run_cli("--config", config, "run", "--skip-collect") == 0
        capsys.readouterr()
        assert await run_cli("--config", config, "prune") == 0
        assert "pruned" in capsys.readouterr().out

        uri = f"socks5://cliuser:clipass@127.0.0.1:{socks.port}"
        assert await run_cli("--config", config, "check", uri, "--json") == 0
        output = capsys.readouterr().out
        result = json.loads(output)
        assert result["status"] == "working" and result["validation_level"] == "protocol"
        assert "clipass" not in output  # credentials never echoed
        assert (
            await run_cli("--config", config, "check", f"socks5://cliuser:wrong@127.0.0.1:{socks.port}") == 1
        )
        capsys.readouterr()
        assert await run_cli("--config", config, "check", "vless://broken") == 1
        assert "error" in capsys.readouterr().err
        assert await run_cli("--config", config, "collect", "--source", "unknown") == 2
    finally:
        await socks.stop()


async def test_cli_configuration_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert await run_cli("--config", str(tmp_path / "missing.yaml"), "stats") == 2
    assert "configuration error" in capsys.readouterr().err
    bad = tmp_path / "bad.yaml"
    bad.write_text("testing:\n  attempts: 0\n", encoding="utf-8")
    assert await run_cli("--config", str(bad), "stats") == 2
    with pytest.raises(SystemExit):
        main(["--version"])


def test_cli_migrate_upgrades_a_v1_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import sqlite3

    fixture = Path(__file__).resolve().parent.parent / "fixtures" / "proxyhunter_v1.sql"
    database = tmp_path / "legacy.db"
    connection = sqlite3.connect(database)
    connection.executescript(fixture.read_text(encoding="utf-8"))
    connection.close()
    config = tmp_path / "settings.yaml"
    config.write_text(
        yaml.safe_dump(
            {"database": {"url": f"sqlite:///{database.as_posix()}"}, "logging": {"level": "WARNING"}}
        ),
        encoding="utf-8",
    )
    assert main(["--config", str(config), "migrate", "--check"]) == 1
    pending = capsys.readouterr().out
    assert "pending: v2" in pending and f"pending: v{LATEST_VERSION}" in pending
    assert main(["--config", str(config), "migrate"]) == 0
    output = capsys.readouterr().out
    assert f"upgraded from version 1 to {LATEST_VERSION}" in output and "schema-v1.bak" in output
    assert main(["--config", str(config), "migrate", "--check"]) == 0
    assert main(["--config", str(config), "init-db"]) == 0
    assert f"up to date (version {LATEST_VERSION})" in capsys.readouterr().out


async def test_cli_reports_paused_sources(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = {
        "database": {"url": f"sqlite:///{(tmp_path / 'cooldown.db').as_posix()}"},
        "logging": {"level": "WARNING"},
        "collection": {"failure_cooldown_after": 1},
        "publishing": {"output_dir": str(tmp_path / "results")},
        "sources": [{"name": "gone", "type": "file", "path": str(tmp_path / "missing.txt")}],
    }
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    assert await run_cli("--config", str(path), "collect") == 1  # every source failed
    assert "! gone:" in capsys.readouterr().out
    assert await run_cli("--config", str(path), "collect") == 0  # nothing to fetch, nothing failed
    assert "gone: paused after repeated failures until" in capsys.readouterr().out
    assert await run_cli("--config", str(path), "sources") == 0
    assert "paused until" in capsys.readouterr().out


async def test_hosted_evidence_gate_fails_on_an_empty_database(tmp_path: Path) -> None:
    fixture = tmp_path / "empty.txt"
    fixture.touch()
    config = write_config(tmp_path, "http://127.0.0.1:9/approved", fixture)
    assert await run_cli("--config", str(config), "init-db") == 0
    assert await run_cli("--config", str(config), "test", "--require-evidence") == 1
