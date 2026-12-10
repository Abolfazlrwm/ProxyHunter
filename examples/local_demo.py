"""Offline end-to-end demo: collect, test, publish and serve - against local servers only.

    python examples/local_demo.py              # pipeline + statistics, prints the output folder
    python examples/local_demo.py --serve      # ... then API and dashboard on http://127.0.0.1:8000

Run it from the repository root (it reuses the protocol servers of the integration tests).
Everything happens on 127.0.0.1: the "proxies" are local SOCKS5, HTTP, Shadowsocks AEAD,
Trojan (TLS), VLESS (WebSocket), VMess AEAD and MTProto servers plus a fake Telegram data
center, and the test URL is a local HTTP server. No public endpoint is contacted. The demo
allows private addresses (``security.allow_private_addresses``) - a lab-only setting that the
default configuration keeps disabled.

The pipeline is driven through the real command line (``collect``, ``test``, ``publish``,
``stats``, ``sources``), so the output is exactly what an operator sees.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import socket
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proxyhunter.cli import main as cli_main  # noqa: E402
from tests.helpers.certs import CertBundle, make_cert  # noqa: E402
from tests.helpers.servers import (  # noqa: E402
    BaseServer,
    HttpProxyServer,
    HttpTargetServer,
    MTProxyServer,
    ShadowsocksServer,
    Socks5Server,
    TelegramDCServer,
    TrojanServer,
    VlessServer,
    VmessServer,
)

DEMO_UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
MTPROTO_KEY = "0123456789abcdef0123456789abcdef"


def closed_port() -> int:
    """A local port with nothing listening (a "dead" proxy)."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def vmess_link(port: int) -> str:
    payload = {
        "v": "2",
        "ps": "demo vmess",
        "add": "127.0.0.1",
        "port": str(port),
        "id": DEMO_UUID,
        "aid": "0",
        "scy": "aes-128-gcm",
        "net": "tcp",
        "type": "none",
        "tls": "",
    }
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def subscription(ports: dict[str, int]) -> list[str]:
    """Share links for the local servers plus entries that must be rejected or fail."""
    shadowsocks = base64.urlsafe_b64encode(b"aes-256-gcm:demo-pass").decode().rstrip("=")
    return [
        f"socks5://127.0.0.1:{ports['socks']}#demo socks5",
        f"socks5://demo:demo-secret@127.0.0.1:{ports['socks_auth']}#demo socks5 with auth",
        f"http://127.0.0.1:{ports['http']}#demo http",
        f"ss://{shadowsocks}@127.0.0.1:{ports['shadowsocks']}#demo shadowsocks",
        f"trojan://demo-pass@127.0.0.1:{ports['trojan']}?security=tls&sni=localhost&allowInsecure=1"
        "#demo trojan",
        f"vless://{DEMO_UUID}@127.0.0.1:{ports['vless']}?encryption=none&security=none&type=ws&path=%2Fws"
        "#demo vless ws",
        vmess_link(ports["vmess"]),
        f"tg://proxy?server=127.0.0.1&port={ports['mtproto']}&secret=dd{MTPROTO_KEY}",
        f"tg://socks?server=127.0.0.1&port={ports['socks']}",
        f"socks5://127.0.0.1:{closed_port()}#dead proxy",
        "socks5://127.0.0.1:25#blocked port (SMTP)",
        "vless://127.0.0.1:443#no user id",
        "ss://"
        + base64.urlsafe_b64encode(b"rc4-unknown:pw").decode().rstrip("=")
        + "@127.0.0.1:8388#bad cipher",
    ]


def write_settings(workdir: Path, list_file: Path, target_port: int, data_center_port: int) -> Path:
    settings = {
        "database": {"url": f"sqlite:///{(workdir / 'demo.db').as_posix()}"},
        "logging": {"level": "WARNING"},
        "security": {
            "allow_private_addresses": True,  # lab only: the demo "proxies" listen on 127.0.0.1
            "enforce_source_allowlist": False,
            "allowed_source_ports": [],
        },
        "testing": {
            "test_url": f"http://127.0.0.1:{target_port}/generate_204",
            "attempts": 2,
            "attempt_interval": 0,
            "connect_timeout": 2,
            "handshake_timeout": 3,
            "attempt_timeout": 6,
            "telegram": {"dc_id": 2, "dc_addresses": {2: "127.0.0.1"}, "dc_port": data_center_port},
        },
        "publishing": {"output_dir": str(workdir / "results")},
        "sources": [{"name": "local-demo", "type": "file", "path": str(list_file), "trust": "trusted"}],
    }
    path = workdir / "settings.yaml"
    path.write_text(yaml.safe_dump(settings, sort_keys=False), encoding="utf-8")
    return path


async def run_cli(*args: str) -> int:
    """Run a CLI command in a worker thread (the local servers keep running in this loop)."""
    return await asyncio.to_thread(cli_main, list(args))


def prepare(workdir: Path) -> CertBundle:
    """Create the working folder and a self-signed certificate for the Trojan server."""
    workdir.mkdir(parents=True, exist_ok=True)
    return make_cert(workdir / "certs")


def write_inputs(workdir: Path, ports: dict[str, int]) -> Path:
    """Write the subscription file and the settings; returns the settings path."""
    list_file = workdir / "subscription.txt"
    list_file.write_text("\n".join(subscription(ports)) + "\n", encoding="utf-8")
    return write_settings(workdir, list_file, ports["target"], ports["data_center"])


async def run_demo(workdir: Path) -> dict[str, int]:
    """Start the local servers, run the pipeline through the CLI and return exit codes."""
    certs = await asyncio.to_thread(prepare, workdir)
    servers: dict[str, BaseServer] = {
        "target": HttpTargetServer(),
        "socks": Socks5Server(),
        "socks_auth": Socks5Server("demo", "demo-secret"),
        "http": HttpProxyServer(),
        "shadowsocks": ShadowsocksServer("aes-256-gcm", "demo-pass"),
        "trojan": TrojanServer("demo-pass", certs.server_context()),
        "vless": VlessServer(DEMO_UUID, transport="ws", path="/ws"),
        "vmess": VmessServer(DEMO_UUID),
        "mtproto": MTProxyServer("dd" + MTPROTO_KEY),
        "data_center": TelegramDCServer(),
    }
    for server in servers.values():
        await server.start()
    try:
        ports = {name: server.port for name, server in servers.items()}
        config = str(await asyncio.to_thread(write_inputs, workdir, ports))
        codes: dict[str, int] = {}
        for command in ("collect", "test", "publish", "stats", "sources"):
            print(f"\n$ python main.py {command}")
            codes[command] = await run_cli("--config", config, command)
        return codes
    finally:
        for server in servers.values():
            await server.stop()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", type=Path, help="output folder (default: a new temporary folder)")
    parser.add_argument("--serve", action="store_true", help="serve the API and dashboard afterwards")
    parser.add_argument("--port", type=int, default=8000, help="port for --serve (default 8000)")
    args = parser.parse_args(argv)
    workdir = (args.workdir or Path(tempfile.mkdtemp(prefix="proxyhunter-demo-"))).resolve()
    print(f"ProxyHunter offline demo - working folder: {workdir}")
    print("Lab setting: private addresses are allowed because every demo server listens on 127.0.0.1.")
    codes = asyncio.run(run_demo(workdir))
    print(f"\nPublished files: {workdir / 'results'}")
    if any(codes.values()):
        print(f"some commands failed: {codes}", file=sys.stderr)
        return 1
    if args.serve:
        print(
            f"Dashboard: http://127.0.0.1:{args.port}/dashboard/   API docs: http://127.0.0.1:{args.port}/docs"
        )
        print("Press Ctrl+C to stop.")
        return cli_main(["--config", str(workdir / "settings.yaml"), "serve", "--port", str(args.port)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
