"""Interoperability tests against the reference implementation (Xray-core).

These tests are skipped unless an Xray binary is available, either through the
``PROXYHUNTER_XRAY_BIN`` environment variable or at ``.tools/xray/xray[.exe]``
(git-ignored). Xray only listens on 127.0.0.1 and relays to a local HTTP target.

    PROXYHUNTER_XRAY_BIN=/usr/local/bin/xray pytest -m interop
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import socket
import subprocess
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.models import ProxyStatus, ValidationLevel
from proxyhunter.core.tester import ConnectivityTester, TestItem
from proxyhunter.protocols.registry import ProtocolRegistry
from tests.conftest import SettingsFactory
from tests.helpers.certs import CertBundle

pytestmark = pytest.mark.interop
ROOT = Path(__file__).resolve().parents[2]
UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
WRONG_UUID = "b3482e88-686a-4a58-8126-99c9df64b7bf"


def find_xray() -> Path | None:
    configured = os.environ.get("PROXYHUNTER_XRAY_BIN")
    if configured:
        return Path(configured)
    local = ROOT / ".tools" / "xray" / ("xray.exe" if sys.platform == "win32" else "xray")
    return local if local.exists() else None


XRAY = find_xray()
if XRAY is None:
    pytest.skip("Xray binary not available (set PROXYHUNTER_XRAY_BIN)", allow_module_level=True)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def tls(certs: CertBundle) -> dict[str, Any]:
    return {"certificates": [{"certificateFile": str(certs.cert_path), "keyFile": str(certs.key_path)}]}


def build_config(ports: dict[str, int], certs: CertBundle) -> dict[str, Any]:
    def inbound(
        tag: str, protocol: str, settings: dict[str, Any], stream: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "tag": tag,
            "listen": "127.0.0.1",
            "port": ports[tag],
            "protocol": protocol,
            "settings": settings,
        }
        if stream:
            entry["streamSettings"] = stream
        return entry

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            inbound("vmess-tcp", "vmess", {"clients": [{"id": UUID}]}),
            inbound(
                "vmess-ws",
                "vmess",
                {"clients": [{"id": UUID}]},
                {"network": "ws", "wsSettings": {"path": "/vmws"}},
            ),
            inbound("vless-tcp", "vless", {"clients": [{"id": UUID}], "decryption": "none"}),
            inbound(
                "vless-ws-tls",
                "vless",
                {"clients": [{"id": UUID}], "decryption": "none"},
                {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": tls(certs),
                    "wsSettings": {"path": "/vlws"},
                },
            ),
            inbound(
                "vless-httpupgrade",
                "vless",
                {"clients": [{"id": UUID}], "decryption": "none"},
                {"network": "httpupgrade", "httpupgradeSettings": {"path": "/hu"}},
            ),
            inbound(
                "trojan-tls",
                "trojan",
                {"clients": [{"password": "trojan-pw"}]},
                {"network": "tcp", "security": "tls", "tlsSettings": tls(certs)},
            ),
            inbound(
                "trojan-ws-tls",
                "trojan",
                {"clients": [{"password": "trojan-pw"}]},
                {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": tls(certs),
                    "wsSettings": {"path": "/tjws"},
                },
            ),
            inbound(
                "ss-aes", "shadowsocks", {"method": "aes-128-gcm", "password": "ss-pw", "network": "tcp"}
            ),
            inbound(
                "ss-chacha",
                "shadowsocks",
                {"method": "chacha20-ietf-poly1305", "password": "ss-pw", "network": "tcp"},
            ),
            inbound("socks", "socks", {"auth": "password", "accounts": [{"user": "u", "pass": "p"}]}),
            inbound("http", "http", {"accounts": [{"user": "u", "pass": "p"}]}),
            # transports without a built-in client: verified up to the TLS handshake only
            inbound(
                "vless-grpc-tls",
                "vless",
                {"clients": [{"id": UUID}], "decryption": "none"},
                {
                    "network": "grpc",
                    "security": "tls",
                    "tlsSettings": tls(certs),
                    "grpcSettings": {"serviceName": "grpcsvc"},
                },
            ),
            inbound(
                "vless-xhttp-tls",
                "vless",
                {"clients": [{"id": UUID}], "decryption": "none"},
                {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": tls(certs),
                    "xhttpSettings": {"path": "/xh"},
                },
            ),
            inbound(
                "trojan-grpc-tls",
                "trojan",
                {"clients": [{"password": "trojan-pw"}]},
                {
                    "network": "grpc",
                    "security": "tls",
                    "tlsSettings": tls(certs),
                    "grpcSettings": {"serviceName": "tjgrpc"},
                },
            ),
        ],
        # Xray >= 26 blackholes private destinations by default ("finalRules"); the test
        # target listens on loopback, so allow exactly that address.
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "direct",
                "settings": {"finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"]}]},
            }
        ],
    }


async def wait_for_ports(ports: list[int], timeout: float = 30.0) -> None:  # generous for loaded machines
    deadline = asyncio.get_running_loop().time() + timeout
    pending = set(ports)
    while pending and asyncio.get_running_loop().time() < deadline:
        for port in list(pending):
            with contextlib.suppress(OSError):
                _reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.close()
                pending.discard(port)
        await asyncio.sleep(0.2)
    if pending:
        raise RuntimeError(f"Xray did not open ports {sorted(pending)}")


@pytest.fixture
async def xray(tmp_path: Path, certs: CertBundle) -> AsyncIterator[dict[str, int]]:
    tags = [
        "vmess-tcp",
        "vmess-ws",
        "vless-tcp",
        "vless-ws-tls",
        "vless-httpupgrade",
        "trojan-tls",
        "trojan-ws-tls",
        "ss-aes",
        "ss-chacha",
        "socks",
        "http",
        "vless-grpc-tls",
        "vless-xhttp-tls",
        "trojan-grpc-tls",
    ]
    ports = {tag: free_port() for tag in tags}
    config_path = tmp_path / "xray.json"
    config_path.write_text(json.dumps(build_config(ports, certs)), encoding="utf-8")
    version = subprocess.run([str(XRAY), "version"], capture_output=True, text=True, timeout=30, check=False)
    print(version.stdout.splitlines()[0] if version.stdout else "xray version unknown")
    process = subprocess.Popen(
        [str(XRAY), "run", "-c", str(config_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        await wait_for_ports(list(ports.values()))
        yield ports
    finally:
        process.terminate()
        try:
            output, _ = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            output, _ = process.communicate()
        if output:
            print(output[-4000:])


def vmess(port: int, user: str = UUID, **extra: str) -> str:
    payload = {
        "v": "2",
        "ps": "xray",
        "add": "127.0.0.1",
        "port": str(port),
        "id": user,
        "aid": "0",
        "scy": "auto",
        "net": "tcp",
        "type": "none",
        "tls": "",
    }
    payload.update(extra)
    return "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()


def ss(port: int, method: str, password: str) -> str:
    return f"ss://{base64.urlsafe_b64encode(f'{method}:{password}'.encode()).decode().rstrip('=')}@127.0.0.1:{port}#xray"


async def run_check(settings: Any, registry: ProtocolRegistry, uri: str) -> Any:
    config = registry.parse(uri)
    return await ConnectivityTester(settings, registry).test_one(
        TestItem(registry.fingerprint(config), config)
    )


async def test_clients_against_xray(
    xray: dict[str, int], make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str
) -> None:
    settings = make_settings(testing={"test_url": test_url})
    tls_params = "security=tls&sni=localhost&allowInsecure=1"
    working = {
        "vmess-tcp": vmess(xray["vmess-tcp"]),
        "vmess-ws": vmess(xray["vmess-ws"], net="ws", path="/vmws", host="ws.example"),
        # headerType is meaningless for ws; v2rayN links often carry "auto" (was verified at TCP level only)
        "vmess-ws-header-auto": vmess(
            xray["vmess-ws"], net="ws", path="/vmws", host="ws.example", type="auto"
        ),
        "vless-tcp": f"vless://{UUID}@127.0.0.1:{xray['vless-tcp']}?encryption=none&type=tcp",
        "vless-ws-tls": f"vless://{UUID}@127.0.0.1:{xray['vless-ws-tls']}?encryption=none&type=ws&path=%2Fvlws&{tls_params}",
        "vless-httpupgrade": f"vless://{UUID}@127.0.0.1:{xray['vless-httpupgrade']}?encryption=none&type=httpupgrade&path=%2Fhu",
        "trojan-tls": f"trojan://trojan-pw@127.0.0.1:{xray['trojan-tls']}?{tls_params}",
        "trojan-ws-tls": f"trojan://trojan-pw@127.0.0.1:{xray['trojan-ws-tls']}?type=ws&path=%2Ftjws&{tls_params}",
        "ss-aes": ss(xray["ss-aes"], "aes-128-gcm", "ss-pw"),
        "ss-chacha": ss(xray["ss-chacha"], "chacha20-ietf-poly1305", "ss-pw"),
        "socks": f"socks5://u:p@127.0.0.1:{xray['socks']}",
        "http": f"http://u:p@127.0.0.1:{xray['http']}",
    }
    failures = {}
    for name, uri in working.items():
        result = await run_check(settings, registry, uri)
        if result.status is not ProxyStatus.WORKING or result.level is not ValidationLevel.PROTOCOL:
            failures[name] = (result.status.value, result.level.value, result.stage.value, result.error)
    assert not failures, failures


async def test_wrong_credentials_rejected_by_xray(
    xray: dict[str, int], make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str
) -> None:
    settings = make_settings(testing={"test_url": test_url, "attempt_timeout": 4, "attempts": 1})
    rejected = {
        "vmess": vmess(xray["vmess-tcp"], user=WRONG_UUID),
        "vless": f"vless://{WRONG_UUID}@127.0.0.1:{xray['vless-tcp']}?encryption=none&type=tcp",
        "trojan": f"trojan://wrong@127.0.0.1:{xray['trojan-tls']}?security=tls&sni=localhost&allowInsecure=1",
        "shadowsocks": ss(xray["ss-aes"], "aes-128-gcm", "wrong"),
        "socks": f"socks5://u:wrong@127.0.0.1:{xray['socks']}",
    }
    for name, uri in rejected.items():
        result = await run_check(settings, registry, uri)
        assert result.status is ProxyStatus.OFFLINE, (name, result)


async def test_grpc_and_xhttp_are_verified_up_to_tls_only(
    xray: dict[str, int], make_settings: SettingsFactory, registry: ProtocolRegistry, test_url: str
) -> None:
    """gRPC and XHTTP have no built-in client: the check ends after the TLS handshake.

    Documents the limit of that level: a wrong UUID is indistinguishable from a valid one,
    a port without TLS is not. Links keep serviceName, mode and the uTLS fingerprint (fp),
    which the checker itself does not emulate (Python's TLS stack sends its own ClientHello).
    """
    settings = make_settings(testing={"test_url": test_url})
    tls_params = "security=tls&sni=localhost&allowInsecure=1"
    reached_tls = {
        "vless-grpc": f"vless://{UUID}@127.0.0.1:{xray['vless-grpc-tls']}?encryption=none&type=grpc"
        f"&serviceName=grpcsvc&mode=gun&fp=chrome&{tls_params}",
        "vless-xhttp": f"vless://{UUID}@127.0.0.1:{xray['vless-xhttp-tls']}?encryption=none&type=xhttp"
        f"&path=%2Fxh&mode=auto&fp=firefox&{tls_params}",
        "trojan-grpc": f"trojan://trojan-pw@127.0.0.1:{xray['trojan-grpc-tls']}?type=grpc&serviceName=tjgrpc"
        f"&{tls_params}",
        "vless-grpc-wrong-uuid": f"vless://{WRONG_UUID}@127.0.0.1:{xray['vless-grpc-tls']}?encryption=none"
        f"&type=grpc&serviceName=grpcsvc&{tls_params}",
    }
    for name, uri in reached_tls.items():
        config = registry.parse(uri)
        again = registry.parse(registry.to_uri(config))
        assert (again.service_name, again.extra, again.fingerprint) == (
            config.service_name,
            config.extra,
            config.fingerprint,
        ), name
        result = await run_check(settings, registry, uri)
        assert result.status is ProxyStatus.WORKING, (name, result)
        assert result.level is ValidationLevel.TLS, (name, result)  # never claimed as protocol level

    plain_port = (
        f"vless://{UUID}@127.0.0.1:{xray['vless-tcp']}?encryption=none&type=grpc&serviceName=x&{tls_params}"
    )
    result = await run_check(settings, registry, plain_port)
    assert result.status is ProxyStatus.OFFLINE and result.level is not ValidationLevel.TLS
