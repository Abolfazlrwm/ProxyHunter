"""Local lab mode: free end-to-end validation against proxy servers the user runs locally."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.desktop.exporter import public_status
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.scope import ScopeError, lab_scope
from proxyhunter.desktop.service import DesktopService, ProxyFilter
from tests.helpers.servers import HttpTargetServer, Socks5Server

pytestmark = pytest.mark.integration


def _lab_preferences(enabled: bool = True) -> Preferences:
    preferences = Preferences()
    preferences.validation.lab_mode = enabled
    preferences.validation.test_url = "https://check.example.net/generate_204"
    preferences.validation.expected_status = [204]
    return preferences


def test_lab_scope_matches_only_loopback_literals() -> None:
    scope = lab_scope("https://check.example.net/")
    assert scope.lab and scope.ip_only
    assert scope.allows_host("127.0.0.1") and scope.allows_host("::1")
    for host in ("localhost", "127.0.0.2", "10.0.0.1", "192.168.1.1", "8.8.8.8", "example.net"):
        assert not scope.allows_host(host), host
    with pytest.raises(ScopeError):
        lab_scope("http://check.example.net/")  # a plain HTTPS test URL is still required
    with pytest.raises(ScopeError):
        lab_scope("https://check.example.net/", expected_status=[])


async def test_lab_mode_verifies_own_local_proxy_end_to_end(app_paths: Any, tmp_path: Path) -> None:
    target = await HttpTargetServer().start()
    shared = await Socks5Server().start()  # also listed by a "public" source: must never be contacted
    own = await Socks5Server("lab", "pw").start()  # the user's own server, imported from a file
    try:
        public_list = tmp_path / "public.txt"
        public_list.write_text(f"socks5://127.0.0.1:{shared.port}\n", encoding="utf-8")
        sources = tmp_path / "sources.yaml"
        sources.write_text(
            f"sources:\n  - name: public-list\n    type: file\n    path: '{public_list.as_posix()}'\n",
            encoding="utf-8",
        )
        service = DesktopService(app_paths, _lab_preferences(), sources_file=sources)
        try:
            await service.collect()  # public collection never exempts loopback
            assert service.query(ProxyFilter(status="invalid"))[1] == 1

            own_file = tmp_path / "my-lab.txt"
            own_file.write_text(
                f"socks5://127.0.0.1:{shared.port}\nsocks5://lab:pw@127.0.0.1:{own.port}\n", encoding="utf-8"
            )
            await service.import_file(own_file)
            assert service.query(ProxyFilter(status="pending"))[1] == 2  # lab import is testable

            plan = service.plan_validation()
            assert plan.scope.lab and plan.eligible == 1 and plan.out_of_scope == 1
            assert [candidate.uri for candidate in plan.candidates] == [
                f"socks5://lab:pw@127.0.0.1:{own.port}"
            ]

            # The real core tester, through the real local SOCKS5 server, to a local target.
            local = dataclasses.replace(
                plan,
                scope=dataclasses.replace(
                    plan.scope, test_url=f"http://127.0.0.1:{target.port}/generate_204"
                ),
            )
            summary = await service.validate(local)
            assert summary.tested == 1 and summary.working == 1
            assert summary.verification_levels == {"protocol": 1}
            verified, total = service.query(ProxyFilter(status="verified"))
            assert total == 1 and public_status(verified[0]) == "verified"
            assert verified[0].latency_ms is not None
            assert ("127.0.0.1", target.port) in own.targets
            assert shared.connections == 0  # the configuration from the public list was never contacted
        finally:
            service.close()
    finally:
        for server in (target, shared, own):
            await server.stop()


async def test_without_lab_mode_local_imports_stay_blocked(app_paths: Any, tmp_path: Path) -> None:
    service = DesktopService(app_paths, _lab_preferences(enabled=False), sources_file=tmp_path / "none.yaml")
    try:
        own_file = tmp_path / "my-lab.txt"
        own_file.write_text("socks5://127.0.0.1:1080\n", encoding="utf-8")
        await service.import_file(own_file)
        assert service.query(ProxyFilter(status="invalid"))[1] == 1
        with pytest.raises(ScopeError):
            service.plan_validation()
    finally:
        service.close()


def test_lab_test_settings_exempt_only_loopback(app_paths: Any, tmp_path: Path) -> None:
    service = DesktopService(app_paths, _lab_preferences(), sources_file=tmp_path / "none.yaml")
    try:
        scope = service.validation_scope()
        settings = service.build_settings(
            service.preferences, testing=service.testing_settings(scope), lab_loopback=True
        )
        assert settings.security.allowed_networks == ["127.0.0.1/32", "::1/128"]
        assert settings.security.allow_private_addresses is False
        assert settings.testing.policy.endpoint_allowlist == ["127.0.0.1/32", "::1/128"]
        assert settings.testing.policy.literal_endpoints_only is True
        assert service.settings.security.allowed_networks == []  # public collection is unaffected
    finally:
        service.close()
