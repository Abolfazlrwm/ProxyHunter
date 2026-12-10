"""Shared fixtures for the desktop tests (the Qt-free ones need no PySide6)."""

from __future__ import annotations

import asyncio
import os
import uuid
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from proxyhunter.desktop.paths import AppPaths  # noqa: E402
from proxyhunter.desktop.preferences import Preferences, PreferencesStore  # noqa: E402
from proxyhunter.desktop.service import DesktopService  # noqa: E402

TROJAN_SECRET = "trojan-secret-value"


def sample_lines(count: int = 4) -> list[str]:
    lines = []
    for index in range(count):
        lines.append(
            f"trojan://{TROJAN_SECRET}{index}@t{index}.example.net:443?security=tls&sni=t{index}.example.net#t"
        )
        lines.append(
            f"vless://{uuid.uuid4()}@v{index}.example.org:8443?encryption=none&security=tls&type=ws&path=%2F#v"
        )
    lines.append("socks5://203.0.113.9:1080")  # documentation range: rejected by the static policy
    lines.append("not a share link")
    return lines


@pytest.fixture
def app_paths(tmp_path: Path) -> AppPaths:
    return AppPaths(tmp_path / "home").ensure()


@pytest.fixture
def store(app_paths: AppPaths) -> PreferencesStore:
    return PreferencesStore(app_paths.preferences_file)


@pytest.fixture
def service(app_paths: AppPaths, tmp_path: Path):
    sources = tmp_path / "sources.yaml"
    sources.write_text(
        "sources:\n"
        "  - name: public-a\n    type: github\n    repo: example/a\n    paths: [a.txt]\n"
        "  - name: public-b\n    type: url\n    url: https://raw.githubusercontent.com/example/b/main/b.txt\n",
        encoding="utf-8",
    )
    svc = DesktopService(app_paths, Preferences(), sources_file=sources)
    yield svc
    svc.close()


@pytest.fixture
def imported(service: DesktopService, tmp_path: Path) -> DesktopService:
    sample = tmp_path / "sample list.txt"
    sample.write_text("\n".join(sample_lines()), encoding="utf-8")
    asyncio.run(service.import_file(sample))
    return service
