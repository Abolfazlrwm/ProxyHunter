"""Shared fixtures."""

from __future__ import annotations

import os
import sys
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck
from hypothesis import settings as hypothesis_settings

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proxyhunter.core.config import Settings  # noqa: E402
from proxyhunter.protocols.registry import ProtocolRegistry, create_default_registry  # noqa: E402
from tests.helpers.certs import CertBundle, make_cert  # noqa: E402
from tests.helpers.servers import HttpTargetServer  # noqa: E402

SettingsFactory = Callable[..., Settings]

# Database tests run on SQLite by default. Point PROXYHUNTER_TEST_DATABASE_URL at a
# PostgreSQL database (postgresql+psycopg://user@host/db) to run them there instead; every
# test then gets its own schema, dropped afterwards.
TEST_DATABASE_URL = os.environ.get("PROXYHUNTER_TEST_DATABASE_URL", "").strip()

# Property-based tests: no per-example deadline (shared CI runners and Windows are slow to
# start); HYPOTHESIS_PROFILE=thorough runs 20x more examples for local deep checks.
hypothesis_settings.register_profile(
    "default", deadline=None, max_examples=100, suppress_health_check=[HealthCheck.too_slow]
)
hypothesis_settings.register_profile(
    "thorough", deadline=None, max_examples=2000, suppress_health_check=[HealthCheck.too_slow]
)
hypothesis_settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))


def deep_merge(base: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


@pytest.fixture(scope="session")
def certs(tmp_path_factory: pytest.TempPathFactory) -> CertBundle:
    return make_cert(tmp_path_factory.mktemp("certs"))


@pytest.fixture
def registry() -> ProtocolRegistry:
    return create_default_registry()


@pytest.fixture
def database_url(tmp_path: Path) -> Iterator[str]:
    """URL of an empty database: a SQLite file, or an isolated PostgreSQL schema."""
    if not TEST_DATABASE_URL:
        yield f"sqlite:///{(tmp_path / 'proxyhunter-test.db').as_posix()}"
        return
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url

    schema = f"test_{uuid.uuid4().hex[:16]}"
    admin = create_engine(TEST_DATABASE_URL)
    try:
        with admin.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        url = make_url(TEST_DATABASE_URL).update_query_dict({"options": f"-csearch_path={schema}"})
        yield url.render_as_string(hide_password=False)
    finally:
        with admin.begin() as connection:
            connection.execute(text("SET LOCAL lock_timeout = '15s'"))
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture
def make_settings(tmp_path: Path, database_url: str) -> SettingsFactory:
    """Settings suited for local tests (private addresses allowed, fast timeouts)."""

    def factory(**overrides: Any) -> Settings:
        data: dict[str, Any] = {
            "database": {"url": database_url},
            "security": {
                "allow_private_addresses": True,
                "enforce_source_allowlist": False,
                "allowed_source_ports": [],
            },
            "testing": {
                "attempts": 2,
                "attempt_interval": 0,
                "dns_timeout": 2,
                "connect_timeout": 2,
                "handshake_timeout": 3,
                "attempt_timeout": 6,
                "connections_per_second": 1000,
                "concurrency": 16,
                "per_ip_concurrency": 32,
                "test_url": "http://127.0.0.1:9/generate_204",
            },
            "publishing": {"output_dir": str(tmp_path / "results")},
            "sources": [],
        }
        return Settings.model_validate(deep_merge(data, overrides))

    return factory


@pytest.fixture
async def target() -> AsyncIterator[HttpTargetServer]:
    server = HttpTargetServer()
    await server.start()
    yield server
    await server.stop()


@pytest.fixture
def test_url(target: HttpTargetServer) -> str:
    return f"http://127.0.0.1:{target.port}/generate_204"
