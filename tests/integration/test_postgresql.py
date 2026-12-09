"""PostgreSQL-specific checks (run when PROXYHUNTER_TEST_DATABASE_URL points at PostgreSQL).

The rest of the database, API, pipeline and publishing tests run on PostgreSQL as well
in that case, through the ``database_url`` fixture; these tests cover what only matters
there: upgrading a database created by the released v1.0.0 code, and dialect details.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from proxyhunter.core.config import DatabaseSettings
from proxyhunter.core.models import ProxyStatus
from proxyhunter.database.engine import Database
from proxyhunter.database.migrations import LATEST_VERSION
from proxyhunter.database.repository import ProxyQuery, ProxyRepository
from tests.conftest import TEST_DATABASE_URL

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not TEST_DATABASE_URL.startswith("postgresql"),
        reason="set PROXYHUNTER_TEST_DATABASE_URL to a PostgreSQL database",
    ),
]
ROOT = Path(__file__).resolve().parents[2]
# In CI the v1.0.0 tag must be available: a missing tag fails instead of skipping.
REQUIRE_RELEASE = os.environ.get("PROXYHUNTER_REQUIRE_RELEASE_FIXTURE") == "1"


def fixture_generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "generate_schema_fixture", ROOT / "scripts/generate_schema_fixture.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def schema_of(url: str) -> dict[str, Any]:
    """Columns (type, nullability, server default) and indexes of every table."""
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        return {
            table: {
                "columns": {
                    column["name"]: (str(column["type"]), column["nullable"], column.get("default"))
                    for column in inspector.get_columns(table)
                },
                "indexes": {
                    index["name"]: (tuple(index["column_names"]), bool(index["unique"]))
                    for index in inspector.get_indexes(table)
                },
            }
            for table in sorted(inspector.get_table_names())
        }
    finally:
        engine.dispose()


def test_v1_database_upgrades_on_postgresql(database_url: str, tmp_path: Path) -> None:
    generator = fixture_generator()
    try:
        commit = generator.create_release_database("v1.0.0", database_url)
    except SystemExit as exc:  # tag not fetched (shallow clone)
        if REQUIRE_RELEASE:
            raise
        pytest.skip(str(exc))
    assert commit.startswith("333b2d2")

    database = Database(DatabaseSettings(url=database_url))
    try:
        assert database.schema_version() == 1
        report = database.create_schema()
        assert report.from_version == 1 and report.applied == [2, 3] and report.to_version == LATEST_VERSION
        assert report.backup is None  # backups are a SQLite file copy; PostgreSQL relies on pg_dump
        with database.engine.connect() as connection:
            counts = {
                table: connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one()
                for table in ("sources", "proxies", "proxy_sources", "test_results", "runs")
            }
            private = dict(connection.execute(text("SELECT name, private FROM sources")).all())
        assert counts == {"sources": 2, "proxies": 5, "proxy_sources": 5, "test_results": 12, "runs": 1}
        assert private == {"fixture-public": False, "fixture-private": True}  # backfilled from v1 data

        repository = ProxyRepository(database, history_days=3650)
        working, total = repository.query(ProxyQuery(statuses=[ProxyStatus.WORKING], limit=10))
        assert total == 2 and {view.protocol.value for view in working} == {"vless", "mtproto"}
        assert len(repository.proxy_history(working[0].fingerprint)) == 3
        assert [day["tests"] for day in repository.history(3650)] == [4, 4, 4]
    finally:
        database.dispose()


def test_upgraded_postgresql_schema_matches_a_fresh_install(database_url: str) -> None:
    generator = fixture_generator()
    try:
        generator.create_release_database("v1.0.0", database_url)
    except SystemExit as exc:
        if REQUIRE_RELEASE:
            raise
        pytest.skip(str(exc))
    upgraded = Database(DatabaseSettings(url=database_url))
    upgraded.create_schema()
    upgraded.dispose()
    upgraded_schema = schema_of(database_url)

    engine = create_engine(database_url)
    with engine.begin() as connection:  # fresh install in a sibling schema
        schema = connection.execute(text("SELECT current_schema()")).scalar_one()
        connection.execute(text(f'CREATE SCHEMA "{schema}_fresh"'))
    engine.dispose()
    fresh_url = (
        make_url(database_url)
        .update_query_dict({"options": f"-csearch_path={schema}_fresh"})
        .render_as_string(hide_password=False)
    )
    try:
        fresh = Database(DatabaseSettings(url=fresh_url))
        fresh.create_schema()
        fresh.dispose()
        assert upgraded_schema == schema_of(fresh_url)
    finally:
        engine = create_engine(database_url)
        with engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}_fresh" CASCADE'))
        engine.dispose()


def test_dialect_and_timezone_round_trip(database_url: str) -> None:
    from datetime import UTC, datetime

    database = Database(DatabaseSettings(url=database_url))
    try:
        database.create_schema()
        assert database.engine.dialect.name == "postgresql"
        repository = ProxyRepository(database)
        run_id = repository.start_run("test")
        repository.finish_run(run_id, "success", {"note": "ünïcode ✓"})
        last = repository.last_run(["test"])
        assert last is not None and last["details"] == {"note": "ünïcode ✓"}
        finished = last["finished_at"]
        assert finished.utcoffset() is not None and finished.utcoffset().total_seconds() == 0
        assert finished <= datetime.now(UTC)
    finally:
        database.dispose()


def test_suite_uses_isolated_schemas(database_url: str) -> None:
    engine = create_engine(database_url)
    try:
        with engine.connect() as connection:
            schema = connection.execute(text("SELECT current_schema()")).scalar_one()
    finally:
        engine.dispose()
    assert schema.startswith("test_")  # every test gets its own schema
