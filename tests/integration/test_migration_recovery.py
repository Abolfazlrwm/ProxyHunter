"""Migration recovery, repeatability, constraints and rollback compatibility.

Runs on SQLite and, in CI, on PostgreSQL 16 and 17 (``PROXYHUNTER_TEST_DATABASE_URL``).
Every database is disposable: a temporary SQLite file or an isolated PostgreSQL schema.

The v1.0.0 databases are created by the released code (``scripts/generate_schema_fixture.py``
checks out the ``v1.0.0`` tag); on SQLite the committed dump of such a database is used when the
tag is not available. With ``PROXYHUNTER_REQUIRE_RELEASE_FIXTURE=1`` (CI) a missing tag fails.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from sqlalchemy import Engine, create_engine, insert, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from proxyhunter.core.models import ProxyStatus
from proxyhunter.database import migrations
from proxyhunter.database.migrations import LATEST_VERSION, Migration, add_column, migrate, stored_version
from proxyhunter.database.models import Base
from proxyhunter.database.repository import ProxyQuery, ProxyRepository

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests" / "fixtures" / "proxyhunter_v1.sql"
REQUIRE_RELEASE = os.environ.get("PROXYHUNTER_REQUIRE_RELEASE_FIXTURE") == "1"
DATA_TABLES = ("sources", "proxies", "proxy_sources", "test_results", "runs")
pytestmark = pytest.mark.integration


def fixture_generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "generate_schema_fixture", ROOT / "scripts" / "generate_schema_fixture.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def release_available() -> bool:
    try:
        fixture_generator().resolve_commit("v1.0.0")
    except SystemExit:
        if REQUIRE_RELEASE:
            raise
        return False
    return True


def create_v1_database(database_url: str) -> None:
    """A database written by the v1.0.0 code (or, on SQLite without the tag, its dump)."""
    if release_available():
        fixture_generator().create_release_database("v1.0.0", database_url)
        return
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        pytest.skip("the v1.0.0 tag is needed to create a v1 database on PostgreSQL")
    connection = sqlite3.connect(str(url.database))
    try:
        connection.executescript(FIXTURE.read_text(encoding="utf-8"))
    finally:
        connection.close()


@pytest.fixture
def engine(database_url: str) -> Iterator[Engine]:
    engine = create_engine(database_url)
    yield engine
    engine.dispose()


def row_counts(engine: Engine) -> dict[str, int]:
    with engine.connect() as connection:
        return {
            table: connection.execute(text(f"SELECT COUNT(*) FROM {table}")).scalar_one()  # noqa: S608
            for table in DATA_TABLES
        }


def version_of(engine: Engine) -> int | None:
    with engine.connect() as connection:
        return stored_version(connection)


def assert_latest_schema(engine: Engine) -> None:
    """Every table, column and index of the current models exists (with its uniqueness)."""
    inspector = inspect(engine)
    for table in Base.metadata.sorted_tables:
        columns = {column["name"] for column in inspector.get_columns(table.name)}
        assert {column.name for column in table.columns} <= columns, table.name
        indexes = {
            index["name"]: (tuple(index["column_names"]), bool(index["unique"]))
            for index in inspector.get_indexes(table.name)
        }
        for index in table.indexes:
            expected = (tuple(column.name for column in index.columns), bool(index.unique))
            assert indexes.get(index.name) == expected, (table.name, index.name)


def crash_after(step: Callable[[Any], None]) -> Callable[[Any], None]:
    def upgrade(connection: Any) -> None:
        step(connection)
        raise RuntimeError("simulated crash before the version was recorded")

    return upgrade


def crash_inside_v2(connection: Any) -> None:
    from sqlalchemy import Column, String

    add_column(connection, "proxies", Column("failure_kind", String(16), nullable=True))
    raise RuntimeError("simulated crash in the middle of migration 2")


@pytest.mark.parametrize(
    ("crashing", "version_after_crash"),
    [
        pytest.param({2: crash_inside_v2}, 1, id="crash-inside-v2"),
        pytest.param({3: crash_after(migrations._upgrade_to_v3)}, 2, id="crash-after-v3-ddl"),
    ],
)
def test_an_interrupted_upgrade_resumes_without_data_loss(
    database_url: str,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    crashing: dict[int, Callable[[Any], None]],
    version_after_crash: int,
) -> None:
    create_v1_database(database_url)
    before = row_counts(engine)
    patched = tuple(
        Migration(step.version, step.description, crashing.get(step.version, step.upgrade))
        for step in migrations.MIGRATIONS
    )
    monkeypatch.setattr(migrations, "MIGRATIONS", patched)
    with pytest.raises(RuntimeError, match="simulated crash"):
        migrate(engine, backup=False)
    assert version_of(engine) == version_after_crash  # completed steps stay recorded, the failed one not
    assert row_counts(engine) == before

    monkeypatch.undo()  # the next start runs the real migrations again
    report = migrate(engine, backup=False)
    assert report.from_version == version_after_crash
    assert report.applied == list(range(version_after_crash + 1, LATEST_VERSION + 1))
    assert version_of(engine) == LATEST_VERSION
    assert row_counts(engine) == before
    assert_latest_schema(engine)
    again = migrate(engine, backup=False)  # repeated runs change nothing
    assert again.applied == [] and not again.changed and row_counts(engine) == before


def test_unique_constraints_and_indexes_are_enforced(database_url: str, engine: Engine) -> None:
    migrate(engine, backup=False)
    assert_latest_schema(engine)
    tables = Base.metadata.tables
    proxy = {
        "fingerprint": "f" * 64,
        "protocol": "socks5",
        "host": "192.0.2.1",
        "port": 1080,
        "uri": "socks5://192.0.2.1:1080",
    }
    with engine.begin() as connection:
        source_id = connection.execute(
            insert(tables["sources"]).values(name="unique-source", type="url")
        ).inserted_primary_key[0]
        proxy_id = connection.execute(insert(tables["proxies"]).values(**proxy)).inserted_primary_key[0]
        connection.execute(insert(tables["proxy_sources"]).values(proxy_id=proxy_id, source_id=source_id))
    duplicates = [
        ("proxies", {**proxy, "uri": "socks5://other"}),  # same fingerprint
        ("sources", {"name": "unique-source", "type": "url"}),
        ("proxy_sources", {"proxy_id": proxy_id, "source_id": source_id}),
        ("meta", {"key": "schema_version", "value": "0"}),
    ]
    for table, values in duplicates:
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(insert(tables[table]).values(**values))
    assert row_counts(engine) == {
        "sources": 1,
        "proxies": 1,
        "proxy_sources": 1,
        "test_results": 0,
        "runs": 0,
    }


# ------------------------------------------------------------------ rollback compatibility

RELEASE_SCRIPT = """
import json, sys
from datetime import UTC, datetime
from proxyhunter.core.config import DatabaseSettings, ScoringSettings
from proxyhunter.core.dedup import Deduplicator
from proxyhunter.core.models import CheckResult, ProxyStatus, TestStage, ValidationLevel
from proxyhunter.core.scoring import QualityScorer
from proxyhunter.core.validator import PolicyVerdict
from proxyhunter.database.engine import Database
from proxyhunter.database.repository import ProxyQuery, ProxyRepository
from proxyhunter.protocols.registry import create_default_registry

database = Database(DatabaseSettings(url=sys.argv[1]))
database.create_schema()
repository = ProxyRepository(database, history_days=3650)
working, total = repository.query(ProxyQuery(statuses=[ProxyStatus.WORKING], limit=10))
registry = create_default_registry()
now = datetime.now(UTC)
deduplicator = Deduplicator(registry)
deduplicator.add(registry.parse("trojan://rollback@198.51.100.77:443#rollback"), "fixture-public", now)
found = deduplicator.results()
repository.upsert_discovered(found, verdicts={found[0].fingerprint: PolicyVerdict(ok=True)}, now=now)
repository.save_test_results(
    [CheckResult(fingerprint=found[0].fingerprint, status=ProxyStatus.WORKING, success=True,
                 stage=TestStage.COMPLETE, level=ValidationLevel.PROTOCOL, tested_at=now,
                 latency_ms=99.0, attempts=3, successes=3)],
    QualityScorer(ScoringSettings()), now=now,
)
print(json.dumps({"working_before": total, "version": database.schema_version()}))
database.dispose()
"""


def run_release_code(ref: str, database_url: str) -> dict[str, Any]:
    """Run a few repository operations with the package of release ``ref``."""
    generator = fixture_generator()
    commit = generator.resolve_commit(ref)
    git = shutil.which("git") or "git"
    with tempfile.TemporaryDirectory(prefix="proxyhunter-release-") as temp:
        archive = Path(temp) / "source.zip"
        subprocess.run(  # noqa: S603 - fixed git arguments, validated ref
            [git, "archive", "--format=zip", "-o", str(archive), commit, "proxyhunter"], cwd=ROOT, check=True
        )
        source_root = Path(temp) / "source"
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(source_root)
        completed = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
            [sys.executable, "-c", RELEASE_SCRIPT, database_url],
            env={**os.environ, "PYTHONPATH": str(source_root)},
            capture_output=True,
            text=True,
            check=False,
        )
    assert completed.returncode == 0, completed.stderr[-3000:]
    return json.loads(completed.stdout.strip().splitlines()[-1])


def test_release_1_0_0_still_runs_on_an_upgraded_database(database_url: str, engine: Engine) -> None:
    """Rolling the application back to 1.0.0 without restoring the backup keeps working."""
    if not release_available():
        pytest.skip("the v1.0.0 tag is not available (git fetch origin tag v1.0.0)")
    create_v1_database(database_url)
    migrate(engine, backup=False)
    assert version_of(engine) == LATEST_VERSION

    outcome = run_release_code("v1.0.0", database_url)  # the old code reads and writes the new schema
    assert outcome == {"working_before": 2, "version": LATEST_VERSION}

    report = migrate(engine, backup=False)  # rolling forward again: nothing to do
    assert report.applied == [] and version_of(engine) == LATEST_VERSION
    from proxyhunter.core.config import DatabaseSettings
    from proxyhunter.database.engine import Database

    database = Database(DatabaseSettings(url=database_url))
    try:
        repository = ProxyRepository(database, history_days=3650)
        working, total = repository.query(ProxyQuery(statuses=[ProxyStatus.WORKING], limit=10))
        assert total == 3 and "trojan" in {view.protocol.value for view in working}
        added = next(view for view in working if view.protocol.value == "trojan")
        assert added.score_details is None or isinstance(added.score_details, dict)
    finally:
        database.dispose()
