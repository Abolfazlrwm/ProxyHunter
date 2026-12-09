"""Schema migrations, tested against a database created by the released v1.0.0 code."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Column, String, create_engine, inspect

from proxyhunter.core.config import DatabaseSettings
from proxyhunter.core.exceptions import StorageError
from proxyhunter.core.models import ProxyStatus
from proxyhunter.database.engine import Database
from proxyhunter.database.migrations import LATEST_VERSION, MIGRATIONS, add_column, migrate, stored_version
from proxyhunter.database.models import SCHEMA_VERSION
from proxyhunter.database.repository import ProxyQuery, ProxyRepository

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "proxyhunter_v1.sql"
TABLES = ("sources", "proxies", "proxy_sources", "test_results", "runs", "meta")


def v1_database(path: Path, *, drop_version: bool = False) -> Path:
    """Materialise the v1.0.0 fixture as a SQLite file."""
    connection = sqlite3.connect(path)
    try:
        connection.executescript(FIXTURE.read_text(encoding="utf-8"))
        if drop_version:
            connection.execute("DELETE FROM meta")
            connection.commit()
    finally:
        connection.close()
    return path


def row_counts(path: Path) -> dict[str, int]:
    connection = sqlite3.connect(path)
    try:
        return {table: connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in TABLES}
    finally:
        connection.close()


def schema_of(url: str) -> dict[str, Any]:
    """Comparable description of every table: columns, nullability, defaults and indexes."""
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        schema: dict[str, Any] = {}
        for table in sorted(inspector.get_table_names()):
            columns = {
                column["name"]: (str(column["type"]), column["nullable"], column.get("default"))
                for column in inspector.get_columns(table)
            }
            indexes = {
                index["name"]: (tuple(index["column_names"]), bool(index["unique"]))
                for index in inspector.get_indexes(table)
            }
            schema[table] = {"columns": columns, "indexes": indexes}
        return schema
    finally:
        engine.dispose()


def database(path: Path, **settings: Any) -> Database:
    return Database(DatabaseSettings(url=f"sqlite:///{path.as_posix()}", **settings))


def test_fixture_is_a_real_v1_database(tmp_path: Path) -> None:
    path = v1_database(tmp_path / "v1.db")
    engine = create_engine(f"sqlite:///{path.as_posix()}")
    try:
        with engine.connect() as connection:
            assert stored_version(connection) == 1
        assert "failure_kind" not in {column["name"] for column in inspect(engine).get_columns("proxies")}
    finally:
        engine.dispose()
    assert SCHEMA_VERSION == LATEST_VERSION == MIGRATIONS[-1].version


def test_fresh_database_is_created_at_latest_version() -> None:
    db = Database(DatabaseSettings(url="sqlite:///:memory:"))
    report = db.create_schema()
    assert report.created and report.from_version is None and report.to_version == LATEST_VERSION
    assert db.schema_version() == LATEST_VERSION
    columns = {column["name"] for column in inspect(db.engine).get_columns("proxies")}
    assert {"failure_kind", "score_details", "telegram_verified_at"} <= columns
    db.dispose()


def test_v1_database_upgrades_without_data_loss(tmp_path: Path) -> None:
    path = v1_database(tmp_path / "proxyhunter.db")
    before = row_counts(path)
    db = database(path)
    report = db.create_schema()
    assert report.from_version == 1 and report.applied == [2, 3] and report.to_version == LATEST_VERSION
    assert report.backup is not None and report.backup.name == "proxyhunter.db.schema-v1.bak"
    assert row_counts(report.backup) == before  # the backup is a complete copy of the v1 data
    assert db.schema_version() == LATEST_VERSION
    db.dispose()
    assert row_counts(path) == before

    connection = sqlite3.connect(path)
    try:
        private = dict(connection.execute("SELECT name, private FROM sources").fetchall())
        assert private == {"fixture-public": 0, "fixture-private": 1}  # backfilled from v1's location
        statuses = dict(connection.execute("SELECT protocol, status FROM proxies").fetchall())
        assert statuses["vless"] == "working" and statuses["trojan"] == "offline"
    finally:
        connection.close()

    # the upgraded database is fully usable by the current repository code
    db = database(path)
    repository = ProxyRepository(db, history_days=3650)
    working, total = repository.query(ProxyQuery(statuses=[ProxyStatus.WORKING], limit=10))
    assert total == 2 and {view.protocol.value for view in working} == {"vless", "mtproto"}
    assert len(repository.proxy_history(working[0].fingerprint)) == 3
    db.dispose()


def test_upgraded_schema_matches_a_fresh_install(tmp_path: Path) -> None:
    upgraded = v1_database(tmp_path / "upgraded.db")
    fresh = tmp_path / "fresh.db"
    for path in (upgraded, fresh):
        db = database(path, backup_before_migration=False)
        db.create_schema()
        db.dispose()
    assert schema_of(f"sqlite:///{upgraded.as_posix()}") == schema_of(f"sqlite:///{fresh.as_posix()}")


def test_migrations_are_idempotent_and_tolerate_partial_upgrades(tmp_path: Path) -> None:
    path = v1_database(tmp_path / "partial.db")
    engine = create_engine(f"sqlite:///{path.as_posix()}")
    try:
        # another process already added one of the v2 columns (or an upgrade was interrupted)
        with engine.begin() as connection:
            assert add_column(connection, "proxies", Column("failure_kind", String(16), nullable=True))
            assert not add_column(connection, "proxies", Column("failure_kind", String(16), nullable=True))
        first = migrate(engine, backup=False)
        assert first.applied == [2, 3] and first.backup is None
        second = migrate(engine)
        assert second.applied == [] and not second.changed and second.backup is None
    finally:
        engine.dispose()


def test_unversioned_v1_tables_are_treated_as_version_1(tmp_path: Path) -> None:
    path = v1_database(tmp_path / "unversioned.db", drop_version=True)
    db = database(path, backup_before_migration=False)
    report = db.create_schema()
    assert report.from_version == 1 and report.applied == [2, 3] and report.backup is None
    assert db.schema_version() == LATEST_VERSION
    db.dispose()


def test_newer_schema_is_rejected(tmp_path: Path) -> None:
    path = v1_database(tmp_path / "future.db")
    connection = sqlite3.connect(path)
    connection.execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
    connection.commit()
    connection.close()
    db = database(path)
    with pytest.raises(StorageError, match="newer than this ProxyHunter"):
        db.create_schema()
    db.dispose()


def test_upgraded_database_accepts_v2_data(tmp_path: Path) -> None:
    path = v1_database(tmp_path / "v2data.db")
    db = database(path, backup_before_migration=False)
    db.create_schema()
    with db.engine.begin() as connection:
        connection.exec_driver_sql(
            "UPDATE proxies SET failure_kind = 'timeout', telegram_verified_at = ? WHERE protocol = 'trojan'",
            (datetime(2026, 12, 2, tzinfo=UTC).strftime("%Y-%m-%d %H:%M:%S.%f"),),
        )
    repository = ProxyRepository(db, history_days=3650)
    offline, _ = repository.query(ProxyQuery(statuses=[ProxyStatus.OFFLINE], limit=10))
    assert {view.protocol.value for view in offline} == {"trojan", "socks5"}
    db.dispose()


V2_FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "proxyhunter_v2.sql"


def v2_database(path: Path) -> Path:
    """Materialise the v2.0.0-rc.1 fixture (schema version 2) as a SQLite file."""
    connection = sqlite3.connect(path)
    try:
        connection.executescript(V2_FIXTURE.read_text(encoding="utf-8"))
    finally:
        connection.close()
    return path


def test_v2_database_upgrades_to_the_latest_schema(tmp_path: Path) -> None:
    path = v2_database(tmp_path / "proxyhunter.db")
    before = row_counts(path)
    db = database(path)
    report = db.create_schema()
    assert report.from_version == 2 and report.applied == [3] and report.to_version == LATEST_VERSION
    assert report.backup is not None and report.backup.name == "proxyhunter.db.schema-v2.bak"
    db.dispose()
    assert row_counts(path) == before
    connection = sqlite3.connect(path)
    try:
        rejected = connection.execute("SELECT name, last_rejected FROM sources ORDER BY name").fetchall()
    finally:
        connection.close()
    assert rejected == [("fixture-private", None), ("fixture-public", None)]

    fresh = tmp_path / "fresh.db"
    fresh_db = database(fresh, backup_before_migration=False)
    fresh_db.create_schema()
    fresh_db.dispose()
    assert schema_of(f"sqlite:///{path.as_posix()}") == schema_of(f"sqlite:///{fresh.as_posix()}")
