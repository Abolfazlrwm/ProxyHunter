"""Versioned, additive schema migrations.

The schema version is stored in the ``meta`` table (key ``schema_version``).
:func:`migrate` brings a database up to :data:`LATEST_VERSION`:

* an empty database is created directly in the latest schema;
* an existing database runs every pending migration in order. Each migration runs in
  its own transaction and the version is recorded only after it succeeded.

Rules for writing migrations:

* Only add tables, columns and indexes. Never drop or rewrite data, so a failed upgrade
  cannot lose data and an interrupted upgrade can simply be re-run.
* Every step is idempotent (it checks whether its column or index already exists) and
  tolerates a concurrent process applying the same step (API and worker containers
  starting together).
* Column definitions are frozen inside the migration instead of being read from the ORM
  models, so later model changes cannot alter what an old migration does.
* DDL is rendered by SQLAlchemy for the connected dialect (SQLite and PostgreSQL).
"""

from __future__ import annotations

import shutil
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Index,
    MetaData,
    String,
    Table,
    false,
    inspect,
    select,
)
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.schema import CreateColumn

from proxyhunter.core.exceptions import StorageError
from proxyhunter.database.models import SCHEMA_VERSION, Base, MetaRecord

LATEST_VERSION = SCHEMA_VERSION
VERSION_KEY = "schema_version"
_V1_TABLES = frozenset({"sources", "proxies", "proxy_sources", "test_results", "runs", "meta"})


@dataclass(frozen=True, slots=True)
class Migration:
    """One schema upgrade step from ``version - 1`` to ``version``."""

    version: int
    description: str
    upgrade: Callable[[Connection], None]


@dataclass(slots=True)
class MigrationReport:
    """What :func:`migrate` did."""

    from_version: int | None
    to_version: int
    applied: list[int] = field(default_factory=list)
    created: bool = False
    backup: Path | None = None

    @property
    def changed(self) -> bool:
        """Whether the schema was created or upgraded."""
        return self.created or bool(self.applied)


# --------------------------------------------------------------------------- helpers


def _columns(connection: Connection, table: str) -> set[str]:
    return {column["name"] for column in inspect(connection).get_columns(table)}


def _indexes(connection: Connection, table: str) -> set[str]:
    return {str(index["name"]) for index in inspect(connection).get_indexes(table) if index.get("name")}


def _run_ddl(connection: Connection, action: Callable[[], object]) -> None:
    """Run one DDL statement so that a failure leaves the transaction usable.

    PostgreSQL aborts the whole transaction after a failed statement, so the statement
    runs inside a savepoint there. SQLite keeps the transaction usable and pysqlite's
    savepoint handling is unreliable, so the statement runs directly.
    """
    if connection.dialect.name == "sqlite":
        action()
        return
    with connection.begin_nested():
        action()


def add_column(connection: Connection, table: str, column: Column[object]) -> bool:
    """Add ``column`` to ``table`` unless it already exists; returns ``True`` if added."""
    if column.name in _columns(connection, table):
        return False
    Table(table, MetaData(), column)  # attach the frozen definition to a throwaway table
    preparer = connection.dialect.identifier_preparer
    ddl = CreateColumn(column).compile(dialect=connection.dialect)
    statement = f"ALTER TABLE {preparer.quote(table)} ADD COLUMN {ddl}"
    try:
        _run_ddl(connection, lambda: connection.exec_driver_sql(statement))
    except DBAPIError:
        if column.name in _columns(connection, table):
            return False  # added concurrently by another process
        raise
    return True


def add_index(connection: Connection, table: str, name: str, columns: Sequence[str]) -> bool:
    """Create index ``name`` on ``table(columns)`` unless it already exists."""
    if name in _indexes(connection, table):
        return False
    throwaway = Table(table, MetaData(), *(Column(column, String) for column in columns))
    index = Index(name, *(throwaway.c[column] for column in columns))
    try:
        _run_ddl(connection, lambda: index.create(connection))
    except DBAPIError:
        if name in _indexes(connection, table):
            return False
        raise
    return True


# ------------------------------------------------------------------------ migrations


def _upgrade_to_v2(connection: Connection) -> None:
    """Failure taxonomy, score transparency, Telegram verification, private sources."""
    add_column(connection, "proxies", Column("failure_kind", String(16), nullable=True))
    add_column(connection, "proxies", Column("score_details", JSON, nullable=True))
    add_column(connection, "proxies", Column("telegram_verified_at", DateTime, nullable=True))
    add_column(connection, "test_results", Column("failure_kind", String(16), nullable=True))
    add_column(
        connection,
        "sources",
        Column("private", Boolean, nullable=False, server_default=false()),
    )
    # v1 did not store the private flag but replaced the location of private sources by
    # the literal "private"; backfill so they stay hidden before the next config sync.
    sources = Table("sources", MetaData(), Column("private", Boolean), Column("location", String))
    connection.execute(sources.update().where(sources.c.location == "private").values(private=True))
    add_index(connection, "proxies", "ix_proxies_protocol_status", ["protocol", "status"])
    add_index(connection, "test_results", "ix_test_results_failure_kind", ["failure_kind"])


def _upgrade_to_v3(connection: Connection) -> None:
    """Rejected candidates per category for every source (source health)."""
    add_column(connection, "sources", Column("last_rejected", JSON, nullable=True))


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        2,
        "failure taxonomy, score details, Telegram verification, private sources",
        _upgrade_to_v2,
    ),
    Migration(3, "rejected candidates per category for each source", _upgrade_to_v3),
)


# ---------------------------------------------------------------------------- runner


def stored_version(connection: Connection) -> int | None:
    """Schema version recorded in the database (``None`` for an empty database)."""
    tables = set(inspect(connection).get_table_names())
    if "meta" in tables:
        value = connection.execute(select(MetaRecord.value).where(MetaRecord.key == VERSION_KEY)).scalar()
        if value is not None:
            try:
                return int(value)
            except ValueError as exc:
                raise StorageError(f"invalid schema version {value!r} in the meta table") from exc
    if tables & (_V1_TABLES - {"meta"}):
        return 1  # tables without a version stamp can only come from the first release
    return None


def _record_version(connection: Connection, version: int) -> None:
    meta = Base.metadata.tables["meta"]
    updated = connection.execute(
        meta.update().where(meta.c.key == VERSION_KEY).values(value=str(version))
    ).rowcount
    if not updated:
        connection.execute(meta.insert().values(key=VERSION_KEY, value=str(version)))


def pending_migrations(version: int | None) -> list[Migration]:
    """Migrations that still have to run for a database at ``version``."""
    if version is None:
        return []
    return [migration for migration in MIGRATIONS if migration.version > version]


def _sqlite_file(engine: Engine) -> Path | None:
    if engine.url.get_backend_name() != "sqlite":
        return None
    database = engine.url.database or ""
    if database in ("", ":memory:") or database.startswith("file:"):
        return None
    path = Path(database).expanduser()
    return path if path.is_file() else None


def backup_sqlite(engine: Engine, version: int) -> Path | None:
    """Copy a file-based SQLite database next to itself before it is upgraded."""
    path = _sqlite_file(engine)
    if path is None:
        return None
    target = path.with_name(f"{path.name}.schema-v{version}.bak")
    engine.dispose()  # make sure no pooled connection holds uncommitted state
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
    shutil.copy2(path, target)
    return target


def migrate(engine: Engine, *, backup: bool = True) -> MigrationReport:
    """Create or upgrade the schema to :data:`LATEST_VERSION`."""
    with engine.connect() as connection:
        version = stored_version(connection)
    if version is None:
        with engine.begin() as connection:
            Base.metadata.create_all(connection)
            _record_version(connection, LATEST_VERSION)
        return MigrationReport(from_version=None, to_version=LATEST_VERSION, created=True)
    if version > LATEST_VERSION:
        raise StorageError(
            f"database schema version {version} is newer than this ProxyHunter supports "
            f"({LATEST_VERSION}); upgrade ProxyHunter"
        )
    report = MigrationReport(from_version=version, to_version=version)
    pending = pending_migrations(version)
    if pending and backup:
        report.backup = backup_sqlite(engine, version)
    for migration in pending:
        with engine.begin() as connection:
            migration.upgrade(connection)
            _record_version(connection, migration.version)
        report.applied.append(migration.version)
        report.to_version = migration.version
    with engine.begin() as connection:
        Base.metadata.create_all(connection)  # tables introduced without an explicit migration
    return report
