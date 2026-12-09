"""Database engine and session management."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from proxyhunter.core.config import DatabaseSettings
from proxyhunter.core.exceptions import StorageError
from proxyhunter.database.models import SCHEMA_VERSION, Base, MetaRecord


def _enable_sqlite_pragmas(dbapi_connection: Any, _record: Any) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA busy_timeout=15000")
    cursor.close()


def create_db_engine(settings: DatabaseSettings) -> Engine:
    """Create an engine for ``settings.url`` (SQLite directories are created)."""
    url = make_url(settings.url)
    kwargs: dict[str, Any] = {"echo": settings.echo, "pool_pre_ping": True}
    if url.get_backend_name() == "sqlite":
        database = url.database or ""
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        if database in ("", ":memory:"):
            kwargs["poolclass"] = StaticPool
        else:
            Path(database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(url, **kwargs)
        event.listen(engine, "connect", _enable_sqlite_pragmas)
        return engine
    return create_engine(url, **kwargs)


class Database:
    """Owns the engine and session factory."""

    def __init__(self, settings: DatabaseSettings) -> None:
        self.settings = settings
        self.engine = create_db_engine(settings)
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)

    def create_schema(self) -> None:
        """Create tables if needed and record the schema version."""
        try:
            Base.metadata.create_all(self.engine)
            with self.session() as session:
                meta = session.get(MetaRecord, "schema_version")
                if meta is None:
                    session.add(MetaRecord(key="schema_version", value=str(SCHEMA_VERSION)))
        except SQLAlchemyError as exc:
            raise StorageError(f"cannot initialise database: {exc}") from exc

    def schema_version(self) -> int | None:
        """Stored schema version, if any."""
        with self.session() as session:
            value = session.scalar(select(MetaRecord.value).where(MetaRecord.key == "schema_version"))
        return int(value) if value else None

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Transactional session scope (commit on success, rollback on error)."""
        session = self._sessions()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def ping(self) -> bool:
        """Return ``True`` if the database answers a trivial query."""
        try:
            with self.engine.connect() as connection:
                connection.exec_driver_sql("SELECT 1")
            return True
        except SQLAlchemyError:
            return False

    def dispose(self) -> None:
        """Release pooled connections."""
        self.engine.dispose()
