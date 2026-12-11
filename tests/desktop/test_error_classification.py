"""Error classification regressions (H3): database messages only for real database causes.

Every example the audit found mislabelled is reproduced here, plus real SQLite failures
(a full database, a read-only file, a locked database) to prove correct labels still appear.
"""

from __future__ import annotations

import asyncio
import errno
import os
import socket
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError as SAOperationalError

from proxyhunter.core.exceptions import ConfigurationError, StorageError
from proxyhunter.desktop import backup as backup_module
from proxyhunter.desktop.backup import BackupError, inspect_database_file
from proxyhunter.desktop.errors import (
    DATABASE_DAMAGED,
    DATABASE_LOCKED,
    DATABASE_READ_ONLY,
    DISK_FULL,
    storage_problem,
    user_message,
)
from proxyhunter.desktop.paths import AppPaths
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.service import DesktopService

DATABASE_MESSAGES = (DATABASE_DAMAGED, DATABASE_LOCKED, DATABASE_READ_ONLY, DISK_FULL)


def _raise_from_none_while_handling(handled: BaseException, raised: BaseException) -> BaseException:
    try:
        try:
            raise handled
        except BaseException:
            raise raised from None
    except BaseException as exc:
        return exc


def _raise_implicitly_while_handling(handled: BaseException, raised: BaseException) -> BaseException:
    try:
        try:
            raise handled
        except BaseException:
            raise raised  # noqa: B904 - implicit context is exactly what is being tested
    except BaseException as exc:
        return exc


# ------------------------------------------------------------- the audit's examples


def test_backup_error_raised_from_none_keeps_its_own_message() -> None:
    exc = _raise_from_none_while_handling(
        sqlite3.DatabaseError("file is not a database"),
        BackupError("candidate.db cannot be read (it is damaged or incomplete): file is not a database"),
    )
    assert exc.__context__ is not None and exc.__suppress_context__  # the hidden context exists
    assert storage_problem(exc) is None
    assert user_message(exc).startswith("candidate.db cannot be read")


def test_user_facing_error_with_an_explicit_database_cause_keeps_its_message() -> None:
    try:
        try:
            raise sqlite3.DatabaseError("file is not a database")
        except sqlite3.DatabaseError as inner:
            raise BackupError("old.db cannot be read (it is damaged or incomplete)") from inner
    except BackupError as exc:
        assert storage_problem(exc) == DATABASE_DAMAGED  # the cause is a database error ...
        assert user_message(exc) == "old.db cannot be read (it is damaged or incomplete)"  # ... of the backup


def test_damaged_backup_file_is_not_described_as_the_live_database(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate.db"
    candidate.write_bytes(b"SQLite format 3\x00" + b"\xff" * 8192)
    with pytest.raises(BackupError) as caught:
        inspect_database_file(candidate)
    message = user_message(caught.value)
    assert "candidate.db" in message and message not in DATABASE_MESSAGES
    assert "ProxyHunter database file appears to be damaged" not in message


@pytest.mark.parametrize(
    "raised",
    [
        ConfigurationError("Choose a different export folder"),
        ValueError("The port must be between 1 and 65535"),
    ],
)
def test_settings_and_validation_errors_during_exception_handling_keep_their_message(
    raised: Exception,
) -> None:
    locked = sqlite3.OperationalError("database is locked")
    for exc in (
        _raise_from_none_while_handling(locked, raised),
        _raise_implicitly_while_handling(locked, raised),
    ):
        assert user_message(exc) == str(raised)


def test_unrelated_error_raised_while_handling_a_database_error_is_not_labelled_locked() -> None:
    exc = _raise_implicitly_while_handling(
        sqlite3.OperationalError("database is locked"), RuntimeError("boom")
    )
    assert storage_problem(exc) is None  # implicit context is not a cause
    assert user_message(exc) == "Unexpected error (RuntimeError). Details were written to the log file."


@pytest.mark.parametrize(
    "exc",
    [
        ConnectionError("upstream proxy answered: read-only mode, database is locked"),
        ConnectionResetError(errno.ECONNRESET, "connection reset; disk is full upstream"),
        TimeoutError("timed out reading /readonly database"),
        socket.gaierror(11001, "getaddrinfo failed"),
    ],
)
def test_network_errors_are_never_storage_errors(exc: BaseException) -> None:
    assert storage_problem(exc) is None
    message = user_message(exc)
    assert message.startswith("A network error occurred") and message not in DATABASE_MESSAGES


def test_explicitly_caused_database_errors_are_still_classified() -> None:
    raw = sqlite3.OperationalError("database is locked")
    wrapped = SAOperationalError("INSERT INTO proxies ...", {}, raw)
    try:
        try:
            raise wrapped
        except SAOperationalError as inner:
            raise StorageError("cannot initialise or upgrade the database") from inner
    except StorageError as storage:
        assert user_message(storage) == DATABASE_LOCKED


# ------------------------------------------------------- real SQLite failures


def test_real_locked_database_is_labelled_busy(tmp_path: Path) -> None:
    path = tmp_path / "locked.db"
    with closing(sqlite3.connect(path)) as setup:
        setup.execute("create table t (x)")
        setup.commit()
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        with (
            closing(sqlite3.connect(path, timeout=0.05)) as other,
            pytest.raises(sqlite3.OperationalError) as caught,
        ):
            other.execute("insert into t values (1)")
        assert user_message(caught.value) == DATABASE_LOCKED
    finally:
        holder.execute("ROLLBACK")
        holder.close()


def test_real_full_database_storage_is_labelled_disk_full(service: DesktopService, tmp_path: Path) -> None:
    """SQLITE_FULL from SQLite itself (page limit reached), raised through the import pipeline."""
    with service.database.engine.connect() as connection:
        pages = int(connection.exec_driver_sql("PRAGMA page_count").scalar_one())

    @event.listens_for(service.database.engine, "connect")
    def tiny(dbapi_connection: Any, _record: Any) -> None:
        dbapi_connection.execute(f"PRAGMA max_page_count = {pages + 2}")

    service.database.dispose()
    big = tmp_path / "big.txt"
    big.write_text(
        "\n".join(f"trojan://pw{i}@full{i}.example.net:443?security=tls#f" for i in range(3000)),
        encoding="utf-8",
    )
    with pytest.raises(Exception) as caught:  # noqa: B017 - whatever the pipeline raises
        asyncio.run(service.import_file(big))
    assert user_message(caught.value) == DISK_FULL


def test_real_read_only_database_is_labelled_read_only(app_paths: AppPaths, tmp_path: Path) -> None:
    first = DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    database = first.database_path
    first.close()
    os.chmod(database, stat.S_IREAD)
    try:
        with pytest.raises(Exception) as caught:  # noqa: B017 - opening writes (migrations, sources)
            DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
        assert user_message(caught.value) == DATABASE_READ_ONLY
    finally:
        os.chmod(database, stat.S_IREAD | stat.S_IWRITE)


# --------------------------------------------------- backup destination vs data folder


def test_full_backup_destination_is_not_reported_as_the_data_folder(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(_source: Any, _target: Path) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(backup_module, "_online_copy", full)
    destination = tmp_path / "usb-stick" / "backup.db"
    with pytest.raises(BackupError) as caught:
        imported.backup_database(destination)
    message = user_message(caught.value)
    assert "backup folder (usb-stick)" in message and "is full" in message
    assert message != DISK_FULL and "data folder" not in message
    assert not list(destination.parent.glob(".proxyhunter-backup-*"))


def test_unwritable_backup_destination_is_reported_as_such(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def denied(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError(errno.EACCES, "Access is denied")

    monkeypatch.setattr(backup_module.tempfile, "mkstemp", denied)
    with pytest.raises(BackupError) as caught:
        imported.backup_database(tmp_path / "locked-folder" / "backup.db")
    assert "cannot be written" in user_message(caught.value)


def test_full_data_folder_during_restore_staging_says_nothing_changed(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = imported.backup_database(tmp_path / "nine.db").path

    def full(_source: Path, _target: Path) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(backup_module, "_copy_database", full)
    with pytest.raises(BackupError) as caught:
        imported.restore_database(backup)
    message = user_message(caught.value)
    assert "ProxyHunter data folder is full" in message and "Nothing was changed" in message
    assert imported.dashboard().total == 9


@pytest.mark.parametrize("filename", ["D:\\exports\\list.csv", "/home/someone/exports/list.csv", "list.csv"])
def test_bare_out_of_space_error_does_not_blame_the_data_folder(filename: str) -> None:
    message = user_message(OSError(errno.ENOSPC, "No space left on device", filename))
    assert (
        message == "The disk is full (while writing list.csv). Free some space on that drive, then try again."
    )
