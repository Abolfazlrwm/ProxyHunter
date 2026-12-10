"""Data-safety regressions found by the 0.2.0 product audit: large imports, disk and database
errors, restore from the live database, reserved backup names and interrupted restores."""

from __future__ import annotations

import asyncio
import errno
import os
import sqlite3
from pathlib import Path

import pytest

from proxyhunter.desktop import service as service_module
from proxyhunter.desktop.backup import (
    BackupError,
    inspect_database_file,
    recover_interrupted_restore,
    stage_restore,
    validate_backup_destination,
)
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
from proxyhunter.desktop.service import MAX_IMPORT_CONFIGS, DesktopService


def _write_unique_links(path: Path, count: int) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for index in range(count):
            handle.write(f"trojan://pw{index}@h{index}.example.net:443?security=tls#n{index}\n")


# ------------------------------------------------------------------------ large imports


def test_imports_beyond_the_public_source_cap_are_stored_completely(
    service: DesktopService, tmp_path: Path
) -> None:
    """Regression: a local import stopped silently at 20,000 configurations (the public-source cap)."""
    path = tmp_path / "large.txt"
    _write_unique_links(path, 25_000)
    summary = asyncio.run(service.import_file(path))
    assert summary.discovered == 25_000 and summary.truncated == []
    assert service.dashboard().total == 25_000
    assert MAX_IMPORT_CONFIGS == 200_000
    # public sources keep their (smaller) default cap
    assert service.settings.collection.max_configs_per_source == 20_000


def test_imports_over_the_limit_are_reported_as_truncated(
    service: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service_module, "MAX_IMPORT_CONFIGS", 5)
    path = tmp_path / "over.txt"
    _write_unique_links(path, 8)
    summary = asyncio.run(service.import_file(path))
    assert summary.discovered == 5
    assert len(summary.truncated) == 1 and summary.truncated[0].startswith("import-")


# --------------------------------------------------------------- disk and database errors


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("database or disk is full", DISK_FULL),
        ("database is locked", DATABASE_LOCKED),
        ("attempt to write a readonly database", DATABASE_READ_ONLY),
        ("unable to open database file", DATABASE_READ_ONLY),
        ("database disk image is malformed", DATABASE_DAMAGED),
        ("file is not a database", DATABASE_DAMAGED),
    ],
)
def test_sqlite_failures_get_actionable_messages(message: str, expected: str) -> None:
    raw = sqlite3.OperationalError(message)
    assert storage_problem(raw) == expected
    assert user_message(raw) == expected
    from sqlalchemy.exc import OperationalError

    wrapped = OperationalError("INSERT INTO proxies ...", {}, raw)
    assert user_message(wrapped) == expected
    try:
        try:
            raise wrapped
        except OperationalError as inner:
            raise RuntimeError("collection failed") from inner
    except RuntimeError as outer:
        assert user_message(outer) == expected  # found anywhere in the exception chain


def test_out_of_space_os_error_is_reported_as_disk_full() -> None:
    assert user_message(OSError(errno.ENOSPC, "No space left on device")) == DISK_FULL


def test_validation_messages_are_not_mistaken_for_storage_errors() -> None:
    message = "The export folder is read-only in this demo"
    assert storage_problem(ValueError(message)) is None
    assert user_message(ValueError(message)) == message


# ------------------------------------------------------------------ backup and restore


def test_restoring_the_live_database_is_refused(imported: DesktopService, tmp_path: Path) -> None:
    """Regression: choosing the live database as the backup overwrote the safety copy."""
    earlier = imported.backup_database(tmp_path / "earlier.db").path
    imported.restore_database(earlier)  # creates a safety copy
    safety = imported.database_path.with_name(imported.database_path.name + ".before-restore.bak")
    safety_bytes = safety.read_bytes()
    with pytest.raises(BackupError, match="currently in use"):
        imported.restore_database(imported.database_path)
    with pytest.raises(BackupError, match="currently in use"):
        imported.restore_database(Path(str(imported.database_path) + "-wal"))
    assert safety.read_bytes() == safety_bytes
    assert imported.dashboard().total == 9


@pytest.mark.parametrize("name", ["NUL", "nul.db", "CON", "com1.db", "LPT9.txt", "aux"])
def test_backups_to_reserved_device_names_are_refused(
    imported: DesktopService, tmp_path: Path, name: str
) -> None:
    with pytest.raises(BackupError, match="reserved Windows device name"):
        imported.backup_database(tmp_path / name)


@pytest.mark.parametrize(
    "suffix", ["-wal", "-shm", "-journal", ".restore-staged", ".before-restore.bak", ".before-clear.bak"]
)
def test_backups_never_overwrite_files_managed_by_proxyhunter(imported: DesktopService, suffix: str) -> None:
    target = Path(str(imported.database_path) + suffix)
    with pytest.raises(BackupError, match="managed by ProxyHunter"):
        validate_backup_destination(target, imported.database_path)


def test_ordinary_backup_names_are_accepted(imported: DesktopService, tmp_path: Path) -> None:
    for name in ("nullable.db", "console-backup.db", "com10.db", "proxyhunter-backup.db"):
        validate_backup_destination(tmp_path / name, imported.database_path)


# ------------------------------------------------------------------- interrupted restore


def _prepare_interrupted_restore(imported: DesktopService, tmp_path: Path) -> tuple[Path, Path, Path]:
    """Reproduce the state left by a crash between the two renames of ``swap_in``."""
    backup = imported.backup_database(tmp_path / "nine.db").path
    database = imported.database_path
    imported.clear_data()  # the "current" database the user is replacing: empty
    staged_info, staged = stage_restore(backup, database)
    assert staged_info.proxies == 9
    imported.close()
    safety = database.with_name(database.name + ".before-restore.bak")
    os.replace(database, safety)
    Path(str(database) + "-wal").write_bytes(b"stale sidecar of the old database")
    return database, staged, safety


def test_interrupted_restore_is_completed_on_next_start(
    imported: DesktopService, app_paths: AppPaths, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    database, staged, safety = _prepare_interrupted_restore(imported, tmp_path)
    assert not database.exists() and staged.exists()
    with caplog.at_level("WARNING", logger="proxyhunter.desktop"):
        service = DesktopService(app_paths, Preferences())
    try:
        assert service.restore_recovery == "completed"
        assert "interrupted restore recovered: completed" in caplog.text
        assert service.dashboard().total == 9  # the confirmed restore took effect
        assert not staged.exists() and safety.exists()  # the replaced database is still kept
    finally:
        service.close()


def test_interrupted_restore_with_a_damaged_staged_file_rolls_back(
    imported: DesktopService, tmp_path: Path
) -> None:
    database, staged, safety = _prepare_interrupted_restore(imported, tmp_path)
    staged.write_bytes(b"truncated by the crash")
    assert recover_interrupted_restore(database) == "rolled-back"
    assert database.exists() and not staged.exists() and not safety.exists()
    assert inspect_database_file(database).proxies == 0  # the previous (empty) database is back


def test_stale_staged_file_is_discarded_when_the_swap_never_started(
    imported: DesktopService, tmp_path: Path
) -> None:
    backup = imported.backup_database(tmp_path / "nine.db").path
    _info, staged = stage_restore(backup, imported.database_path)
    assert recover_interrupted_restore(imported.database_path) == "discarded"
    assert not staged.exists() and imported.dashboard().total == 9
    assert recover_interrupted_restore(imported.database_path) is None  # nothing left to do


def test_failed_start_releases_the_database(
    app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A damaged database must not stay open: on Windows that would block moving it aside."""
    from proxyhunter.database.engine import Database

    disposed: list[bool] = []
    real_dispose = Database.dispose

    def tracking_dispose(self: Database) -> None:
        disposed.append(True)
        real_dispose(self)

    monkeypatch.setattr(Database, "dispose", tracking_dispose)
    database = app_paths.default_data_dir / "proxyhunter.db"
    database.parent.mkdir(parents=True, exist_ok=True)
    database.write_bytes(b"not a sqlite database at all" * 100)
    with pytest.raises(Exception):  # noqa: B017 - any open failure
        DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    assert disposed
    moved = database.with_name("moved-aside.db")
    os.replace(database, moved)  # not locked by a leaked connection
    assert moved.exists()
