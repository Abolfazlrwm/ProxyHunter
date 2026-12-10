"""Database backup, validation and restore for the desktop app (Qt-free).

Backups use SQLite's online backup API, so a consistent copy is taken even while the
database is open. Every backup is checked (``PRAGMA integrity_check`` and the expected
tables) before it is reported as successful, and a file is only restored after the same
checks pass. Restoring never deletes data: the current database is kept as
``proxyhunter.db.before-restore.bak``.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path

from proxyhunter.core.exceptions import ProxyHunterError
from proxyhunter.core.utils import utcnow
from proxyhunter.database.migrations import LATEST_VERSION

REQUIRED_TABLES = frozenset({"proxies", "sources", "proxy_sources", "test_results", "runs", "meta"})
SQLITE_HEADER = b"SQLite format 3\x00"
MAX_BACKUP_BYTES = 2 * 1024 * 1024 * 1024  # refuse absurdly large files (2 GiB)


class BackupError(ProxyHunterError):
    """A backup could not be created, validated or restored (message is user-facing)."""


@dataclass(frozen=True, slots=True)
class BackupInfo:
    path: Path
    size_bytes: int
    schema_version: int | None
    proxies: int
    last_run_at: str | None


_WINDOWS_DEVICES = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])$", re.IGNORECASE)


def _managed_files(database_file: Path) -> set[Path]:
    """Files ProxyHunter itself manages next to the database (never valid backup targets)."""
    names = [database_file.name + suffix for suffix in ("", "-wal", "-shm", "-journal", ".restore-staged")]
    names += [database_file.name + ".before-clear.bak", database_file.name + ".before-restore.bak"]
    return {(database_file.parent / name).resolve() for name in names}


def validate_backup_destination(destination: Path, database_file: Path) -> None:
    if _WINDOWS_DEVICES.match(destination.name.split(".")[0]):
        raise BackupError(f"{destination.name} is a reserved Windows device name; choose another file name.")
    if destination.resolve() in _managed_files(database_file):
        raise BackupError(
            f"{destination.name} is managed by ProxyHunter and would be overwritten; "
            "choose a different file name."
        )


def validate_restore_source(source: Path, database_file: Path) -> None:
    live = {database_file.resolve()} | {
        (database_file.parent / (database_file.name + suffix)).resolve()
        for suffix in ("-wal", "-shm", "-journal", ".restore-staged")
    }
    if source.resolve() in live:
        raise BackupError("That is the database currently in use; choose a backup file instead.")


def recover_interrupted_restore(database_file: Path) -> str | None:
    """Finish or discard a restore that was interrupted (crash, power loss) before the next start.

    A staged file is only created after it passed validation, and the user had confirmed the
    restore. If the live database is missing, the swap was interrupted after the old database
    was moved to its safety copy: complete it. If the live database still exists, the swap never
    started: discard the stale staged file.
    """
    staged = database_file.with_name(database_file.name + ".restore-staged")
    if not staged.exists():
        return None
    if not database_file.exists():
        try:
            inspect_database_file(staged)
        except BackupError:
            safety = database_file.with_name(database_file.name + ".before-restore.bak")
            if safety.exists():
                os.replace(safety, database_file)
                staged.unlink(missing_ok=True)
                return "rolled-back"
            return None
        for suffix in ("-wal", "-shm", "-journal"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(str(database_file) + suffix)
        os.replace(staged, database_file)
        return "completed"
    staged.unlink(missing_ok=True)
    return "discarded"


def default_backup_name() -> str:
    return f"proxyhunter-backup-{utcnow():%Y%m%d-%H%M%S}.db"


def _connect_readonly(path: Path) -> sqlite3.Connection:
    # URI mode=ro: inspecting a candidate file never modifies it.
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=10)


def inspect_database_file(path: Path) -> BackupInfo:
    """Validate that ``path`` is an intact ProxyHunter database this version can open."""
    file_path = Path(path)
    if not file_path.is_file():
        raise BackupError(f"{file_path.name} does not exist.")
    size = file_path.stat().st_size
    if size > MAX_BACKUP_BYTES:
        raise BackupError(f"{file_path.name} is too large to be a ProxyHunter database.")
    with file_path.open("rb") as handle:
        if handle.read(len(SQLITE_HEADER)) != SQLITE_HEADER:
            raise BackupError(f"{file_path.name} is not a SQLite database.")
    try:
        connection = _connect_readonly(file_path)
    except sqlite3.Error as exc:
        raise BackupError(f"{file_path.name} cannot be opened: {exc}") from None
    try:
        check = connection.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise BackupError(
                f"{file_path.name} is damaged (integrity check: {check[0] if check else 'no result'})."
            )
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        missing = REQUIRED_TABLES - tables
        if missing:
            raise BackupError(
                f"{file_path.name} is not a ProxyHunter database "
                f"(missing tables: {', '.join(sorted(missing))})."
            )
        row = connection.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        version = int(row[0]) if row and str(row[0]).isdigit() else None
        if version is not None and version > LATEST_VERSION:
            raise BackupError(
                f"{file_path.name} was created by a newer ProxyHunter (schema {version}); "
                "update the app first."
            )
        proxies = int(connection.execute("SELECT count(*) FROM proxies").fetchone()[0])
        last = connection.execute("SELECT max(finished_at) FROM runs").fetchone()[0]
    except sqlite3.Error as exc:
        raise BackupError(f"{file_path.name} cannot be read: {exc}") from None
    finally:
        connection.close()
    return BackupInfo(file_path, size, version, proxies, str(last) if last else None)


def create_backup(database_file: Path, destination: Path) -> BackupInfo:
    """Write a verified, consistent copy of ``database_file`` to ``destination`` (atomic)."""
    if not database_file.is_file():
        raise BackupError("There is no database to back up yet.")
    if destination.resolve() == database_file.resolve():
        raise BackupError("Choose a different file name for the backup.")
    validate_backup_destination(destination, database_file)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".proxyhunter-backup-", suffix=".tmp", dir=destination.parent)
    os.close(fd)
    temp_path = Path(temporary)
    try:
        source = sqlite3.connect(str(database_file), timeout=30)
        target = sqlite3.connect(str(temp_path))
        try:
            source.backup(target)
            # The copy inherits WAL mode; a backup must be one self-contained file.
            target.execute("PRAGMA journal_mode=DELETE").fetchone()
        finally:
            target.close()
            source.close()
        info = inspect_database_file(temp_path)
        os.replace(temp_path, destination)
    except sqlite3.Error as exc:
        raise BackupError(f"The backup could not be written: {exc}") from None
    except OSError as exc:
        raise BackupError(f"The backup could not be written: {exc.strerror or type(exc).__name__}") from None
    finally:
        for leftover in (
            temp_path,
            *(Path(str(temp_path) + suffix) for suffix in ("-wal", "-shm", "-journal")),
        ):
            leftover.unlink(missing_ok=True)
    return BackupInfo(destination, info.size_bytes, info.schema_version, info.proxies, info.last_run_at)


def stage_restore(backup_file: Path, database_file: Path) -> tuple[BackupInfo, Path]:
    """Validate ``backup_file`` and copy it next to the database as a staged file."""
    validate_restore_source(backup_file, database_file)
    info = inspect_database_file(backup_file)
    database_file.parent.mkdir(parents=True, exist_ok=True)
    staged = database_file.with_name(database_file.name + ".restore-staged")
    shutil.copy2(backup_file, staged)
    try:
        inspect_database_file(staged)
    except BackupError:
        staged.unlink(missing_ok=True)
        raise
    return info, staged


def swap_in(staged: Path, database_file: Path) -> Path | None:
    """Replace the (closed) database with ``staged``; keep the old one as a safety copy."""
    safety = database_file.with_name(database_file.name + ".before-restore.bak")
    kept: Path | None = None
    if database_file.exists():
        os.replace(database_file, safety)
        kept = safety
    for suffix in ("-wal", "-shm", "-journal"):
        with contextlib.suppress(FileNotFoundError):
            os.remove(str(database_file) + suffix)
    os.replace(staged, database_file)
    return kept


def roll_back(database_file: Path, safety: Path | None) -> None:
    """Undo :func:`swap_in` after a failed reopen."""
    if safety is not None and safety.exists():
        os.replace(safety, database_file)
