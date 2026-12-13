"""Database backup, validation and restore for the desktop app (Qt-free).

Backups and restores use SQLite's online backup API, so the copy is consistent and includes
committed data that is still in a write-ahead log (``-wal``) next to the source file. Every
copy is checked (``PRAGMA integrity_check``, the expected tables and the record counts)
before it is used.

A restore is a small journaled transaction (``proxyhunter.db.restore-journal.json``):

1. *stage*: the backup is copied next to the database (``.restore-staged``) and verified.
   The live database is not touched.
2. *swapping*: the journal is written, the live database moves to
   ``proxyhunter.db.before-restore.bak`` and the staged file takes its place.
3. *installed*: the restored database is reopened and its record count verified.
4. The journal is removed.

Every failure undoes the completed steps (*rolling-back*). If the process dies, the journal
tells :func:`recover_interrupted_restore` exactly where it stopped. Recovery only renames
files, is safe to repeat, and never deletes the only copy of user data: leftovers are kept
under descriptive names, and a state it cannot resolve safely is reported instead of guessed.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from proxyhunter.core.exceptions import ProxyHunterError
from proxyhunter.core.utils import utcnow
from proxyhunter.database.migrations import LATEST_VERSION

REQUIRED_TABLES = frozenset({"proxies", "sources", "proxy_sources", "test_results", "runs", "meta"})
SQLITE_HEADER = b"SQLite format 3\x00"
MAX_BACKUP_BYTES = 2 * 1024 * 1024 * 1024  # refuse absurdly large files (2 GiB)
SIDECARS = ("-wal", "-shm", "-journal")
STAGED_SUFFIX = ".restore-staged"
JOURNAL_SUFFIX = ".restore-journal.json"
SAFETY_SUFFIX = ".before-restore.bak"
CLEAR_SUFFIX = ".before-clear.bak"

Outcome = str  # completed | rolled-back | not-applied | unresolved


class BackupError(ProxyHunterError):
    """A backup could not be created, validated or restored (message is user-facing)."""


class RestoreUnresolvedError(BackupError):
    """A restore could neither be finished nor undone; files were kept for manual recovery."""


class BackupCancelled(BackupError):
    """The user cancelled before the database was replaced (nothing was changed)."""

    def __init__(self) -> None:
        super().__init__("Restore cancelled. Nothing was changed.")


@dataclass(frozen=True, slots=True)
class BackupInfo:
    path: Path
    size_bytes: int
    schema_version: int | None
    proxies: int
    last_run_at: str | None
    fingerprints_sha256: str | None = None  # identity of every stored configuration


@dataclass(frozen=True, slots=True)
class StagedRestore:
    info: BackupInfo  # what the chosen backup contains (as previewed)
    path: Path  # the verified standalone copy next to the database
    sha256: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class RestoreRecovery:
    outcome: Outcome
    message: str
    kept: tuple[str, ...] = ()


# ----------------------------------------------------------------------- file names


def staged_path(database_file: Path) -> Path:
    return database_file.with_name(database_file.name + STAGED_SUFFIX)


def journal_path(database_file: Path) -> Path:
    return database_file.with_name(database_file.name + JOURNAL_SUFFIX)


def safety_path(database_file: Path) -> Path:
    return database_file.with_name(database_file.name + SAFETY_SUFFIX)


def _side(path: Path, suffix: str) -> Path:
    return Path(str(path) + suffix)


_WINDOWS_DEVICES = re.compile(
    r"^(con|prn|aux|nul|conin\$|conout\$|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


def _legacy_temporaries(database_file: Path) -> tuple[Path, Path]:
    # Published builds used these predictable names AND accepted them as backup destinations.
    # Their contents therefore cannot be identified as disposable scratch space.
    return _side(staged_path(database_file), ".tmp"), _side(journal_path(database_file), ".tmp")


@contextmanager
def _private_work_file(final_path: Path) -> Iterator[Path]:
    """Same-volume scratch owned only by this operation; interrupted copies are never reused."""
    with tempfile.TemporaryDirectory(
        prefix=".proxyhunter-restore-work-", dir=final_path.parent, ignore_cleanup_errors=True
    ) as directory:
        yield Path(directory) / (final_path.name + ".tmp")


def _managed_files(database_file: Path) -> set[Path]:
    """Files ProxyHunter itself manages next to the database (never valid backup targets)."""
    names = [database_file.name + suffix for suffix in ("", *SIDECARS, STAGED_SUFFIX, JOURNAL_SUFFIX)]
    names += [database_file.name + CLEAR_SUFFIX, database_file.name + SAFETY_SUFFIX]
    names.extend(path.name for path in _legacy_temporaries(database_file))
    return {(database_file.parent / name).resolve() for name in names}


def _same_file(first: Path, second: Path) -> bool:
    try:
        return os.path.samefile(first, second)  # also catches hard links and \\?\ or 8.3 spellings
    except OSError:
        return False


def validate_backup_destination(destination: Path, database_file: Path) -> None:
    stem = destination.name.split(".")[0].rstrip(" ")
    if _WINDOWS_DEVICES.match(stem):
        raise BackupError(f"{destination.name} is a reserved Windows device name; choose another file name.")
    managed = _managed_files(database_file)
    if destination.resolve() in managed or any(
        _same_file(destination, path) for path in managed if path.exists()
    ):
        raise BackupError(
            f"{destination.name} is managed by ProxyHunter and would be overwritten; "
            "choose a different file name."
        )


def validate_restore_source(source: Path, database_file: Path) -> None:
    live = [database_file, *(_side(database_file, suffix) for suffix in SIDECARS)]
    live += [staged_path(database_file), journal_path(database_file)]
    if source.resolve() in {path.resolve() for path in live} or any(
        _same_file(source, path) for path in live if path.exists()
    ):
        raise BackupError("That is the database currently in use; choose a backup file instead.")


def default_backup_name() -> str:
    return f"proxyhunter-backup-{utcnow():%Y%m%d-%H%M%S}.db"


# ----------------------------------------------------------------------- inspection


def _connect_readonly(path: Path) -> sqlite3.Connection:
    # URI mode=ro: inspecting a candidate file never modifies it. A -wal next to it is read too.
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
        fingerprints = fingerprint_digest(connection)
    except sqlite3.Error as exc:
        raise BackupError(f"{file_path.name} cannot be read (it is damaged or incomplete): {exc}") from None
    finally:
        connection.close()
    return BackupInfo(file_path, size, version, proxies, str(last) if last else None, fingerprints)


def fingerprint_digest(connection: Any) -> str:
    """SHA-256 over every stored configuration's fingerprint (sqlite3 or SQLAlchemy connection)."""
    digest = hashlib.sha256()
    query = "SELECT fingerprint FROM proxies ORDER BY fingerprint"
    if hasattr(connection, "exec_driver_sql"):  # SQLAlchemy connection
        rows = connection.exec_driver_sql(query)
    else:
        rows = connection.execute(query)
    for (fingerprint,) in rows:
        digest.update(str(fingerprint).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ----------------------------------------------------------------------- copying


def _write_message(exc: BaseException, where: str) -> str:
    """User-facing text for a failure while *writing* a copy to ``where``."""
    text = str(exc).lower()
    code = getattr(exc, "errno", None)
    if code == errno.ENOSPC or "disk is full" in text or "no space" in text or "not enough space" in text:
        return f"The drive that holds {where} is full. Free some space there, then try again."
    if (
        code in (errno.EACCES, errno.EPERM, errno.EROFS)
        or "readonly" in text
        or "read-only" in text
        or "unable to open" in text
        or "access is denied" in text
    ):
        return (
            f"{where[0].upper()}{where[1:]} cannot be written. "
            "Check its permissions or choose another location."
        )
    if "locked" in text or "busy" in text:
        return "The database is busy (another program is using it). Wait a moment and try again."
    reason = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
    return f"The copy could not be written to {where}: {reason}"


def _online_copy(source: sqlite3.Connection, target_file: Path) -> None:
    target = sqlite3.connect(str(target_file))
    try:
        source.backup(target)
        # A copy of a WAL database is a WAL database too; a backup must be one standalone file.
        target.execute("PRAGMA journal_mode=DELETE").fetchone()
    finally:
        target.close()


def _copy_database(source_file: Path, target_file: Path) -> None:
    """Consistent standalone copy of ``source_file`` (including committed data in its -wal)."""
    try:
        source = _connect_readonly(source_file)
        try:
            _online_copy(source, target_file)
            return
        finally:
            source.close()
    except sqlite3.OperationalError:
        # A read-only connection cannot use a WAL without a writable -shm (read-only folder).
        # Copy the database and its log to a private folder and read them there.
        for leftover in (target_file, *(_side(target_file, suffix) for suffix in SIDECARS)):
            leftover.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="proxyhunter-restore-", dir=target_file.parent) as folder:
        private = Path(folder) / "candidate.db"
        shutil.copyfile(source_file, private)
        wal = _side(source_file, "-wal")
        if wal.exists():
            shutil.copyfile(wal, _side(private, "-wal"))
        source = sqlite3.connect(str(private))
        try:
            _online_copy(source, target_file)
        finally:
            source.close()


def _remove_copy(path: Path) -> None:
    for leftover in (path, *(_side(path, suffix) for suffix in SIDECARS)):
        leftover.unlink(missing_ok=True)


def create_backup(database_file: Path, destination: Path) -> BackupInfo:
    """Write a verified, consistent copy of ``database_file`` to ``destination`` (atomic)."""
    if not database_file.is_file():
        raise BackupError("There is no database to back up yet.")
    if destination.resolve() == database_file.resolve():
        raise BackupError("Choose a different file name for the backup.")
    validate_backup_destination(destination, database_file)
    where = f"the backup folder ({destination.parent.name or destination.parent})"
    temp_path: Path | None = None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".proxyhunter-backup-", suffix=".tmp", dir=destination.parent)
        os.close(fd)
        temp_path = Path(temporary)
        source = sqlite3.connect(str(database_file), timeout=30)
        try:
            _online_copy(source, temp_path)
        finally:
            source.close()
        try:
            info = inspect_database_file(temp_path)
        except BackupError as exc:  # a faithful copy that fails its check means the source is damaged
            reason = str(exc).replace(temp_path.name, "the copy")
            raise BackupError(
                f"The backup was not created: the copy failed verification ({reason}). The current "
                "ProxyHunter database may be damaged. Open Help - Diagnostics, or restore an earlier backup."
            ) from None
        os.replace(temp_path, destination)
    except BackupError:
        raise
    except (sqlite3.Error, OSError) as exc:
        raise BackupError(f"The backup was not created. {_write_message(exc, where)}") from None
    finally:
        if temp_path is not None:
            _remove_copy(temp_path)
    return BackupInfo(
        destination,
        info.size_bytes,
        info.schema_version,
        info.proxies,
        info.last_run_at,
        info.fingerprints_sha256,
    )


# ----------------------------------------------------------------------- journal


def _write_journal(database_file: Path, **fields: Any) -> None:
    path = journal_path(database_file)
    payload = json.dumps({**fields, "updated_at": utcnow().isoformat()}, indent=2)
    with _private_work_file(path) as temporary:
        with temporary.open("x", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)


def _read_journal(database_file: Path) -> dict[str, Any] | None:
    """The journal, ``None`` when there is none, or ``{"phase": "unknown"}`` when unreadable."""
    path = journal_path(database_file)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("phase"), str):
            raise ValueError("unexpected journal content")
        return data
    except (OSError, ValueError):
        return {"phase": "unknown"}


def _remove_journal(database_file: Path) -> None:
    journal_path(database_file).unlink(missing_ok=True)


# ----------------------------------------------------------------------- renames


def _move_with_sidecars(source: Path, target: Path) -> None:
    """Rename a database and its side files; stale side files of ``target`` are kept aside first."""
    for suffix in SIDECARS:
        stale = _side(target, suffix)
        if stale.exists():
            _keep_aside(stale, "stale")
    os.replace(source, target)
    for suffix in SIDECARS:
        side = _side(source, suffix)
        if side.exists():
            os.replace(side, _side(target, suffix))


def _keep_aside(path: Path, label: str) -> Path:
    """Rename ``path`` (and its side files) to a unique descriptive name; nothing is deleted."""
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    base = path.with_name(f"{path.name}.{label}-{stamp}")
    target = base
    counter = 1
    while target.exists():
        target = base.with_name(f"{base.name}-{counter}")
        counter += 1
    os.replace(path, target)
    for suffix in SIDECARS:
        side = _side(path, suffix)
        if side.exists():
            os.replace(side, _side(target, suffix))
    return target


def _pair_orphan_side_files(database_file: Path, safety: Path) -> None:
    """After a crash between moving a database and its side files, reunite them with the database."""
    if database_file.exists() or not safety.exists():
        return
    for suffix in SIDECARS:
        side = _side(database_file, suffix)
        if side.exists():
            if _side(safety, suffix).exists():
                _keep_aside(side, "orphan")
            else:
                os.replace(side, _side(safety, suffix))


# ----------------------------------------------------------------------- restore steps


def stage_restore(
    backup_file: Path,
    database_file: Path,
    should_cancel: Callable[[], bool] | None = None,
) -> StagedRestore:
    """Validate ``backup_file`` and write a verified standalone copy next to the database.

    The live database is not touched. Raises :class:`BackupError` with a user-facing message.
    """
    validate_restore_source(backup_file, database_file)
    info = inspect_database_file(backup_file)
    if should_cancel is not None and should_cancel():
        raise BackupCancelled()
    staged = staged_path(database_file)
    if staged.exists():  # left by an earlier attempt that could not clean up; keep it, never overwrite
        _keep_aside(staged, "restore-unapplied")
    try:
        database_file.parent.mkdir(parents=True, exist_ok=True)
        with _private_work_file(staged) as temporary:
            _copy_database(backup_file, temporary)
            try:
                copied = inspect_database_file(temporary)
            except BackupError as exc:
                reason = str(exc).replace(temporary.name, "the copy")
                raise BackupError(
                    f"{backup_file.name} could not be copied consistently ({reason}). Nothing was changed."
                ) from None
            if (copied.proxies, copied.schema_version, copied.last_run_at, copied.fingerprints_sha256) != (
                info.proxies,
                info.schema_version,
                info.last_run_at,
                info.fingerprints_sha256,
            ):
                raise BackupError(
                    f"{backup_file.name} could not be copied consistently ({info.proxies:,} configurations "
                    f"expected, {copied.proxies:,} copied). Nothing was changed."
                )
            os.replace(temporary, staged)
    except (sqlite3.Error, OSError) as exc:
        raise BackupError(
            f"The restore was not started. {_write_message(exc, 'the ProxyHunter data folder')} "
            "Nothing was changed."
        ) from None
    return StagedRestore(info, staged, _sha256(staged), staged.stat().st_size)


def discard_staged(staged: StagedRestore) -> None:
    """Remove a staged copy that will not be used (it is a copy; the chosen backup is untouched)."""
    _remove_copy(staged.path)


def install_staged(staged: StagedRestore, database_file: Path) -> Path | None:
    """Swap the staged copy in (journaled). Returns the safety copy of the previous database.

    On failure every completed step is undone and :class:`BackupError` is raised (the previous
    database is in place). If undoing fails too, :class:`RestoreUnresolvedError` is raised and
    the journal stays so the next start can finish the recovery.
    """
    safety = safety_path(database_file)
    live_existed = database_file.exists()
    journal = {
        "staged_sha256": staged.sha256,
        "staged_size": staged.size_bytes,
        "expected_proxies": staged.info.proxies,
        "schema_version": staged.info.schema_version,
        "live_existed": live_existed,
        "source_name": staged.info.path.name,
    }
    try:
        _write_journal(database_file, phase="swapping", **journal)
    except OSError as exc:
        _remove_journal(database_file)
        _remove_copy(staged.path)  # our own copy; the chosen backup file is untouched
        raise BackupError(
            f"The restore was not started. {_write_message(exc, 'the ProxyHunter data folder')} "
            "Nothing was changed."
        ) from None
    try:
        if live_existed:
            _move_with_sidecars(database_file, safety)
        os.replace(staged.path, database_file)
        # Part of the swap: if the new state cannot be recorded, the swap is undone.
        _write_journal(database_file, phase="installed", **journal)
    except OSError as exc:
        try:
            _write_journal(database_file, phase="rolling-back", **journal)
            _undo_swap(database_file, staged.path, safety, live_existed=live_existed)
            _remove_journal(database_file)
        except OSError as undo_error:
            raise RestoreUnresolvedError(
                "The restore failed and could not be undone automatically "
                f"({undo_error.strerror or type(undo_error).__name__}). No file was deleted. Close "
                "ProxyHunter Desktop and start it again to finish the recovery."
            ) from undo_error
        raise BackupError(
            f"The database could not be replaced ({exc.strerror or type(exc).__name__}). "
            "Your current database was kept; nothing was changed."
        ) from None
    return safety if live_existed else None


def _undo_swap(database_file: Path, staged: Path, safety: Path, *, live_existed: bool) -> None:
    if database_file.exists() and not staged.exists():  # the staged copy already took its place
        os.replace(database_file, staged)
    _pair_orphan_side_files(database_file, safety)
    if live_existed and not database_file.exists() and safety.exists():
        _move_with_sidecars(safety, database_file)
    if staged.exists():
        _remove_copy(staged)  # our own copy; the chosen backup file is untouched


def roll_back_installed(database_file: Path, safety: Path | None, journal_fields: dict[str, Any]) -> Path:
    """Undo an installed restore whose reopen or verification failed.

    The restored copy is kept aside (``.restore-failed-...``) and the previous database is put
    back. Returns the kept copy. Raises :class:`RestoreUnresolvedError` if that fails.
    """
    try:
        _write_journal(database_file, phase="rolling-back", **journal_fields)
        kept = _keep_aside(database_file, "restore-failed") if database_file.exists() else database_file
        if safety is not None and safety.exists():
            _move_with_sidecars(safety, database_file)
        _remove_journal(database_file)
        return kept
    except OSError as exc:
        raise RestoreUnresolvedError(
            "The restored database could not be opened, and the previous one could not be put back "
            f"automatically ({exc.strerror or type(exc).__name__}). No file was deleted. Close "
            "ProxyHunter Desktop and start it again to finish the recovery."
        ) from exc


def finish_restore(database_file: Path) -> None:
    _remove_journal(database_file)


# ----------------------------------------------------------------------- recovery


def _valid_database(path: Path) -> bool:
    try:
        inspect_database_file(path)
    except BackupError:
        return False
    return True


def _staged_matches(path: Path, journal: dict[str, Any]) -> bool:
    if not _valid_database(path):
        return False
    expected = journal.get("staged_sha256")
    if not isinstance(expected, str):  # unreadable journal: integrity is the only evidence
        return True
    return path.stat().st_size == journal.get("staged_size") and _sha256(path) == expected


def _same_as_staged(path: Path, journal: dict[str, Any]) -> bool:
    expected = journal.get("staged_sha256")
    return (
        isinstance(expected, str)
        and path.stat().st_size == journal.get("staged_size")
        and _sha256(path) == expected
    )


def recover_interrupted_restore(database_file: Path) -> RestoreRecovery | None:
    """Finish or undo a restore interrupted by a crash or power loss (run before opening the database).

    Every step is a rename, so running it again after another crash continues safely. Nothing is
    deleted except our own staging temporaries. Raises :class:`RestoreUnresolvedError` when there
    is no live database and the previous one cannot be found: the app must not silently start
    with an empty database in that case.
    """
    staged = staged_path(database_file)
    safety = safety_path(database_file)
    journal = _read_journal(database_file)
    if journal is None:
        if not database_file.exists() and any(path.exists() for path in _legacy_temporaries(database_file)):
            return _unresolved(
                database_file, "the live database is missing and a legacy temporary file exists"
            )
        if not staged.exists():
            return None
        # The journal is written before the first rename: without it the swap never started.
        kept = _keep_aside(staged, "restore-unapplied")
        return RestoreRecovery(
            "not-applied",
            "A restore was interrupted before it changed anything. Your current database was kept; "
            f"the unused copy of the backup was kept as {kept.name}.",
            (kept.name,),
        )
    phase = journal["phase"]
    live_existed = bool(journal.get("live_existed", True))
    _pair_orphan_side_files(database_file, safety)

    if phase == "rolling-back":
        kept_names: list[str] = []
        if live_existed and safety.exists():
            if database_file.exists():
                kept_names.append(_keep_aside(database_file, "restore-failed").name)
            _move_with_sidecars(safety, database_file)
        elif not live_existed and database_file.exists():
            kept_names.append(_keep_aside(database_file, "restore-failed").name)
        if staged.exists():
            kept_names.append(_keep_aside(staged, "restore-unapplied").name)
        if live_existed and not database_file.exists():
            return _unresolved(database_file, "the previous database was not found")
        _remove_journal(database_file)
        return RestoreRecovery(
            "rolled-back",
            "A restore that failed was undone: your previous database is back in place.",
            tuple(kept_names),
        )

    if phase == "installed":
        if staged.exists():
            _keep_aside(staged, "restore-unapplied")
        if database_file.exists() and _valid_database(database_file):
            _remove_journal(database_file)
            return RestoreRecovery("completed", "An interrupted restore was completed.")
        return _undo_after_crash(database_file, safety, live_existed)

    # phase "swapping" (or an unreadable journal)
    if database_file.exists() and staged.exists():  # the live database was never moved
        _remove_journal(database_file)
        kept = _keep_aside(staged, "restore-unapplied")
        return RestoreRecovery(
            "not-applied",
            "A restore was interrupted before it replaced anything. Your current database was kept; "
            f"the unused copy of the backup was kept as {kept.name}.",
            (kept.name,),
        )
    if not database_file.exists() and staged.exists():
        if _staged_matches(staged, journal):
            os.replace(staged, database_file)
            _remove_journal(database_file)
            return RestoreRecovery("completed", "An interrupted restore was completed.")
        damaged = _keep_aside(staged, "restore-damaged")
        recovery = _undo_after_crash(database_file, safety, live_existed)
        return RestoreRecovery(recovery.outcome, recovery.message, (damaged.name, *recovery.kept))
    if database_file.exists():  # staged copy already moved in (or the journal is unreadable)
        if _same_as_staged(database_file, journal):
            _remove_journal(database_file)
            return RestoreRecovery("completed", "An interrupted restore was completed.")
        if phase == "unknown":
            return _unresolved_kept_live(database_file)
        _remove_journal(database_file)
        return RestoreRecovery(
            "not-applied", "A restore was interrupted before it replaced anything. Your database was kept."
        )
    return _undo_after_crash(database_file, safety, live_existed)


def _undo_after_crash(database_file: Path, safety: Path, live_existed: bool) -> RestoreRecovery:
    kept: list[str] = []
    if database_file.exists():
        kept.append(_keep_aside(database_file, "restore-failed").name)
    if safety.exists():
        _move_with_sidecars(safety, database_file)
        _remove_journal(database_file)
        return RestoreRecovery(
            "rolled-back",
            "An interrupted restore could not be completed; your previous database was put back.",
            tuple(kept),
        )
    if not live_existed:
        _remove_journal(database_file)
        return RestoreRecovery(
            "rolled-back",
            "An interrupted restore could not be completed. There was no previous database.",
            tuple(kept),
        )
    return _unresolved(database_file, "the previous database was not found")


def _unresolved(database_file: Path, reason: str) -> NoReturn:
    folder = database_file.parent
    files = sorted(path.name for path in folder.glob(database_file.name + ".*") if path.is_file())
    raise RestoreUnresolvedError(
        f"A restore was interrupted and could not be finished safely ({reason}). No file was deleted. "
        f"Recovery files in {folder}: {', '.join(files) or 'none'}. To use one of them, close "
        "ProxyHunter Desktop and rename it to proxyhunter.db, or start with an empty database "
        "(the files are kept)."
    )


def _unresolved_kept_live(database_file: Path) -> RestoreRecovery:
    kept = journal_path(database_file)
    target = _keep_aside(kept, "unresolved") if kept.exists() else kept
    return RestoreRecovery(
        "unresolved",
        "A restore was interrupted and its record could not be read. Your database was opened as it is; "
        "check that it contains what you expect. Other copies (if any) are kept in the data folder.",
        (target.name,),
    )


def acknowledge_unresolved_restore(database_file: Path) -> Path | None:
    """The user explicitly chose to start empty: keep ambiguous files aside, delete nothing."""
    candidates = [journal_path(database_file)]
    if not database_file.exists():
        candidates.extend(_legacy_temporaries(database_file))
    kept = [_keep_aside(path, "unresolved") for path in candidates if path.exists()]
    return kept[0] if kept else None


def restore_artifacts(database_file: Path) -> list[Path]:
    """Recovery files ProxyHunter kept next to the database (for diagnostics and docs)."""
    patterns = ("restore-unapplied", "restore-failed", "restore-damaged", "unresolved", "orphan", "stale")
    return sorted(
        path
        for path in database_file.parent.glob(database_file.name + ".*")
        if path.is_file() and any(pattern in path.name for pattern in patterns)
    )
