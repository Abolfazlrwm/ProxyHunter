"""Fault injection for the journaled restore (H1, M2) and WAL-correct staging (H2).

Failures and crashes are injected at the real operation boundaries (the renames, journal
writes and the reopen inside ``restore_database``), not by building a crash state by hand.
A *crash* is a ``BaseException`` that no ``except Exception`` handler catches: the files are left
exactly as a killed process would leave them, then a new service starts and recovers.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.exceptions import StorageError
from proxyhunter.desktop import backup as backup_module
from proxyhunter.desktop.backup import (
    BackupCancelled,
    BackupError,
    RestoreUnresolvedError,
    inspect_database_file,
    journal_path,
    recover_interrupted_restore,
    restore_artifacts,
    safety_path,
    staged_path,
)
from proxyhunter.desktop.paths import AppPaths
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.service import DesktopService

CURRENT = 12  # configurations in the user's current database
BACKUP = 5  # configurations in the backup being restored


class SimulatedCrash(BaseException):
    """The process dies here (not caught by any ``except Exception``)."""


def _links(folder: Path, tag: str, count: int) -> Path:
    path = folder / f"{tag}.txt"
    path.write_text(
        "\n".join(f"trojan://pw{i}@{tag}{i}.example.net:443?security=tls#{tag}" for i in range(count)),
        encoding="utf-8",
    )
    return path


def _count(database: Path) -> int:
    with closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        return int(connection.execute("SELECT count(*) FROM proxies").fetchone()[0])


@pytest.fixture
def setup(app_paths: AppPaths, tmp_path: Path) -> Iterator[tuple[DesktopService, Path]]:
    """A service whose database holds CURRENT configurations, plus a backup with BACKUP ones."""
    service = DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    asyncio.run(service.import_file(_links(tmp_path, "backup", BACKUP)))
    backup = service.backup_database(tmp_path / "five.db").path
    service.clear_data()
    for leftover in service.database_path.parent.glob("*.before-clear.bak*"):
        leftover.unlink()
    asyncio.run(service.import_file(_links(tmp_path, "current", CURRENT)))
    assert service.dashboard().total == CURRENT
    yield service, backup
    service.close()


def _restart(app_paths: AppPaths, tmp_path: Path) -> DesktopService:
    return DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")


class ReplaceSpy:
    """Wraps ``os.replace`` inside the backup module; can fail or crash at the n-th call."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.real = os.replace
        self.calls: list[tuple[str, str]] = []
        self.fail_at: int | None = None
        self.error: Callable[[], BaseException] = lambda: PermissionError(13, "simulated sharing violation")
        self.fail_also: Callable[[str, str], bool] = lambda _src, _dst: False
        monkeypatch.setattr(backup_module.os, "replace", self)

    def __call__(self, src: Any, dst: Any) -> None:
        self.calls.append((Path(src).name, Path(dst).name))
        if self.fail_at is not None and len(self.calls) == self.fail_at:
            raise self.error()
        if self.fail_also(Path(src).name, Path(dst).name):
            raise PermissionError(13, "simulated: still locked")
        self.real(src, dst)


def _successful_replace_calls(setup: tuple[DesktopService, Path], monkeypatch: pytest.MonkeyPatch) -> int:
    service, backup = setup
    spy = ReplaceSpy(monkeypatch)
    service.restore_database(backup)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    return len(spy.calls)


# ------------------------------------------------------------------- H1: the audit case


def test_failed_second_rename_keeps_the_current_database(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression (H1): the staged->live rename failed and the app went on with an empty database."""
    service, backup = setup
    spy = ReplaceSpy(monkeypatch)
    spy.fail_also = lambda src, _dst: src.endswith(".restore-staged")
    with pytest.raises(BackupError, match="Your current database was kept"):
        service.restore_database(backup)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    assert service.dashboard().total == CURRENT  # not an empty database
    data = service.database_path.parent
    assert not journal_path(service.database_path).exists()
    assert not staged_path(service.database_path).exists()  # our copy; the chosen backup is untouched
    assert _count(backup) == BACKUP
    service.close()
    again = _restart(app_paths, tmp_path)
    try:
        assert again.restore_recovery is None and again.dashboard().total == CURRENT
    finally:
        again.close()
    assert sorted(p.name for p in data.iterdir() if "restore" in p.name) == []


def test_failure_at_every_rename_is_undone_in_process(
    setup: tuple[DesktopService, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, app_paths: AppPaths
) -> None:
    service, backup = setup
    total_calls = _successful_replace_calls(setup, monkeypatch)
    assert total_calls >= 4  # staging, journal, live->safety, staged->live, journal(installed)
    # start again from a CURRENT database for every injection point
    for failing_call in range(1, total_calls + 1):
        service.clear_data()
        asyncio.run(service.import_file(_links(tmp_path, "current", CURRENT)))
        before = service.dashboard().total
        spy = ReplaceSpy(monkeypatch)
        spy.fail_at = failing_call
        try:
            service.restore_database(backup)
            outcome = "restored"
        except BackupError as exc:
            assert not isinstance(exc, RestoreUnresolvedError), failing_call
            outcome = "kept"
        monkeypatch.setattr(backup_module.os, "replace", spy.real)
        total = service.dashboard().total
        assert total == (BACKUP if outcome == "restored" else before), (failing_call, spy.calls)
        assert not journal_path(service.database_path).exists(), failing_call
        assert not staged_path(service.database_path).exists(), failing_call


def test_unresolved_failure_never_creates_an_empty_database(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second rename fails and so does putting the old database back: keep every file."""
    service, backup = setup
    database = service.database_path
    spy = ReplaceSpy(monkeypatch)
    spy.fail_also = lambda src, _dst: src.endswith((".restore-staged", ".before-restore.bak"))
    with pytest.raises(RestoreUnresolvedError, match="No file was deleted"):
        service.restore_database(backup)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    assert '"phase": "rolling-back"' in journal_path(database).read_text(encoding="utf-8")
    assert not database.exists()
    with pytest.raises(StorageError, match="missing"):
        service.dashboard()  # the guard refuses instead of creating an empty database
    assert not database.exists()
    assert journal_path(database).exists() and safety_path(database).exists()
    service.close()
    again = _restart(app_paths, tmp_path)  # the next start finishes the interrupted roll-back
    try:
        recovery = again.restore_recovery
        assert recovery is not None and recovery.outcome == "rolled-back"
        assert again.dashboard().total == CURRENT  # the previous database is back
        kept = [p for p in restore_artifacts(database) if ".restore-unapplied-" in p.name]
        assert len(kept) == 1 and _count(kept[0]) == BACKUP and kept[0].name in recovery.kept
    finally:
        again.close()


# ------------------------------------------------------- H1/M2: crash at every boundary


def test_successful_restore_rename_sequence(
    setup: tuple[DesktopService, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pins the boundaries the crash tests below inject at; a new step must get a crash test too."""
    service, backup = setup
    spy = ReplaceSpy(monkeypatch)
    service.restore_database(backup)
    assert spy.calls == [
        ("proxyhunter.db.restore-staged.tmp", "proxyhunter.db.restore-staged"),
        ("proxyhunter.db.restore-journal.json.tmp", "proxyhunter.db.restore-journal.json"),
        ("proxyhunter.db", "proxyhunter.db.before-restore.bak"),
        ("proxyhunter.db.restore-staged", "proxyhunter.db"),
        ("proxyhunter.db.restore-journal.json.tmp", "proxyhunter.db.restore-journal.json"),
    ]


@pytest.mark.parametrize("crash_at", range(1, 6))
def test_crash_at_every_rename_then_recovery_is_safe_and_idempotent(
    app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, crash_at: int
) -> None:
    service = DesktopService(app_paths, Preferences(), sources_file=tmp_path / "none.yaml")
    asyncio.run(service.import_file(_links(tmp_path, "backup", BACKUP)))
    backup = service.backup_database(tmp_path / "five.db").path
    service.clear_data()
    asyncio.run(service.import_file(_links(tmp_path, "current", CURRENT)))
    database = service.database_path
    spy = ReplaceSpy(monkeypatch)
    spy.fail_at = crash_at
    spy.error = SimulatedCrash
    try:
        service.restore_database(backup)
        crashed = False
    except SimulatedCrash:
        crashed = True
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    service.database.dispose()  # the process is gone: its connections are closed
    assert crashed, crash_at
    first = _restart(app_paths, tmp_path)
    try:
        total = first.dashboard().total
        outcome = first.restore_recovery.outcome if first.restore_recovery else None
    finally:
        first.close()
    assert total in (CURRENT, BACKUP), (crash_at, spy.calls)
    if total == BACKUP:
        assert outcome == "completed"
        assert _count(safety_path(database)) == CURRENT  # the replaced database is kept
    else:
        assert outcome in (None, "not-applied", "rolled-back"), outcome
    assert not journal_path(database).exists()
    assert _count(backup) == BACKUP  # the chosen backup is never touched
    second = _restart(app_paths, tmp_path)  # idempotent: nothing left to do
    try:
        assert second.restore_recovery is None and second.dashboard().total == total
    finally:
        second.close()


def test_crash_after_install_before_verification_completes_on_restart(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup

    def crash(*_args: Any) -> int:
        raise SimulatedCrash

    monkeypatch.setattr(DesktopService, "_count_proxies", crash)
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    monkeypatch.undo()
    service.database.dispose()
    assert '"phase": "installed"' in journal_path(service.database_path).read_text(encoding="utf-8")
    again = _restart(app_paths, tmp_path)
    try:
        assert again.restore_recovery is not None and again.restore_recovery.outcome == "completed"
        assert again.dashboard().total == BACKUP
    finally:
        again.close()


def test_failed_verification_rolls_back_and_keeps_the_restored_copy(
    setup: tuple[DesktopService, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the reopened database does not contain what the backup contained, nothing is reported."""
    service, backup = setup
    monkeypatch.setattr(DesktopService, "_count_proxies", lambda self: 0)
    with pytest.raises(BackupError, match="previous database was put back"):
        service.restore_database(backup)
    monkeypatch.undo()
    assert service.dashboard().total == CURRENT
    kept = restore_artifacts(service.database_path)
    assert [p for p in kept if ".restore-failed-" in p.name]
    assert not journal_path(service.database_path).exists()


def test_crash_during_rollback_is_finished_on_restart(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    monkeypatch.setattr(DesktopService, "_count_proxies", lambda self: 0)  # verification fails
    real_move = backup_module._move_with_sidecars

    def crash_on_put_back(source: Path, target: Path) -> None:
        if source.name.endswith(".before-restore.bak"):
            raise SimulatedCrash
        real_move(source, target)

    monkeypatch.setattr(backup_module, "_move_with_sidecars", crash_on_put_back)
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    monkeypatch.undo()
    service.database.dispose()
    assert '"phase": "rolling-back"' in journal_path(service.database_path).read_text(encoding="utf-8")
    again = _restart(app_paths, tmp_path)
    try:
        assert again.restore_recovery is not None and again.restore_recovery.outcome == "rolled-back"
        assert again.dashboard().total == CURRENT
    finally:
        again.close()


def test_crash_while_staging_leaves_the_database_untouched(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    real_copy = backup_module._online_copy

    def crash_midway(source: sqlite3.Connection, target: Path) -> None:
        real_copy(source, target)
        raise SimulatedCrash

    monkeypatch.setattr(backup_module, "_online_copy", crash_midway)
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    monkeypatch.undo()
    service.database.dispose()
    again = _restart(app_paths, tmp_path)
    try:
        assert again.restore_recovery is None and again.dashboard().total == CURRENT
        assert not list(again.database_path.parent.glob("*.restore-staged*"))
    finally:
        again.close()


def test_repeated_crashes_during_recovery_converge(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    database = service.database_path
    spy = ReplaceSpy(monkeypatch)
    spy.fail_at = 4  # crash after the live database moved, before the staged copy took its place
    spy.error = SimulatedCrash
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    service.database.dispose()
    for _attempt in range(3):  # the recovery itself crashes at the same rename, three times
        spy.calls.clear()
        spy.fail_at = 1
        with pytest.raises(SimulatedCrash):
            recover_interrupted_restore(database)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    again = _restart(app_paths, tmp_path)
    try:
        assert again.dashboard().total in (CURRENT, BACKUP)
        assert again.restore_recovery is not None
        assert not journal_path(database).exists()
    finally:
        again.close()
    assert CURRENT in {_count(path) for path in [database, safety_path(database)] if path.exists()}


def test_crashes_while_recovering_a_damaged_restore_converge(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    database = service.database_path
    spy = ReplaceSpy(monkeypatch)
    spy.fail_at = 4
    spy.error = SimulatedCrash
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    service.database.dispose()
    staged = staged_path(database)
    staged.write_bytes(staged.read_bytes()[:4096])  # damaged: recovery must roll back
    for crash_at in (1, 1, 2):  # keep-aside of the damaged copy, then the put-back
        spy.calls.clear()
        spy.fail_at = crash_at
        with pytest.raises(SimulatedCrash):
            recover_interrupted_restore(database)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    again = _restart(app_paths, tmp_path)
    try:
        assert again.dashboard().total == CURRENT
        assert not journal_path(database).exists()
    finally:
        again.close()


# ------------------------------------------------------------------ M2: edge cases


def test_unexpected_staged_file_without_journal_is_kept_not_applied(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path
) -> None:
    service, backup = setup
    database = service.database_path
    service.close()
    shutil.copyfile(backup, staged_path(database))
    database.unlink()  # live database missing for an unrelated reason, no journal
    for side in database.parent.glob(database.name + "-*"):
        side.unlink()
    again = _restart(app_paths, tmp_path)
    try:
        recovery = again.restore_recovery
        assert recovery is not None and recovery.outcome == "not-applied"
        assert again.dashboard().total == 0  # the unconfirmed copy was NOT applied silently
        kept = [p for p in restore_artifacts(database) if ".restore-unapplied-" in p.name]
        assert len(kept) == 1 and _count(kept[0]) == BACKUP  # and NOT deleted
        assert kept[0].name in recovery.message
    finally:
        again.close()


def test_damaged_staged_file_rolls_back_and_is_kept(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    database = service.database_path
    spy = ReplaceSpy(monkeypatch)
    spy.fail_at = 4
    spy.error = SimulatedCrash
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    service.database.dispose()
    staged = staged_path(database)
    staged.write_bytes(staged.read_bytes()[: staged.stat().st_size // 2])  # torn write
    again = _restart(app_paths, tmp_path)
    try:
        assert again.restore_recovery is not None and again.restore_recovery.outcome == "rolled-back"
        assert again.dashboard().total == CURRENT
        assert [p for p in restore_artifacts(database) if ".restore-damaged-" in p.name]
    finally:
        again.close()


def test_missing_safety_copy_stops_the_start_instead_of_starting_empty(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    database = service.database_path
    spy = ReplaceSpy(monkeypatch)
    spy.fail_at = 4
    spy.error = SimulatedCrash
    with pytest.raises(SimulatedCrash):
        service.restore_database(backup)
    monkeypatch.setattr(backup_module.os, "replace", spy.real)
    service.database.dispose()
    staged = staged_path(database)
    staged.write_bytes(b"SQLite format 3\x00" + b"\x00" * 100)  # unusable
    moved = tmp_path / "moved-by-user.bak"
    shutil.move(safety_path(database), moved)  # the previous database is not where we expect it
    for _attempt in range(2):  # stays stopped on every start; nothing is created or deleted
        with pytest.raises(RestoreUnresolvedError, match="No file was deleted"):
            _restart(app_paths, tmp_path)
        assert not database.exists() and journal_path(database).exists()
    backup_module.acknowledge_unresolved_restore(database)  # the user chose to start empty
    again = _restart(app_paths, tmp_path)
    try:
        assert again.dashboard().total == 0
        assert [p for p in restore_artifacts(database) if "unresolved" in p.name]
        assert [p for p in restore_artifacts(database) if ".restore-damaged-" in p.name]
    finally:
        again.close()


def test_multiple_leftover_recovery_files_are_never_overwritten(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path
) -> None:
    service, backup = setup
    database = service.database_path
    service.close()
    for _ in range(3):
        shutil.copyfile(backup, staged_path(database))
        recovery = recover_interrupted_restore(database)
        assert recovery is not None and recovery.outcome == "not-applied"
    kept = [p for p in restore_artifacts(database) if ".restore-unapplied-" in p.name]
    assert len(kept) == 3 and all(_count(path) == BACKUP for path in kept)


def test_unreadable_journal_never_guesses(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path
) -> None:
    service, _backup = setup
    database = service.database_path
    service.close()
    journal_path(database).write_text("{ not json", encoding="utf-8")
    again = _restart(app_paths, tmp_path)
    try:
        assert again.restore_recovery is not None and again.restore_recovery.outcome == "unresolved"
        assert again.dashboard().total == CURRENT  # the live database is opened unchanged
        assert not journal_path(database).exists()
    finally:
        again.close()


def test_storage_location_change_runs_recovery_for_the_new_folder(
    setup: tuple[DesktopService, Path], tmp_path: Path
) -> None:
    service, backup = setup
    other = tmp_path / "other-data"
    other.mkdir()
    shutil.copyfile(backup, other / "proxyhunter.db.restore-staged")
    preferences = service.preferences.model_copy(deep=True)
    preferences.storage.data_dir = str(other)
    service.apply_preferences(preferences)
    assert service.restore_recovery is not None and service.restore_recovery.outcome == "not-applied"
    assert not (other / "proxyhunter.db.restore-staged").exists()


# ----------------------------------------------------------- cancellation and the guard


def test_cancel_before_the_swap_changes_nothing(setup: tuple[DesktopService, Path]) -> None:
    service, backup = setup
    with pytest.raises(BackupCancelled):
        service.restore_database(backup, should_cancel=lambda: True)
    assert service.dashboard().total == CURRENT
    assert not staged_path(service.database_path).exists()
    assert not journal_path(service.database_path).exists()


def test_cancel_after_the_swap_started_is_ignored(
    setup: tuple[DesktopService, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    service, backup = setup
    asked: list[str] = []
    real_install = backup_module.install_staged

    def install(staged: Any, database_file: Path) -> Any:
        asked.append("install")
        return real_install(staged, database_file)

    monkeypatch.setattr("proxyhunter.desktop.service.install_staged", install)
    calls = {"n": 0}

    def cancel_after_staging() -> bool:
        calls["n"] += 1
        return calls["n"] > 2  # asked again only after the point of no return

    info, _safety = service.restore_database(backup, should_cancel=cancel_after_staging)
    assert asked == ["install"] and calls["n"] == 2 and info.proxies == BACKUP
    assert service.dashboard().total == BACKUP


def test_database_access_is_refused_while_the_file_is_being_replaced(
    setup: tuple[DesktopService, Path],
) -> None:
    service, _backup = setup
    service.database.dispose()
    service._maintenance = True
    with pytest.raises(StorageError, match="being restored"):
        service.dashboard()
    service._maintenance = False
    assert service.dashboard().total == CURRENT


# ------------------------------------------------------------------ H2: WAL databases


def _wal_backup_with_uncheckpointed_data(
    app_paths_factory: Callable[[str], AppPaths], tmp_path: Path, *, with_shm: bool
) -> tuple[Path, int, sqlite3.Connection, DesktopService]:
    other = DesktopService(app_paths_factory("other"), Preferences(), sources_file=tmp_path / "none.yaml")
    holder = sqlite3.connect(other.database_path)  # an open reader keeps SQLite from checkpointing
    holder.execute("PRAGMA wal_autocheckpoint=0")
    assert holder.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    asyncio.run(other.import_file(_links(tmp_path, "walrows", 30)))
    folder = tmp_path / "copied-while-running"
    folder.mkdir()
    suffixes = ("", "-wal", "-shm") if with_shm else ("", "-wal")
    for suffix in suffixes:
        shutil.copyfile(Path(str(other.database_path) + suffix), folder / f"proxyhunter.db{suffix}")
    candidate = folder / "proxyhunter.db"
    # Precondition of the original defect: the main file alone does NOT contain the rows.
    main_only = tmp_path / "main-only"
    main_only.mkdir()
    shutil.copyfile(candidate, main_only / "x.db")
    with closing(sqlite3.connect(main_only / "x.db")) as connection:
        try:
            main_rows = connection.execute("SELECT count(*) FROM proxies").fetchone()[0]
        except sqlite3.OperationalError:  # not even the tables reached the main file yet
            main_rows = 0
    assert main_rows < 30
    return candidate, 30, holder, other


@pytest.mark.parametrize("with_shm", [True, False])
def test_wal_backup_restores_every_committed_row(
    setup: tuple[DesktopService, Path], tmp_path: Path, with_shm: bool
) -> None:
    """Regression (H2): preview and success said 30 configurations; 0 were restored."""
    service, _backup = setup
    candidate, rows, holder, other = _wal_backup_with_uncheckpointed_data(
        lambda name: AppPaths(tmp_path / name).ensure(), tmp_path, with_shm=with_shm
    )
    try:
        assert inspect_database_file(candidate).proxies == rows  # the preview
        info, _safety = service.restore_database(candidate)
        assert info.proxies == rows
        assert service.dashboard().total == rows
        database = service.database_path
        service.close()
        assert _count(database) == rows  # reopened independently, integrity ok
    finally:
        holder.close()
        other.close()


def test_read_only_wal_fallback_copies_the_log(
    setup: tuple[DesktopService, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service, _backup = setup
    candidate, rows, holder, other = _wal_backup_with_uncheckpointed_data(
        lambda name: AppPaths(tmp_path / name).ensure(), tmp_path, with_shm=False
    )
    real_connect = backup_module._connect_readonly
    calls = {"n": 0}

    def readonly_fails_for_copy(path: Path) -> sqlite3.Connection:
        calls["n"] += 1
        if calls["n"] == 2:  # the staging copy (after the preview): simulate a read-only folder
            raise sqlite3.OperationalError("unable to open database file")
        return real_connect(path)

    monkeypatch.setattr(backup_module, "_connect_readonly", readonly_fails_for_copy)
    try:
        info, _safety = service.restore_database(candidate)
        assert info.proxies == rows and service.dashboard().total == rows
    finally:
        holder.close()
        other.close()


def test_a_copy_that_loses_rows_is_rejected_and_nothing_changes(
    setup: tuple[DesktopService, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The old main-file-only copy is reintroduced: the restore must refuse, not report success."""
    service, _backup = setup
    candidate, _rows, holder, other = _wal_backup_with_uncheckpointed_data(
        lambda name: AppPaths(tmp_path / name).ensure(), tmp_path, with_shm=True
    )

    def main_file_only(source: Path, target: Path) -> None:
        shutil.copyfile(source, target)

    monkeypatch.setattr(backup_module, "_copy_database", main_file_only)
    try:
        with pytest.raises(BackupError, match="could not be copied consistently"):
            service.restore_database(candidate)
        assert service.dashboard().total == CURRENT
        assert not staged_path(service.database_path).exists()
    finally:
        holder.close()
        other.close()


@pytest.mark.parametrize(
    "kind", ["truncated", "zero-bytes", "garbage-pages", "foreign-sqlite", "header-only"]
)
def test_malformed_and_truncated_backups_are_rejected(
    setup: tuple[DesktopService, Path], tmp_path: Path, kind: str
) -> None:
    service, backup = setup
    bad = tmp_path / f"{kind}.db"
    data = backup.read_bytes()
    if kind == "truncated":
        bad.write_bytes(data[: len(data) // 2])
    elif kind == "zero-bytes":
        bad.write_bytes(b"")
    elif kind == "garbage-pages":
        bad.write_bytes(data[:4096] + os.urandom(len(data) - 4096))
    elif kind == "foreign-sqlite":
        with closing(sqlite3.connect(bad)) as connection, connection:
            connection.execute("create table notes (id integer)")
    else:
        bad.write_bytes(b"SQLite format 3\x00")
    with pytest.raises(BackupError):
        service.restore_database(bad)
    assert service.dashboard().total == CURRENT
    assert not staged_path(service.database_path).exists()
    assert not journal_path(service.database_path).exists()


# ------------------------------------------------------------- live-database refusal


def test_hard_link_and_extended_path_to_the_live_database_are_refused(
    setup: tuple[DesktopService, Path], tmp_path: Path
) -> None:
    service, _backup = setup
    database = service.database_path
    link = tmp_path / "hard-link.db"
    os.link(database, link)
    with pytest.raises(BackupError, match="currently in use"):
        service.restore_database(link)
    if os.name == "nt":
        with pytest.raises(BackupError, match="currently in use"):
            service.restore_database(Path("\\\\?\\" + str(database.resolve())))
    assert service.dashboard().total == CURRENT


@pytest.mark.parametrize("name", ["CONIN$", "conout$", "NUL .db", "COM\u00b9.db", "lpt\u00b2", "com0.txt"])
def test_more_reserved_device_names_are_refused(
    setup: tuple[DesktopService, Path], tmp_path: Path, name: str
) -> None:
    service, _backup = setup
    with pytest.raises(BackupError, match="reserved Windows device name"):
        service.backup_database(tmp_path / name)


def test_failed_reopen_cannot_create_an_empty_database_during_rollback(
    setup: tuple[DesktopService, Path], app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: _open_database switched to the new connection before guarding it.

    The restored database opens and migrates, then a later initialization step fails. While the
    rollback has moved the restored file aside, a dashboard query must not create an empty
    proxyhunter.db (its open handle would also block putting the previous database back).
    """
    service, backup = setup
    database = service.database_path
    real_mark = DesktopService.mark_interrupted_runs
    calls = {"n": 0}

    def fail_after_migration(self: DesktopService) -> int:
        calls["n"] += 1
        if calls["n"] == 1:  # the first call is the reopen of the restored database
            raise RuntimeError("simulated failure after the new connection was prepared")
        return real_mark(self)

    real_keep_aside = backup_module._keep_aside
    window: dict[str, Any] = {}

    def keep_aside_then_query(path: Path, label: str) -> Path:
        target = real_keep_aside(path, label)
        if label == "restore-failed":  # the rollback window: the live database is moved aside
            try:
                service.dashboard()
                window["query"] = "succeeded"
            except StorageError as exc:
                window["query"] = f"refused: {exc}"
            window["live_exists"] = database.exists()
        return target

    monkeypatch.setattr(DesktopService, "mark_interrupted_runs", fail_after_migration)
    monkeypatch.setattr(backup_module, "_keep_aside", keep_aside_then_query)
    with pytest.raises(BackupError, match="simulated failure.*previous database was put back") as caught:
        service.restore_database(backup)
    monkeypatch.undo()
    assert not isinstance(caught.value, RestoreUnresolvedError)
    assert window["query"].startswith("refused") and window["live_exists"] is False  # no empty database
    assert service.dashboard().total == CURRENT  # the previous database is back and usable
    assert _count(database) == CURRENT
    assert not journal_path(database).exists() and not staged_path(database).exists()
    kept = [p for p in restore_artifacts(database) if ".restore-failed-" in p.name]
    assert len(kept) == 1 and _count(kept[0]) == BACKUP  # the restored copy is kept, not deleted
    service.close()
    for _ in range(2):  # later starts have nothing to recover and see the same data
        again = _restart(app_paths, tmp_path)
        try:
            assert again.restore_recovery is None and again.dashboard().total == CURRENT
        finally:
            again.close()
