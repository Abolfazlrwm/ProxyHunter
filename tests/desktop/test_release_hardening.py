"""Regressions found by the Desktop 0.2.0 release-readiness audit."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from proxyhunter.desktop import backup as backup_module
from proxyhunter.desktop.backup import BackupError, create_backup
from proxyhunter.desktop.errors import user_message
from proxyhunter.desktop.paths import AppPaths
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.service import DesktopService, _legacy_database_file

SPECIAL_FOLDER = "data %20 #1 & 'q' \u06a9\u0627\u0631\u0628\u0631"  # %20, #, &, quote, Persian


def _links(folder: Path, tag: str, count: int) -> Path:
    path = folder / f"{tag}.txt"
    path.write_text(
        "\n".join(f"trojan://p{i}@{tag}{i}.example.net:443?security=tls#{tag}" for i in range(count)),
        encoding="utf-8",
    )
    return path


def _service(app_paths: AppPaths, tmp_path: Path, data_dir: Path | None = None) -> DesktopService:
    preferences = Preferences()
    if data_dir is not None:
        preferences.storage.data_dir = str(data_dir)
    return DesktopService(app_paths, preferences, sources_file=tmp_path / "none.yaml")


# ------------------------------------------------------------ data folder with %XX in its name


def test_database_is_created_in_a_folder_whose_name_contains_percent_escapes(
    app_paths: AppPaths, tmp_path: Path
) -> None:
    """Regression: the SQLite URL decoded "%20" to a space, so the database went to another folder
    while backup, restore, recovery and diagnostics looked at the real one."""
    folder = tmp_path / SPECIAL_FOLDER
    service = _service(app_paths, tmp_path, folder)
    try:
        asyncio.run(service.import_file(_links(tmp_path, "pct", 7)))
        assert service.database_path == folder / "proxyhunter.db"
        assert service.database_path.is_file()
        assert not _legacy_database_file(service.database_path).exists()  # nothing in the decoded folder
        backup = service.backup_database(tmp_path / "backup %41 #.db").path
        assert backup.is_file() and backup_module.inspect_database_file(backup).proxies == 7
    finally:
        service.close()
    again = _service(app_paths, tmp_path, folder)
    try:
        assert again.dashboard().total == 7
    finally:
        again.close()


def test_database_left_in_the_decoded_folder_is_adopted_not_lost(app_paths: AppPaths, tmp_path: Path) -> None:
    folder = tmp_path / SPECIAL_FOLDER
    legacy = _legacy_database_file(folder / "proxyhunter.db")
    assert legacy.parent != folder  # "%20" was decoded to a space by earlier versions
    old = _service(app_paths, tmp_path, legacy.parent)  # where earlier versions wrote the data
    asyncio.run(old.import_file(_links(tmp_path, "old", 5)))
    old.close()
    service = _service(app_paths, tmp_path, folder)
    try:
        assert service.relocated_from == legacy
        assert service.dashboard().total == 5 and not legacy.exists()
    finally:
        service.close()


def test_adoption_never_overwrites_an_existing_database(app_paths: AppPaths, tmp_path: Path) -> None:
    folder = tmp_path / SPECIAL_FOLDER
    legacy = _legacy_database_file(folder / "proxyhunter.db")
    for target, count in ((folder, 3), (legacy.parent, 5)):  # both exist (folder first: no adoption yet)
        service = _service(app_paths, tmp_path, target)
        asyncio.run(service.import_file(_links(tmp_path, f"n{count}", count)))
        service.close()
    service = _service(app_paths, tmp_path, folder)
    try:
        assert service.relocated_from is None and service.dashboard().total == 3
        assert legacy.is_file()  # left alone, not overwritten or deleted
    finally:
        service.close()


# ------------------------------------------------------------ restore verifies identity, not counts


def test_copy_with_the_same_count_but_different_records_is_rejected(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = imported.backup_database(tmp_path / "nine.db").path
    real_copy = backup_module._copy_database

    def copy_then_alter(source: Path, target: Path) -> None:
        real_copy(source, target)
        with closing(sqlite3.connect(target)) as connection, connection:
            connection.execute(
                "UPDATE proxies SET fingerprint = 'tampered' WHERE rowid = (SELECT min(rowid) FROM proxies)"
            )

    monkeypatch.setattr(backup_module, "_copy_database", copy_then_alter)
    with pytest.raises(BackupError, match="could not be copied consistently"):
        imported.restore_database(backup)
    assert imported.dashboard().total == 9


def test_restored_records_are_verified_by_identity_after_the_swap(
    imported: DesktopService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backup = imported.backup_database(tmp_path / "nine.db").path
    imported.clear_data()
    monkeypatch.setattr(DesktopService, "_fingerprint_digest", lambda self: "something else")
    with pytest.raises(
        BackupError, match="differ from the ones in the backup.*previous database was put back"
    ):
        imported.restore_database(backup)
    monkeypatch.undo()
    assert imported.dashboard().total == 0  # the previous (empty) database is back


# ------------------------------------------------------------ messages


def test_backup_of_a_damaged_database_says_so(imported: DesktopService, tmp_path: Path) -> None:
    database = imported.database_path
    imported.close()
    data = bytearray(database.read_bytes())
    data[4096:8192] = b"\xff" * 4096  # damage a page of the live database
    database.write_bytes(bytes(data))
    with pytest.raises(BackupError) as caught:
        create_backup(database, tmp_path / "out" / "backup.db")
    message = user_message(caught.value)
    assert "current ProxyHunter database may be damaged" in message
    assert ".proxyhunter-backup-" not in message  # no internal temporary file names
    assert not list((tmp_path / "out").glob("*"))


def test_cannot_open_database_message_mentions_a_missing_folder() -> None:
    message = user_message(sqlite3.OperationalError("unable to open database file"))
    assert "still exists" in message and "read-only" in message


def test_check_data_adopts_a_database_left_in_the_decoded_folder(
    app_paths: AppPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from proxyhunter.desktop.selftest import run_data_check

    home = tmp_path / "\u06a9\u0627\u0631\u0628\u0631 %20 home"
    paths = AppPaths(home).ensure()
    legacy = _legacy_database_file(paths.default_data_dir / "proxyhunter.db")
    old = _service(app_paths, tmp_path, legacy.parent)  # where earlier versions wrote the data
    asyncio.run(old.import_file(_links(tmp_path, "legacy", 4)))
    old.close()
    monkeypatch.setenv("PROXYHUNTER_DESKTOP_HOME", str(home))
    report = tmp_path / "check.json"
    assert run_data_check(report) == 0
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["database"]["relocated"] is True and data["database"]["counts"]["proxies"] == 4
    assert (paths.default_data_dir / "proxyhunter.db").is_file() and not legacy.exists()
