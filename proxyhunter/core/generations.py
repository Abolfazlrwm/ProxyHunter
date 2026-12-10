"""Local publication snapshots. A SQLite transaction is the sole activation point.

Readers pin one directory. Completed generations are never changed or removed by
publishers. The output root must be operator-owned and on a local filesystem.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

from proxyhunter.core.exceptions import PublishValidationError

STORE = ".proxyhunter-generations"
INDEX = "index.sqlite3"
MANIFEST = "manifest.json"
_NAME = re.compile(r"[a-z0-9][a-z0-9-]*\.(?:json|txt)\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _fsync_directory(path: Path) -> None:
    if hasattr(os, "O_DIRECTORY"):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def verify_generation(path: Path, digest: str) -> None:
    """Verify the identity, exact file set, lengths and hashes from bytes on disk."""
    if path.is_symlink() or not path.is_dir():
        raise PublishValidationError("invalid snapshot directory")
    manifest = path / MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise PublishValidationError("missing snapshot manifest")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise PublishValidationError("snapshot manifest digest mismatch")
    try:
        entries = json.loads(raw)["files"]
        if not isinstance(entries, dict) or not entries or MANIFEST in entries:
            raise ValueError
        if {p.name for p in path.iterdir()} != {*entries, MANIFEST}:
            raise ValueError
        for name, meta in entries.items():
            file = path / name
            if not _NAME.fullmatch(name) or file.is_symlink() or not file.is_file():
                raise ValueError
            if file.stat().st_size != meta["bytes"]:
                raise ValueError
            with file.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != meta["sha256"]:
                    raise ValueError
    except (KeyError, TypeError, ValueError) as exc:
        raise PublishValidationError("snapshot file set or checksum mismatch") from exc


def current_generation(directory: Path, *, previous: bool = False, verify: bool = True) -> Path:
    """Pin a committed snapshot. Never silently fall back to legacy flat files."""
    store = directory.resolve() / STORE
    index = store / INDEX
    if store.is_symlink() or index.is_symlink() or not index.is_file():
        raise PublishValidationError("no publication index; run publish first")
    try:
        with closing(sqlite3.connect(index.as_uri() + "?mode=ro", uri=True)) as db:
            row = db.execute("SELECT active, previous FROM publication WHERE id=1").fetchone()
    except sqlite3.Error as exc:
        raise PublishValidationError("publication index unavailable") from exc
    digest = row[int(previous)] if row else None
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise PublishValidationError("no committed generation for this selector")
    path = store / digest
    if verify:
        verify_generation(path, digest)
    return path


def _noop(_phase: str) -> None:
    pass


def publish_generation(
    directory: Path, files: dict[str, bytes], *, _checkpoint: Callable[[str], None] = _noop
) -> Path:
    """Stage, verify, seal and commit. SQLite also serializes writers across processes."""
    if MANIFEST not in files or not all(_NAME.fullmatch(name) for name in files):
        raise PublishValidationError("invalid publication filenames")
    directory.mkdir(parents=True, exist_ok=True)
    store = directory / STORE
    store.mkdir(mode=0o700, exist_ok=True)
    index = store / INDEX
    if store.is_symlink() or index.is_symlink():
        raise PublishValidationError("linked publication store")
    digest = hashlib.sha256(files[MANIFEST]).hexdigest()
    target = store / digest
    stage = store / ".incomplete"
    with closing(sqlite3.connect(index, isolation_level=None, timeout=30)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(
                "CREATE TABLE IF NOT EXISTS publication (id INTEGER PRIMARY KEY CHECK(id=1), "
                "active TEXT NOT NULL, previous TEXT)"
            )
            _checkpoint("locked")
            # Only the writer holding the index lock may repair this reserved scratch slot.
            if stage.is_symlink():
                raise PublishValidationError("linked staging directory")
            if stage.exists():
                shutil.rmtree(stage)
            stage.mkdir(mode=0o700)
            _checkpoint("stage-created")
            for name, content in files.items():
                with (stage / name).open("xb") as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                _checkpoint(f"file:{name}")
            verify_generation(stage, digest)
            _fsync_directory(stage)
            _checkpoint("verified")
            if target.exists():
                # A prior writer may have died after sealing an identical snapshot.
                verify_generation(target, digest)
                shutil.rmtree(stage)
            else:
                stage.rename(target)
            _fsync_directory(store)
            _fsync_directory(directory)
            _checkpoint("sealed")
            db.execute(
                "INSERT INTO publication(id, active) VALUES(1, ?) ON CONFLICT(id) DO UPDATE "
                "SET previous=publication.active, active=excluded.active WHERE active<>excluded.active",
                (digest,),
            )
            _checkpoint("before-commit")
            db.commit()
            _checkpoint("committed")
        except BaseException:
            db.rollback()
            raise
    return target
