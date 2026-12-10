"""Real process death, restarted writers and generation-pinned readers. No network."""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.exceptions import PublishValidationError
from proxyhunter.core.generations import current_generation, publish_generation


def dataset(marker: str) -> dict[str, bytes]:
    data = {name: marker.encode() for name in ("alpha.txt", "beta.txt")}
    manifest = {
        "files": {
            name: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in data.items()
        }
    }
    return {**data, "manifest.json": json.dumps(manifest).encode()}


def crash(root: Path, phase: str) -> None:
    def checkpoint(current: str) -> None:
        if current == phase:
            os._exit(42)  # no exception unwinding, cleanup or connection close

    publish_generation(root, dataset("new"), _checkpoint=checkpoint)


@pytest.mark.parametrize(
    "phase",
    [
        "locked",
        "stage-created",
        "file:alpha.txt",
        "file:beta.txt",
        "file:manifest.json",
        "verified",
        "sealed",
        "before-commit",
        "committed",
    ],
)
def test_killed_publisher_is_recoverable(tmp_path: Path, phase: str) -> None:
    pinned = publish_generation(tmp_path, dataset("old"))
    child = multiprocessing.get_context("spawn").Process(target=crash, args=(tmp_path, phase))
    child.start()
    child.join(30)
    assert child.exitcode == 42
    visible = current_generation(tmp_path)
    expected = b"new" if phase == "committed" else b"old"
    assert (visible / "alpha.txt").read_bytes() == (visible / "beta.txt").read_bytes() == expected
    new = publish_generation(tmp_path, dataset("new"))
    assert new == current_generation(tmp_path)
    assert current_generation(tmp_path, previous=True) == pinned
    assert (pinned / "alpha.txt").read_bytes() == (pinned / "beta.txt").read_bytes() == b"old"
    assert not (new.parent / ".incomplete").exists()


def waiting_writer(root: Path, marker: str, locked: Any, proceed: Any) -> None:
    def checkpoint(phase: str) -> None:
        if phase == "before-commit":
            locked.set()
            if not proceed.wait(20):
                raise TimeoutError("test writer timed out")

    publish_generation(root, dataset(marker), _checkpoint=checkpoint)


def test_two_writers_and_a_reader(tmp_path: Path) -> None:
    initial = publish_generation(tmp_path, dataset("original"))
    ctx = multiprocessing.get_context("spawn")
    first_ready, first_go, second_ready, second_go = [ctx.Event() for _ in range(4)]
    p1 = ctx.Process(target=waiting_writer, args=(tmp_path, "first", first_ready, first_go))
    p2 = ctx.Process(target=waiting_writer, args=(tmp_path, "second", second_ready, second_go))
    p1.start()
    try:
        assert first_ready.wait(20)
        p2.start()
        assert not second_ready.wait(0.2)
        assert current_generation(tmp_path) == initial
        first_go.set()
        assert second_ready.wait(20)
        pinned = current_generation(tmp_path)
        assert (pinned / "alpha.txt").read_bytes() == b"first"
        second_go.set()
        p2.join(30)
        assert p2.exitcode == 0
        assert (pinned / "beta.txt").read_bytes() == b"first"
        assert current_generation(tmp_path, previous=True) == pinned
        assert (current_generation(tmp_path) / "alpha.txt").read_bytes() == b"second"
    finally:
        first_go.set()
        second_go.set()
        p1.join(30)
        if p2.pid is not None:
            p2.join(30)
    assert p1.exitcode == 0


def test_bad_staged_checksums_never_activate(tmp_path: Path) -> None:
    original = publish_generation(tmp_path, dataset("old"))
    candidate = dataset("next")
    candidate["alpha.txt"] = b"oops"
    with pytest.raises(PublishValidationError, match="checksum"):
        publish_generation(tmp_path, candidate)
    assert current_generation(tmp_path) == original
