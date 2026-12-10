"""scripts/release_checks.py: reproducible-build comparison and SBOM version stamping."""

from __future__ import annotations

import importlib.util
import io
import json
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "release_checks.py"


@pytest.fixture(scope="module")
def checks() -> ModuleType:
    spec = importlib.util.spec_from_file_location("release_checks", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wheel(path: Path, payload: bytes) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        info = zipfile.ZipInfo("pkg/__init__.py", date_time=(2026, 12, 1, 0, 0, 0))
        archive.writestr(info, payload)


def sdist(path: Path, files: dict[str, bytes], mtime: int) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(data))


def build(
    directory: Path, *, code: bytes = b"x = 1\n", mtime: int = 1, extra: dict[str, bytes] | None = None
) -> Path:
    directory.mkdir()
    wheel(directory / "pkg-1.0-py3-none-any.whl", code)
    sdist(directory / "pkg-1.0.tar.gz", {"pkg-1.0/pkg/__init__.py": code, **(extra or {})}, mtime)
    return directory


def test_identical_builds_with_different_archive_times_are_reproducible(
    checks: ModuleType, tmp_path: Path
) -> None:
    first = build(tmp_path / "a", mtime=1_700_000_000)
    second = build(tmp_path / "b", mtime=1_800_000_000)  # checkout time ends up in the sdist
    assert checks.compare(first, second) == []
    assert checks.main(["compare", str(first), str(second)]) == 0


@pytest.mark.parametrize(
    ("second_build", "message"),
    [
        ({"code": b"x = 2\n"}, "wheels differ"),
        ({"extra": {"pkg-1.0/stray.txt": b""}}, "different files"),
    ],
)
def test_differences_are_reported(
    checks: ModuleType, tmp_path: Path, second_build: dict[str, object], message: str
) -> None:
    first = build(tmp_path / "a")
    second = build(tmp_path / "b", **second_build)  # type: ignore[arg-type]
    problems = checks.compare(first, second)
    assert any(message in problem for problem in problems), problems
    assert checks.main(["compare", str(first), str(second)]) == 1


def test_sdist_content_changes_are_detected(checks: ModuleType, tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    for directory, payload in ((first, b"one"), (second, b"two")):
        directory.mkdir()
        sdist(directory / "pkg-1.0.tar.gz", {"pkg-1.0/data.txt": payload}, 1)
    assert checks.compare(first, second) == ["pkg-1.0.tar.gz: different contents in ['pkg-1.0/data.txt']"]


def test_sbom_root_component_gets_the_version(checks: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / "bom.cdx.json"
    path.write_text(json.dumps({"metadata": {"component": {"name": "proxyhunter"}}}), encoding="utf-8")
    assert checks.main(["sbom-version", str(path), "2.0.0rc3"]) == 0
    component = json.loads(path.read_text(encoding="utf-8"))["metadata"]["component"]
    assert component == {
        "name": "proxyhunter",
        "version": "2.0.0rc3",
        "purl": "pkg:pypi/proxyhunter@2.0.0rc3",
    }
