"""Release helpers used by ``.github/workflows/release.yml`` (also runnable locally).

Reproducible build check - build twice from clean trees with the same ``SOURCE_DATE_EPOCH``
and compare::

    python scripts/release_checks.py compare dist-a dist-b

Wheels must be bit-for-bit identical. Source distributions must contain the same files with
the same contents; their archive metadata (file modification times, gzip header) depends on
the checkout and is reported, not compared.

Record the package version in a CycloneDX SBOM (the version is dynamic in pyproject.toml,
so ``cyclonedx-py`` cannot read it)::

    python scripts/release_checks.py sbom-version dist/proxyhunter-2.0.0.cdx.json 2.0.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
from pathlib import Path


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sdist_contents(path: Path) -> dict[str, str]:
    """Member name -> SHA-256 of its content (directories map to an empty string)."""
    contents: dict[str, str] = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile():
                handle = archive.extractfile(member)
                data = handle.read() if handle is not None else b""
                contents[member.name] = hashlib.sha256(data).hexdigest()
            elif member.isdir():
                contents[member.name] = ""
            else:
                contents[member.name] = f"<{member.type!r}>"  # links etc. never appear in our sdists
    return contents


def compare(first: Path, second: Path) -> list[str]:
    """Problems that make the two builds differ (empty when they are equivalent)."""
    problems: list[str] = []
    names = {path.name for path in first.iterdir()} | {path.name for path in second.iterdir()}
    if not names:
        return ["no build artifacts found"]
    for name in sorted(names):
        one, two = first / name, second / name
        if not one.is_file() or not two.is_file():
            problems.append(f"{name}: produced by only one build")
        elif name.endswith(".whl"):
            if sha256(one) != sha256(two):
                problems.append(f"{name}: wheels differ ({sha256(one)} vs {sha256(two)})")
        elif name.endswith(".tar.gz"):
            left, right = sdist_contents(one), sdist_contents(two)
            if left.keys() != right.keys():
                problems.append(f"{name}: different files ({sorted(left.keys() ^ right.keys())[:5]})")
            changed = sorted(member for member in left.keys() & right.keys() if left[member] != right[member])
            if changed:
                problems.append(f"{name}: different contents in {changed[:5]}")
        elif sha256(one) != sha256(two):
            problems.append(f"{name}: files differ")
    return problems


def set_sbom_version(path: Path, version: str) -> None:
    """Fill in the version and package URL of the SBOM's root component."""
    document = json.loads(path.read_text(encoding="utf-8"))
    component = document["metadata"]["component"]
    component["version"] = version
    component["purl"] = f"pkg:pypi/{component['name']}@{version}"
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    compare_parser = commands.add_parser("compare", help="compare two build output directories")
    compare_parser.add_argument("first", type=Path)
    compare_parser.add_argument("second", type=Path)
    sbom_parser = commands.add_parser("sbom-version", help="set the root component version of an SBOM")
    sbom_parser.add_argument("sbom", type=Path)
    sbom_parser.add_argument("version")
    args = parser.parse_args(argv)

    if args.command == "compare":
        problems = compare(args.first, args.second)
        for problem in problems:
            print(f"not reproducible: {problem}", file=sys.stderr)
        if not problems:
            for path in sorted(args.first.iterdir()):
                kind = "identical" if path.name.endswith(".whl") else "same files and contents"
                print(f"reproducible: {path.name} ({kind}, sha256 {sha256(path)})")
        return 1 if problems else 0
    set_sbom_version(args.sbom, args.version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
