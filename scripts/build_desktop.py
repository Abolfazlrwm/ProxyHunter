"""Build the Windows desktop package and verify it.

Steps: generate the version resource, run PyInstaller (one-folder, windowed), run the
frozen executable's offline ``--self-test`` from a copy *outside* the source tree, then
zip the folder and write SHA-256 checksums. Exits non-zero if any step fails.

    python scripts/build_desktop.py            # build + self-test + zip
    python scripts/build_desktop.py --no-zip   # skip the archive
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from proxyhunter.desktop import APP_NAME, __version__  # noqa: E402

BUILD_DIR = ROOT / "build" / "desktop"
DIST_DIR = ROOT / "dist"
APP_DIR = DIST_DIR / "ProxyHunterDesktop"
SPEC = ROOT / "packaging" / "windows" / "ProxyHunterDesktop.spec"


def version_tuple(version: str) -> tuple[int, int, int, int]:
    parts = [int("".join(ch for ch in part if ch.isdigit()) or 0) for part in version.split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return parts[0], parts[1], parts[2], 0


def write_version_info() -> Path:
    numbers = version_tuple(__version__)
    text = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}, mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'ProxyHunter contributors'),
      StringStruct('FileDescription', '{APP_NAME}'),
      StringStruct('FileVersion', '{__version__}'),
      StringStruct('InternalName', 'ProxyHunterDesktop'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', 'ProxyHunterDesktop.exe'),
      StringStruct('ProductName', '{APP_NAME}'),
      StringStruct('ProductVersion', '{__version__}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    path = BUILD_DIR / "version_info.txt"
    path.write_text(text, encoding="utf-8")
    return path


def run_pyinstaller() -> None:
    if APP_DIR.exists():
        shutil.rmtree(APP_DIR)
    subprocess.run(  # noqa: S603 - fixed argv: this interpreter running PyInstaller
        [
            sys.executable,
            "-m",
            "PyInstaller",
            str(SPEC),
            "--noconfirm",
            "--clean",
            "--distpath",
            str(DIST_DIR),
            "--workpath",
            str(BUILD_DIR / "work"),
        ],
        check=True,
        cwd=ROOT,
    )


def self_test() -> dict[str, object]:
    """Run the frozen app from a temporary copy so nothing from the source tree is used."""
    with tempfile.TemporaryDirectory(prefix="proxyhunter-desktop-verify-") as temp:
        copy = Path(temp) / "ProxyHunterDesktop"
        shutil.copytree(APP_DIR, copy)
        report = Path(temp) / "self-test.json"
        completed = subprocess.run(  # noqa: S603 - fixed argv: the freshly built executable
            [str(copy / "ProxyHunterDesktop.exe"), "--self-test", str(report)],
            cwd=temp,
            timeout=300,
            check=False,
        )
        if not report.exists():
            raise SystemExit(f"self-test produced no report (exit code {completed.returncode})")
        result = json.loads(report.read_text(encoding="utf-8"))
        (BUILD_DIR / "self-test.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        if completed.returncode != 0 or not result.get("ok"):
            failed = [check for check in result.get("checks", []) if not check.get("ok")]
            raise SystemExit(f"self-test failed: {json.dumps(failed, indent=2)}")
        return result


def make_zip() -> Path:
    archive = DIST_DIR / f"ProxyHunterDesktop-{__version__}-win64-portable.zip"
    archive.unlink(missing_ok=True)
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for path in sorted(APP_DIR.rglob("*")):
            if path.is_file():
                bundle.write(path, Path("ProxyHunterDesktop") / path.relative_to(APP_DIR))
    return archive


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    if sys.platform != "win32":
        raise SystemExit("The Windows desktop package must be built on Windows.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-zip", action="store_true", help="do not create the portable archive")
    args = parser.parse_args()
    write_version_info()
    run_pyinstaller()
    result = self_test()
    print(f"self-test passed: {len(result['checks'])} checks in {result['duration_s']} s")
    artifacts = [APP_DIR / "ProxyHunterDesktop.exe"]
    if not args.no_zip:
        artifacts.append(make_zip())
    lines = [f"{sha256(path)}  {path.name}" for path in artifacts]
    (DIST_DIR / "SHA256SUMS-desktop.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    size = sum(path.stat().st_size for path in APP_DIR.rglob("*") if path.is_file())
    print(f"application folder: {APP_DIR} ({size / 1e6:.1f} MB)")
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
