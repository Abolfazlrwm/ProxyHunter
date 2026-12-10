"""Create or verify real ProxyHunter Desktop user data (CI upgrade tests, Windows).

``create``  Runs with whatever ``proxyhunter`` package is first on ``PYTHONPATH`` — in CI the
            source of the previously *published* desktop release — and writes a real database and
            settings into the user's data folder (``PROXYHUNTER_DESKTOP_HOME`` or the default),
            exactly as that version's application code does: the import pipeline, its schema,
            its preferences file. It prints the stored fingerprints' digest so later checks can
            prove the same records survived.
``verify``  Opens that database read-only with plain sqlite3 (no ProxyHunter code), checks the
            integrity and that the expected records are still there.

Only documentation hosts and made-up credentials are used; nothing is sent over the network.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

LINKS = 25
THEME = "dark"


def _sample(folder: Path) -> Path:
    path = folder / "upgrade-sample.txt"
    path.write_text(
        "\n".join(
            f"trojan://upgrade-secret-{i}@upgrade{i}.example.net:443?security=tls#upgrade-{i}"
            for i in range(LINKS)
        ),
        encoding="utf-8",
    )
    return path


def _digest(database: Path) -> tuple[str, int, str]:
    with closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)) as connection:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        rows = [row[0] for row in connection.execute("SELECT fingerprint FROM proxies ORDER BY fingerprint")]
    return integrity, len(rows), hashlib.sha256("\n".join(rows).encode()).hexdigest()


def create() -> dict[str, object]:
    import proxyhunter.desktop as desktop
    from proxyhunter.desktop.paths import AppPaths, default_home
    from proxyhunter.desktop.preferences import PreferencesStore
    from proxyhunter.desktop.service import DesktopService

    paths = AppPaths(default_home()).ensure()
    store = PreferencesStore(paths.preferences_file)
    preferences = store.load()
    preferences.appearance.theme = THEME
    store.save(preferences)
    service = DesktopService(paths, preferences)
    try:
        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(service.import_file(_sample(Path(folder))))
        database = service.database_path
    finally:
        service.close()
    integrity, proxies, digest = _digest(database)
    return {
        "created_by": desktop.__version__,
        "code": str(Path(desktop.__file__).parent),
        "database": str(database),
        "integrity": integrity,
        "proxies": proxies,
        "fingerprints_sha256": digest,
    }


def verify(expected: dict[str, object]) -> dict[str, object]:
    database = Path(str(expected["database"]))
    preferences = json.loads((database.parent.parent / "preferences.json").read_text(encoding="utf-8-sig"))
    integrity, proxies, digest = _digest(database)
    result = {
        "integrity": integrity,
        "proxies": proxies,
        "same_records": digest == expected["fingerprints_sha256"],
        "theme": preferences.get("appearance", {}).get("theme"),
    }
    result["ok"] = (
        integrity == "ok"
        and proxies == expected["proxies"]
        and result["same_records"]
        and result["theme"] == THEME
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("create", "verify"))
    parser.add_argument("--expected", type=Path, help="JSON written by 'create' (for 'verify')")
    args = parser.parse_args()
    if args.action == "create":
        result = create()
        ok = result["integrity"] == "ok" and result["proxies"] == LINKS
    else:
        if args.expected is None:
            parser.error("verify needs --expected")
        result = verify(json.loads(args.expected.read_text(encoding="utf-8-sig")))
        ok = bool(result["ok"])
    print(json.dumps(result))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
