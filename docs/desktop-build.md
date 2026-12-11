# Building ProxyHunter Desktop for Windows

The desktop package is a PyInstaller **one-folder** build that includes Python, Qt and the core.
Users do not need a Python installation. An optional Inno Setup script wraps that folder in a
per-user installer.

## Requirements

- Windows x64 (the build is made and tested on Windows 11 and Windows Server 2025)
- Python 3.12 or 3.13, x64. 3.13 is used in CI.
- Optional: [Inno Setup 6](https://jrsoftware.org/isinfo.php), only to build the installer

## Reproducible build (PowerShell)

```powershell
cd ProxyHunter
py -3.13 -m venv .venv-desktop
.\.venv-desktop\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements-desktop.txt   # hash-pinned toolchain
python -m pip install --no-deps -e .

python -m pytest tests/desktop --cov=proxyhunter/desktop --cov-config=packaging/windows/coverage-desktop.ini
python scripts/build_desktop.py
```

`scripts/build_desktop.py`:

1. writes the Windows version resource (`build/desktop/version_info.txt`) from
   `proxyhunter.desktop.__version__`;
2. runs PyInstaller with `packaging/windows/ProxyHunterDesktop.spec`. The build is windowed, uses
   no UPX, and excludes FastAPI, Uvicorn, PostgreSQL drivers and test tooling;
3. copies the result to a temporary folder **outside the source tree** and runs
   `ProxyHunterDesktop.exe --self-test`. This offline check uses the background job thread, the core
   import pipeline, SQLite, queries, verified exports, preferences, the fail-closed validation gate
   and the main window. The build fails if any check fails;
4. creates `dist/ProxyHunterDesktop-<version>-win64-portable.zip` and
   `dist/SHA256SUMS-desktop.txt`.

Outputs:

| Path | Content |
|------|---------|
| `dist/ProxyHunterDesktop/ProxyHunterDesktop.exe` | Application (start this) |
| `dist/ProxyHunterDesktop-<version>-win64-portable.zip` | Portable archive of the folder |
| `dist/SHA256SUMS-desktop.txt` | SHA-256 checksums |
| `build/desktop/self-test.json` | Self-test report of the frozen build |

### Installer

```powershell
iscc /DAppVersion=0.2.0 packaging\windows\ProxyHunterDesktop.iss
# -> dist\ProxyHunterDesktop-0.2.0-win64-setup.exe
```

The installer installs per user to `%LOCALAPPDATA%\Programs\ProxyHunter Desktop` and needs no
administrator rights. It adds a Start menu shortcut and, optionally, a desktop shortcut. Silent
install is supported: `setup.exe /VERYSILENT /CURRENTUSER`.

## Continuous integration

`.github/workflows/desktop.yml` runs on `windows-latest` and covers the following:

- desktop tests and the core hook tests, with a separate coverage gate of at least 80 % for `proxyhunter/desktop`;
- the PyInstaller build and the frozen self-test;
- the Inno Setup installer, a silent install, and the self-test of the **installed** application;
- upload of the portable zip, the installer and the checksums as workflow artifacts, kept for 14 days.

The workflow has read-only permissions. It **never publishes** a release.

## Tests

```powershell
python -m pytest tests/desktop tests/unit/test_pipeline_hooks.py   # desktop (Qt tests run offscreen)
python -m pytest -m "not interop and not network"                  # whole project
ruff check . ; ruff format --check . ; mypy
```

Qt-free modules (`service`, `scope`, `exporter`, `preferences`, `backup`, `diagnostics`) are tested
in every CI job. The Qt tests need PySide6 and pytest-qt, so they run in the Windows desktop job. That
job also runs the following checks:

- the frozen-build self-test;
- a silent install and the self-test of the installed app;
- **uninstall keeps user data**;
- **an in-place upgrade from the newest published desktop release**: a real database and settings are
  written by that release's own code (`scripts/desktop_user_data.py create`, run against its tagged
  source); after the upgrade there must be a single uninstall entry, the new version, no stale files in
  `_internal`, a passing self-test, and `--check-data` must open the database (integrity ok, all
  records). An independent sqlite3 check (`scripts/desktop_user_data.py verify`) confirms the same
  records and settings after uninstalling, after the upgrade and after the final uninstall.

Restore safety is covered by fault injection at every rename and crash point
(`tests/desktop/test_restore_transaction.py`). Each data-safety regression test was also checked
against a deliberately re-introduced defect to confirm it fails.

**Resource warnings.** Earlier runs sometimes reported one `ResourceWarning: unclosed database`
that appeared under different tests from run to run. Its source was a test
(`test_real_full_database_storage_is_labelled_disk_full`) that opened a SQLAlchemy connection without
closing it; the warning surfaced wherever garbage collection happened to run. That test now closes
its connection, and the desktop suite passes with
`-W error::pytest.PytestUnraisableExceptionWarning`. No unclosed connection was found in application
code: restore, start-up failures and the service close their engines explicitly.

## Release process

1. On a branch from `develop`, set `proxyhunter.desktop.__version__`. Add
   `docs/releases/desktop-vX.Y.Z.md`, then update `CHANGELOG.md` and `docs/desktop-roadmap.md`.
2. Open a pull request into `develop`. Every check must pass, including **Desktop (Windows)**.
3. After merging, push an annotated tag `desktop-vX.Y.Z` on the merge commit. The desktop workflow
   then does the following:
   - checks that the tag matches the version;
   - builds the portable zip and the installer, and runs the install, uninstall and upgrade checks;
   - records signed build provenance;
   - creates a **draft pre-release** with the files and the release notes.
4. Verify the draft: check the SHA-256 of each asset against `SHA256SUMS-desktop.txt`, run
   `gh attestation verify <file> --repo Abolfazlrwm/ProxyHunter`, and install and self-test the
   downloaded files.
5. Publish it as a pre-release with `gh release edit desktop-vX.Y.Z --draft=false --prerelease --latest=false`.
   That keeps the stable core release marked as *Latest*.

Desktop tags never move. A broken release is fixed by a new version, never by replacing assets.

## Icons

`proxyhunter/desktop/resources/proxyhunter.ico` and `proxyhunter.png` are rendered from the project
favicon by `python scripts/build_desktop_icon.py`, which needs only PySide6.

## Updating the toolchain lock

```powershell
uv pip compile pyproject.toml requirements-desktop.in --extra dev --extra desktop `
  -c requirements-dev.txt --python-version 3.13 --python-platform x86_64-pc-windows-msvc `
  --generate-hashes -o requirements-desktop.txt
```

## Known packaging limitations

- **No code signing.** SmartScreen warns on first start. Signing needs a certificate, and it should be
  added to the release workflow, not to this build script.
- PyInstaller output is not bit-for-bit reproducible, because it embeds timestamps. The toolchain is
  hash-pinned, and every artifact is checksummed and self-tested instead.
- About 130 MB unpacked, mostly Qt.
