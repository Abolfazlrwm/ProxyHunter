# Building ProxyHunter Desktop for Windows

The desktop package is a PyInstaller **one-folder** build that includes Python, Qt and the core.
Users do not need a Python installation. An optional Inno Setup script wraps that folder in a
per-user installer.

## Requirements

- Windows 10 or 11, x64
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
iscc /DAppVersion=0.1.1 packaging\windows\ProxyHunterDesktop.iss
# -> dist\ProxyHunterDesktop-0.1.1-win64-setup.exe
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
