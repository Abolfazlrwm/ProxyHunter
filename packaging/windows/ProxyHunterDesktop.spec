# PyInstaller specification for ProxyHunter Desktop (Windows x64, one-folder build).
# Build with:  python scripts/build_desktop.py   (generates version_info.txt first)
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parents[1]
RESOURCES = ROOT / "proxyhunter" / "desktop" / "resources"

a = Analysis(
    [str(ROOT / "packaging" / "windows" / "launcher.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        (str(ROOT / "config" / "sources.yaml"), "config"),
        (str(RESOURCES / "proxyhunter.ico"), "proxyhunter/desktop/resources"),
        (str(RESOURCES / "proxyhunter.png"), "proxyhunter/desktop/resources"),
        (str(ROOT / "LICENSE"), "."),
    ],
    hiddenimports=[],
    hookspath=[],
    runtime_hooks=[],
    # The desktop app never loads the REST API, test tooling or PostgreSQL drivers.
    excludes=[
        "tkinter",
        "fastapi",
        "uvicorn",
        "starlette",
        "psycopg",
        "psycopg2",
        "pytest",
        "hypothesis",
        "mypy",
        "IPython",
        "matplotlib",
        "numpy",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ProxyHunterDesktop",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(RESOURCES / "proxyhunter.ico"),
    version=str(ROOT / "build" / "desktop" / "version_info.txt"),
)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="ProxyHunterDesktop")
