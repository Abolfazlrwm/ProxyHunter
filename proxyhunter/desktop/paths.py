"""Per-user storage locations and bundled resources.

Data lives under ``%LOCALAPPDATA%\\ProxyHunter Desktop`` on Windows (``$XDG_DATA_HOME`` or
``~/.local/share`` elsewhere) so the application never writes next to its executable,
which may be read-only (``Program Files``). ``PROXYHUNTER_DESKTOP_HOME`` overrides the
location (used by tests and portable setups).
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from proxyhunter.desktop import APP_NAME

HOME_ENV_VAR = "PROXYHUNTER_DESKTOP_HOME"


def default_home(env: dict[str, str] | None = None) -> Path:
    """Root directory for preferences, the database and logs."""
    environment = os.environ if env is None else env
    override = environment.get(HOME_ENV_VAR)
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = environment.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    base = environment.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "proxyhunter-desktop"


@dataclass(frozen=True, slots=True)
class AppPaths:
    """Resolved application directories (created on demand by :meth:`ensure`)."""

    home: Path

    @property
    def preferences_file(self) -> Path:
        return self.home / "preferences.json"

    @property
    def default_data_dir(self) -> Path:
        return self.home / "data"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def default_export_dir(self) -> Path:
        return documents_dir() / "ProxyHunter Exports"

    def ensure(self) -> AppPaths:
        for directory in (self.home, self.default_data_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)
        return self


def documents_dir() -> Path:
    """The user's real Documents folder (honours OneDrive / folder redirection on Windows)."""
    if sys.platform == "win32":
        try:
            import ctypes
            import uuid
            from ctypes import wintypes

            folder = uuid.UUID("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}")  # FOLDERID_Documents
            guid = (ctypes.c_ubyte * 16).from_buffer_copy(folder.bytes_le)
            buffer = ctypes.c_wchar_p()
            shell32 = ctypes.windll.shell32
            shell32.SHGetKnownFolderPath.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                wintypes.HANDLE,
                ctypes.POINTER(ctypes.c_wchar_p),
            ]
            if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(buffer)) == 0:
                try:
                    if buffer.value:
                        return Path(buffer.value)
                finally:
                    ctypes.windll.ole32.CoTaskMemFree(buffer)
        except (OSError, AttributeError, ValueError):
            pass
    return Path.home() / "Documents"


def resource_root() -> Path:
    """Directory containing bundled files (PyInstaller's ``_MEIPASS`` when frozen)."""
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        return Path(frozen_root)
    return Path(__file__).resolve().parents[2]


def bundled_sources_file() -> Path | None:
    """The public source list shipped with the application, if available."""
    candidate = resource_root() / "config" / "sources.yaml"
    return candidate if candidate.is_file() else None


def icon_file(name: str = "proxyhunter.ico") -> Path | None:
    """Path of an application icon resource, if present."""
    candidate = Path(__file__).resolve().parent / "resources" / name
    if candidate.is_file():
        return candidate
    frozen = resource_root() / "proxyhunter" / "desktop" / "resources" / name
    return frozen if frozen.is_file() else None
