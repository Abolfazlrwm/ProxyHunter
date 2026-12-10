"""Persistent desktop preferences.

Preferences are stored as JSON in the per-user application directory and validated
with pydantic on load, so a hand-edited or corrupted file never crashes the application:
invalid files are moved aside (``preferences.json.invalid``) and safe defaults are used.
Writes are atomic (temporary file + ``os.replace``).
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_PREFERENCES_BYTES = 1_000_000


class CollectionPreferences(BaseModel):
    model_config = ConfigDict(extra="ignore")

    concurrency: int = Field(default=4, ge=1, le=16)
    source_timeout: float = Field(default=120.0, ge=10, le=900)
    disabled_sources: list[str] = Field(default_factory=list)


class ValidationPreferences(BaseModel):
    """Active-test settings. Testing stays disabled until a scope is authorized explicitly."""

    model_config = ConfigDict(extra="ignore")

    concurrency: int = Field(default=16, ge=1, le=128)
    connect_timeout: float = Field(default=5.0, ge=1, le=30)
    attempts: int = Field(default=2, ge=1, le=5)
    max_tests_per_run: int = Field(default=200, ge=1, le=5000)
    authorized_endpoints: list[str] = Field(default_factory=list, max_length=1024)
    test_url: str = ""
    expected_status: list[int] = Field(default_factory=lambda: [200, 204])
    allow_telegram_dc_checks: bool = False
    # Local lab: test only proxy servers on this computer (loopback) that were imported from a
    # local file - e.g. your own Xray instance. Independent of authorized_endpoints.
    lab_mode: bool = False
    # False = verify every TLS certificate, even when a share link sets allowInsecure.
    honor_allow_insecure: bool = False
    authorization_confirmed: bool = False


class StoragePreferences(BaseModel):
    model_config = ConfigDict(extra="ignore")

    data_dir: str = ""  # empty = <app home>/data
    export_dir: str = ""  # empty = ~/Documents/ProxyHunter Exports


class AppearancePreferences(BaseModel):
    model_config = ConfigDict(extra="ignore")

    theme: Literal["system", "light", "dark"] = "system"


class LoggingPreferences(BaseModel):
    model_config = ConfigDict(extra="ignore")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_to_file: bool = True


class InterfacePreferences(BaseModel):
    model_config = ConfigDict(extra="ignore")

    welcome_shown: bool = False
    window_geometry: str = Field(default="", max_length=4096)  # Qt saveGeometry(), base64
    last_page: int = Field(default=0, ge=0, le=20)


class Preferences(BaseModel):
    """Root preferences document (schema version 1)."""

    model_config = ConfigDict(extra="ignore")

    version: int = 1
    collection: CollectionPreferences = Field(default_factory=CollectionPreferences)
    validation: ValidationPreferences = Field(default_factory=ValidationPreferences)
    storage: StoragePreferences = Field(default_factory=StoragePreferences)
    appearance: AppearancePreferences = Field(default_factory=AppearancePreferences)
    logging: LoggingPreferences = Field(default_factory=LoggingPreferences)
    interface: InterfacePreferences = Field(default_factory=InterfacePreferences)


class PreferencesStore:
    """Loads and saves :class:`Preferences` at ``path``."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.recovered_from_error: str | None = None

    def load(self) -> Preferences:
        """Return stored preferences, or defaults when the file is missing or invalid."""
        self.recovered_from_error = None
        if not self.path.is_file():
            return Preferences()
        try:
            if self.path.stat().st_size > MAX_PREFERENCES_BYTES:
                raise ValueError("preferences file is unexpectedly large")
            data = json.loads(self.path.read_text(encoding="utf-8-sig"))  # tolerate a Notepad BOM
            return Preferences.model_validate(data)
        except (OSError, ValueError, ValidationError) as exc:
            self.recovered_from_error = type(exc).__name__
            try:
                os.replace(self.path, self.path.with_name(self.path.name + ".invalid"))
            except OSError:
                pass
            return Preferences()

    def save(self, preferences: Preferences) -> None:
        """Atomically write ``preferences``."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(preferences.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
        fd, temporary = tempfile.mkstemp(prefix=".preferences-", suffix=".tmp", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
