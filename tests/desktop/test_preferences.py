"""Preferences persist atomically and survive corrupted files."""

from __future__ import annotations

import json
from pathlib import Path

from proxyhunter.desktop.paths import HOME_ENV_VAR, AppPaths, default_home
from proxyhunter.desktop.preferences import Preferences, PreferencesStore


def test_roundtrip_and_defaults(tmp_path: Path) -> None:
    store = PreferencesStore(tmp_path / "preferences.json")
    assert store.load() == Preferences()
    preferences = Preferences()
    preferences.appearance.theme = "dark"
    preferences.collection.disabled_sources = ["a"]
    preferences.validation.authorized_endpoints = ["8.8.8.8"]
    store.save(preferences)
    assert PreferencesStore(tmp_path / "preferences.json").load() == preferences
    assert not list(tmp_path.glob(".preferences-*"))  # no temporary files left behind


def test_corrupted_file_is_set_aside(tmp_path: Path) -> None:
    path = tmp_path / "preferences.json"
    path.write_text("{not json", encoding="utf-8")
    store = PreferencesStore(path)
    assert store.load() == Preferences()
    assert store.recovered_from_error == "JSONDecodeError"
    assert (tmp_path / "preferences.json.invalid").exists()
    assert not path.exists()


def test_out_of_range_values_fall_back_to_defaults(tmp_path: Path) -> None:
    path = tmp_path / "preferences.json"
    path.write_text(json.dumps({"validation": {"concurrency": 100000}}), encoding="utf-8")
    store = PreferencesStore(path)
    assert store.load().validation.concurrency == Preferences().validation.concurrency
    assert store.recovered_from_error == "ValidationError"


def test_unknown_keys_are_ignored(tmp_path: Path) -> None:
    path = tmp_path / "preferences.json"
    path.write_text(json.dumps({"future": 1, "appearance": {"theme": "light", "x": 2}}), encoding="utf-8")
    assert PreferencesStore(path).load().appearance.theme == "light"


def test_validation_is_disabled_by_default() -> None:
    validation = Preferences().validation
    assert validation.authorized_endpoints == []
    assert validation.test_url == ""
    assert validation.authorization_confirmed is False
    assert validation.allow_telegram_dc_checks is False
    assert validation.honor_allow_insecure is False


def test_home_override(tmp_path: Path) -> None:
    assert default_home({HOME_ENV_VAR: str(tmp_path)}) == tmp_path
    paths = AppPaths(tmp_path / "x").ensure()
    assert paths.logs_dir.is_dir() and paths.default_data_dir.is_dir()


def test_file_with_utf8_bom_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "preferences.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"appearance": {"theme": "dark"}}).encode())
    store = PreferencesStore(path)
    assert store.load().appearance.theme == "dark"
    assert store.recovered_from_error is None
