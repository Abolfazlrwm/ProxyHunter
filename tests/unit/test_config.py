from __future__ import annotations

from pathlib import Path

import pytest

from proxyhunter.core.config import Settings, SourceDefinition, load_settings
from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.models import Protocol, Trust

ROOT = Path(__file__).resolve().parents[2]


def test_defaults_without_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    settings = load_settings(env={})
    assert isinstance(settings, Settings)
    assert settings.database.url.startswith("sqlite:///")
    assert settings.security.allow_private_addresses is False
    assert settings.testing.test_url.startswith("http")
    assert settings.sources == []


def test_yaml_and_environment_overrides(tmp_path: Path) -> None:
    config = tmp_path / "settings.yaml"
    config.write_text(
        "testing:\n  concurrency: 10\nsecurity:\n  allow_plugins: false\nsources:\n"
        "  - name: local\n    type: file\n    path: list.txt\n",
        encoding="utf-8",
    )
    env = {
        "PROXYHUNTER__TESTING__CONCURRENCY": "7",
        "PROXYHUNTER__SECURITY__ALLOW_PLUGINS": "true",
        "PROXYHUNTER__TESTING__POLICY__BLOCKED_PORTS": "[25, 445]",
        "UNRELATED": "x",
    }
    settings = load_settings(config, env=env)
    assert settings.testing.concurrency == 7
    assert settings.security.allow_plugins is True
    assert settings.testing.policy.blocked_ports == [25, 445]
    assert settings.sources[0].name == "local"
    assert settings.sources[0].trust is Trust.COMMUNITY


def test_invalid_values_report_location(tmp_path: Path) -> None:
    config = tmp_path / "settings.yaml"
    config.write_text("testing:\n  concurrency: 0\n", encoding="utf-8")
    with pytest.raises(ConfigurationError) as info:
        load_settings(config, env={})
    assert "testing.concurrency" in str(info.value)


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    config = tmp_path / "settings.yaml"
    config.write_text("testing:\n  concurency: 3\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_settings(config, env={})


def test_empty_environment_values_are_ignored(tmp_path: Path) -> None:
    config = tmp_path / "settings.yaml"
    config.write_text("database:\n  url: sqlite:///x.db\n", encoding="utf-8")
    settings = load_settings(
        config, env={"PROXYHUNTER__DATABASE__URL": "", "PROXYHUNTER__TESTING__ATTEMPTS": "  "}
    )
    assert settings.database.url == "sqlite:///x.db"
    assert settings.testing.attempts == 3


def test_extra_sources_file_is_appended(tmp_path: Path) -> None:
    main_sources = tmp_path / "sources.yaml"
    main_sources.write_text(
        "sources:\n  - {name: public, type: url, url: 'https://example.com/a'}\n", encoding="utf-8"
    )
    private = tmp_path / "private.yaml"
    private.write_text(
        "- {name: private, type: url, url: 'https://example.com/b', publish: false}\n"
        "- {name: shared, type: url, url: 'https://example.com/c', private: false}\n",
        encoding="utf-8",
    )
    config = tmp_path / "settings.yaml"
    config.write_text(
        f"collection:\n  sources_file: '{main_sources.as_posix()}'\n  extra_sources_file: '{private.as_posix()}'\n",
        encoding="utf-8",
    )
    settings = load_settings(config, env={})
    assert [source.name for source in settings.sources] == ["public", "private", "shared"]
    assert settings.sources[1].publish is False
    # sources from the extra (secret) file are private unless they opt out explicitly
    assert [source.private for source in settings.sources] == [False, True, False]
    # ... and private sources are not published unless publish: true is set explicitly
    assert [source.publish for source in settings.sources] == [True, False, True]
    missing = tmp_path / "missing-extra.yaml"
    with pytest.raises(ConfigurationError):
        load_settings(config, env={"PROXYHUNTER__COLLECTION__EXTRA_SOURCES_FILE": str(missing)})


def test_missing_explicit_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        load_settings(tmp_path / "missing.yaml", env={})


def test_duplicate_source_names_rejected() -> None:
    with pytest.raises(ValueError):
        Settings.model_validate(
            {
                "sources": [
                    {"name": "a", "type": "url", "url": "https://x"},
                    {"name": "a", "type": "url", "url": "https://y"},
                ]
            }
        )


def test_source_name_validation() -> None:
    with pytest.raises(ValueError):
        Settings.model_validate({"sources": [{"name": "bad name!", "type": "url"}]})


def test_scoring_thresholds_must_be_ordered() -> None:
    with pytest.raises(ValueError):
        Settings.model_validate({"scoring": {"thresholds": {"excellent": 50, "good": 60, "average": 40}}})


def test_repository_configuration_files_are_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    settings = load_settings(ROOT / "config" / "settings.yaml", env={})
    assert settings.sources, "config/sources.yaml should define sources"
    names = {source.name for source in settings.sources}
    assert len(names) == len(settings.sources)
    for source in settings.sources:
        if source.format == "ip_port":
            assert source.default_protocol in {Protocol.SOCKS5, Protocol.HTTP, Protocol.HTTPS}
    assert settings.publishing.subscription_protocols


def test_private_sources_are_unpublished_unless_opted_in() -> None:
    assert SourceDefinition(name="a", type="url", url="https://x", private=True).publish is False
    assert SourceDefinition(name="b", type="url", url="https://x", private=True, publish=True).publish is True
    assert SourceDefinition(name="c", type="url", url="https://x").publish is True
    assert Settings().api.expose_config_uris is False


def test_shipped_settings_keep_secure_v2_defaults() -> None:
    shipped = load_settings(Path(__file__).resolve().parents[2] / "config" / "settings.yaml", env={})
    assert shipped.api.expose_config_uris is False
    assert shipped.security.allow_private_addresses is False and shipped.security.enforce_source_allowlist
    assert shipped.security.allow_plugins is False
    weights = shipped.scoring.weights.as_dict()
    assert set(weights) == set(Settings().scoring.weights.as_dict())
    assert abs(sum(weights.values()) - 1.0) < 1e-9


def test_configuration_reference_documents_every_setting() -> None:
    """docs/configuration.md lists every key of every settings section."""
    from pydantic import BaseModel

    reference = (Path(__file__).resolve().parents[2] / "docs" / "configuration.md").read_text(
        encoding="utf-8"
    )
    missing = []
    for section, field in Settings.model_fields.items():
        annotation = field.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            for key, sub_field in annotation.model_fields.items():
                sub_annotation = sub_field.annotation
                if isinstance(sub_annotation, type) and issubclass(sub_annotation, BaseModel):
                    keys = [f"{section}.{key}.{leaf}" for leaf in sub_annotation.model_fields]
                else:
                    keys = [f"{section}.{key}"]
                missing += [name for name in keys if f"`{name}`" not in reference]
    assert missing == []
