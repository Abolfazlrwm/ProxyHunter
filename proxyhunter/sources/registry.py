"""Registry of source types.

Built-in types: ``github``, ``telegram``, ``subscription``, ``website``, ``url``,
``file`` and ``plugin``. Third-party packages can register additional types via
the ``proxyhunter.sources`` entry-point group (loaded only when plugins are allowed)
or by calling :func:`register_source_type`.
"""

from __future__ import annotations

from importlib import metadata

from proxyhunter.core.config import Settings, SourceDefinition
from proxyhunter.core.exceptions import ConfigurationError, PluginError
from proxyhunter.sources.base import BaseSource
from proxyhunter.sources.github import GitHubSource
from proxyhunter.sources.local import FileSource
from proxyhunter.sources.plugin import PluginSource
from proxyhunter.sources.telegram import TelegramChannelSource
from proxyhunter.sources.web import SubscriptionSource, UrlSource, WebsiteSource

ENTRY_POINT_GROUP = "proxyhunter.sources"

_SOURCE_TYPES: dict[str, type[BaseSource]] = {
    cls.type_name: cls
    for cls in (GitHubSource, TelegramChannelSource, SubscriptionSource, WebsiteSource, UrlSource, FileSource)
}


def register_source_type(cls: type[BaseSource]) -> type[BaseSource]:
    """Register a custom source class (usable as a decorator)."""
    if not cls.type_name:
        raise ValueError("source classes must define type_name")
    _SOURCE_TYPES[cls.type_name] = cls
    return cls


def available_source_types() -> list[str]:
    """Names of all registered source types (plus ``plugin``)."""
    return sorted([*_SOURCE_TYPES, PluginSource.type_name])


def _entry_point_class(name: str, settings: Settings) -> type[BaseSource] | None:
    if not settings.security.allow_plugins:
        return None
    for entry_point in metadata.entry_points(group=ENTRY_POINT_GROUP):
        if entry_point.name == name:
            loaded = entry_point.load()
            if isinstance(loaded, type) and issubclass(loaded, BaseSource):
                return loaded
            raise PluginError(f"entry point {name!r} does not provide a BaseSource subclass")
    return None


def create_source(definition: SourceDefinition, settings: Settings) -> BaseSource:
    """Instantiate the collector for ``definition``.

    Raises:
        ConfigurationError: for unknown types or invalid definitions.
    """
    if definition.type == PluginSource.type_name:
        return PluginSource(definition, settings.security)
    cls = _SOURCE_TYPES.get(definition.type) or _entry_point_class(definition.type, settings)
    if cls is None:
        raise ConfigurationError(
            f"source {definition.name!r}: unknown type {definition.type!r} "
            f"(available: {', '.join(available_source_types())})"
        )
    return cls(definition)
