"""Custom source plugins.

A plugin is any :class:`~proxyhunter.sources.base.BaseSource` subclass referenced as
``"package.module:ClassName"``. Because plugins execute code, loading is disabled
unless ``security.allow_plugins`` is ``true``; ``security.allowed_plugin_modules``
can additionally restrict which module prefixes may be imported.
"""

from __future__ import annotations

import importlib
import re

from proxyhunter.core.config import SecuritySettings, SourceDefinition
from proxyhunter.core.exceptions import PluginError
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext

_REFERENCE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")


def check_plugin_allowed(module_name: str, security: SecuritySettings) -> None:
    """Raise :class:`PluginError` unless loading ``module_name`` is permitted."""
    if not security.allow_plugins:
        raise PluginError("source plugins are disabled (set security.allow_plugins: true to enable)")
    allowed = security.allowed_plugin_modules
    if allowed and not any(
        module_name == prefix or module_name.startswith(prefix + ".") for prefix in allowed
    ):
        raise PluginError(f"plugin module {module_name!r} is not in security.allowed_plugin_modules")


def load_plugin_class(reference: str, security: SecuritySettings) -> type[BaseSource]:
    """Import ``module:Class`` and verify it is a :class:`BaseSource` subclass."""
    if not _REFERENCE_RE.match(reference):
        raise PluginError(f"invalid plugin reference {reference!r}; expected 'module:ClassName'")
    module_name, _, class_name = reference.partition(":")
    check_plugin_allowed(module_name, security)
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise PluginError(f"cannot import plugin module {module_name!r}: {exc}") from exc
    cls = getattr(module, class_name, None)
    if not isinstance(cls, type) or not issubclass(cls, BaseSource):
        raise PluginError(f"{reference} is not a BaseSource subclass")
    return cls


class PluginSource(BaseSource):
    """Delegates fetching to a dynamically loaded plugin class."""

    type_name = "plugin"
    required_fields = ("plugin",)

    def __init__(self, definition: SourceDefinition, security: SecuritySettings) -> None:
        self._security = security
        super().__init__(definition)

    def validate(self) -> None:
        plugin_cls = load_plugin_class(self.definition.plugin or "", self._security)
        self.delegate = plugin_cls(self.definition)

    def location(self) -> str:
        return f"plugin:{self.definition.plugin}"

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        return await self.delegate.fetch(ctx)
