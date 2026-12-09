"""Example custom source plugin.

Enable it in ``config/sources.yaml``::

    - name: my-static-list
      type: plugin
      plugin: examples.plugins.static_source:StaticListSource
      options:
        uris:
          - "socks5://user:pass@203.0.113.10:1080"

and set ``security.allow_plugins: true`` (optionally restrict with
``security.allowed_plugin_modules: [examples.plugins]``).
"""

from __future__ import annotations

from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext


class StaticListSource(BaseSource):
    """Returns the share links listed in ``options.uris``."""

    type_name = "static-list"

    def validate(self) -> None:
        uris = self.definition.options.get("uris", [])
        if not isinstance(uris, list) or not all(isinstance(item, str) for item in uris):
            raise ConfigurationError(f"source {self.name!r}: options.uris must be a list of strings")

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        uris = self.definition.options.get("uris", [])
        return [self.document("\n".join(uris), origin=f"plugin:{self.name}")]
