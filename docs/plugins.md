# Custom source plugins

A source plugin is a subclass of `proxyhunter.sources.base.BaseSource`. It only has to *fetch
documents*; ProxyHunter parses, validates, deduplicates and tests the content centrally.

```python
from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext


class MyApiSource(BaseSource):
    type_name = "my-api"
    required_fields = ("url",)

    def validate(self) -> None:
        if not self.definition.options.get("region"):
            raise ConfigurationError(f"source {self.name!r}: options.region is required")

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        # Always use ctx.http: it enforces the SSRF policy, allowlist, retries and size limits.
        response = await ctx.http.get(f"{self.definition.url}?region={self.definition.options['region']}")
        return [self.document(response.text(), origin=response.url, format_hint="json")]
```

## Enabling a plugin

```yaml
# config/settings.yaml
security:
  allow_plugins: true                 # plugins execute code - disabled by default
  allowed_plugin_modules: [mycompany.proxyhunter_plugins]
  source_allowlist: [api.example.com] # every URL the plugin fetches must be allowlisted

# config/sources.yaml
sources:
  - name: my-api
    type: plugin
    plugin: mycompany.proxyhunter_plugins.api:MyApiSource
    url: https://api.example.com/proxies
    options:
      region: eu
```

## Registering a new type via entry points

Packages can expose source types through the `proxyhunter.sources` entry-point group:

```toml
[project.entry-points."proxyhunter.sources"]
my-api = "mycompany.proxyhunter_plugins.api:MyApiSource"
```

With `security.allow_plugins: true`, `type: my-api` can then be used directly in `sources.yaml`.

## Guidelines

* Fetch only public data you are allowed to access; never handle user credentials in plugins.
* Use `ctx.http` (never raw `aiohttp`/`requests`) so all security controls apply.
* Use `self.document(...)` to pass parsing hints (`format_hint`, `default_protocol`, `telegram`).
* Keep `fetch` bounded: respect `self.definition.max_configs` / timeouts, avoid unbounded pagination.
* Add tests with a fake HTTP client (see `tests/unit/test_sources.py`).

See [`examples/plugins/static_source.py`](../examples/plugins/static_source.py) for a minimal example.
