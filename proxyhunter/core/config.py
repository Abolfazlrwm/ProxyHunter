"""Typed application settings.

Settings are loaded from (lowest to highest precedence):

1. Built-in defaults defined by the Pydantic models below.
2. ``config/settings.yaml`` (or the path given by ``--config`` / ``PROXYHUNTER_CONFIG``).
3. Environment variables named ``PROXYHUNTER__<SECTION>__<KEY>`` (values are parsed
   as YAML scalars, so ``true``, ``10`` and ``[1, 2]`` are typed correctly).
   A ``.env`` file in the working directory is loaded first if present.

Sources are defined in a separate YAML file (``collection.sources_file``) so they can
be maintained independently of operational settings.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from proxyhunter import __version__
from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.models import Protocol, Trust, ValidationLevel

ENV_PREFIX = "PROXYHUNTER__"
CONFIG_ENV_VAR = "PROXYHUNTER_CONFIG"
DEFAULT_CONFIG_PATH = Path("config/settings.yaml")

_SOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class AppSettings(_Section):
    """General application settings."""

    name: str = "ProxyHunter"
    data_dir: Path = Path("data")
    project_url: str = "https://github.com/Abolfazlrwm/ProxyHunter"


class LoggingSettings(_Section):
    """Logging output."""

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    format: Literal["console", "json"] = "console"

    @field_validator("level", mode="before")
    @classmethod
    def _upper(cls, value: Any) -> Any:
        return value.upper() if isinstance(value, str) else value


class DatabaseSettings(_Section):
    """Storage settings. Any SQLAlchemy URL is accepted (SQLite by default)."""

    url: str = "sqlite:///data/proxyhunter.db"
    echo: bool = False
    history_retention_days: int = Field(default=30, ge=1, le=3650)
    prune_offline_after_days: int = Field(default=14, ge=1, le=3650)
    prune_invalid_after_days: int = Field(default=3, ge=1, le=3650)
    backup_before_migration: bool = Field(
        default=True, description="copy a SQLite database file before upgrading its schema"
    )


class HttpSettings(_Section):
    """Outbound HTTP client used for source collection."""

    user_agent: str = f"ProxyHunter/{__version__} (+https://github.com/Abolfazlrwm/ProxyHunter)"
    connect_timeout: float = Field(default=10.0, gt=0, le=120)
    read_timeout: float = Field(default=30.0, gt=0, le=300)
    total_timeout: float = Field(default=60.0, gt=0, le=600)
    max_retries: int = Field(default=3, ge=1, le=10)
    backoff_base: float = Field(default=1.0, ge=0, le=60)
    backoff_max: float = Field(default=30.0, ge=0, le=600)
    max_response_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=200 * 1024 * 1024)
    max_redirects: int = Field(default=5, ge=0, le=20)
    per_host_rate: float = Field(default=2.0, gt=0, le=1000, description="requests/second per host")
    per_host_burst: int = Field(default=4, ge=1, le=1000)
    max_connections: int = Field(default=32, ge=1, le=1024)
    max_connections_per_host: int = Field(default=4, ge=1, le=256)
    prefer_ipv4: bool = True


class SecuritySettings(_Section):
    """SSRF protection and source allowlisting."""

    allow_private_addresses: bool = False
    allowed_networks: list[str] = Field(default_factory=list)
    blocked_networks: list[str] = Field(default_factory=list)
    enforce_source_allowlist: bool = True
    source_allowlist: list[str] = Field(
        default_factory=lambda: [
            "github.com",
            "raw.githubusercontent.com",
            "api.github.com",
            "gist.githubusercontent.com",
            "codeload.github.com",
            "t.me",
            "telegram.me",
        ]
    )
    allowed_source_ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443])
    allow_plugins: bool = False
    allowed_plugin_modules: list[str] = Field(default_factory=list)

    @field_validator("allowed_networks", "blocked_networks")
    @classmethod
    def _validate_networks(cls, value: list[str]) -> list[str]:
        import ipaddress

        for item in value:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid network {item!r}: {exc}") from exc
        return value

    @field_validator("source_allowlist")
    @classmethod
    def _normalise_domains(cls, value: list[str]) -> list[str]:
        return [item.strip().lower().lstrip("*.").rstrip(".") for item in value if item.strip()]


class CollectionSettings(_Section):
    """Source collection engine."""

    sources_file: Path = Path("config/sources.yaml")
    extra_sources_file: Path | None = Field(
        default=None, description="optional private sources (e.g. written from a CI secret), appended"
    )
    concurrency: int = Field(default=8, ge=1, le=256)
    source_timeout: float = Field(default=180.0, gt=0, le=3600)
    max_configs_per_source: int = Field(default=20000, ge=1, le=1_000_000)
    max_total_configs: int = Field(default=200_000, ge=1, le=10_000_000)
    max_documents_per_source: int = Field(default=50, ge=1, le=1000)
    failure_cooldown_after: int = Field(
        default=3, ge=0, le=100, description="failed fetches in a row before a source is paused (0 = never)"
    )
    failure_cooldown_hours: float = Field(
        default=6.0, ge=0, le=720, description="first pause; doubles with every further failure"
    )
    failure_cooldown_max_hours: float = Field(default=48.0, ge=0, le=720, description="longest pause")


class TestingPolicy(_Section):
    """Which endpoints may be contacted during connectivity tests."""

    __test__ = False

    allowed_ports: list[int] = Field(default_factory=list, description="empty = any port")
    blocked_ports: list[int] = Field(default_factory=lambda: [0, 25, 135, 137, 138, 139, 445])
    endpoint_allowlist: list[str] = Field(
        default_factory=list, description="domains or CIDRs; empty = any public endpoint"
    )
    endpoint_denylist: list[str] = Field(default_factory=list)
    literal_endpoints_only: bool = Field(default=False, description="reject hostnames before DNS")


class ThroughputSettings(_Section):
    """Optional, bounded throughput measurement through working proxies."""

    enabled: bool = False
    url: str = "https://speed.cloudflare.com/__down?bytes=1000000"
    max_bytes: int = Field(default=1_000_000, ge=10_000, le=50_000_000)
    timeout: float = Field(default=15.0, gt=0, le=120)


class TelegramTestSettings(_Section):
    """Telegram specific connectivity checks."""

    allow_dc_checks: bool = Field(default=True, description="permit the separate Telegram DC destination")
    dc_id: int = Field(default=2, ge=1, le=5)
    dc_addresses: dict[int, str] = Field(
        default_factory=lambda: {
            1: "149.154.175.50",
            2: "149.154.167.51",
            3: "149.154.175.100",
            4: "149.154.167.91",
            5: "149.154.171.5",
        }
    )
    dc_port: int = Field(default=443, ge=1, le=65535)
    verify_socks_via_telegram: bool = True


class TestingSettings(_Section):
    """Validation and connectivity testing engine."""

    __test__ = False

    concurrency: int = Field(default=64, ge=1, le=2048)
    per_ip_concurrency: int = Field(default=2, ge=1, le=64)
    connections_per_second: float = Field(default=50.0, gt=0, le=10_000)
    dns_timeout: float = Field(default=5.0, gt=0, le=60)
    connect_timeout: float = Field(default=5.0, gt=0, le=60)
    handshake_timeout: float = Field(default=8.0, gt=0, le=120)
    attempt_timeout: float = Field(default=15.0, gt=0, le=300)
    attempts: int = Field(default=3, ge=1, le=10)
    attempt_interval: float = Field(default=0.5, ge=0, le=30)
    min_success_ratio: float = Field(default=0.34, ge=0.0, le=1.0)
    max_tests_per_run: int = Field(default=5000, ge=1, le=1_000_000)
    max_runtime_seconds: float = Field(default=1800.0, gt=0, le=86_400)
    retest_working_after_minutes: float = Field(default=30.0, ge=0)
    working_retest_share: float = Field(
        default=0.25,
        ge=0.0,
        le=1.0,
        description="share of each run's test budget reserved for re-verifying working configurations",
    )
    offline_backoff_minutes: float = Field(default=60.0, ge=0)
    offline_backoff_max_hours: float = Field(default=24.0, ge=0)
    tunnel_test: bool = True
    test_url: str = "http://www.gstatic.com/generate_204"
    expected_status: list[int] = Field(default_factory=lambda: [204])
    tls_verify: Literal["config", "always", "never"] = "config"
    max_ips_per_host: int = Field(default=2, ge=1, le=8)
    policy: TestingPolicy = Field(default_factory=TestingPolicy)
    throughput: ThroughputSettings = Field(default_factory=ThroughputSettings)
    telegram: TelegramTestSettings = Field(default_factory=TelegramTestSettings)

    @field_validator("test_url")
    @classmethod
    def _check_url(cls, value: str) -> str:
        if not re.match(r"^https?://[^/\s]+", value):
            raise ValueError("test_url must be an absolute http(s) URL")
        return value


class ScoringWeights(_Section):
    """Relative weights of the quality score components (normalised by their sum)."""

    success_rate: float = Field(default=0.30, ge=0, description="recent availability")
    latency: float = Field(default=0.25, ge=0)
    stability: float = Field(default=0.15, ge=0)
    recency: float = Field(default=0.10, ge=0)
    validation: float = Field(default=0.10, ge=0, description="depth of the verified handshake")
    reliability: float = Field(default=0.10, ge=0, description="lifetime success ratio")

    def as_dict(self) -> dict[str, float]:
        """Weights keyed by component name."""
        return {
            "success_rate": self.success_rate,
            "latency": self.latency,
            "stability": self.stability,
            "recency": self.recency,
            "validation": self.validation,
            "reliability": self.reliability,
        }

    @model_validator(mode="after")
    def _non_zero(self) -> ScoringWeights:
        if sum(self.as_dict().values()) <= 0:
            raise ValueError("at least one scoring weight must be positive")
        return self


class ScoringThresholds(_Section):
    """Minimum score for each quality category."""

    excellent: float = Field(default=80.0, ge=0, le=100)
    good: float = Field(default=60.0, ge=0, le=100)
    average: float = Field(default=40.0, ge=0, le=100)

    @model_validator(mode="after")
    def _ordered(self) -> ScoringThresholds:
        if not self.excellent >= self.good >= self.average:
            raise ValueError("thresholds must satisfy excellent >= good >= average")
        return self


class ScoringSettings(_Section):
    """Quality scoring algorithm."""

    weights: ScoringWeights = Field(default_factory=ScoringWeights)
    thresholds: ScoringThresholds = Field(default_factory=ScoringThresholds)
    latency_excellent_ms: float = Field(default=300.0, gt=0)
    latency_max_ms: float = Field(default=5000.0, gt=0)
    recency_half_life_hours: float = Field(default=24.0, gt=0)
    history_window: int = Field(default=20, ge=1, le=1000)
    expiry_warning_hours: float = Field(
        default=72.0, ge=0, description="scores fade to half as the announced expiry approaches"
    )
    confidence_high_samples: int = Field(
        default=5, ge=1, le=1000, description="runs needed for high confidence"
    )
    confidence_medium_samples: int = Field(
        default=2, ge=1, le=1000, description="runs needed for medium confidence"
    )
    confidence_max_age_hours: float = Field(
        default=24.0, gt=0, description="older last checks lower the confidence by one level"
    )

    @model_validator(mode="after")
    def _latency_bounds(self) -> ScoringSettings:
        if self.latency_max_ms <= self.latency_excellent_ms:
            raise ValueError("latency_max_ms must be greater than latency_excellent_ms")
        return self


class PublishingSettings(_Section):
    """Output files and publication policy."""

    output_dir: Path = Path("results")
    min_quality_score: float = Field(default=0.0, ge=0, le=100)
    max_age_hours: float = Field(default=24.0, gt=0)
    max_per_protocol: int = Field(default=1000, ge=0, description="0 = unlimited")
    max_working: int = Field(default=5000, ge=0, description="0 = unlimited")
    include_untested_in_all: bool = True
    exclude_untrusted_sources: bool = True
    excluded_sources: list[str] = Field(default_factory=list)
    min_validation_level: ValidationLevel = Field(
        default=ValidationLevel.TLS,
        description=(
            "minimum evidence for the separate metadata-only reachability report; working lists "
            "and API always require end-to-end (protocol) verification"
        ),
    )
    require_protocol_verification: bool = Field(
        default=False, description="shortcut for min_validation_level: protocol"
    )
    rename_remarks: bool = True
    remark_template: str = "{protocol} | {latency} | {category} | ProxyHunter"
    telegram_link_style: Literal["tg", "https"] = "https"
    subscription_protocols: list[Protocol] = Field(
        default_factory=lambda: [
            Protocol.VMESS,
            Protocol.VLESS,
            Protocol.TROJAN,
            Protocol.SHADOWSOCKS,
        ]
    )
    pretty_json: bool = True

    @field_validator("min_validation_level")
    @classmethod
    def _checked_level(cls, value: ValidationLevel) -> ValidationLevel:
        if not value.at_least(ValidationLevel.TCP):
            raise ValueError(
                "publishing.min_validation_level must be tcp, tls, transport, handshake or protocol"
            )
        return value

    @property
    def required_validation_level(self) -> ValidationLevel:
        """Verification depth a working configuration needs to be published."""
        if self.require_protocol_verification:
            return ValidationLevel.PROTOCOL
        return self.min_validation_level


class ApiSettings(_Section):
    """Optional REST API / dashboard server."""

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    rate_limit_per_minute: float = Field(default=120.0, gt=0)
    rate_limit_burst: int = Field(default=30, ge=1)
    trust_forwarded_headers: bool = Field(
        default=False,
        description="honour X-Forwarded-For / X-Forwarded-Proto, but only from trusted_proxies",
    )
    trusted_proxies: list[str] = Field(
        default_factory=lambda: ["127.0.0.1", "::1"],
        description=(
            "IP addresses or CIDR networks of the reverse proxies in front of the API; forwarding "
            "headers from any other peer are ignored"
        ),
    )
    cors_origins: list[str] = Field(default_factory=list)
    enable_dashboard: bool = True
    enable_docs: bool = Field(
        default=True,
        description="serve the interactive API documentation at /docs (it loads Swagger UI from a CDN)",
    )
    enable_metrics: bool = Field(
        default=False,
        description=(
            "serve Prometheus metrics at /metrics (aggregates only, no links, hosts, credentials or "
            "private source names; rate limited and requires PROXYHUNTER_METRICS_TOKEN)"
        ),
    )
    default_page_size: int = Field(default=50, ge=1, le=1000)
    max_page_size: int = Field(default=500, ge=1, le=5000)
    expose_config_uris: bool = Field(
        default=False,
        description=(
            "include share links (which embed proxy credentials) in API responses; keep false "
            "for public deployments - the same links are available in the published files"
        ),
    )

    @field_validator("trusted_proxies")
    @classmethod
    def _explicit_proxy_networks(cls, value: list[str]) -> list[str]:
        """Only explicit addresses / networks: a wildcard would let every client forge headers."""
        networks = []
        for entry in value:
            try:
                networks.append(str(ipaddress.ip_network(entry.strip(), strict=False)))
            except ValueError as exc:
                raise ValueError(f"api.trusted_proxies: {entry!r} is not an IP address or network") from exc
        return networks


class SourceDefinition(BaseModel):
    """One configured source. Fields used depend on ``type``."""

    model_config = ConfigDict(extra="forbid")

    name: str
    type: str
    enabled: bool = True
    trust: Trust = Trust.COMMUNITY
    publish: bool = True
    private: bool = Field(
        default=False,
        description="hide location and error details (logs, database, statistics, dashboard)",
    )
    description: str | None = None
    # http based sources
    url: str | None = None
    # github
    repo: str | None = None
    ref: str = "HEAD"
    paths: list[str] = Field(default_factory=list)
    pattern: str | None = None
    max_files: int = Field(default=20, ge=1, le=500)
    # telegram channel
    channel: str | None = None
    pages: int = Field(default=1, ge=1, le=20)
    # file
    path: str | None = None
    # parsing hints
    format: Literal["auto", "plain", "base64", "html", "clash", "singbox", "sip008", "json", "ip_port"] = (
        "auto"
    )
    default_protocol: Protocol | None = None
    telegram: bool = False
    allow_web_uris: bool = False
    # plugin
    plugin: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)
    # limits
    timeout: float | None = Field(default=None, gt=0, le=3600)
    max_configs: int | None = Field(default=None, ge=1)
    tags: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _private_sources_are_not_published(cls, data: Any) -> Any:
        """Private sources are never published unless ``publish: true`` is set explicitly."""
        if isinstance(data, dict) and data.get("private") and "publish" not in data:
            return {**data, "publish": False}
        return data

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        if not _SOURCE_NAME_RE.match(value):
            raise ValueError("source name must be 1-64 chars of letters, digits, '.', '_' or '-'")
        return value

    @field_validator("type")
    @classmethod
    def _lower_type(cls, value: str) -> str:
        return value.strip().lower()


class Settings(_Section):
    """Root settings object."""

    app: AppSettings = Field(default_factory=AppSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    http: HttpSettings = Field(default_factory=HttpSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    collection: CollectionSettings = Field(default_factory=CollectionSettings)
    testing: TestingSettings = Field(default_factory=TestingSettings)
    scoring: ScoringSettings = Field(default_factory=ScoringSettings)
    publishing: PublishingSettings = Field(default_factory=PublishingSettings)
    api: ApiSettings = Field(default_factory=ApiSettings)
    sources: list[SourceDefinition] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_sources(self) -> Settings:
        seen: set[str] = set()
        for source in self.sources:
            if source.name in seen:
                raise ValueError(f"duplicate source name: {source.name}")
            seen.add(source.name)
        return self

    def enabled_sources(self) -> list[SourceDefinition]:
        """Return enabled source definitions in configuration order."""
        return [source for source in self.sources if source.enabled]


def _parse_env_value(raw: str) -> Any:
    try:
        return yaml.safe_load(raw)
    except yaml.YAMLError:
        return raw


def _apply_env_overrides(data: dict[str, Any], env: Mapping[str, str]) -> dict[str, Any]:
    for key, raw in env.items():
        if not key.upper().startswith(ENV_PREFIX):
            continue
        if raw is None or not str(raw).strip():
            continue  # empty values (e.g. unset CI secrets) never override configuration
        path = [part.lower() for part in key[len(ENV_PREFIX) :].split("__") if part]
        if not path:
            continue
        cursor: dict[str, Any] = data
        for part in path[:-1]:
            node = cursor.get(part)
            if not isinstance(node, dict):
                node = {}
                cursor[part] = node
            cursor = node
        cursor[path[-1]] = _parse_env_value(raw)
    return data


def _read_yaml(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return yaml.safe_load(handle)
    except FileNotFoundError as exc:
        raise ConfigurationError(f"configuration file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"invalid YAML in {path}: {exc}") from exc


def load_sources_file(path: Path) -> list[dict[str, Any]]:
    """Load source definitions from a YAML file (``sources:`` list or bare list)."""
    data = _read_yaml(path)
    if data is None:
        return []
    if isinstance(data, dict):
        data = data.get("sources", [])
    if not isinstance(data, list):
        raise ConfigurationError(f"{path}: expected a list of sources")
    return data


def _format_validation_error(exc: ValidationError) -> str:
    lines = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"])
        lines.append(f"  - {location}: {error['msg']}")
    return "invalid settings:\n" + "\n".join(lines)


def load_settings(
    path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    load_dotenv_file: bool = True,
    overrides: Mapping[str, Any] | None = None,
) -> Settings:
    """Load and validate settings.

    Args:
        path: Settings YAML path. Defaults to ``$PROXYHUNTER_CONFIG`` or
            ``config/settings.yaml`` (silently skipped when the default is missing).
        env: Environment mapping (defaults to :data:`os.environ`).
        load_dotenv_file: Load ``.env`` from the working directory first.
        overrides: Extra nested values applied last (used by the CLI and tests).

    Raises:
        ConfigurationError: when the configuration is missing or invalid.
    """
    if load_dotenv_file and env is None:
        try:
            from dotenv import find_dotenv, load_dotenv

            dotenv_path = find_dotenv(usecwd=True)
            if dotenv_path:
                load_dotenv(dotenv_path, override=False)
        except ImportError:  # pragma: no cover - dependency is declared
            pass
    environment = dict(os.environ if env is None else env)

    explicit = path is not None or CONFIG_ENV_VAR in environment
    config_path = Path(path or environment.get(CONFIG_ENV_VAR) or DEFAULT_CONFIG_PATH)
    data: dict[str, Any] = {}
    if config_path.exists():
        loaded = _read_yaml(config_path)
        if loaded is not None and not isinstance(loaded, dict):
            raise ConfigurationError(f"{config_path}: top-level YAML must be a mapping")
        data = loaded or {}
    elif explicit:
        raise ConfigurationError(f"configuration file not found: {config_path}")

    data = _apply_env_overrides(data, environment)
    if overrides:
        data = _deep_merge(data, dict(overrides))

    collection = data.get("collection") or {}
    if not data.get("sources"):
        sources_file = Path(collection.get("sources_file") or CollectionSettings().sources_file)
        if sources_file.exists():
            data["sources"] = load_sources_file(sources_file)
    extra_file = collection.get("extra_sources_file")
    if extra_file:
        extra_path = Path(extra_file)
        if not extra_path.exists():
            raise ConfigurationError(f"extra sources file not found: {extra_path}")
        extra_sources = [
            {"private": True, **item} if isinstance(item, dict) else item
            for item in load_sources_file(extra_path)
        ]
        data["sources"] = list(data.get("sources") or []) + extra_sources

    try:
        return Settings.model_validate(data)
    except ValidationError as exc:
        raise ConfigurationError(_format_validation_error(exc)) from exc


def _deep_merge(base: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
