"""Extraction of proxy configurations from arbitrary documents.

Supported inputs (auto-detected unless a format hint is given):

* plain text containing share links (``vmess://``, ``vless://``, ``trojan://``,
  ``ss://``, ``socks5://``, ``http(s)://``, ``tg://``, ``https://t.me/proxy``)
* base64 encoded subscriptions (whole document or per line, nested up to 2 levels)
* HTML pages (including Telegram ``t.me/s/<channel>`` previews)
* Clash / Clash.Meta YAML (``proxies:``)
* sing-box JSON (``outbounds``) and SIP008 JSON (``servers``)
* generic JSON lists of proxy objects (``host``/``server`` + ``port`` [+ ``secret``])
* ``ip:port`` lists when the source declares ``default_protocol``

Every candidate is parsed **and structurally validated**; invalid entries are counted
but never returned.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

import yaml

from proxyhunter.core.exceptions import (
    REJECTION_CATEGORIES,
    ConfigValidationError,
    ParseError,
    ProxyHunterError,
    UnsupportedProtocolError,
)
from proxyhunter.core.models import Protocol, ProxyConfig
from proxyhunter.core.security import parse_ip
from proxyhunter.core.utils import b64decode_text, looks_like_base64, sanitize_text
from proxyhunter.protocols.common import normalize_host, parse_bool, parse_port, split_alpn
from proxyhunter.protocols.registry import ProtocolRegistry
from proxyhunter.protocols.xray_common import normalize_network
from proxyhunter.telegram_proxy.discovery import find_telegram_links
from proxyhunter.telegram_proxy.links import MTProtoSecret

URI_RE = re.compile(r"(?i)\b(?:vmess|vless|trojan|ss|socks5h?|socks|https?)://[^\s<>\"'`\\|^{}]+")
UNSUPPORTED_URI_RE = re.compile(
    r"(?i)\b(?:ssr|hysteria2?|hy2|tuic|wireguard|wg|juicity|anytls|mieru|socks4a?)://[^\s<>\"'`\\|^{}]+"
)
_TAG_RE = re.compile(r"<[^>]{0,2000}>")
_HREF_RE = re.compile(r"""(?i)href\s*=\s*["']([^"']{1,4096})["']""")
_IP_PORT_RE = re.compile(
    r"^(?:(?P<scheme>[a-z0-9]+)://)?(?:(?P<user>[^:@\s]+):(?P<pw>[^@\s]*)@)?"
    r"(?P<host>\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.\-]+):(?P<port>\d{1,5})"
    r"(?::(?P<user2>[^:\s]+):(?P<pw2>\S+))?$"
)
_TRAILING_JUNK = ".,;:!?)]}*>"
MAX_NESTING = 2
MAX_STRUCTURED_BYTES = 8 * 1024 * 1024  # YAML/JSON documents above this are scanned as plain text
MAX_STRUCTURED_DEPTH = 64  # nesting limit for YAML documents (real subscriptions use < 10)
# Size of a YAML document once every alias is expanded (characters of scalars plus one per
# node). Aliases let a few hundred bytes describe gigabytes ("billion laughs"); documents
# that would expand beyond this are rejected before any value is looked at.
MAX_STRUCTURED_EXPANSION = 2 * MAX_STRUCTURED_BYTES
CANDIDATES_PER_CONFIG = 10  # work budget: at most this many candidates per allowed config
# Hostile structured input must never abort extraction: numbers longer than Python's
# int-conversion limit raise ValueError and deep nesting raises RecursionError.
_STRUCTURED_ERRORS = (ValueError, RecursionError)
# Plain scalars stay strings except null and merge keys ("<<"): credentials such as
# ``password: 0123`` or ``short-id: 1_000`` keep their literal text instead of becoming
# YAML 1.1 numbers, booleans or timestamps. Booleans and numbers are parsed per field.
_TEXT_SCALAR_TAGS = {"tag:yaml.org,2002:null", "tag:yaml.org,2002:merge"}


class _BoundedSafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` with depth and alias-expansion limits.

    Rejects documents nested deeper than ``MAX_STRUCTURED_DEPTH``, recursive aliases and
    documents whose alias-expanded size exceeds ``MAX_STRUCTURED_EXPANSION``.
    """

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0
        self._expanded: dict[int, int] = {}  # id(node) -> size with every alias expanded

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        is_alias = self.check_event(yaml.AliasEvent)
        self._depth += 1
        try:
            if self._depth > MAX_STRUCTURED_DEPTH:
                raise yaml.YAMLError(f"document nesting exceeds {MAX_STRUCTURED_DEPTH} levels")
            node = super().compose_node(parent, index)
        finally:
            self._depth -= 1
        if node is None:
            return node
        if is_alias:
            if id(node) not in self._expanded:  # alias to a node that is still being composed
                raise yaml.YAMLError("recursive YAML aliases are not supported")
            return node
        self._expanded[id(node)] = self._expanded_size(node)
        return node

    def _expanded_size(self, node: yaml.Node) -> int:
        if isinstance(node, yaml.ScalarNode):
            return 1 + len(node.value)
        children: list[yaml.Node] = []
        if isinstance(node, yaml.SequenceNode):
            children = list(node.value)
        elif isinstance(node, yaml.MappingNode):
            children = [item for pair in node.value for item in pair]
        size = 1 + sum(self._expanded[id(child)] for child in children)
        if size > MAX_STRUCTURED_EXPANSION:
            raise yaml.YAMLError(f"document expands to more than {MAX_STRUCTURED_EXPANSION} units")
        return size


class _TextScalarLoader(_BoundedSafeLoader):
    """:class:`_BoundedSafeLoader` that keeps plain scalars (numbers, booleans) as text."""

    yaml_implicit_resolvers = {
        first: [(tag, regexp) for tag, regexp in resolvers if tag in _TEXT_SCALAR_TAGS]
        for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }


def safe_load_yaml(text: str, *, text_scalars: bool = False) -> Any:
    """Parse untrusted YAML with the safe loader and depth / alias-expansion limits.

    Args:
        text: The document.
        text_scalars: Keep plain scalars as strings (only ``null`` and merge keys are
            resolved), so values keep their literal text.

    Raises:
        yaml.YAMLError: for invalid, too deeply nested or otherwise hostile documents.
    """
    if len(text) > MAX_STRUCTURED_BYTES:
        raise yaml.YAMLError(f"document larger than {MAX_STRUCTURED_BYTES} bytes")
    loader = _TextScalarLoader(text) if text_scalars else _BoundedSafeLoader(text)
    try:
        return loader.get_single_data()
    except _STRUCTURED_ERRORS as exc:
        raise yaml.YAMLError(f"unsafe YAML document: {type(exc).__name__}") from exc
    finally:
        loader.dispose()


@dataclass(slots=True)
class ExtractionResult:
    """Configurations and statistics produced by :class:`ConfigExtractor`."""

    configs: list[ProxyConfig] = field(default_factory=list)
    candidates: int = 0
    invalid: int = 0
    unsupported: int = 0
    truncated: bool = False
    formats: set[str] = field(default_factory=set)
    rejected: dict[str, int] = field(default_factory=dict)  # invalid candidates per category

    def merge(self, other: ExtractionResult) -> None:
        """Merge statistics and configurations from ``other``."""
        self.configs.extend(other.configs)
        self.candidates += other.candidates
        self.invalid += other.invalid
        self.unsupported += other.unsupported
        self.truncated = self.truncated or other.truncated
        self.formats |= other.formats
        for category, count in other.rejected.items():
            self.rejected[category] = self.rejected.get(category, 0) + count


class ConfigExtractor:
    """Finds, parses and validates proxy configurations in documents."""

    def __init__(self, registry: ProtocolRegistry, *, max_configs: int = 20000) -> None:
        self.registry = registry
        self.max_configs = max_configs

    # ------------------------------------------------------------------ public

    def extract(
        self,
        content: str,
        *,
        format_hint: str = "auto",
        default_protocol: Protocol | None = None,
        telegram: bool = False,
        allow_web_uris: bool = False,
    ) -> ExtractionResult:
        """Extract configurations from ``content``.

        Args:
            content: Document text.
            format_hint: ``auto`` or one of the explicit formats.
            default_protocol: Protocol for bare ``host:port`` lines.
            telegram: Mark every result as a Telegram proxy.
            allow_web_uris: Accept ``http(s)://host:port`` links even with hostnames.
        """
        state = _State(self, default_protocol, allow_web_uris)
        self._dispatch(content, format_hint, state, depth=0)
        if telegram:
            for config in state.result.configs:
                if config.protocol in {Protocol.SOCKS5, Protocol.MTPROTO}:
                    config.is_telegram = True
        return state.result

    # ---------------------------------------------------------------- dispatch

    def _dispatch(self, content: str, format_hint: str, state: _State, depth: int) -> None:
        text = content.strip().lstrip("\ufeff")
        if not text:
            return
        handlers = {
            "plain": self._extract_plain,
            "base64": self._extract_base64,
            "html": self._extract_html,
            "clash": self._extract_clash,
            "singbox": self._extract_json,
            "sip008": self._extract_json,
            "json": self._extract_json,
            "ip_port": self._extract_plain,
        }
        if format_hint != "auto" and format_hint in handlers:
            state.result.formats.add(format_hint)
            handlers[format_hint](text, state, depth)
            return
        if text[0] in "{[" and self._extract_json(text, state, depth):
            return
        if re.search(r"(?m)^proxies\s*:", text) and self._extract_clash(text, state, depth):
            return
        if looks_like_base64(text) and self._extract_base64(text, state, depth):
            return
        if re.search(r"(?i)<(?:!doctype|html|body|div|a\s|br|p>|span)", text[:20000]):
            self._extract_html(text, state, depth)
            return
        self._extract_plain(text, state, depth)

    # ----------------------------------------------------------------- formats

    def _extract_base64(self, text: str, state: _State, depth: int) -> bool:
        if depth >= MAX_NESTING:
            return False
        try:
            decoded = b64decode_text(text)
        except ValueError:
            return False
        if "://" not in decoded and "proxies" not in decoded:
            return False
        state.result.formats.add("base64")
        self._dispatch(decoded, "auto", state, depth + 1)
        return True

    def _extract_html(self, text: str, state: _State, depth: int) -> bool:
        state.result.formats.add("html")
        hrefs = [html.unescape(match) for match in _HREF_RE.findall(text)]
        stripped = html.unescape(_TAG_RE.sub("\n", text))
        self._extract_plain("\n".join([*hrefs, stripped]), state, depth)
        return True

    def _extract_plain(self, text: str, state: _State, depth: int) -> bool:
        state.result.formats.add("plain")
        for link in find_telegram_links(text):
            if not state.add_uri(link):
                return True
        for match in URI_RE.finditer(text):
            candidate = match.group(0).rstrip(_TRAILING_JUNK)
            if "&amp;" in candidate or "&#" in candidate:
                candidate = html.unescape(candidate)  # links copied from HTML into plain text
            lower = candidate.lower()
            if lower.startswith(("http://", "https://")):
                if "t.me/" in lower or "telegram.me/" in lower:
                    continue  # handled as Telegram links above
                if not _looks_like_proxy_uri(candidate, state.allow_web_uris):
                    continue
            if not state.add_uri(candidate):
                return True
        for match in UNSUPPORTED_URI_RE.finditer(text):
            state.count_unsupported(match.group(0))
        if depth < MAX_NESTING:
            for line in text.splitlines():
                line = line.strip()
                if len(line) >= 32 and looks_like_base64(line):
                    try:
                        decoded = b64decode_text(line)
                    except ValueError:
                        continue
                    if "://" in decoded:
                        self._dispatch(decoded, "auto", state, depth + 1)
        if state.default_protocol is not None:
            for line in text.splitlines():
                if not state.add_host_port(line.strip()):
                    return True
        return True

    def _extract_clash(self, text: str, state: _State, depth: int) -> bool:
        try:
            data = safe_load_yaml(text, text_scalars=True)
        except yaml.YAMLError:
            return False  # fall back to plain-text extraction
        if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
            return False
        state.result.formats.add("clash")
        for item in data["proxies"]:
            if not isinstance(item, dict):
                continue
            if not state.add_built(lambda item=item: _from_clash(item)):
                break
        return True

    def _extract_json(self, text: str, state: _State, depth: int) -> bool:
        if len(text) > MAX_STRUCTURED_BYTES:
            return False  # fall back to plain-text extraction
        try:
            data = json.loads(text)
        except _STRUCTURED_ERRORS:  # JSONDecodeError is a ValueError
            return False
        if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
            state.result.formats.add("singbox")
            for item in data["outbounds"]:
                supported = isinstance(item, dict) and item.get("type") in _SINGBOX_TYPES
                if supported and not state.add_built(lambda item=item: _from_singbox(item)):
                    break
            return True
        if isinstance(data, dict) and isinstance(data.get("servers"), list):
            state.result.formats.add("sip008")
            for item in data["servers"]:
                if isinstance(item, dict) and not state.add_built(lambda item=item: _from_sip008(item)):
                    break
            return True
        items = data if isinstance(data, list) else None
        if items is None and isinstance(data, dict):
            for key in ("proxies", "data", "items", "results", "list"):
                if isinstance(data.get(key), list):
                    items = data[key]
                    break
        if items is None:
            self._extract_plain(text, state, depth)
            return True
        state.result.formats.add("json")
        for item in items:
            if isinstance(item, str):
                self._extract_plain(item, state, depth)
            elif isinstance(item, dict):
                link = next(
                    (item[key] for key in ("uri", "url", "link", "config") if isinstance(item.get(key), str)),
                    None,
                )
                if link:
                    self._extract_plain(link, state, depth)
                elif not state.add_built(lambda item=item: _from_generic(item, state.default_protocol)):
                    break
        return True


class _State:
    """Mutable extraction state shared across recursive calls."""

    def __init__(
        self, extractor: ConfigExtractor, default_protocol: Protocol | None, allow_web_uris: bool
    ) -> None:
        self.extractor = extractor
        self.default_protocol = default_protocol
        self.allow_web_uris = allow_web_uris
        self.result = ExtractionResult()
        self.seen: set[str] = set()
        self.max_candidates = max(1000, extractor.max_configs * CANDIDATES_PER_CONFIG)

    @property
    def full(self) -> bool:
        """No more configurations or candidates may be processed for this document."""
        return (
            len(self.result.configs) >= self.extractor.max_configs
            or self.result.candidates >= self.max_candidates
        )

    def _accept(self, config: ProxyConfig) -> bool:
        if self.full:
            self.result.truncated = True
            return False
        try:
            self.extractor.registry.validate(config)
        except (ConfigValidationError, ParseError) as exc:
            self.reject(exc)
            return True
        self.result.configs.append(config)
        return True

    def reject(self, exc: BaseException) -> None:
        """Count an invalid candidate under the category of ``exc``."""
        category = getattr(exc, "category", None)
        if not isinstance(category, str) or category not in REJECTION_CATEGORIES:
            category = "type" if isinstance(exc, TypeError | AttributeError) else "malformed"
        self.result.invalid += 1
        self.result.rejected[category] = self.result.rejected.get(category, 0) + 1

    def add_uri(self, uri: str) -> bool:
        """Parse and keep ``uri``; returns ``False`` when the limit is reached."""
        if self.full:
            self.result.truncated = True
            return False
        if uri in self.seen:
            return True
        self.seen.add(uri)
        self.result.candidates += 1
        try:
            config = self.extractor.registry.parse(uri)
        except UnsupportedProtocolError:
            self.result.unsupported += 1
            return True
        except (ParseError, ConfigValidationError, ValueError) as exc:
            self.reject(exc)
            return True
        return self._accept(config)

    def count_unsupported(self, uri: str) -> None:
        """Record a link of a protocol ProxyHunter does not support."""
        if self.full:
            self.result.truncated = True
            return
        if uri not in self.seen:
            self.seen.add(uri)
            self.result.candidates += 1
            self.result.unsupported += 1

    def add_built(self, builder: Any) -> bool:
        """Build a configuration from structured data and keep it."""
        if self.full:
            self.result.truncated = True
            return False
        self.result.candidates += 1
        try:
            config = builder()
        except UnsupportedProtocolError:
            self.result.unsupported += 1
            return True
        except (ProxyHunterError, ValueError, TypeError, KeyError, AttributeError, ArithmeticError) as exc:
            self.reject(exc)
            return True
        if config is None:
            self.result.unsupported += 1
            return True
        return self._accept(config)

    def add_host_port(self, line: str) -> bool:
        """Interpret ``host:port`` lines using the source's default protocol."""
        if not line or line.startswith("#") or "://" in line:
            return True
        match = _IP_PORT_RE.match(line)
        if not match or self.default_protocol is None:
            return True
        key = f"hostport:{line}"
        if key in self.seen:
            return True
        self.seen.add(key)
        scheme = (match.group("scheme") or "").lower()
        protocol = {
            "socks5": Protocol.SOCKS5,
            "http": Protocol.HTTP,
            "https": Protocol.HTTPS,
        }.get(scheme, self.default_protocol if not scheme else None)
        if protocol is None or protocol not in {Protocol.SOCKS5, Protocol.HTTP, Protocol.HTTPS}:
            self.result.unsupported += 1
            return True
        user = match.group("user") or match.group("user2")
        password = match.group("pw") if match.group("user") else match.group("pw2")

        def build() -> ProxyConfig:
            return ProxyConfig(
                protocol=protocol,
                host=normalize_host(match.group("host")),
                port=parse_port(match.group("port")),
                username=user or None,
                password=password if user else None,
                security="tls" if protocol is Protocol.HTTPS else "none",
            )

        return self.add_built(build)


def _looks_like_proxy_uri(uri: str, allow_web_uris: bool) -> bool:
    """Accept ``http(s)://`` links only when they look like proxy endpoints."""
    match = re.match(r"(?i)^https?://(?:([^@/\s]+)@)?(\[[^\]]+\]|[^:/?#\s]+):(\d{1,5})/?(?:[?#].*)?$", uri)
    if not match:
        return False
    if "?" in uri.split("#", 1)[0] and not allow_web_uris:
        return False
    userinfo, host = match.group(1), match.group(2)
    return bool(userinfo) or parse_ip(host) is not None or allow_web_uris


# --------------------------------------------------------------------------- #
# Structured formats
# --------------------------------------------------------------------------- #

_SINGBOX_TYPES = {"vmess", "vless", "trojan", "shadowsocks", "socks", "http"}


def _get(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return default


# Structured documents are untrusted: every value is converted explicitly, so a list or
# mapping where a string belongs makes the entry invalid instead of reaching the
# configuration (or being turned into an arbitrarily large string by ``str()``).


def _text(value: Any) -> str | None:
    """Scalar value as text (``None`` for missing / empty values).

    Raises:
        ParseError: for lists, mappings and other non-scalar values.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str | int | float):
        return str(value) or None
    raise ParseError(f"expected a text value, got {type(value).__name__}", category="type")


def _label(value: Any) -> str:
    """Display name from structured data (non-scalar names are ignored, never rejected)."""
    try:
        return sanitize_text(_text(value))
    except ParseError:
        return ""


def _flag(value: Any) -> bool:
    """Boolean from structured data (``true``, ``"true"``, ``1``, ``"yes"`` ...)."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, int | float | str):
        return parse_bool(value)
    raise ParseError(f"expected a boolean, got {type(value).__name__}", category="type")


def _integer(value: Any, default: int = 0) -> int:
    """Non-negative integer from structured data (``alterId`` and similar)."""
    text = _text(value)
    if text is None:
        return default
    try:
        number = int(text.strip())
    except ValueError as exc:
        raise ParseError("expected an integer", category="type") from exc
    if number < 0:
        raise ParseError("expected a non-negative integer", category="type")
    return number


def _alpn(value: Any) -> tuple[str, ...]:
    if isinstance(value, list):
        return tuple(item for item in (_text(entry) for entry in value) if item)
    return split_alpn(_text(value))


def _host(value: Any) -> str:
    text = _text(value)
    if text is None:
        raise ParseError("missing server", category="host")
    return normalize_host(text)


def _from_clash(item: dict[str, Any]) -> ProxyConfig | None:
    proxy_type = (_text(item.get("type")) or "").lower()
    protocol_map = {
        "ss": Protocol.SHADOWSOCKS,
        "vmess": Protocol.VMESS,
        "vless": Protocol.VLESS,
        "trojan": Protocol.TROJAN,
        "socks5": Protocol.SOCKS5,
        "http": Protocol.HTTP,
    }
    protocol = protocol_map.get(proxy_type)
    if protocol is None:
        return None
    tls = _flag(item.get("tls"))
    if protocol is Protocol.HTTP and tls:
        protocol = Protocol.HTTPS
    config = ProxyConfig(
        protocol=protocol,
        host=_host(item.get("server")),
        port=parse_port(_text(item.get("port"))),
        remark=_label(item.get("name")),
        sni=_text(_get(item, "servername", "sni")),
        allow_insecure=_flag(item.get("skip-cert-verify")),
        fingerprint=_text(item.get("client-fingerprint")),
    )
    config.alpn = _alpn(item.get("alpn"))
    network = normalize_network(_text(item.get("network")) or "tcp")
    config.network = network
    ws_opts = item.get("ws-opts") or {}
    if isinstance(ws_opts, dict) and network == "ws":
        config.path = _text(ws_opts.get("path"))
        headers = ws_opts.get("headers") or {}
        if isinstance(headers, dict):
            config.host_header = _text(_get(headers, "Host", "host"))
    h2_opts = item.get("h2-opts") or {}
    if isinstance(h2_opts, dict) and network == "h2":
        config.path = _text(h2_opts.get("path"))
        hosts = h2_opts.get("host")
        if isinstance(hosts, list) and hosts:
            config.host_header = _text(hosts[0])
    grpc_opts = item.get("grpc-opts") or {}
    if isinstance(grpc_opts, dict) and network == "grpc":
        config.service_name = _text(grpc_opts.get("grpc-service-name"))
    reality = item.get("reality-opts") or {}
    reality_key = _text(reality.get("public-key")) if isinstance(reality, dict) else None

    if protocol is Protocol.SHADOWSOCKS:
        config.method = (_text(item.get("cipher")) or "").lower()
        config.password = _text(item.get("password")) or ""
        plugin = _text(item.get("plugin"))
        if plugin:
            options = item.get("plugin-opts") or {}
            config.plugin = "obfs-local" if plugin == "obfs" else plugin
            if isinstance(options, dict):
                parts = []
                for key, value in options.items():
                    name = {
                        "mode": "obfs" if plugin == "obfs" else "mode",
                        "host": "obfs-host" if plugin == "obfs" else "host",
                    }.get(str(key), str(key))
                    option = _text(value)
                    if isinstance(value, bool) and option is not None:
                        option = option.lower()
                    parts.append(f"{name}={option or ''}")
                config.plugin_opts = ";".join(parts) or None
    elif protocol is Protocol.VMESS:
        config.uuid = _text(item.get("uuid")) or ""
        config.alter_id = _integer(item.get("alterId"))
        config.method = (_text(item.get("cipher")) or "auto").lower()
        config.security = "tls" if tls else "none"
    elif protocol is Protocol.VLESS:
        config.uuid = _text(item.get("uuid")) or ""
        config.flow = _text(item.get("flow"))
        config.encryption = "none"
        if isinstance(reality, dict) and reality_key:
            config.security = "reality"
            config.reality_public_key = reality_key
            config.reality_short_id = _text(reality.get("short-id"))
        else:
            config.security = "tls" if tls else "none"
    elif protocol is Protocol.TROJAN:
        config.password = _text(item.get("password")) or ""
        config.security = "tls"
        if isinstance(reality, dict) and reality_key:
            config.security = "reality"
            config.reality_public_key = reality_key
            config.reality_short_id = _text(reality.get("short-id"))
    else:
        config.username = _text(item.get("username"))
        config.password = _text(item.get("password")) if config.username else None
        config.network = "tcp"
        if protocol is Protocol.HTTPS:
            config.security = "tls"
    return config


def _from_singbox(item: dict[str, Any]) -> ProxyConfig | None:
    proxy_type = _text(item.get("type"))
    protocol = {
        "vmess": Protocol.VMESS,
        "vless": Protocol.VLESS,
        "trojan": Protocol.TROJAN,
        "shadowsocks": Protocol.SHADOWSOCKS,
        "socks": Protocol.SOCKS5,
        "http": Protocol.HTTP,
    }.get(proxy_type or "")
    if protocol is None:
        return None
    tls = item.get("tls") or {}
    tls_enabled = isinstance(tls, dict) and _flag(tls.get("enabled"))
    if protocol is Protocol.HTTP and tls_enabled:
        protocol = Protocol.HTTPS
    config = ProxyConfig(
        protocol=protocol,
        host=_host(item.get("server")),
        port=parse_port(_text(item.get("server_port"))),
        remark=_label(item.get("tag")),
    )
    if tls_enabled:
        config.security = "tls"
        config.sni = _text(tls.get("server_name"))
        config.allow_insecure = _flag(tls.get("insecure"))
        config.alpn = _alpn(tls.get("alpn"))
        utls = tls.get("utls") or {}
        if isinstance(utls, dict) and _flag(utls.get("enabled")):
            config.fingerprint = _text(utls.get("fingerprint"))
        reality = tls.get("reality") or {}
        if isinstance(reality, dict) and _flag(reality.get("enabled")):
            config.security = "reality"
            config.reality_public_key = _text(reality.get("public_key"))
            config.reality_short_id = _text(reality.get("short_id"))
    transport = item.get("transport") or {}
    if isinstance(transport, dict) and transport.get("type"):
        config.network = normalize_network(_text(transport.get("type")) or "tcp")
        config.path = _text(transport.get("path"))
        headers = transport.get("headers") or {}
        host = transport.get("host")
        if isinstance(headers, dict) and _get(headers, "Host", "host"):
            host = _get(headers, "Host", "host")
        if isinstance(host, list):
            host = host[0] if host else None
        config.host_header = _text(host)
        config.service_name = _text(transport.get("service_name"))
    if protocol in {Protocol.VMESS, Protocol.VLESS}:
        config.uuid = _text(item.get("uuid")) or ""
    if protocol is Protocol.VMESS:
        config.method = (_text(item.get("security")) or "auto").lower()
        config.alter_id = _integer(item.get("alter_id"))
    if protocol is Protocol.VLESS:
        config.flow = _text(item.get("flow"))
        config.encryption = "none"
    if protocol is Protocol.TROJAN:
        config.password = _text(item.get("password")) or ""
    if protocol is Protocol.SHADOWSOCKS:
        config.method = (_text(item.get("method")) or "").lower()
        config.password = _text(item.get("password")) or ""
        plugin = _text(item.get("plugin"))
        if plugin:
            config.plugin = plugin
            config.plugin_opts = _text(item.get("plugin_opts"))
    if protocol in {Protocol.SOCKS5, Protocol.HTTP, Protocol.HTTPS}:
        config.username = _text(item.get("username"))
        config.password = _text(item.get("password")) if config.username else None
    return config


def _from_sip008(item: dict[str, Any]) -> ProxyConfig:
    return ProxyConfig(
        protocol=Protocol.SHADOWSOCKS,
        host=_host(item.get("server")),
        port=parse_port(_text(item.get("server_port"))),
        method=(_text(item.get("method")) or "").lower(),
        password=_text(item.get("password")) or "",
        plugin=_text(item.get("plugin")),
        plugin_opts=_text(item.get("plugin_opts")),
        remark=_label(item.get("remarks")),
    )


def _from_generic(item: dict[str, Any], default_protocol: Protocol | None) -> ProxyConfig | None:
    host = _get(item, "host", "server", "ip", "address", "addr")
    port = _get(item, "port", "server_port")
    if host is None or port is None:
        return None
    secret = _text(_get(item, "secret"))
    proxy_type = (_text(_get(item, "type", "protocol", "scheme")) or "").lower()
    if secret:
        decoded = MTProtoSecret.parse(secret)
        return ProxyConfig(
            protocol=Protocol.MTPROTO,
            host=_host(host),
            port=parse_port(_text(port)),
            secret=decoded.to_hex(),
            is_telegram=True,
            extra={
                "secret_type": decoded.kind.value,
                **({"fake_tls_domain": decoded.domain} if decoded.domain else {}),
            },
        )
    protocol = {
        "socks5": Protocol.SOCKS5,
        "socks": Protocol.SOCKS5,
        "http": Protocol.HTTP,
        "https": Protocol.HTTPS,
    }.get(proxy_type, default_protocol)
    if protocol not in {Protocol.SOCKS5, Protocol.HTTP, Protocol.HTTPS}:
        return None
    username = _text(_get(item, "user", "username", "login"))
    return ProxyConfig(
        protocol=protocol,
        host=_host(host),
        port=parse_port(_text(port)),
        username=username,
        password=(_text(_get(item, "pass", "password")) or "") if username else None,
        security="tls" if protocol is Protocol.HTTPS else "none",
    )


def iter_unique(
    configs: Iterable[ProxyConfig], registry: ProtocolRegistry
) -> Iterator[tuple[str, ProxyConfig]]:
    """Yield ``(fingerprint, config)`` pairs skipping duplicates."""
    seen: set[str] = set()
    for config in configs:
        fingerprint = registry.fingerprint(config)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        yield fingerprint, config
