"""Property-based tests (Hypothesis) for parsers, extraction, redaction and the network policy.

These complement the example-based tests: every property is checked against hundreds of
generated inputs per run (``HYPOTHESIS_PROFILE=thorough`` raises that to thousands).
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import string
from typing import Any

import yaml
from hypothesis import assume, given
from hypothesis import strategies as st

from proxyhunter.core.config import SecuritySettings
from proxyhunter.core.exceptions import ConfigValidationError, ParseError, SecurityPolicyError
from proxyhunter.core.extractor import ConfigExtractor
from proxyhunter.core.models import Protocol, ProxyConfig
from proxyhunter.core.redaction import redact
from proxyhunter.core.security import NetworkPolicy, UrlPolicy, classify_address
from proxyhunter.core.utils import b64decode_any, b64encode_text, sanitize_text
from proxyhunter.protocols.registry import create_default_registry
from proxyhunter.telegram_proxy.links import MTProtoSecret

REGISTRY = create_default_registry()
EXTRACTOR = ConfigExtractor(REGISTRY, max_configs=200)
EXPECTED_PARSE_ERRORS = (ParseError, ConfigValidationError)

# --------------------------------------------------------------------------- #
# Strategies
# --------------------------------------------------------------------------- #

# Arbitrary JSON/YAML-like values: what a hostile or sloppy subscription may contain.
SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**70), max_value=2**70),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=16),
    st.sampled_from(
        ["1.1.1.1", "a.example", "443", "tls", "ws", "grpc", "/p", "auto", "aes-256-gcm", "true"]
    ),
)
VALUES = st.recursive(
    SCALARS,
    lambda children: (
        st.lists(children, max_size=3) | st.dictionaries(st.text(max_size=6), children, max_size=3)
    ),
    max_leaves=6,
)


def entries(required: dict[str, st.SearchStrategy[Any]], optional_keys: list[str]) -> st.SearchStrategy[Any]:
    return st.fixed_dictionaries(
        required, optional={key: VALUES for key in optional_keys if key not in required}
    )


CLASH_ENTRY = entries(
    {
        "type": st.sampled_from(["ss", "vmess", "vless", "trojan", "socks5", "http"]),
        "server": st.one_of(st.just("1.1.1.1"), VALUES),
        "port": st.one_of(st.just(443), VALUES),
    },
    [
        "name",
        "uuid",
        "password",
        "cipher",
        "tls",
        "servername",
        "sni",
        "skip-cert-verify",
        "client-fingerprint",
        "alpn",
        "network",
        "ws-opts",
        "h2-opts",
        "grpc-opts",
        "reality-opts",
        "plugin",
        "plugin-opts",
        "alterId",
        "flow",
        "username",
    ],
)
SINGBOX_ENTRY = entries(
    {
        "type": st.sampled_from(["vmess", "vless", "trojan", "shadowsocks", "socks", "http"]),
        "server": st.one_of(st.just("1.1.1.1"), VALUES),
        "server_port": st.one_of(st.just(443), VALUES),
    },
    [
        "tag",
        "tls",
        "transport",
        "uuid",
        "security",
        "alter_id",
        "flow",
        "password",
        "method",
        "plugin",
        "plugin_opts",
        "username",
    ],
)
SIP008_ENTRY = entries(
    {"server": st.one_of(st.just("1.1.1.1"), VALUES), "server_port": st.one_of(st.just(8388), VALUES)},
    ["method", "password", "plugin", "plugin_opts", "remarks"],
)
GENERIC_ENTRY = entries(
    {},
    ["host", "server", "ip", "port", "server_port", "secret", "type", "user", "username", "pass", "password"],
)

HOSTS = st.one_of(
    st.ip_addresses(v=4).map(str),
    st.ip_addresses(v=6).map(str),
    st.from_regex(r"\A[a-z][a-z0-9-]{0,10}[a-z0-9]\.(?:example|test|org)\Z"),
)
# Credentials full of URI delimiters and non-ASCII characters (percent-encoding edge cases).
TRICKY_TEXT = st.text(
    alphabet=st.sampled_from([*"abcXYZ019:@/?#&=%+ -_.~!$'()*,;[]", "\u00e9", "\u06cc", "\U0001f600"]),
    min_size=1,
    max_size=24,
)
# "Q7" never occurs in generated hosts, paths or UUIDs, so a credential found in a redacted
# message really is the credential and not a coincidental substring.
SECRET_TEXT = st.text(alphabet=string.ascii_letters + string.digits, min_size=8, max_size=24).map(
    lambda value: "Q7" + value
)
DOMAINS = st.from_regex(r"\A[a-z][a-z0-9-]{0,10}\.example\Z")
PATHS = st.one_of(st.none(), TRICKY_TEXT.map(lambda value: "/" + value))
ALPNS = st.lists(st.sampled_from(["h2", "http/1.1", "h3"]), unique=True, max_size=3).map(tuple)


@st.composite
def proxy_configs(draw: st.DrawFn, credentials: st.SearchStrategy[str] = TRICKY_TEXT) -> ProxyConfig:
    """Structurally plausible configurations for every protocol."""
    protocol = draw(st.sampled_from(list(Protocol)))
    config = ProxyConfig(
        protocol=protocol,
        host=draw(HOSTS),
        port=draw(st.integers(1, 65535)),
        remark=draw(st.one_of(st.just(""), TRICKY_TEXT)),
    )
    if protocol in (Protocol.VMESS, Protocol.VLESS):
        config.uuid = str(draw(st.uuids()))
        config.network = draw(st.sampled_from(["tcp", "ws", "grpc", "httpupgrade", "h2"]))
        config.security = draw(st.sampled_from(["none", "tls"]))
        if config.network in ("ws", "httpupgrade", "h2"):
            config.path = draw(PATHS)
            config.host_header = draw(st.one_of(st.none(), DOMAINS))
        if config.network == "grpc":
            config.service_name = draw(st.one_of(st.none(), st.from_regex(r"\A[A-Za-z0-9_]{1,10}\Z")))
        if config.security == "tls":
            config.sni = draw(st.one_of(st.none(), DOMAINS))
            config.alpn = draw(ALPNS)
            config.fingerprint = draw(st.one_of(st.none(), st.sampled_from(["chrome", "firefox"])))
            config.allow_insecure = draw(st.booleans())
        if protocol is Protocol.VMESS:
            config.method = draw(
                st.sampled_from(["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"])
            )
            config.alter_id = draw(st.sampled_from([0, 64]))
        else:
            config.encryption = "none"
            if config.security == "tls" and config.network == "tcp":
                config.flow = draw(st.one_of(st.none(), st.just("xtls-rprx-vision")))
    elif protocol is Protocol.TROJAN:
        config.password = draw(credentials)
        config.security = "tls"
        config.network = draw(st.sampled_from(["tcp", "ws", "grpc"]))
        config.path = draw(PATHS) if config.network == "ws" else None
        config.sni = draw(st.one_of(st.none(), DOMAINS))
        config.alpn = draw(ALPNS)
        config.allow_insecure = draw(st.booleans())
    elif protocol is Protocol.SHADOWSOCKS:
        config.method = draw(
            st.sampled_from(
                ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm"]
            )
        )
        config.password = draw(credentials)
    elif protocol in (Protocol.SOCKS5, Protocol.HTTP, Protocol.HTTPS):
        if draw(st.booleans()):
            config.username = draw(credentials)
            config.password = draw(credentials)
        if protocol is Protocol.HTTPS:
            config.security = "tls"
    else:  # MTProto
        key = draw(st.binary(min_size=16, max_size=16)).hex()
        kind = draw(st.sampled_from(["simple", "secure", "fake-tls"]))
        domain = draw(DOMAINS).encode().hex()
        config.secret = {"simple": key, "secure": "dd" + key, "fake-tls": "ee" + key + domain}[kind]
        config.is_telegram = True
        config.remark = ""
    return config


def assert_renderable(config: ProxyConfig) -> None:
    """Every extracted configuration can be rendered, hashed and parsed back identically."""
    uri = REGISTRY.to_uri(config)
    again = REGISTRY.parse_and_validate(uri)
    assert REGISTRY.fingerprint(again) == REGISTRY.fingerprint(config)
    assert not again.type_errors()


# --------------------------------------------------------------------------- #
# Extraction never fails on hostile input
# --------------------------------------------------------------------------- #


@given(st.text(max_size=400))
def test_extract_never_raises_on_arbitrary_text(document: str) -> None:
    result = EXTRACTOR.extract(document)
    assert result.candidates >= len(result.configs)
    for config in result.configs:
        assert_renderable(config)


@given(
    st.sampled_from(
        [
            "vmess://",
            "vless://",
            "trojan://",
            "ss://",
            "socks5://",
            "http://",
            "tg://proxy?",
            "https://t.me/socks?",
        ]
    ),
    st.text(
        alphabet=st.sampled_from([*"abcdef0123456789:@/?#&=%.-_[]+~!$'()*,;ABC ", "\u00e9"]), max_size=120
    ),
)
def test_share_link_parsing_raises_only_parse_errors(prefix: str, body: str) -> None:
    try:
        config = REGISTRY.parse_and_validate(prefix + body)
    except EXPECTED_PARSE_ERRORS:
        return
    assert_renderable(config)


@given(st.lists(CLASH_ENTRY, min_size=1, max_size=4))
def test_clash_documents_with_arbitrary_values(items: list[dict[str, Any]]) -> None:
    document = yaml.safe_dump({"proxies": items}, allow_unicode=True)
    result = EXTRACTOR.extract(document)
    assert result.candidates == len(items) and len(result.configs) <= len(items)
    for config in result.configs:
        assert_renderable(config)


@given(st.lists(SINGBOX_ENTRY, min_size=1, max_size=4))
def test_singbox_documents_with_arbitrary_values(items: list[dict[str, Any]]) -> None:
    result = EXTRACTOR.extract(json.dumps({"outbounds": items}))
    for config in result.configs:
        assert_renderable(config)


@given(st.lists(SIP008_ENTRY, min_size=1, max_size=4))
def test_sip008_documents_with_arbitrary_values(items: list[dict[str, Any]]) -> None:
    result = EXTRACTOR.extract(json.dumps({"servers": items}))
    for config in result.configs:
        assert_renderable(config)


@given(st.lists(GENERIC_ENTRY, min_size=1, max_size=4))
def test_generic_json_documents_with_arbitrary_values(items: list[dict[str, Any]]) -> None:
    result = EXTRACTOR.extract(json.dumps(items))
    for config in result.configs:
        assert_renderable(config)


# --------------------------------------------------------------------------- #
# Share links: canonical form is stable
# --------------------------------------------------------------------------- #


@given(proxy_configs())
def test_share_link_round_trip_is_stable(config: ProxyConfig) -> None:
    try:
        REGISTRY.validate(config)
    except EXPECTED_PARSE_ERRORS:
        assume(False)
    # the first parse normalises (sanitised remark, stripped values) ...
    normalised = REGISTRY.parse_and_validate(REGISTRY.to_uri(config))
    uri = REGISTRY.to_uri(normalised)
    again = REGISTRY.parse_and_validate(uri)
    # ... after which rendering and parsing are exact inverses
    assert REGISTRY.to_uri(again) == uri
    assert REGISTRY.fingerprint(again) == REGISTRY.fingerprint(normalised)
    for field in dataclasses.fields(ProxyConfig):
        assert getattr(again, field.name) == getattr(normalised, field.name), field.name
    # credentials survive the round trip byte for byte, whatever characters they contain
    for name in ("uuid", "password", "username", "secret"):
        assert getattr(normalised, name) == getattr(config, name), name


@given(proxy_configs(credentials=SECRET_TEXT))
def test_redaction_hides_credentials_of_any_share_link(config: ProxyConfig) -> None:
    try:
        REGISTRY.validate(config)
    except EXPECTED_PARSE_ERRORS:
        assume(False)
    uri = REGISTRY.to_uri(dataclasses.replace(config, remark=""))  # remarks are public labels
    message = redact(f"connection to {uri} failed (retrying)")
    for name in ("uuid", "password", "username", "secret"):
        value = getattr(config, name)
        if value:
            assert value not in message, name


def test_type_check_covers_every_configuration_field() -> None:
    config = ProxyConfig(protocol=Protocol.TROJAN, host="example.org", port=443, password="pw")
    assert config.type_errors() == []
    checked = set()
    for field in dataclasses.fields(ProxyConfig):
        broken = dataclasses.replace(config, **{field.name: ["not", "scalar"]})
        if broken.type_errors() == [field.name]:
            checked.add(field.name)
    assert checked == {field.name for field in dataclasses.fields(ProxyConfig)}
    assert dataclasses.replace(config, port=True).type_errors() == ["port"]  # bool is not a port


# --------------------------------------------------------------------------- #
# Network policy and URL validation
# --------------------------------------------------------------------------- #

DEFAULT_POLICY = NetworkPolicy()


@given(st.ip_addresses())
def test_default_policy_only_allows_global_addresses(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> None:
    allowed = DEFAULT_POLICY.is_ip_allowed(str(ip))
    assert allowed == (classify_address(ip) is None)
    if allowed:
        assert ip.is_global
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            assert ip.ipv4_mapped.is_global


@given(st.ip_addresses(v=4))
def test_ipv4_mapped_and_nat64_forms_share_the_ipv4_verdict(ip: ipaddress.IPv4Address) -> None:
    mapped = ipaddress.IPv6Address(f"::ffff:{ip}")
    nat64 = ipaddress.IPv6Address(int(ipaddress.IPv6Address("64:ff9b::")) + int(ip))
    verdict = DEFAULT_POLICY.is_ip_allowed(ip)
    if not verdict:  # an embedded non-public IPv4 address is never reachable through IPv6 forms
        assert not DEFAULT_POLICY.is_ip_allowed(mapped)
        assert not DEFAULT_POLICY.is_ip_allowed(nat64)


URL_POLICY = UrlPolicy.from_settings(SecuritySettings(source_allowlist=["example.org"]))


@given(
    st.one_of(
        st.text(max_size=80),
        st.builds(
            lambda scheme, middle, tail: f"{scheme}://{middle}{tail}",
            st.sampled_from(["http", "https", "ftp", "file", "HTTPS", "javascript"]),
            st.text(
                alphabet=st.sampled_from([*"exampl.org@:[]%1279-_\\/#?", "\u3002", "\uff0e", "\u0661"]),
                max_size=40,
            ),
            st.sampled_from(["", "/", "/x?y=1", "#f"]),
        ),
    )
)
def test_url_policy_rejects_cleanly_and_accepts_only_allowlisted_hosts(url: str) -> None:
    try:
        validated = URL_POLICY.validate(url)
    except SecurityPolicyError:
        return
    assert validated.scheme in {"http", "https"}
    assert validated.host == "example.org" or validated.host.endswith(".example.org")
    assert validated.port in {80, 443}


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


@given(st.text(max_size=200))
def test_base64_text_round_trip(value: str) -> None:
    for urlsafe in (False, True):
        for padding in (False, True):
            encoded = b64encode_text(value, urlsafe=urlsafe, padding=padding)
            if value:
                assert b64decode_any(encoded).decode("utf-8") == value


@given(st.text(max_size=300), st.integers(min_value=2, max_value=200))
def test_sanitize_text_is_bounded_clean_and_idempotent(value: str, max_length: int) -> None:
    cleaned = sanitize_text(value, max_length=max_length)
    assert len(cleaned) <= max_length
    assert not any(ord(char) < 32 or 0x7F <= ord(char) <= 0x9F for char in cleaned)
    assert cleaned == cleaned.strip()
    assert sanitize_text(cleaned, max_length=max_length) == cleaned


@given(st.one_of(st.text(max_size=80), st.binary(max_size=60).map(lambda raw: raw.hex())))
def test_mtproto_secret_parsing_raises_only_parse_errors(value: str) -> None:
    try:
        secret = MTProtoSecret.parse(value)
    except ParseError:
        return
    assert len(secret.key) == 16
    assert MTProtoSecret.parse(secret.to_hex()) == secret
