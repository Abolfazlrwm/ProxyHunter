from __future__ import annotations

import socket

import pytest

from proxyhunter.core.config import SecuritySettings, TestingPolicy
from proxyhunter.core.exceptions import BlockedAddressError, SecurityPolicyError
from proxyhunter.core.security import (
    EndpointPolicy,
    NetworkPolicy,
    UrlPolicy,
    classify_address,
    domain_matches,
    normalize_hostname,
    parse_ip,
    resolve_host,
)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",  # CGNAT
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "198.18.0.1",
        "192.0.2.10",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:10.0.0.1",
        "2002:0a00:0001::1",  # 6to4 embedding 10.0.0.1
        "64:ff9b::a00:1",  # NAT64 embedding 10.0.0.1
        "2001:db8::1",
    ],
)
def test_non_public_addresses_are_blocked(address: str) -> None:
    ip = parse_ip(address)
    assert ip is not None
    assert classify_address(ip) is not None
    with pytest.raises(BlockedAddressError):
        NetworkPolicy().check_ip(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "149.154.167.51", "2001:4860:4860::8888"])
def test_public_addresses_are_allowed(address: str) -> None:
    assert NetworkPolicy().is_ip_allowed(address)


def test_allow_private_still_blocks_unspecified_and_multicast() -> None:
    policy = NetworkPolicy(allow_private=True)
    assert policy.is_ip_allowed("10.0.0.1")
    assert policy.is_ip_allowed("127.0.0.1")
    assert not policy.is_ip_allowed("0.0.0.0")
    assert not policy.is_ip_allowed("224.0.0.1")


def test_allowed_and_blocked_networks_precedence() -> None:
    policy = NetworkPolicy.from_settings(
        SecuritySettings(allowed_networks=["10.5.0.0/16"], blocked_networks=["10.5.1.0/24", "1.1.1.0/24"])
    )
    assert policy.is_ip_allowed("10.5.2.3")
    assert not policy.is_ip_allowed("10.5.1.3")
    assert not policy.is_ip_allowed("1.1.1.1")
    assert policy.is_ip_allowed("8.8.8.8")


def test_parse_ip_rejects_zone_ids_and_hostnames() -> None:
    assert parse_ip("fe80::1%eth0") is None
    assert parse_ip("example.com") is None
    assert str(parse_ip("[::1]")) == "::1"


def test_normalize_hostname() -> None:
    assert normalize_hostname("Example.COM.") == "example.com"
    assert normalize_hostname("bücher.example") == "xn--bcher-kva.example"
    with pytest.raises(SecurityPolicyError):
        normalize_hostname("bad host")
    with pytest.raises(SecurityPolicyError):
        normalize_hostname("-leading.example")
    # results are cached (hosts repeat across thousands of configurations); errors are not
    for _ in range(2):
        with pytest.raises(SecurityPolicyError):
            normalize_hostname("bad host")
    assert normalize_hostname("Example.COM.") == "example.com"
    assert normalize_hostname.cache_info().hits >= 1


def test_domain_matching() -> None:
    assert domain_matches("raw.githubusercontent.com", ["githubusercontent.com"])
    assert domain_matches("t.me", ["t.me"])
    assert not domain_matches("evilgithub.com", ["github.com"])
    assert domain_matches("api.github.com", ["*.github.com"])


@pytest.fixture
def url_policy() -> UrlPolicy:
    return UrlPolicy.from_settings(SecuritySettings())


def test_url_policy_accepts_allowlisted_url(url_policy: UrlPolicy) -> None:
    result = url_policy.validate("https://raw.githubusercontent.com/owner/repo/main/list.txt")
    assert result.host == "raw.githubusercontent.com"
    assert result.port == 443


@pytest.mark.parametrize(
    "url",
    [
        "ftp://github.com/file",
        "file:///etc/passwd",
        "https://user:pass@github.com/x",
        "https://example.org/list.txt",  # not allowlisted
        "https://github.com:22/x",  # port not allowed
        "http://127.0.0.1/x",
        "http://[::1]/x",
        "http://169.254.169.254/latest/meta-data",
        "https://github.com/a\r\nInjected: 1",
        "https:///nohost",
    ],
)
def test_url_policy_rejections(url_policy: UrlPolicy, url: str) -> None:
    with pytest.raises(SecurityPolicyError):
        url_policy.validate(url)


def test_url_policy_blocks_local_hostnames_when_allowlist_disabled() -> None:
    policy = UrlPolicy.from_settings(SecuritySettings(enforce_source_allowlist=False))
    for url in ("http://localhost/x", "http://router/x", "http://printer.local/x", "http://db.internal/x"):
        with pytest.raises(SecurityPolicyError):
            policy.validate(url)
    assert policy.validate("https://example.org/list.txt").host == "example.org"


async def test_resolve_host_filters_rebinding_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    loop = asyncio.get_running_loop()

    async def fake_getaddrinfo(host: str, port: int, **_: object) -> list[tuple]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
        ]

    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
    addresses = await resolve_host("mixed.example", 443, NetworkPolicy())
    assert addresses == ["93.184.216.34"]


async def test_resolve_host_all_private_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    loop = asyncio.get_running_loop()

    async def fake_getaddrinfo(host: str, port: int, **_: object) -> list[tuple]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(loop, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(BlockedAddressError):
        await resolve_host("rebind.example", 443, NetworkPolicy())


async def test_resolve_literal() -> None:
    assert await resolve_host("8.8.8.8", 53, NetworkPolicy()) == ["8.8.8.8"]
    with pytest.raises(BlockedAddressError):
        await resolve_host("192.168.0.1", 53, NetworkPolicy())


def test_endpoint_policy_ports_and_lists() -> None:
    policy = EndpointPolicy(
        NetworkPolicy(),
        TestingPolicy(blocked_ports=[25], endpoint_denylist=["bad.example", "203.0.113.0/24"]),
    )
    policy.check_port(443)
    with pytest.raises(SecurityPolicyError):
        policy.check_port(25)
    with pytest.raises(SecurityPolicyError):
        policy.check_port(70000)
    with pytest.raises(SecurityPolicyError):
        policy.check_host("x.bad.example")
    with pytest.raises(SecurityPolicyError):
        policy.check_host("localhost")
    policy.check_host("good.example")

    restricted = EndpointPolicy(
        NetworkPolicy(), TestingPolicy(allowed_ports=[443], endpoint_allowlist=["allowed.example"])
    )
    with pytest.raises(SecurityPolicyError):
        restricted.check_port(8443)
    restricted.check_host("cdn.allowed.example")
    with pytest.raises(SecurityPolicyError):
        restricted.check_host("other.example")

    by_network = EndpointPolicy(NetworkPolicy(), TestingPolicy(endpoint_allowlist=["8.8.8.0/24"]))
    by_network.check_address("8.8.8.8", hostname="dns.example")
    with pytest.raises(SecurityPolicyError):
        by_network.check_address("1.1.1.1", hostname="dns.example")


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org\\@evil.com/",  # backslash before userinfo
        "http://example.org%2F@evil.com/",
        "http://evil.com#@example.org/",
        "http://evil.com?@example.org/",
        "http://example.org:80@evil.com/",
        "http://[::ffff:127.0.0.1]/",
        "http://0x7f.0.0.1/",
        "http://2130706433/",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://ex%61mple.org/",
        "http://example.org%00.evil.com/",
        "http://[fe80::1%25eth0]/",
        "http://sub.example.org.evil.com/",
        "http://example.org\u200b/",  # zero-width space: urllib/IDNA drop it, yarl refuses the URL
        "http://exa\u00admple.org/",  # soft hyphen, same
        "http:\\\\example.org\\",
        "//example.org/",
    ],
)
def test_url_policy_rejects_parser_confusion(url: str) -> None:
    policy = UrlPolicy.from_settings(SecuritySettings(source_allowlist=["example.org"]))
    with pytest.raises(SecurityPolicyError):
        policy.validate(url)


@pytest.mark.parametrize(
    ("url", "host", "port"),
    [
        ("HTTP://EXAMPLE.ORG/x", "example.org", 80),
        ("http://example.org./", "example.org", 80),
        ("https://example.org:0443/", "example.org", 443),
        ("http://example\u3002org/", "example.org", 80),  # ideographic full stop is a label separator
        ("http://bücher.example.org/", "xn--bcher-kva.example.org", 80),
    ],
)
def test_url_policy_and_http_client_agree_on_the_target(url: str, host: str, port: int) -> None:
    from yarl import URL

    policy = UrlPolicy.from_settings(SecuritySettings(source_allowlist=["example.org"]))
    validated = policy.validate(url)
    assert (validated.host, validated.port) == (host, port)
    assert (URL(url).raw_host or "").rstrip(".") == host and URL(url).port == port
