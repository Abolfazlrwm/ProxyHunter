"""The authorization scope must fail closed for anything not explicitly and safely authorized."""

from __future__ import annotations

import pytest

from proxyhunter.desktop.scope import ScopeError, parse_scope, validate_test_url

URL = "https://check.example.net/"


def test_requires_confirmation_entries_and_url() -> None:
    with pytest.raises(ScopeError, match="Confirm"):
        parse_scope(["8.8.8.8"], URL, confirmed=False)
    with pytest.raises(ScopeError, match="Add the IP"):
        parse_scope([], URL, confirmed=True)
    with pytest.raises(ScopeError, match="test URL"):
        parse_scope(["8.8.8.8"], "", confirmed=True)


@pytest.mark.parametrize(
    "entry",
    [
        "10.0.0.1",
        "192.168.1.0/24",
        "127.0.0.1",
        "::1",
        "fe80::1",
        "169.254.169.254",
        "100.64.0.1",
        "198.51.100.7",  # documentation range
        "224.0.0.1",
        "0.0.0.0",
        "0.0.0.0/0",
        "8.0.0.0/8",  # too broad
        "2001:4860::/16",  # too broad
        "localhost",
        "intranet.local",
        "printer.lan",
        "single",
        "bad_domain.example.com",
        "fe80::1%eth0",
        "8.8.8.8 1.1.1.1",
    ],
)
def test_rejects_private_broad_or_malformed_entries(entry: str) -> None:
    with pytest.raises(ScopeError):
        parse_scope([entry], URL, confirmed=True)


def test_accepts_public_addresses_ranges_and_domains() -> None:
    scope = parse_scope(
        ["8.8.8.8", "1.1.0.0/16", "2606:4700::/32", "*.Example.NET.", "example.org", "8.8.8.8"],
        URL,
        confirmed=True,
        expected_status=[204, 200, 999],
    )
    assert scope.rules == ["8.8.8.8/32", "1.1.0.0/16", "2606:4700::/32", "example.net", "example.org"]
    assert scope.expected_status == (200, 204)
    assert not scope.ip_only


def test_static_host_filter_never_needs_dns() -> None:
    scope = parse_scope(["1.1.0.0/16", "example.net"], URL, confirmed=True)
    assert scope.allows_host("1.1.2.3")
    assert not scope.allows_host("1.2.0.1")
    assert scope.allows_host("node.example.net")
    assert scope.allows_host("EXAMPLE.net")
    assert not scope.allows_host("example.net.attacker.com")
    assert not scope.allows_host("notexample.net")
    ip_only = parse_scope(["1.1.1.1"], URL, confirmed=True)
    assert ip_only.ip_only
    assert not ip_only.allows_host("one.one.one.one")  # hostnames are refused when only IPs are authorized


@pytest.mark.parametrize(
    "url",
    [
        "http://check.example.net/",
        "https://user:pass@check.example.net/",
        "https://check.example.net/?token=1",
        "https://check.example.net/#x",
        "https://check.example.net:8443/",
        "https://127.0.0.1/",
        "https://10.1.1.1/",
        "https://localhost/",
        "https://check.example.net\\@evil.com/",
        "https://exa mple.com/",
        "https://\u00e9xample.com/",
        "javascript:alert(1)",
    ],
)
def test_rejects_unsafe_test_urls(url: str) -> None:
    with pytest.raises(ScopeError):
        validate_test_url(url)


def test_accepts_plain_https_test_url() -> None:
    assert (
        validate_test_url(" https://check.example.net/generate_204 ")
        == "https://check.example.net/generate_204"
    )
    assert validate_test_url("https://1.1.1.1/") == "https://1.1.1.1/"
