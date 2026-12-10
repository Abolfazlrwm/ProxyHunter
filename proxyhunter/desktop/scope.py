"""Fail-closed authorization scope for active endpoint tests.

Active validation connects to third-party servers, so the desktop application only
tests endpoints the user has *explicitly* declared as authorized:

* public IP addresses, public CIDR ranges (at most /16 for IPv4, /32 for IPv6) or
  domain names (a domain also covers its subdomains);
* an HTTPS test URL that is fetched *through* each proxy for end-to-end verification;
* an explicit confirmation that the user is permitted to test these endpoints.

Candidates are filtered against the scope **before** any DNS lookup or connection:
IP literals must fall inside an authorized network and hostnames must match an authorized
domain. The resulting core :class:`~proxyhunter.core.config.TestingPolicy` repeats the
check at resolution and dial time (and refuses hostnames entirely when only IP rules are
configured), so the core tester is never run with an open "any public endpoint" policy.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from proxyhunter.core.security import domain_matches, parse_ip

MAX_SCOPE_ENTRIES = 1024
MIN_IPV4_PREFIX = 16
MIN_IPV6_PREFIX = 32
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_SUFFIXES = ("local", "localhost", "internal", "lan", "home", "arpa", "corp", "intranet", "test")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(ValueError):
    """The authorization scope is missing or invalid (messages are safe to display)."""


def _is_public(network: IPNetwork) -> bool:
    return bool(
        network.is_global
        and not network.is_multicast
        and not network.is_reserved
        and not network.is_unspecified
        and not network.is_loopback
        and not network.is_link_local
        and not network.is_private
    )


def _parse_network(entry: str) -> IPNetwork | None:
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None
    if "/" in entry:
        minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
        if network.prefixlen < minimum:
            raise ScopeError(f"{entry} is too broad: authorize at most a /{minimum} range per entry")
    if not _is_public(network):
        raise ScopeError(f"{entry} is not a public address range")
    return network


def _parse_domain(entry: str) -> str:
    value = entry.lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScopeError(f"{entry!r} is not a valid domain name") from None
    labels = value.split(".")
    if (
        len(labels) < 2
        or len(value) > 253
        or not labels[-1].isalpha()
        or labels[-1] in _FORBIDDEN_SUFFIXES
        or any(not _LABEL.match(label) for label in labels)
    ):
        raise ScopeError(f"{entry!r} is not a valid public domain name")
    return value


def validate_test_url(url: str) -> str:
    """Return ``url`` if it is an acceptable HTTPS test endpoint, else raise :class:`ScopeError`."""
    value = url.strip()
    message = "The test URL must be a plain https:// address on a public host (no credentials or query)."
    if not value or len(value) > 2048 or not value.isascii() or "\\" in value:
        raise ScopeError(message)
    if any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise ScopeError(message)
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise ScopeError(message) from None
    host = parts.hostname or ""
    if (
        parts.scheme != "https"
        or not host
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
        or port not in (None, 443)
    ):
        raise ScopeError(message)
    ip = parse_ip(host)
    if ip is not None:
        if not _is_public(ipaddress.ip_network(ip)):
            raise ScopeError(message)
    else:
        _parse_domain(host)
    return value


@dataclass(frozen=True, slots=True)
class AuthorizedScope:
    """A validated set of endpoints the user is allowed to test."""

    networks: tuple[IPNetwork, ...] = ()
    domains: tuple[str, ...] = ()
    test_url: str = ""
    expected_status: tuple[int, ...] = field(default=(200, 204))
    lab: bool = False  # local lab: loopback only, local imports only

    @property
    def rules(self) -> list[str]:
        """Rules in the format of ``testing.policy.endpoint_allowlist``."""
        return [str(network) for network in self.networks] + list(self.domains)

    @property
    def ip_only(self) -> bool:
        return not self.domains

    def allows_host(self, host: str) -> bool:
        """Static (pre-DNS) check of a configuration host against the scope."""
        ip = parse_ip(host)
        if ip is not None:
            return any(ip in network for network in self.networks if network.version == ip.version)
        if not self.domains:
            return False
        return domain_matches(host.strip().strip("[]").lower(), self.domains)

    def filter_hosts(self, hosts: Iterable[str]) -> list[str]:
        return [host for host in hosts if self.allows_host(host)]


def parse_scope(
    entries: Sequence[str],
    test_url: str,
    *,
    confirmed: bool,
    expected_status: Sequence[int] = (200, 204),
) -> AuthorizedScope:
    """Validate the user's authorization settings.

    Raises:
        ScopeError: with a user-facing explanation when testing must stay disabled.
    """
    if not confirmed:
        raise ScopeError(
            "Active testing is disabled. Confirm in Settings that you are authorized to test "
            "the listed endpoints."
        )
    cleaned = [entry.strip() for entry in entries if entry and entry.strip()]
    if not cleaned:
        raise ScopeError(
            "Active testing is disabled. Add the IP addresses, ranges or domains you are "
            "authorized to test in Settings."
        )
    if len(cleaned) > MAX_SCOPE_ENTRIES:
        raise ScopeError(f"At most {MAX_SCOPE_ENTRIES} authorized endpoints are supported.")
    networks: list[IPNetwork] = []
    domains: list[str] = []
    for entry in cleaned:
        if "%" in entry or " " in entry:
            raise ScopeError(f"{entry!r} is not a valid address, range or domain")
        network = _parse_network(entry)
        if network is not None:
            networks.append(network)
        else:
            domains.append(_parse_domain(entry))
    statuses = tuple(sorted({int(code) for code in expected_status if 100 <= int(code) <= 599}))
    if not statuses:
        raise ScopeError("At least one expected HTTP status code (100-599) is required.")
    return AuthorizedScope(
        networks=tuple(dict.fromkeys(networks)),
        domains=tuple(dict.fromkeys(domains)),
        test_url=validate_test_url(test_url),
        expected_status=statuses,
    )


LAB_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.1/32"),
    ipaddress.ip_network("::1/128"),
)


def lab_scope(test_url: str, *, expected_status: Sequence[int] = (200, 204)) -> AuthorizedScope:
    """Scope of the local lab mode: proxy servers on this computer only (127.0.0.1 and ::1).

    Only IP literals match (``localhost`` is never resolved). The service additionally limits
    lab tests to configurations imported from local files, so a public list can never make
    the application connect to services on the user's own machine.
    """
    statuses = tuple(sorted({int(code) for code in expected_status if 100 <= int(code) <= 599}))
    if not statuses:
        raise ScopeError("At least one expected HTTP status code (100-599) is required.")
    return AuthorizedScope(
        networks=LAB_NETWORKS,
        domains=(),
        test_url=validate_test_url(test_url),
        expected_status=statuses,
        lab=True,
    )
