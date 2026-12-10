"""SSRF protection, address policies, URL validation and safe DNS resolution.

Design rules:

* Private, loopback, link-local, multicast, reserved, CGNAT, documentation and
  benchmark ranges are blocked by default (configurable for lab environments).
* IPv6 addresses embedding IPv4 addresses (IPv4-mapped, 6to4, Teredo, NAT64) are
  checked against the embedded IPv4 address as well.
* DNS rebinding protection: hostnames are resolved **once**, every resolved address
  is validated, and connections are made to the validated IP literal. Nothing is
  re-resolved between the check and the connection (the aiohttp resolver used for
  source collection applies the same rule inside the connector).
* Source URLs must use http(s), contain no embedded credentials, use an allowed
  port and - when the allowlist is enforced - belong to an allowlisted domain.
"""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from yarl import URL

from proxyhunter.core.config import SecuritySettings, TestingPolicy
from proxyhunter.core.exceptions import BlockedAddressError, SecurityPolicyError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK = ipaddress.ip_network("198.18.0.0/15")
_EXTRA_BLOCKED: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    _CGNAT,
    _BENCHMARK,
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("100::/64"),
)

_FORBIDDEN_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".lan",
    ".home",
    ".corp",
    ".home.arpa",
    ".localdomain",
)


def parse_ip(value: str) -> IPAddress | None:
    """Parse an IP literal (brackets and IPv6 zone IDs are rejected) or return ``None``."""
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def classify_address(ip: IPAddress) -> str | None:
    """Return why ``ip`` is non-public (``"private"``, ``"loopback"``...) or ``None``."""
    if isinstance(ip, ipaddress.IPv6Address):
        embedded: IPAddress | None = None
        if ip.ipv4_mapped is not None:
            embedded = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            embedded = ip.sixtofour
        elif ip.teredo is not None:
            embedded = ip.teredo[1]
        elif ip in _NAT64 or ip in _NAT64_LOCAL:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            reason = classify_address(embedded)
            if reason:
                return f"embedded-{reason}"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip in _CGNAT:
        return "shared-cgnat"
    if ip in _BENCHMARK:
        return "benchmark"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    if any(ip in net for net in _EXTRA_BLOCKED if net.version == ip.version):
        return "special-purpose"
    if not ip.is_global:
        return "non-global"
    return None


@dataclass(slots=True)
class NetworkPolicy:
    """Decides which IP addresses may be contacted."""

    allow_private: bool = False
    allowed_networks: list[IPNetwork] = field(default_factory=list)
    blocked_networks: list[IPNetwork] = field(default_factory=list)

    @classmethod
    def from_settings(cls, settings: SecuritySettings) -> NetworkPolicy:
        """Build a policy from :class:`SecuritySettings`."""
        return cls(
            allow_private=settings.allow_private_addresses,
            allowed_networks=[ipaddress.ip_network(n, strict=False) for n in settings.allowed_networks],
            blocked_networks=[ipaddress.ip_network(n, strict=False) for n in settings.blocked_networks],
        )

    def check_ip(self, value: str | IPAddress) -> IPAddress:
        """Validate ``value`` and return the parsed address.

        Raises:
            BlockedAddressError: when the address is not permitted.
        """
        ip = parse_ip(value) if isinstance(value, str) else value
        if ip is None:
            raise BlockedAddressError(f"invalid IP address: {value!r}")
        if any(ip in net for net in self.blocked_networks if net.version == ip.version):
            raise BlockedAddressError(f"address {ip} is in a blocked network")
        if any(ip in net for net in self.allowed_networks if net.version == ip.version):
            return ip
        reason = classify_address(ip)
        if reason is None:
            return ip
        if self.allow_private and reason not in {"unspecified", "multicast"}:
            return ip
        raise BlockedAddressError(f"address {ip} is not public ({reason})")

    def is_ip_allowed(self, value: str | IPAddress) -> bool:
        """Boolean form of :meth:`check_ip`."""
        try:
            self.check_ip(value)
        except BlockedAddressError:
            return False
        return True


@functools.lru_cache(maxsize=8192)  # pure function; hosts and SNIs repeat across thousands of configs
def normalize_hostname(host: str) -> str:
    """Lowercase, strip brackets/trailing dot and IDNA-encode a hostname.

    Raises:
        SecurityPolicyError: if the hostname is syntactically invalid.
    """
    value = host.strip().strip("[]").rstrip(".").lower()
    if not value:
        raise SecurityPolicyError("empty hostname")
    if parse_ip(value) is not None:
        return str(parse_ip(value))
    try:
        encoded = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SecurityPolicyError(f"invalid hostname {host!r}") from exc
    if len(encoded) > 253:
        raise SecurityPolicyError("hostname too long")
    for label in encoded.split("."):
        if not label or len(label) > 63:
            raise SecurityPolicyError(f"invalid hostname {host!r}")
        if not all(ch.isalnum() or ch in "-_" for ch in label):
            raise SecurityPolicyError(f"invalid hostname {host!r}")
        if label.startswith("-") or label.endswith("-"):
            raise SecurityPolicyError(f"invalid hostname {host!r}")
    return encoded


def check_hostname_safety(hostname: str, *, allow_private: bool) -> None:
    """Reject hostnames that obviously target local or internal resources."""
    if allow_private:
        return
    name = hostname.lower()
    if name == "localhost" or name.endswith(_FORBIDDEN_HOST_SUFFIXES):
        raise SecurityPolicyError(f"hostname {hostname!r} targets a local/internal namespace")
    if "." not in name and parse_ip(name) is None:
        raise SecurityPolicyError(f"single-label hostname {hostname!r} is not allowed")


def domain_matches(host: str, patterns: Iterable[str]) -> bool:
    """Return ``True`` if ``host`` equals or is a subdomain of any pattern."""
    host = host.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.lower().lstrip("*.").rstrip(".")
        if pattern and (host == pattern or host.endswith("." + pattern)):
            return True
    return False


@dataclass(slots=True)
class ValidatedURL:
    """Result of URL validation."""

    url: str
    scheme: str
    host: str
    port: int


class UrlPolicy:
    """Validates outbound source URLs (scheme, credentials, port, allowlist, SSRF)."""

    def __init__(
        self,
        network_policy: NetworkPolicy,
        *,
        allowlist: Iterable[str] = (),
        enforce_allowlist: bool = True,
        allowed_ports: Iterable[int] = (80, 443),
        allowed_schemes: Iterable[str] = ("http", "https"),
    ) -> None:
        self.network_policy = network_policy
        self.allowlist = [item.lower() for item in allowlist]
        self.enforce_allowlist = enforce_allowlist
        self.allowed_ports = set(allowed_ports)
        self.allowed_schemes = {scheme.lower() for scheme in allowed_schemes}

    @classmethod
    def from_settings(cls, settings: SecuritySettings) -> UrlPolicy:
        """Build a URL policy from :class:`SecuritySettings`."""
        return cls(
            NetworkPolicy.from_settings(settings),
            allowlist=settings.source_allowlist,
            enforce_allowlist=settings.enforce_source_allowlist,
            allowed_ports=settings.allowed_source_ports,
        )

    def validate(self, url: str) -> ValidatedURL:
        """Validate ``url`` and return its normalised components.

        Raises:
            SecurityPolicyError: if the URL violates the policy.
        """
        if not isinstance(url, str) or len(url) > 4096:
            raise SecurityPolicyError("URL must be a string of at most 4096 characters")
        if any(ch in url for ch in "\r\n\t\x00"):
            raise SecurityPolicyError("URL contains control characters")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise SecurityPolicyError(f"malformed URL: {exc}") from exc
        scheme = parts.scheme.lower()
        if scheme not in self.allowed_schemes:
            raise SecurityPolicyError(f"URL scheme {scheme!r} is not allowed")
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            raise SecurityPolicyError("URLs with embedded credentials are not allowed")
        if not parts.hostname:
            raise SecurityPolicyError("URL has no host")
        host = normalize_hostname(parts.hostname)
        effective_port = port or (443 if scheme == "https" else 80)
        if self.allowed_ports and effective_port not in self.allowed_ports:
            raise SecurityPolicyError(f"port {effective_port} is not in allowed_source_ports")
        ip = parse_ip(host)
        if ip is not None:
            self.network_policy.check_ip(ip)
        else:
            check_hostname_safety(host, allow_private=self.network_policy.allow_private)
        if self.enforce_allowlist and not domain_matches(host, self.allowlist):
            raise SecurityPolicyError(
                f"host {host!r} is not in security.source_allowlist; add it to the allowlist "
                "or disable security.enforce_source_allowlist"
            )
        _require_same_target(url, host, effective_port)
        return ValidatedURL(url=url, scheme=scheme, host=host, port=effective_port)


def _require_same_target(url: str, host: str, port: int) -> None:
    """Reject URLs that the HTTP client (aiohttp / yarl) would parse differently.

    The policy is evaluated on ``urllib.parse`` results while requests are made by yarl;
    any disagreement about host or port (or a URL yarl refuses) is treated as an attack
    on the parser rather than guessed at.
    """
    try:
        target = URL(url)
        raw_host = target.raw_host
        target_port = target.port
    except (ValueError, TypeError) as exc:
        raise SecurityPolicyError("URL is not accepted by the HTTP client") from exc
    if not raw_host:
        raise SecurityPolicyError("URL has no host for the HTTP client")
    try:
        client_host = normalize_hostname(raw_host)
    except SecurityPolicyError as exc:
        raise SecurityPolicyError("URL host is ambiguous between parsers") from exc
    if client_host != host or target_port != port:
        raise SecurityPolicyError("URL host or port is ambiguous between parsers")


async def resolve_host(
    host: str,
    port: int,
    policy: NetworkPolicy,
    *,
    timeout: float = 5.0,
    prefer_ipv4: bool = True,
    max_addresses: int = 4,
) -> list[str]:
    """Resolve ``host`` and return only policy-approved IP addresses.

    The returned addresses must be used directly for connecting; this is what
    provides DNS-rebinding protection.

    Raises:
        BlockedAddressError: if every resolved address is forbidden.
        OSError: on DNS failure or timeout.
    """
    literal = parse_ip(host)
    if literal is not None:
        policy.check_ip(literal)
        return [str(literal)]
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP),
            timeout=timeout,
        )
    except TimeoutError as exc:
        raise OSError(f"DNS resolution timed out for {host}") from exc
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for {host}: {exc.strerror or exc}") from exc

    addresses: list[str] = []
    blocked: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        address = str(sockaddr[0]).split("%", 1)[0]
        if address in addresses or address in blocked:
            continue
        if policy.is_ip_allowed(address):
            addresses.append(address)
        else:
            blocked.append(address)
    if not addresses:
        if blocked:
            raise BlockedAddressError(f"{host} resolves only to non-public addresses")
        raise OSError(f"no addresses found for {host}")
    if prefer_ipv4:
        addresses.sort(key=lambda item: ":" in item)
    return addresses[:max_addresses]


class EndpointPolicy:
    """Authorization policy for proxy endpoints contacted during connectivity tests."""

    def __init__(self, network_policy: NetworkPolicy, testing_policy: TestingPolicy) -> None:
        self.network_policy = network_policy
        self.literal_endpoints_only = testing_policy.literal_endpoints_only
        self.allowed_ports = set(testing_policy.allowed_ports)
        self.blocked_ports = set(testing_policy.blocked_ports)
        self._allow_domains, self._allow_networks = _split_rules(testing_policy.endpoint_allowlist)
        self._deny_domains, self._deny_networks = _split_rules(testing_policy.endpoint_denylist)

    @classmethod
    def from_settings(cls, security: SecuritySettings, testing_policy: TestingPolicy) -> EndpointPolicy:
        """Build an endpoint policy from settings."""
        return cls(NetworkPolicy.from_settings(security), testing_policy)

    def check_port(self, port: int) -> None:
        """Raise :class:`SecurityPolicyError` if ``port`` may not be contacted."""
        if not 1 <= port <= 65535:
            raise SecurityPolicyError(f"port {port} is out of range")
        if port in self.blocked_ports:
            raise SecurityPolicyError(f"port {port} is blocked by testing.policy.blocked_ports")
        if self.allowed_ports and port not in self.allowed_ports:
            raise SecurityPolicyError(f"port {port} is not in testing.policy.allowed_ports")

    def check_host(self, host: str) -> None:
        """Validate a configuration host before any network activity."""
        ip = parse_ip(host)
        if ip is not None:
            self.check_address(str(ip))
            return
        if self.literal_endpoints_only:
            raise SecurityPolicyError("hosted endpoint scope requires an IP literal")
        normalized = normalize_hostname(host)
        check_hostname_safety(normalized, allow_private=self.network_policy.allow_private)
        if domain_matches(normalized, self._deny_domains):
            raise SecurityPolicyError(f"host {normalized} is in testing.policy.endpoint_denylist")
        if (
            (self._allow_domains or self._allow_networks)
            and not domain_matches(normalized, self._allow_domains)
            and not self._allow_networks
        ):
            raise SecurityPolicyError(f"host {normalized} is not in testing.policy.endpoint_allowlist")

    def check_address(self, address: str, *, hostname: str | None = None) -> None:
        """Validate a resolved address against network and endpoint rules."""
        ip = self.network_policy.check_ip(address)
        if any(ip in net for net in self._deny_networks if net.version == ip.version):
            raise SecurityPolicyError(f"address {ip} is in testing.policy.endpoint_denylist")
        if self._allow_domains or self._allow_networks:
            by_domain = hostname is not None and domain_matches(hostname, self._allow_domains)
            by_network = any(ip in net for net in self._allow_networks if net.version == ip.version)
            if not (by_domain or by_network):
                raise SecurityPolicyError(f"address {ip} is not in testing.policy.endpoint_allowlist")


def _split_rules(rules: Iterable[str]) -> tuple[list[str], list[IPNetwork]]:
    domains: list[str] = []
    networks: list[IPNetwork] = []
    for rule in rules:
        rule = rule.strip()
        if not rule:
            continue
        try:
            networks.append(ipaddress.ip_network(rule, strict=False))
        except ValueError:
            domains.append(rule.lower().lstrip("*.").rstrip("."))
    return domains, networks
