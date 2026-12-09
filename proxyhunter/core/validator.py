"""Configuration validation: structure, authorization policy and DNS checks.

Validation happens in two phases:

1. :meth:`ConfigValidator.check_static` - no network activity. Structural checks of
   the protocol handler plus the endpoint authorization policy (ports, private
   address literals, local hostnames, allow/deny lists).
2. :meth:`ConfigValidator.resolve` - DNS resolution; every resolved address is
   validated and only approved addresses are returned for connecting.
"""

from __future__ import annotations

from dataclasses import dataclass

from proxyhunter.core.exceptions import (
    BlockedAddressError,
    ConfigValidationError,
    ParseError,
    SecurityPolicyError,
)
from proxyhunter.core.models import ProxyConfig
from proxyhunter.core.security import EndpointPolicy, parse_ip, resolve_host
from proxyhunter.protocols.registry import ProtocolRegistry


@dataclass(frozen=True, slots=True)
class PolicyVerdict:
    """Result of static validation."""

    ok: bool
    reason: str | None = None
    kind: str | None = None  # "invalid" (structure) or "policy" (authorization)


class ConfigValidator:
    """Applies structural and authorization checks to configurations."""

    def __init__(self, registry: ProtocolRegistry, policy: EndpointPolicy) -> None:
        self.registry = registry
        self.policy = policy

    def check_static(self, config: ProxyConfig) -> PolicyVerdict:
        """Validate without any network access."""
        try:
            self.registry.validate(config)
        except (ConfigValidationError, ParseError, ValueError) as exc:
            return PolicyVerdict(False, f"invalid configuration: {exc}", "invalid")
        try:
            self.policy.check_port(config.port)
            self.policy.check_host(config.host)
        except SecurityPolicyError as exc:
            return PolicyVerdict(False, f"blocked by policy: {exc}", "policy")
        return PolicyVerdict(True)

    async def resolve(
        self,
        config: ProxyConfig,
        *,
        timeout: float,
        prefer_ipv4: bool = True,
        max_addresses: int = 2,
    ) -> list[str]:
        """Resolve the configuration host to policy-approved addresses.

        Raises:
            SecurityPolicyError: if no resolved address is permitted.
            OSError: on DNS failure.
        """
        addresses = await resolve_host(
            config.host,
            config.port,
            self.policy.network_policy,
            timeout=timeout,
            prefer_ipv4=prefer_ipv4,
            max_addresses=max_addresses * 2,
        )
        hostname = None if parse_ip(config.host) is not None else config.host
        approved: list[str] = []
        last_error: SecurityPolicyError | None = None
        for address in addresses:
            try:
                self.policy.check_address(address, hostname=hostname)
            except SecurityPolicyError as exc:
                last_error = exc
                continue
            approved.append(address)
        if not approved:
            raise BlockedAddressError(str(last_error) if last_error else "no permitted addresses")
        return approved[:max_addresses]
