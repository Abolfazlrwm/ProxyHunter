"""Refuse hosted active checks without an explicit, small, operator-authorized scope."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from urllib.parse import urlsplit


class ScopeError(ValueError):
    """Safe for workflow logs: messages must never contain endpoint data."""


def check_scope(raw: str, target: str) -> None:
    try:
        if not raw or len(raw) > 8192:
            raise ValueError
        hosts = json.loads(raw)
        if not isinstance(hosts, list) or not 1 <= len(hosts) <= 128:
            raise ValueError
        for host in hosts:
            if not isinstance(host, str) or "/" in host or "%" in host:
                raise ValueError
            ip = ipaddress.ip_address(host)
            if not ip.is_global or ip.is_multicast or ip.is_reserved:
                raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise ScopeError(
            "Set PROXYHUNTER_AUTHORIZED_ENDPOINTS to a JSON list of authorized public IPs."
        ) from None
    try:
        url = urlsplit(target)
        host = url.hostname or ""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            labels = host.lower().split(".")
            if (
                len(labels) < 2
                or len(host) > 253
                or not labels[-1].isalpha()
                or labels[-1] in {"local", "localhost", "internal", "lan", "home", "arpa"}
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
            ):
                raise ValueError from None
        else:
            if not address.is_global or address.is_reserved or address.is_multicast or "%" in host:
                raise ValueError
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or url.port not in (None, 443)
            or "\\" in target
            or not target.isascii()
            or any(ord(c) < 33 or ord(c) == 127 for c in target)
        ):
            raise ValueError
    except ValueError:
        raise ScopeError("Set PROXYHUNTER_AUTHORIZED_TEST_URL to an approved HTTPS test endpoint.") from None


if __name__ == "__main__":
    try:
        check_scope(
            os.environ.get("PROXYHUNTER__TESTING__POLICY__ENDPOINT_ALLOWLIST", ""),
            os.environ.get("PROXYHUNTER__TESTING__TEST_URL", ""),
        )
    except ScopeError as exc:
        raise SystemExit(str(exc)) from None
