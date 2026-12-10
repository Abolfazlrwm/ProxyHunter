"""Fixture-driven checks for gRPC, XHTTP, uTLS fingerprints, MTProto and SOCKS5 links.

``tests/fixtures/protocol_links.json`` lists synthetic links with their expected outcome. Each
entry separates the verification levels documented in docs/protocol-support.md:

* *parsed* - ``parse_error`` entries must fail parsing (with the given error category);
* *structurally valid* - ``invalid`` entries parse but fail structural validation;
* *checkable depth* - for valid entries ``max_level`` is the strongest level a successful
  connectivity check can report (``protocol`` = a request travelled through the proxy;
  ``tls`` / ``tcp`` = only the outer layers were verified);
* ``parsed`` fields are checked on the parsed link, ``preserved`` fields must also survive a
  round trip through the canonical published share link (a ``tg://socks`` link is published
  as ``socks5://`` in socks5.txt; the Telegram flag lives in the database);
* ``policy: blocked`` endpoints are refused by the default security policy before any test.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from proxyhunter.core.config import Settings
from proxyhunter.core.exceptions import ConfigValidationError, ParseError
from proxyhunter.core.models import ValidationLevel
from proxyhunter.core.security import EndpointPolicy
from proxyhunter.core.validator import ConfigValidator
from proxyhunter.protocols.base import Capability
from proxyhunter.protocols.registry import ProtocolRegistry, create_default_registry

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "protocol_links.json"
ENTRIES: list[dict[str, Any]] = json.loads(FIXTURE.read_text(encoding="utf-8"))["links"]
MAX_LEVEL = {
    Capability.FULL: ValidationLevel.PROTOCOL,
    Capability.TLS: ValidationLevel.TLS,
    Capability.TCP: ValidationLevel.TCP,
}


def by_kind(kind: str) -> list[Any]:
    return [pytest.param(entry, id=entry["id"]) for entry in ENTRIES if kind in entry]


@pytest.fixture(scope="module")
def registry() -> ProtocolRegistry:
    return create_default_registry()


def test_fixture_covers_every_family() -> None:
    families = {entry["family"] for entry in ENTRIES}
    assert families == {"grpc", "xhttp", "utls", "mtproto", "socks5"}
    for family in families:
        kinds = {
            key
            for entry in ENTRIES
            if entry["family"] == family
            for key in ("max_level", "parse_error", "invalid")
            if key in entry
        }
        assert "max_level" in kinds and kinds & {"parse_error", "invalid"}, family  # valid and invalid cases


@pytest.mark.parametrize("entry", by_kind("parse_error"))
def test_unparsable_links(registry: ProtocolRegistry, entry: dict[str, Any]) -> None:
    with pytest.raises(ParseError) as raised:
        registry.parse(entry["link"])
    assert raised.value.category == entry["parse_error"]


@pytest.mark.parametrize("entry", by_kind("invalid"))
def test_parsed_but_structurally_invalid(registry: ProtocolRegistry, entry: dict[str, Any]) -> None:
    config = registry.parse(entry["link"])  # parsed ...
    with pytest.raises(ConfigValidationError, match=entry["invalid"]):
        registry.validate(config)  # ... but not structurally valid: never tested or published


@pytest.mark.parametrize("entry", by_kind("max_level"))
def test_valid_links_and_their_verification_depth(registry: ProtocolRegistry, entry: dict[str, Any]) -> None:
    config = registry.parse(entry["link"])
    registry.validate(config)
    assert config.protocol.value == entry["protocol"]
    capability = registry.handler(config.protocol).capability(config)
    assert MAX_LEVEL[capability.capability].value == entry["max_level"], capability.reason
    if entry["max_level"] != ValidationLevel.PROTOCOL.value:
        assert capability.reason  # partial verification is always explained

    for field, expected in entry.get("parsed", {}).items():
        assert getattr(config, field) == expected, field
    published = registry.parse(registry.to_uri(config))
    assert registry.fingerprint(published) == registry.fingerprint(config)
    for field, expected in entry.get("preserved", {}).items():
        assert getattr(config, field) == expected, field
        assert getattr(published, field) == expected, f"{field} lost in the published link"


@pytest.mark.parametrize("entry", by_kind("policy"))
def test_endpoints_refused_by_the_default_policy(registry: ProtocolRegistry, entry: dict[str, Any]) -> None:
    settings = Settings()
    validator = ConfigValidator(
        registry, EndpointPolicy.from_settings(settings.security, settings.testing.policy)
    )
    verdict = validator.check_static(registry.parse(entry["link"]))
    assert not verdict.ok and verdict.kind == "policy", verdict


def test_utls_fingerprint_is_a_client_setting_not_an_identity(registry: ProtocolRegistry) -> None:
    """Links that differ only in ``fp`` describe the same server: they are de-duplicated."""
    base = "vless://c0a8e3f1-5b6d-4e2a-9f7c-1d2e3f4a5b6c@192.0.2.60:443?encryption=none&security=tls&sni=a.example"
    variants = {
        registry.fingerprint(registry.parse(f"{base}&fp={fp}")) for fp in ("chrome", "firefox", "ios")
    }
    assert variants == {registry.fingerprint(registry.parse(base))}
