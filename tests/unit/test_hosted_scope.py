"""Hosted validation must not run on an implicit or broad destination scope."""

import json

import pytest

from scripts.check_hosted_scope import ScopeError, check_scope


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "[]",
        "[null]",
        "0",
        "[true]",
        '["0.0.0.0/0"]',
        '["::/0"]',
        '["127.0.0.1"]',
        '["224.0.0.1"]',
        '["*.example.org"]',
    ],
)
def test_refuse_implicit_or_unbounded_scope(raw: str) -> None:
    with pytest.raises(ScopeError, match="AUTHORIZED_ENDPOINTS"):
        check_scope(raw, "https://probe.example.org/check")


@pytest.mark.parametrize(
    "target",
    [
        "",
        "http://probe.example.org/check",
        "https://probe.example.org/?private-marker",
        "https://user@probe.example.org/",
        "https://probe.example.org:80/",
    ],
)
def test_control_probe_is_required_and_errors_are_redacted(target: str) -> None:
    with pytest.raises(ScopeError, match="AUTHORIZED_TEST_URL") as caught:
        check_scope(json.dumps(["8.8.8.8"]), target)
    assert "private-marker" not in str(caught.value)


def test_narrow_scope_can_be_validated_offline() -> None:
    # Syntax validation only: no resolver, socket or HTTP client is called.
    check_scope(json.dumps(["8.8.8.8", "2606:4700:4700::1111"]), "https://probe.example.org/check")


@pytest.mark.parametrize(
    "host", ["localhost", "127.0.0.1", "[::1]", "service.internal", "2130706433", "127.1"]
)
def test_control_target_must_be_public(host: str) -> None:
    with pytest.raises(ScopeError, match="AUTHORIZED_TEST_URL"):
        check_scope(json.dumps(["8.8.8.8"]), f"https://{host}/approved")
