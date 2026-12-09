from __future__ import annotations

import io
import json
import logging

from proxyhunter.core.logging import configure_logging, get_logger
from proxyhunter.core.redaction import describe_exception, redact, safe_endpoint, safe_url

UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
SECRET = "ee" + "a" * 32 + "676f6f676c652e636f6d"


def test_redacts_share_links_and_secrets() -> None:
    text = (
        f"vless://{UUID}@example.com:443?security=tls#x "
        "vmess://eyJhZGQiOiJ4In0= "
        "trojan://hunter2@1.2.3.4:443 "
        "socks5://alice:wonderland@5.6.7.8:1080 "
        f"tg://proxy?server=1.2.3.4&port=443&secret={SECRET} "
        "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123 "
        'Authorization: Bearer abcdefghijklmnop "password": "s3cret"'
    )
    cleaned = redact(text)
    for leaked in (
        UUID,
        "eyJhZGQiOiJ4In0",
        "hunter2",
        "wonderland",
        SECRET,
        "ghp_ABCDEFGHIJ",
        "abcdefghijklmnop",
        "s3cret",
    ):
        assert leaked not in cleaned
    assert "example.com:443" in cleaned
    assert "1.2.3.4" in cleaned


def test_safe_endpoint() -> None:
    assert safe_endpoint(f"vless://{UUID}@example.com:443?x=1") == "vless://example.com:443"
    assert safe_endpoint("vmess://eyJhIjoxfQ==").startswith("vmess://***")
    assert "secret" not in safe_endpoint(f"tg://proxy?server=x&port=1&secret={SECRET}")
    assert safe_endpoint("ss://abc@[2001:db8::1]:8388") == "ss://[2001:db8::1]:8388"


def test_safe_url_keeps_only_scheme_and_authority() -> None:
    assert safe_url("https://example.com/sub/t0ken?key=value") == "https://example.com/…"
    assert safe_url("HTTP://Example.com:8080") == "http://example.com:8080/"
    assert safe_url("https://[2001:db8::1]:8443/x") == "https://[2001:db8::1]:8443/…"
    assert safe_url("not a url") == "unparseable-url://***"
    assert safe_url("https://example.com:99999/x") == "unparseable-url://***"


def test_describe_exception_is_redacted_and_bounded() -> None:
    message = describe_exception(ValueError(f"bad config vless://{UUID}@h:1 " + "x" * 500))
    assert UUID not in message
    assert message.startswith("ValueError:")
    assert len(message) <= 300
    assert describe_exception(TimeoutError()) == "TimeoutError: operation timed out"


def test_json_logging_redacts_fields_and_messages() -> None:
    stream = io.StringIO()
    configure_logging("DEBUG", "json", stream=stream)
    try:
        log = get_logger("proxyhunter.test")
        log.info("checking", uri=f"vless://{UUID}@example.com:443", count=3)
        logging.getLogger("thirdparty").warning("leak %s", f"secret={SECRET}")
    finally:
        configure_logging("WARNING", "console")
    lines = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert lines[0]["event"] == "checking"
    assert lines[0]["count"] == 3
    assert UUID not in stream.getvalue()
    assert SECRET not in stream.getvalue()
    assert lines[1]["logger"] == "thirdparty"


def test_console_logging_format() -> None:
    stream = io.StringIO()
    configure_logging("INFO", "console", stream=stream)
    try:
        get_logger("proxyhunter.console").bind(run="r1").info(
            "source.collected", configs=10, source="demo source"
        )
    finally:
        configure_logging("WARNING", "console")
    output = stream.getvalue()
    assert "source.collected" in output
    assert "configs=10" in output
    assert 'source="demo source"' in output
    assert "run=r1" in output
