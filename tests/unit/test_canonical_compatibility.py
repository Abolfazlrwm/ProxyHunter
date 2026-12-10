"""Canonical serialization is a durable database interface, not an optimization detail."""

import hashlib
import json
from urllib.parse import quote

from hypothesis import given
from hypothesis import strategies as st

from proxyhunter.protocols.common import encode_query
from proxyhunter.protocols.registry import ProtocolRegistry


@given(st.dictionaries(st.text(max_size=20), st.text(max_size=25), max_size=10))
def test_query_bytes_match_standard_library(values: dict[str, str]) -> None:
    expected = "&".join(
        f"{quote(k, safe='')}={quote(values[k], safe='')}" for k in sorted(values) if values[k]
    )
    assert encode_query(values) == expected


def test_fingerprint_bytes_match_existing_records(registry: ProtocolRegistry) -> None:
    config = registry.parse("socks5://user:fixture@example.org:1080")
    identity = registry.handler(config.protocol).identity(config)
    canonical = json.dumps([config.protocol.value, *[str(v) for v in identity]], ensure_ascii=False).encode()
    assert registry.fingerprint(config) == hashlib.sha256(canonical).hexdigest()
