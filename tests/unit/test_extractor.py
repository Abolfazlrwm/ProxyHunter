from __future__ import annotations

import base64
import json

import pytest
import yaml

from proxyhunter.core.extractor import MAX_STRUCTURED_DEPTH, ConfigExtractor, safe_load_yaml
from proxyhunter.core.models import Protocol
from proxyhunter.protocols.registry import ProtocolRegistry

UUID = "a3482e88-686a-4a58-8126-99c9df64b7bf"
SS = "ss://" + base64.urlsafe_b64encode(b"aes-128-gcm:pw").decode().rstrip("=") + "@1.2.3.4:8388#ss"
VLESS = f"vless://{UUID}@5.6.7.8:443?security=tls&type=ws&sni=a.example&path=%2Fws#v"
TROJAN = "trojan://secret@example.org:443?sni=example.org#t"


@pytest.fixture
def extractor(registry: ProtocolRegistry) -> ConfigExtractor:
    return ConfigExtractor(registry, max_configs=1000)


def protocols(result: object) -> list[str]:
    return sorted(config.protocol.value for config in result.configs)  # type: ignore[attr-defined]


def test_plain_text_with_noise(extractor: ConfigExtractor) -> None:
    text = f"""
    Join our channel! {VLESS}
    Another: {TROJAN}, and {SS}.
    docs: https://github.com/owner/repo and http://example.com/page
    proxy: http://9.9.9.9:8080 broken: vless://nouser
    unsupported: hysteria2://pw@1.1.1.1:443 ssr://abc
    """
    result = extractor.extract(text)
    assert protocols(result) == ["http", "shadowsocks", "trojan", "vless"]
    assert result.unsupported == 2
    assert result.invalid == 1


def test_html_entities_in_plain_text(extractor: ConfigExtractor) -> None:
    escaped = VLESS.replace("&", "&amp;")
    result = extractor.extract(escaped)
    assert len(result.configs) == 1
    assert result.configs[0].sni == "a.example"


def test_base64_subscription(extractor: ConfigExtractor) -> None:
    blob = base64.b64encode("\n".join([VLESS, TROJAN, SS]).encode()).decode()
    result = extractor.extract(blob)
    assert "base64" in result.formats
    assert protocols(result) == ["shadowsocks", "trojan", "vless"]


def test_nested_base64_lines(extractor: ConfigExtractor) -> None:
    line = base64.b64encode(f"{VLESS}\n{TROJAN}".encode()).decode()
    result = extractor.extract(f"# header\n{line}\n{SS}\n")
    assert protocols(result) == ["shadowsocks", "trojan", "vless"]


def test_html_page_with_telegram_links(extractor: ConfigExtractor) -> None:
    secret = "dd0123456789abcdef0123456789abcdef"
    page = f"""
    <html><body>
      <div class="tgme_widget_message_text">New proxy:<br/>
        <a href="https://t.me/proxy?server=1.2.3.4&amp;port=443&amp;secret={secret}">Connect</a><br/>
        <code>{VLESS.replace("&", "&amp;")}</code><code>{TROJAN}</code>
      </div>
    </body></html>
    """
    result = extractor.extract(page)
    assert "html" in result.formats
    assert protocols(result) == ["mtproto", "trojan", "vless"]
    mtproto = next(c for c in result.configs if c.protocol is Protocol.MTPROTO)
    assert mtproto.is_telegram


def test_clash_yaml(extractor: ConfigExtractor) -> None:
    clash = f"""
proxies:
  - {{name: "ss node", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw,
      plugin: obfs, plugin-opts: {{mode: http, host: bing.com}}}}
  - name: vmess-ws
    type: vmess
    server: v.example.com
    port: 443
    uuid: {UUID}
    alterId: 0
    cipher: auto
    tls: true
    servername: v.example.com
    network: ws
    ws-opts: {{path: /ray, headers: {{Host: cdn.example.com}}}}
  - {{name: vless-reality, type: vless, server: 5.6.7.8, port: 443, uuid: {UUID}, network: tcp, tls: true,
      servername: www.apple.com, flow: xtls-rprx-vision, client-fingerprint: chrome,
      reality-opts: {{public-key: SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc, short-id: ab12}}}}
  - {{name: trojan, type: trojan, server: t.example.com, port: 443, password: pw, sni: t.example.com}}
  - {{name: socks, type: socks5, server: 9.9.9.9, port: 1080, username: u, password: p}}
  - {{name: https, type: http, server: h.example.com, port: 443, tls: true}}
  - {{name: hy, type: hysteria2, server: 1.1.1.1, port: 443, password: x}}
"""
    result = extractor.extract(clash)
    assert "clash" in result.formats
    assert protocols(result) == ["https", "shadowsocks", "socks5", "trojan", "vless", "vmess"]
    assert result.unsupported == 1
    ss = next(c for c in result.configs if c.protocol is Protocol.SHADOWSOCKS)
    assert ss.plugin == "obfs-local" and ss.plugin_opts == "obfs=http;obfs-host=bing.com"
    vmess = next(c for c in result.configs if c.protocol is Protocol.VMESS)
    assert (vmess.path, vmess.host_header, vmess.security) == ("/ray", "cdn.example.com", "tls")
    vless = next(c for c in result.configs if c.protocol is Protocol.VLESS)
    assert vless.security == "reality" and vless.reality_short_id == "ab12"


def test_singbox_and_sip008(extractor: ConfigExtractor) -> None:
    singbox = {
        "outbounds": [
            {
                "type": "vless",
                "tag": "sb",
                "server": "s.example.com",
                "server_port": 443,
                "uuid": UUID,
                "tls": {"enabled": True, "server_name": "s.example.com"},
                "transport": {"type": "ws", "path": "/x", "headers": {"Host": "cdn.example"}},
            },
            {
                "type": "shadowsocks",
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "aes-128-gcm",
                "password": "pw",
            },
            {"type": "direct", "tag": "direct"},
        ]
    }
    result = extractor.extract(json.dumps(singbox))
    assert protocols(result) == ["shadowsocks", "vless"]
    vless = next(c for c in result.configs if c.protocol is Protocol.VLESS)
    assert (vless.network, vless.host_header, vless.security) == ("ws", "cdn.example", "tls")

    sip008 = {
        "version": 1,
        "servers": [
            {
                "server": "1.2.3.4",
                "server_port": 8388,
                "method": "chacha20-ietf-poly1305",
                "password": "pw",
                "remarks": "r",
            }
        ],
    }
    result = extractor.extract(json.dumps(sip008))
    assert protocols(result) == ["shadowsocks"]


def test_generic_json_lists(extractor: ConfigExtractor) -> None:
    data = [
        {"host": "1.2.3.4", "port": 443, "secret": "dd0123456789abcdef0123456789abcdef"},
        {"server": "5.6.7.8", "port": 1080, "type": "socks5", "user": "u", "pass": "p"},
        {"uri": TROJAN},
        "just text " + SS,
    ]
    result = extractor.extract(json.dumps(data))
    assert protocols(result) == ["mtproto", "shadowsocks", "socks5", "trojan"]


def test_ip_port_lists(extractor: ConfigExtractor) -> None:
    text = "1.2.3.4:1080\nuser:pw@5.6.7.8:1081\n9.9.9.9:1082:alice:secret\n# comment\nnot-a-proxy\n10.0.0.1:99999\n"
    result = extractor.extract(text, format_hint="ip_port", default_protocol=Protocol.SOCKS5)
    assert protocols(result) == ["socks5", "socks5", "socks5"]
    creds = {(c.host, c.username, c.password) for c in result.configs}
    assert ("5.6.7.8", "user", "pw") in creds and ("9.9.9.9", "alice", "secret") in creds
    assert result.invalid == 1  # port out of range
    untagged = extractor.extract("1.2.3.4:1080")
    assert untagged.configs == []


def test_limits_and_telegram_flag(registry: ProtocolRegistry) -> None:
    lines = "\n".join(f"socks5://1.2.3.{i}:1080" for i in range(1, 50))
    result = ConfigExtractor(registry, max_configs=10).extract(lines, telegram=True)
    assert len(result.configs) == 10
    assert result.truncated
    assert all(config.is_telegram for config in result.configs)


def test_duplicate_links_counted_once(extractor: ConfigExtractor) -> None:
    result = extractor.extract(f"{TROJAN}\n{TROJAN}\n{TROJAN}")
    assert len(result.configs) == 1
    assert result.candidates == 1


def test_structured_size_limit_falls_back_to_plain_text(
    extractor: ConfigExtractor, monkeypatch: pytest.MonkeyPatch
) -> None:
    clash = "proxies:\n  - {name: t, type: trojan, server: t.example.com, port: 443, password: pw}\n"
    assert protocols(extractor.extract(clash)) == ["trojan"]
    monkeypatch.setattr("proxyhunter.core.extractor.MAX_STRUCTURED_BYTES", 32)
    limited = extractor.extract(clash)
    assert "clash" not in limited.formats
    assert limited.configs == []


def _alias_bomb() -> str:
    """'Billion laughs' style YAML: 10 levels of 10 aliases each."""
    lines = ["a: &a [x, x, x, x, x, x, x, x, x, x]"]
    for level in "bcdefghij":
        previous = chr(ord(level) - 1)
        lines.append(f"{level}: &{level} [{', '.join([f'*{previous}'] * 10)}]")
    lines.append("proxies: [*j]")
    return "\n".join(lines) + "\n"


HUGE_NUMBER = "9" * 5000  # longer than Python's int-conversion limit (4300 digits)


@pytest.mark.parametrize(
    "document",
    [
        pytest.param("proxies:\n  - " + "[" * 5000 + "]" * 5000 + "\n", id="yaml-recursion"),
        pytest.param(
            "proxies:\n  - " + "[" * (MAX_STRUCTURED_DEPTH + 1) + "]" * (MAX_STRUCTURED_DEPTH + 1) + "\n",
            id="yaml-over-depth-limit",
        ),
        pytest.param("[" * 100_000 + "]" * 100_000, id="json-recursion"),
        pytest.param(f"[{HUGE_NUMBER}]", id="json-huge-integer"),
        pytest.param(
            f"proxies:\n  - {{name: x, type: ss, server: 192.0.2.1, port: {HUGE_NUMBER}, cipher: x, password: p}}\n",
            id="yaml-huge-integer",
        ),
        pytest.param(_alias_bomb(), id="yaml-alias-expansion"),
    ],
)
def test_hostile_structured_documents_never_abort_extraction(
    extractor: ConfigExtractor, document: str
) -> None:
    result = extractor.extract(document)  # must not raise
    assert result.configs == []


def test_safe_yaml_loader_limits() -> None:
    nested = "a: " + "[" * MAX_STRUCTURED_DEPTH + "]" * MAX_STRUCTURED_DEPTH
    with pytest.raises(yaml.YAMLError, match="nesting"):
        safe_load_yaml(nested)
    assert safe_load_yaml("a: [[1]]") == {"a": [[1]]}
    with pytest.raises(yaml.YAMLError, match="unsafe"):
        safe_load_yaml(f"a: {HUGE_NUMBER}")
    with pytest.raises(yaml.YAMLError):
        safe_load_yaml("!!python/object/apply:os.system ['echo unsafe']")  # tags are never executed


def test_large_json_documents_fall_back_to_plain_text(
    extractor: ConfigExtractor, monkeypatch: pytest.MonkeyPatch
) -> None:
    document = json.dumps([{"uri": f"trojan://pw@1.2.3.{index}:443"} for index in range(1, 4)])
    monkeypatch.setattr("proxyhunter.core.extractor.MAX_STRUCTURED_BYTES", 16)
    result = extractor.extract(document)
    assert "json" not in result.formats
    assert protocols(result) == ["trojan", "trojan", "trojan"]


def _entry_field_bomb(levels: int) -> str:
    """Alias expansion hidden in a proxy's name: tiny document, exponential ``str()``."""
    lines = ["l0: &l0 [aaaaaaaaaa, aaaaaaaaaa, aaaaaaaaaa, aaaaaaaaaa, aaaaaaaaaa]"]
    for level in range(1, levels + 1):
        lines.append(f"l{level}: &l{level} [{', '.join([f'*l{level - 1}'] * 10)}]")
    lines.append(
        f"proxies:\n  - {{name: *l{levels}, type: trojan, server: 192.0.2.1, port: 443, password: pw}}"
    )
    return "\n".join(lines) + "\n"


def test_alias_expansion_is_bounded_before_values_are_used(extractor: ConfigExtractor) -> None:
    # 10^9 expanded values from ~700 bytes: rejected while composing, never rendered
    document = _entry_field_bomb(9)
    assert len(document) < 1000
    with pytest.raises(yaml.YAMLError, match="expands"):
        safe_load_yaml(document)
    assert extractor.extract(document).configs == []
    with pytest.raises(yaml.YAMLError, match="recursive"):
        safe_load_yaml("a: &a [1, *a]")


def test_yaml_anchors_and_merge_keys_still_work(extractor: ConfigExtractor) -> None:
    clash = """
base: &base {type: trojan, port: 443, password: pw, sni: t.example.com}
proxies:
  - {<<: *base, name: one, server: 192.0.2.1}
  - {<<: *base, name: two, server: 192.0.2.2}
"""
    result = extractor.extract(clash)
    assert [(c.host, c.password, c.sni) for c in result.configs] == [
        ("192.0.2.1", "pw", "t.example.com"),
        ("192.0.2.2", "pw", "t.example.com"),
    ]


@pytest.mark.parametrize(
    ("document", "fmt"),
    [
        pytest.param(
            "proxies:\n  - {name: a, type: trojan, server: 192.0.2.1, port: 443, password: pw, sni: [a, b]}\n"
            "  - {name: b, type: http, server: 192.0.2.3, port: 8080, username: [x], password: p}\n",
            "clash",
            id="clash-lists",
        ),
        pytest.param(
            json.dumps(
                {
                    "outbounds": [
                        {
                            "type": "vless",
                            "server": "192.0.2.1",
                            "server_port": 443,
                            "uuid": UUID,
                            "transport": {"type": "ws", "path": ["a"]},
                        },
                        {"type": "socks", "server": "192.0.2.3", "server_port": 1080, "username": {"a": 1}},
                    ]
                }
            ),
            "singbox",
            id="singbox-containers",
        ),
        pytest.param(
            json.dumps(
                {
                    "servers": [
                        {
                            "server": "192.0.2.1",
                            "server_port": 8388,
                            "method": "aes-256-gcm",
                            "password": "pw",
                            "plugin": {"a": 1},
                        }
                    ]
                }
            ),
            "sip008",
            id="sip008-plugin-mapping",
        ),
    ],
)
def test_malformed_structured_entries_are_counted_not_fatal(
    extractor: ConfigExtractor, document: str, fmt: str
) -> None:
    valid = {
        "clash": "  - {name: ok, type: trojan, server: 192.0.2.2, port: 443, password: pw}\n",
        "singbox": None,
        "sip008": None,
    }[fmt]
    if valid:
        document += valid
    result = extractor.extract(document)  # used to raise TypeError / AttributeError
    assert result.invalid >= 1
    for config in result.configs:
        assert config.type_errors() == []
    if valid:
        assert [config.host for config in result.configs] == ["192.0.2.2"]


def test_clash_scalars_keep_their_literal_text(extractor: ConfigExtractor) -> None:
    clash = f"""
proxies:
  - {{name: 2024, type: trojan, server: 192.0.2.1, port: 443, password: 0123, sni: a.example,
      skip-cert-verify: false}}
  - {{name: sexagesimal, type: trojan, server: 192.0.2.2, port: "443", password: 1:30, tls: true}}
  - {{name: yes-no, type: socks5, server: 192.0.2.3, port: 1080, username: yes, password: 1_000}}
  - {{name: reality, type: vless, server: 192.0.2.4, port: 443, uuid: {UUID}, tls: true, alterId: 0,
      servername: www.example.com, reality-opts: {{public-key: SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc,
      short-id: 01234567}}}}
  - {{name: insecure, type: vmess, server: 192.0.2.5, port: 443, uuid: {UUID}, alterId: 0, cipher: auto,
      tls: "true", skip-cert-verify: true}}
"""
    configs = {config.remark: config for config in extractor.extract(clash).configs}
    assert configs["2024"].password == "0123" and configs["2024"].allow_insecure is False
    assert configs["sexagesimal"].password == "1:30"
    assert (configs["yes-no"].username, configs["yes-no"].password) == ("yes", "1_000")
    assert configs["reality"].reality_short_id == "01234567"
    assert configs["insecure"].security == "tls" and configs["insecure"].allow_insecure is True


def test_candidate_budget_bounds_work_per_document(registry: ProtocolRegistry) -> None:
    small = ConfigExtractor(registry, max_configs=5)
    document = "\n".join(f"trojan://pw@192.0.2.{index % 250 + 1}:{index + 1}" for index in range(3000))
    result = small.extract(document)
    assert len(result.configs) == 5 and result.truncated
    junk = "\n".join(f"vless://broken-{index}" for index in range(3000))
    result = small.extract(junk)
    assert result.configs == [] and result.truncated
    assert result.candidates == 1000  # max(1000, 10 x max_configs)


@pytest.mark.parametrize(
    ("link", "category"),
    [
        pytest.param("vless://192.0.2.1:443", "credentials", id="vless-without-id"),
        pytest.param(
            "ss://" + base64.urlsafe_b64encode(b"rc4-xyz:pw").decode().rstrip("=") + "@192.0.2.1:8388",
            "cipher",
            id="unknown-cipher",
        ),
        pytest.param(f"vless://{UUID}@192.0.2.1:443?security=reality", "transport", id="reality-without-key"),
        pytest.param("trojan://pw@bad_host!.example:443", "host", id="invalid-host"),
        pytest.param("vmess://" + base64.b64encode(b"not-json").decode(), "encoding", id="vmess-not-json"),
        pytest.param("tg://proxy?server=192.0.2.1&port=443&secret=zz", "credentials", id="bad-secret"),
        pytest.param("socks5://192.0.2.1:0", "port", id="port-zero"),
        pytest.param("vless://" + "x" * 40 + "@192.0.2.1:443", "credentials", id="overlong-id"),
    ],
)
def test_rejected_candidates_are_categorised(extractor: ConfigExtractor, link: str, category: str) -> None:
    result = extractor.extract(link, format_hint="plain")
    assert result.configs == [] and result.invalid == 1
    assert result.rejected == {category: 1}


def test_rejection_categories_of_structured_documents(extractor: ConfigExtractor) -> None:
    from proxyhunter.core.exceptions import REJECTION_CATEGORIES

    clash = (
        "proxies:\n"
        "  - {name: a, type: trojan, server: 192.0.2.1, port: 443, password: pw, sni: [a, b]}\n"
        "  - {name: b, type: ss, server: 192.0.2.2, port: 8388, cipher: nope, password: pw}\n"
        "  - {name: c, type: trojan, server: 192.0.2.3, port: 443, password: pw}\n"
    )
    result = extractor.extract(clash)
    assert len(result.configs) == 1 and result.rejected == {"type": 1, "cipher": 1}
    assert set(result.rejected) <= set(REJECTION_CATEGORIES)
    merged = extractor.extract(clash)
    merged.merge(result)
    assert merged.rejected == {"type": 2, "cipher": 2} and merged.invalid == 4
