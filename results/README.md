# Published results

This directory is written by `python main.py publish` (and the scheduled GitHub Actions workflow).
Only configurations that passed validation are published; see the main
[README](../README.md#output-formats) for the exact policy.

> **Public proxies are untrusted.** Their operators can monitor or modify traffic that is not
> end-to-end encrypted. A working status only means a test request was relayed through the proxy; it
> says nothing about privacy, anonymity or security.

| File | Content |
| --- | --- |
| `all-configs.txt` | validated configurations that did not fail their latest test (working + untested) |
| `working-configs.txt` | verified-working configurations, best first |
| `vmess.txt`, `vless.txt`, `trojan.txt`, `shadowsocks.txt`, `socks5.txt`, `http.txt` | per-protocol working lists |
| `telegram-proxies.txt` | Telegram MTProto / SOCKS5 proxies whose latest success was a Telegram data-center check |
| `subscription.txt` | base64 subscription (VMess, VLESS, Trojan, Shadowsocks by default) |
| `working-configs.json`, `telegram-proxies.json` | the same data with metadata: id, score, confidence, latency, timestamps, public source attribution |
| `statistics.json` | aggregated statistics incl. failure reasons (no links or secrets; private sources only as a count) |
| `manifest.json` | every file with its entry count, size and SHA-256, plus the publication policy used |

Every publication is validated as a whole before any file is written (links re-parsed, protocol and
count consistency, attribution limited to public sources), so a failed run leaves the previous files
untouched. Public configurations change quickly; always prefer the most recent files.

Generated endpoint lists and subscriptions are no longer tracked in v2. Local copies and old Git history are unchanged. Only typed aggregate statistics are committed. The initial migrated v1 snapshot retains its original timestamp and verification semantics; it is not evidence of v2 end-to-end availability.
