# Published results

This directory is written by `python main.py publish` (and the scheduled GitHub Actions workflow).
Only configurations that passed validation are published; see the main
[README](../README.md#output-formats) for the exact policy.

| File | Content |
| --- | --- |
| `all-configs.txt` | validated configurations that did not fail their latest test (working + untested) |
| `working-configs.txt` | verified-working configurations, best first |
| `vmess.txt`, `vless.txt`, `trojan.txt`, `shadowsocks.txt`, `socks5.txt`, `http.txt` | per-protocol working lists |
| `telegram-proxies.txt` | working Telegram MTProto / SOCKS5 proxies (`t.me` or `tg://` links) |
| `subscription.txt` | base64 subscription (VMess, VLESS, Trojan, Shadowsocks by default) |
| `working-configs.json`, `telegram-proxies.json` | the same data with metadata |
| `statistics.json` | aggregated statistics (no links or secrets) |

Public configurations change quickly; always prefer the most recent files.
