# Troubleshooting

## Reading failure kinds

Every failed test stores a failure kind (CLI `check`/`test`, `/api/v1/proxies/{id}`,
`statistics.json` -> `failures`, dashboard "Failure reasons").

| Kind | Meaning | Typical cause |
| --- | --- | --- |
| `timeout` | no answer within the configured timeout | overloaded or filtered endpoint; raise `testing.connect_timeout` / `handshake_timeout` on slow networks |
| `unreachable` | connection refused, reset or no route | server down, port closed, local firewall |
| `dns` | the hostname did not resolve | expired domain, DNS filtering |
| `tls` | TLS handshake failed | server not speaking TLS, SNI/ALPN mismatch |
| `certificate` | certificate verification failed | self-signed or mismatched certificate without `allowInsecure=1` (`testing.tls_verify: config`) |
| `handshake` | proxy or WebSocket / HTTP-upgrade handshake rejected | wrong credentials (SOCKS5/HTTP), wrong path or Host header, CDN origin errors (HTTP 404/5xx on upgrade) |
| `tunnel` | handshake accepted but traffic through the proxy failed | wrong VLESS/VMess/Trojan credentials (servers close silently), broken upstream |
| `unstable` | some attempts succeeded, fewer than `testing.min_success_ratio` | flaky proxy |
| `blocked` | endpoint not permitted by the security / testing policy | private or reserved address, blocked port, denylist |
| `invalid` | failed structural validation | malformed share link |
| `unsupported` | transport that cannot be verified safely | UDP-only (kcp, quic) and some gRPC/xhttp variants |
| `expired` | past the expiry date announced by the source | stale subscription |

A protocol with zero working configurations usually shows mostly `unreachable`, `handshake` and
`certificate` failures: public lists contain many stale entries. Use `python main.py check "<link>"`
on one entry to see the stage at which it fails.

## Rejected links per source

Links that cannot be parsed or fail structural validation are never stored. Each source reports the
rejections of its last fetch per category (`last_rejected` in `statistics.json` and
`/api/v1/sources`, the `rejected:` line of `python main.py sources`, the tooltip of the configs column
on the dashboard). Categories contain no input data:

| Category | Meaning |
| --- | --- |
| `malformed` | not a parsable share link or entry |
| `encoding` | invalid base64 or JSON payload (VMess, legacy Shadowsocks, `socks://`) |
| `host` | missing or invalid host name or address |
| `port` | missing or invalid port |
| `credentials` | missing or invalid UUID, password, username or MTProto secret |
| `cipher` | unknown or unsupported cipher / method |
| `transport` | invalid security, TLS / REALITY or transport parameters |
| `type` | wrongly typed value in a structured document (for example a list where a string belongs) |
| `too_long` | share link longer than 8 KiB |
| `invalid` | other structural problems |

## Common problems

| Symptom | Fix |
| --- | --- |
| `blocked by policy: ... not public` | private and loopback targets are blocked by design; for a lab use `security.allowed_networks` or `security.allow_private_addresses: true` |
| `URL host ... is not in the source allowlist` | add the domain to `security.source_allowlist` (subdomains are included) |
| a source shows `failing ×N` | `python main.py sources` shows the redacted last error; the source may have moved or rate-limited you |
| a source shows `paused ×N` | it failed `collection.failure_cooldown_after` times in a row and is skipped until `cooldown_until`; `python main.py collect --source NAME` fetches it immediately |
| API returns `uri: null` | intended default; set `api.expose_config_uris: true` for private deployments |
| SOCKS5 proxy missing from `telegram-proxies.txt` | only proxies verified against a Telegram data center are listed; keep `testing.telegram.verify_socks_via_telegram: true` |
| `database schema version N is newer than this ProxyHunter supports` | the database was upgraded by a newer version; upgrade ProxyHunter or restore the `*.schema-vN.bak` copy |
| `migrate --check` exits with 1 | a schema upgrade is pending; run `python main.py migrate` |
| publication fails with `problem(s) in generated output` | nothing was written; the message names the file and check that failed - please report it as a bug |
| published lists are empty after a long backlog | ensure `testing.working_retest_share` > 0 so working configurations keep being re-verified |
| "Results freshness" workflow fails | the scheduled `Update proxies` workflow did not run recently; run it manually from the Actions tab |
| `database is locked` with SQLite | only one writer at a time: do not run several pipelines against the same file |
| a configuration is in `all-configs.txt` but not in the working lists | its last check stopped below `publishing.min_validation_level` (default `tls`) - for example Shadowsocks 2022 or a plugin, which are only checked with a TCP connect; see [protocol support](protocol-support.md) |
| `validation_level: "tls"` for REALITY / gRPC / XHTTP / Vision configurations | expected: there is no built-in client for these, the check ends after the TLS handshake; `publishing.min_validation_level: protocol` publishes end-to-end verified configurations only |
| `/api/v1/ready` answers `503` | `reason` says why: the database is unreachable, or its schema is older than the code (`python main.py migrate`) |
| publishing failed with an I/O error | the previous result files are unchanged (all files are staged before any is replaced); fix the cause (disk space, permissions) and publish again |
| `manifest.json` checksums do not match a file | a publish was interrupted while the files were being moved into place (rare); the next successful publish repairs the directory |
| `/metrics` answers `401` | Configure matching bearer credentials in the scraper and `PROXYHUNTER_METRICS_TOKEN` in the API environment. |
| `/metrics` answers `404` | metrics are off by default: `api.enable_metrics: true` |
| `api.trusted_proxy_count` rejected at start-up | replaced in rc.3 by `api.trusted_proxies` (the addresses of your reverse proxies); see [deployment](deployment.md#behind-a-reverse-proxy) |
