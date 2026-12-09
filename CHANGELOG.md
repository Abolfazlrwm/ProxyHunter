# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-09

### Added

- Multi-source collector: GitHub, public Telegram channels (`t.me/s`), subscriptions, websites, URLs,
  local files and plugins, with retries, timeouts, per-host rate limiting and reliability statistics.
- Parsers for VMess, VLESS, Trojan, Shadowsocks, SOCKS5, HTTP/HTTPS and Telegram MTProto plus
  base64, HTML, Clash, sing-box, SIP008, JSON and `ip:port` formats.
- Protocol-level verification clients (VMess AEAD, VLESS, Trojan, Shadowsocks AEAD, SOCKS5, HTTP(S),
  MTProto obfuscated2 / fake-TLS) with WebSocket and HTTP-upgrade transports, tunnel tests,
  latency, jitter, stability and optional throughput measurements.
- Quality scoring with history, SQLite/PostgreSQL storage, publishing of text/JSON/subscription files.
- FastAPI service with pagination, filtering and rate limiting; static dark dashboard.
- SSRF / DNS-rebinding protection, source allowlist, secret redaction, structured logging.
- CLI, Docker image, docker-compose, Makefile, GitHub Actions (CI, scheduled update, Docker, Pages).
- Unit, integration and Xray-core interoperability tests.
