# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The scheduled *Update proxies* run is opt-in: it is skipped until the repository variable
  `PROXYHUNTER_SCHEDULED_UPDATES` is `enabled`, instead of failing its authorization preflight every
  six hours. The variable grants no permission; both authorization secrets are still required on every
  run, scheduled or manual.

## [1.0.1] - 2026-12-09

### Security

- Dashboard: the `?data=` query parameter no longer accepts a URL. It now only selects one of the
  fixed same-origin data sources (`api`, `static`, `checkout`), so a crafted link can no longer make
  the published dashboard display statistics loaded from a third-party server (content spoofing).
- Dashboard: the page declares its Content-Security-Policy in a `<meta>` element as well, so the
  policy (including `connect-src 'self'`) is also enforced on static hosting such as GitHub Pages,
  which cannot send response headers.
- Regression tests load the dashboard in a headless browser (Chrome / Edge / Chromium): a crafted
  `?data=` link neither displays third-party data nor makes the visitor's browser contact the third
  party, and HTML / script payloads in the statistics are rendered as text. Static checks forbid HTML
  and code sinks (`innerHTML`, `eval`, ...) in the dashboard script. Both fail against the 1.0.0 files.
  The browser test covers absolute, upper-case, protocol-relative, backslash, user-info, `data:` and
  `javascript:` URLs, same-origin paths of other projects on the same `<user>.github.io` origin
  (which the Content-Security-Policy cannot block), near-miss selectors and repeated parameters.

### Changed

- GitHub Pages: the deployment that follows an *Update proxies* run now only starts when that run was
  on `main`; dry runs on other branches no longer redeploy the site (the deployed content always came
  from `main`).

## [1.0.0] - 2026-12-09

Initial stable release.

### Added

- Multi-source collector: GitHub, public Telegram channels (`t.me/s`), subscriptions, websites, URLs,
  local files and plugins, with retries, timeouts, per-host rate limiting and reliability statistics.
- Parsers for VMess, VLESS, Trojan, Shadowsocks, SOCKS5, HTTP/HTTPS and Telegram MTProto plus
  base64, HTML, Clash, sing-box, SIP008, JSON and `ip:port` formats.
- Protocol-level verification clients (VMess AEAD, VLESS, Trojan, Shadowsocks AEAD, SOCKS5, HTTP(S),
  MTProto obfuscated2 / fake-TLS) with WebSocket and HTTP-upgrade transports, tunnel tests,
  latency, jitter, stability and optional throughput measurements.
- Fair test scheduling (round-robin across protocols for untested configurations, exponential
  backoff for offline ones).
- Quality scoring with history, SQLite/PostgreSQL-ready storage, publishing of text, JSON and base64
  subscription files with a separate Telegram proxy list.
- FastAPI service with pagination, filtering and rate limiting; static dark dashboard deployable to
  GitHub Pages.
- CLI, hardened Docker image, docker-compose, Makefile.
- GitHub Actions: CI (Ruff, mypy, actionlint, pip-audit, pytest on Linux/Windows with reports,
  Xray-core interoperability), scheduled update pipeline, Docker build/validation with opt-in GHCR
  publishing, GitHub Pages deployment.
- Unit, integration and Xray-core interoperability tests.

### Security

- SSRF and DNS-rebinding protection, private/loopback blocking, source allowlist with re-validated
  redirects, resource and concurrency limits, secret redaction in logs and stored errors.
- Workflows pinned to commit SHAs with least-privilege tokens; untrusted sources are processed in a
  read-only job; hash-pinned dependency lock files.
- Private sources (`private: true`, default for `collection.extra_sources_file`) hide their location
  and error details; logs and error messages show only the host of source URLs; the update workflow
  never caches a database that may contain private-source data.
- Bounded memory for WebSocket frames (2 MiB) and structured (YAML) documents (8 MiB).

[1.0.1]: https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.1
[1.0.0]: https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.0
