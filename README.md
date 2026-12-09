<div align="center">

<img src="proxyhunter/dashboard/static/favicon.svg" width="88" alt="ProxyHunter logo">

# ProxyHunter

**Smart multi-source proxy aggregator, validator & Telegram proxy monitor**

Discovers public proxy / VPN configurations from configurable sources, validates them with real
protocol handshakes, scores their quality over time and publishes only verified-working
configurations in plain text, JSON and subscription formats.

[Features](#features) · [Quick start](#quick-start) · [Configuration](#configuration) ·
[GitHub Actions](#github-actions-setup) · [REST API](#rest-api) · [Security](#security-policy)

</div>

> **Responsible use.** ProxyHunter is intended for legitimate network testing, research and education.
> It only reads *public* sources through public interfaces, never bypasses authentication or access
> controls, and only contacts the endpoints listed in the configurations it tests (plus the test URL you
> configure). You are responsible for complying with the laws and terms of service that apply to you.

---

## Table of contents

- [Overview](#overview)
- [Features](#features)
- [Supported protocols and verification depth](#supported-protocols-and-verification-depth)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Docker deployment](#docker-deployment)
- [Configuration](#configuration)
- [Sources](#sources)
- [GitHub Actions setup](#github-actions-setup)
- [REST API](#rest-api)
- [Dashboard](#dashboard)
- [Output formats](#output-formats)
- [Quality scoring](#quality-scoring)
- [Troubleshooting](#troubleshooting)
- [Security policy](#security-policy)
- [Contributing](#contributing)
- [License](#license)

## Overview

Public proxy lists are noisy: most entries are dead, duplicated, malformed, expired or only *look*
alive because a port is open. ProxyHunter treats every configuration as untrusted input and runs it
through a pipeline:

1. **Collect** from GitHub repositories, public Telegram channels, subscription links, websites,
   user-defined URLs, local files and custom plugins - concurrently, with retries, timeouts,
   per-host rate limits and source attribution.
2. **Parse & validate** share links and common formats (plain lists, base64 subscriptions, HTML,
   Clash YAML, sing-box JSON, SIP008, `ip:port` lists) and reject malformed or unsafe entries.
3. **Deduplicate** by protocol identity (endpoint + credentials + transport), merging sources.
4. **Test** each endpoint safely: DNS (with rebinding protection) → TCP → TLS → transport (WebSocket /
   HTTP upgrade) → protocol handshake → a real request **through** the proxy to a connectivity-check
   URL (or, for Telegram proxies, a `req_pq_multi` exchange with a Telegram data center).
5. **Score** quality from success rate, latency, stability, recency and verification depth; keep
   history for reliability trends.
6. **Publish** only configurations that passed, per protocol, as text/JSON/base64 subscription,
   with a separate Telegram proxy list - automatically via GitHub Actions if you like.

## Features

| Area | Highlights |
| --- | --- |
| Sources | GitHub (paths or glob patterns via API), public Telegram channels (`t.me/s/<channel>` web preview), subscriptions (honours `Subscription-Userinfo` expiry), websites, URLs, local files, plugins (`module:Class`, entry points) |
| Collection | asyncio + aiohttp, bounded concurrency, per-source timeouts, retries with exponential backoff + jitter (`Retry-After` aware), per-host token-bucket rate limiting, response size caps, source reliability statistics |
| Formats | share links, base64 (nested), HTML (links + text), Clash/Clash.Meta YAML, sing-box JSON, SIP008, generic JSON lists, `ip:port`, `user:pass@ip:port`, `ip:port:user:pass` |
| Validation | syntax & structural validation, endpoint normalisation (IDNA, IPv6), policy checks (ports, private ranges, allow/deny lists), DNS checks, TCP, TLS, protocol handshakes, end-to-end tunnel test, latency, jitter, stability (repeated attempts), optional byte-capped throughput, expiry detection, duplicate detection |
| Telegram | MTProto (simple, `dd` secure, `ee` fake-TLS with HMAC-verified ServerHello) and SOCKS5 proxies verified against a Telegram DC, published separately as `t.me` or `tg://` links, secrets never logged |
| Scoring | configurable weights and thresholds, categories Excellent / Good / Average / Poor / Offline, history-based reliability trends |
| Storage | SQLAlchemy 2 (SQLite by default, PostgreSQL-ready), test history with retention, pruning of dead entries |
| Publishing | `results/` text, JSON and base64 subscription files, protocol-specific files, statistics, publication policies (quality threshold, max age, trusted/untrusted/excluded sources, protocol-verified only), atomic writes |
| API & UI | optional FastAPI service with pagination, filtering, validation and rate limiting; dependency-free dark dashboard (also works from static `statistics.json`, e.g. on GitHub Pages) |
| Security | SSRF protection, private/loopback blocking, DNS-rebinding protection, URL validation, source allowlist, redirect validation, plugin gating, concurrency/resource limits, secret redaction in logs, pinned dependencies |
| Operations | CLI, structured (JSON) logging, Docker image, docker-compose (API + worker), Makefile, scheduled GitHub Actions workflow, CI with lint/type-check/tests and an Xray-core interoperability job |

## Supported protocols and verification depth

Every check runs against the **validated IP** of the proxy only. *Protocol* level means a complete
request travelled through the proxy and the expected answer came back.

| Protocol | Accepted formats | Verified at protocol level | Verified partially |
| --- | --- | --- | --- |
| VMess | v2rayN `vmess://base64(JSON)`, Xray `vmess://uuid@host:port?...`, Shadowrocket | AEAD handshake (TCP / WS / HTTP-upgrade, none / TLS) + request through tunnel | gRPC, H2, XHTTP → TLS/TCP level · KCP/QUIC → untestable |
| VLESS | `vless://uuid@host:port?...` | `encryption=none`, no flow, TCP / WS / HTTP-upgrade, none / TLS | REALITY, XTLS-Vision flow, gRPC, XHTTP → TLS level |
| Trojan | `trojan://password@host:port?...` | TCP / WS / HTTP-upgrade over TLS (or none) | other transports → TLS level |
| Shadowsocks | SIP002, legacy base64, SIP008, Clash, sing-box | AEAD: `aes-128/192/256-gcm`, `chacha20-ietf-poly1305` | 2022-BLAKE3, stream ciphers, plugins → TCP level |
| SOCKS5 | `socks5://`, `socks://base64(user:pass)@`, `tg://socks`, `ip:port` lists | greeting + RFC 1929 auth + CONNECT + request | `tunnel_test: false` → handshake level |
| HTTP / HTTPS | `http(s)://[user:pass@]host:port`, `ip:port` lists | absolute-form GET (HTTP test URL) or CONNECT + request; TLS to proxy for HTTPS | |
| MTProto | `tg://proxy`, `https://t.me/proxy`, hex or base64 secrets | obfuscated2 (+ fake-TLS) and `req_pq_multi` → `resPQ` from a Telegram DC | |

The client implementations are tested against independent local servers **and** against
[Xray-core](https://github.com/XTLS/Xray-core) (`tests/interop`, run in CI).

## Architecture

```mermaid
flowchart LR
    subgraph S[Sources]
      GH[GitHub repos]
      TG[Telegram t.me/s]
      SUB[Subscriptions]
      WEB[Websites / URLs]
      PLG[Plugins / files]
    end
    S --> COL[Collector<br/>SafeHttpClient]
    COL --> EXT[Extractor<br/>parse + validate]
    EXT --> DED[Deduplicator]
    DED --> POL[Policy check]
    POL --> DB[(SQLite / PostgreSQL)]
    DB --> TST[Tester<br/>DNS → TCP → TLS → transport → handshake → tunnel]
    TST --> SCO[Scorer]
    SCO --> DB
    DB --> PUB[Publisher] --> RES[results/*.txt *.json]
    DB --> API[FastAPI + Dashboard]
```

```
ProxyHunter/
├── main.py                      # CLI entry point (python main.py <command>)
├── proxyhunter/
│   ├── core/                    # config, security, http, validator, tester, scoring, publisher, pipeline
│   ├── protocols/               # parsers + clients: vmess, vless, trojan, shadowsocks, socks5, http(s)
│   ├── telegram_proxy/          # MTProto/Telegram SOCKS5 links, obfuscated2, fake-TLS, checker
│   ├── sources/                 # github, telegram, subscription, website, url, file, plugin, collector
│   ├── database/                # SQLAlchemy models, engine, repository
│   ├── api/                     # FastAPI app, schemas, rate-limit & security middleware
│   └── dashboard/static/        # dark, responsive, dependency-free dashboard
├── config/                      # settings.yaml, sources.yaml
├── results/                     # published output (generated)
├── tests/                       # unit, integration (local protocol servers), interop (Xray-core)
├── examples/plugins/            # example custom source plugin
└── docs/                        # architecture notes, images
```

More detail: [docs/architecture.md](docs/architecture.md) · writing plugins: [docs/plugins.md](docs/plugins.md).

## Installation

Requirements: **Python 3.12+** (tested on 3.12 and 3.13), Linux, macOS or Windows.

```bash
git clone https://github.com/your-org/ProxyHunter.git
cd ProxyHunter
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt      # pinned runtime dependencies (with hashes)
pip install -e . --no-deps           # optional: installs the `proxyhunter` command
```

Development setup (tests, linters): `pip install -r requirements-dev.txt && pip install -e . --no-deps`
or simply `make dev`.

PostgreSQL (optional): `pip install -e ".[postgres]"` and set
`PROXYHUNTER__DATABASE__URL=postgresql+psycopg://user:password@host:5432/proxyhunter`.

## Quick start

```bash
python main.py collect          # fetch all enabled sources from config/sources.yaml
python main.py test --limit 500 # validate + test up to 500 configurations
python main.py publish          # write results/*
python main.py stats            # show statistics
python main.py run              # collect + test + publish in one go
```

Other commands:

```bash
python main.py sources                  # sources and their reliability
python main.py check "vless://..."      # test one share link ad hoc (nothing is stored)
python main.py serve --port 8000        # REST API + dashboard on http://127.0.0.1:8000/
python main.py run --loop --interval 3600   # long-running worker mode
python main.py prune                    # apply retention rules
python main.py --help                   # all options (--config, --log-level, --log-format json, ...)
```

Example `check` output (credentials are never echoed):

```text
endpoint          socks5://203.0.113.10:1080
status            working
success           True
validation_level  protocol
stage             complete
latency_ms        412.37
connect_ms        96.1
jitter_ms         18.4
attempts          3
successes         3
```

## Docker deployment

```bash
cp .env.example .env                 # optional overrides
docker compose up -d --build         # api (127.0.0.1:8000) + worker (runs every hour)
docker compose logs -f worker
```

* `api` serves the REST API and dashboard; `worker` runs `run --loop`.
* Data lives in the `proxyhunter-data` volume (SQLite); published files in `./results`.
* Containers run as a non-root user with a read-only root filesystem and no capabilities.
* One-off commands: `docker compose run --rm worker stats`.

Standalone image: `docker build -t proxyhunter . && docker run --rm -v "$PWD/results:/app/results" proxyhunter run`.

## Configuration

All settings live in [`config/settings.yaml`](config/settings.yaml) (documented inline) and can be
overridden with environment variables `PROXYHUNTER__<SECTION>__<KEY>` (values are parsed as YAML;
empty values are ignored). A `.env` file in the working directory is loaded automatically
(see [`.env.example`](.env.example)).

| Section | Important keys |
| --- | --- |
| `database` | `url`, `history_retention_days`, `prune_offline_after_days` |
| `http` | timeouts, `max_retries`, `backoff_*`, `max_response_bytes`, `per_host_rate`, `max_redirects` |
| `security` | `allow_private_addresses`, `allowed_networks`, `blocked_networks`, `source_allowlist`, `enforce_source_allowlist`, `allowed_source_ports`, `allow_plugins` |
| `collection` | `sources_file`, `extra_sources_file`, `concurrency`, `source_timeout`, `max_configs_per_source` |
| `testing` | `concurrency`, `per_ip_concurrency`, `connections_per_second`, timeouts, `attempts`, `test_url`, `expected_status`, `tunnel_test`, `tls_verify`, `max_tests_per_run`, `policy.*`, `throughput.*`, `telegram.*` |
| `scoring` | `weights.*`, `thresholds.*`, `latency_excellent_ms`, `latency_max_ms`, `recency_half_life_hours` |
| `publishing` | `min_quality_score`, `max_age_hours`, `include_untested_in_all`, `exclude_untrusted_sources`, `excluded_sources`, `require_protocol_verification`, `remark_template`, `telegram_link_style`, `subscription_protocols` |
| `api` | `host`, `port`, `rate_limit_per_minute`, `rate_limit_burst`, `cors_origins`, `trust_forwarded_headers`, `expose_config_uris` |

Examples:

```bash
PROXYHUNTER__TESTING__CONCURRENCY=128 python main.py test
PROXYHUNTER__TESTING__TEST_URL=https://cp.cloudflare.com/generate_204 python main.py test
PROXYHUNTER__PUBLISHING__MIN_QUALITY_SCORE=60 python main.py publish
PROXYHUNTER__LOGGING__FORMAT=json python main.py run
```

## Sources

Sources are defined in [`config/sources.yaml`](config/sources.yaml):

```yaml
sources:
  - name: barry-far                       # unique id
    type: github                          # github | telegram | subscription | website | url | file | plugin
    repo: barry-far/V2ray-Config
    ref: main
    paths: [Splitted-By-Protocol/vless.txt]
    trust: community                      # trusted | community | untrusted
  - name: hookzof-socks5
    type: github
    repo: hookzof/socks5_list
    ref: master
    paths: [proxy.txt]
    format: ip_port                       # bare ip:port lines ...
    default_protocol: socks5              # ... are SOCKS5 proxies
  - name: tg-configv2rayng
    type: telegram                        # public channel via https://t.me/s/<channel>
    channel: configV2rayNG
    pages: 2
  - name: my-subscription
    type: subscription
    url: https://raw.githubusercontent.com/you/repo/main/sub.txt
    publish: false                        # test and track, never publish
```

* Every source URL and every redirect hop must match `security.source_allowlist`.
* `trust: untrusted` sources are never published while `publishing.exclude_untrusted_sources` is on.
* Private sources can be kept out of git with `collection.extra_sources_file` (e.g. written from a
  GitHub Secret in CI, see below).
* The bundled list contains public community repositories that were reachable when it was written;
  public lists change often - review them with `python main.py sources`.
* Custom sources: see [docs/plugins.md](docs/plugins.md) and [`examples/plugins`](examples/plugins).

## GitHub Actions setup

Four workflows are included:

| Workflow | Purpose |
| --- | --- |
| [`ci.yml`](.github/workflows/ci.yml) | lint (ruff), type check (mypy), unit + integration tests on Python 3.12/3.13, Xray-core interoperability tests |
| [`update-proxies.yml`](.github/workflows/update-proxies.yml) | scheduled collect → test → publish → stats → commit `results/` |
| [`docker.yml`](.github/workflows/docker.yml) | builds the image on PRs, pushes to GHCR on tags |
| [`pages.yml`](.github/workflows/pages.yml) | optional: publishes the dashboard + `results/` to GitHub Pages |

Setup:

1. Push the repository to GitHub.
2. **Settings → Actions → General → Workflow permissions**: allow *Read and write permissions*
   (the update workflow commits `results/`).
3. Optional **Secrets** (*Settings → Secrets and variables → Actions*):
   * `PROXYHUNTER_DATABASE_URL` - external database (e.g. PostgreSQL); default is a cached SQLite file.
   * `PROXYHUNTER_PRIVATE_SOURCES` - YAML list of private sources (never committed).
   * The built-in `GITHUB_TOKEN` is used automatically for GitHub API calls.
4. Optional **Variables**: `PROXYHUNTER_TEST_LIMIT` (default 3000), `PROXYHUNTER_TEST_CONCURRENCY`
   (default 128), `PROXYHUNTER_MIN_QUALITY` (default 0).
5. Schedule: edit the `cron` expression in `update-proxies.yml` (default every 6 hours; GitHub
   requires literal cron values). Runs can also be started manually (*Run workflow*) with inputs.
6. Optional Pages: *Settings → Pages → Source: GitHub Actions*.

The SQLite database is persisted between runs with `actions/cache` (rolling key); databases and
credentials are never committed. Concurrent runs are serialised with a concurrency group.

## REST API

Start with `python main.py serve` (interactive docs at `/docs`, OpenAPI at `/openapi.json`).
All endpoints are read-only, rate limited per client IP (`429` + `Retry-After` when exceeded) and only
expose configurations allowed by the publication policy.

| Method & path | Description |
| --- | --- |
| `GET /api/v1/health` | service + database status, last collection/test timestamps |
| `GET /api/v1/stats` | full statistics document (same as `results/statistics.json`) |
| `GET /api/v1/configs` | published configurations (working, plus untested when allowed) |
| `GET /api/v1/configs/working` | configurations whose latest test succeeded |
| `GET /api/v1/configs/{protocol}` | working configurations of one protocol (`vmess`, `vless`, `trojan`, `shadowsocks`, `socks5`, `http`, `https`, `mtproto`) |
| `GET /api/v1/telegram-proxies` | working Telegram MTProto / SOCKS5 proxies (`type=mtproto\|socks5`) |
| `GET /api/v1/sources` | source reliability statistics |
| `GET /api/v1/history?days=30` | daily test aggregates |

Common query parameters: `page` (1-based), `page_size` (≤ `api.max_page_size`), `protocol`
(repeatable), `category` (`excellent|good|average|poor`), `min_score`, `max_latency_ms`, `source`,
`telegram`, `sort` (`score|latency|last_checked|first_seen`), `order` (`asc|desc`).

```bash
curl "http://127.0.0.1:8000/api/v1/configs/working?protocol=vless&sort=latency&order=asc&page_size=20"
```

```json
{
  "items": [
    {
      "id": "3f0c2a9d81b4e7c1",
      "protocol": "vless",
      "uri": "vless://...#VLESS%20%7C%20182ms%20%7C%20Excellent%20%7C%20ProxyHunter",
      "host": "203.0.113.7", "port": 443, "network": "ws", "security": "tls",
      "telegram": false, "status": "working",
      "quality_score": 91.4, "quality_category": "excellent", "validation_level": "protocol",
      "latency_ms": 182.3, "jitter_ms": 11.0, "throughput_kbps": null,
      "first_seen_at": "2026-01-14T06:12:01Z", "last_checked_at": "2026-01-15T06:20:44Z",
      "last_success_at": "2026-01-15T06:20:44Z", "sources": ["barry-far"]
    }
  ],
  "total": 1, "page": 1, "page_size": 20, "pages": 1
}
```

## Dashboard

`python main.py serve` → <http://127.0.0.1:8000/> (redirects to `/dashboard/`). The dashboard shows
totals, working/offline counts, protocol distribution, quality categories, Telegram proxy statistics,
average latency, source reliability, last collection time and historical reliability. It is a static
page with no third-party scripts (strict CSP); it can also read `results/statistics.json`, so the
Pages workflow can host it for free.

![ProxyHunter dashboard](docs/images/dashboard.png)

*Dashboard from a local test run with three public sources (statistics only - the dashboard never shows links).*

<!-- Screenshot placeholders: replace with captures from your own deployment. -->
| API docs | CLI |
| --- | --- |
| ![API documentation screenshot placeholder](docs/images/api-docs-placeholder.svg) | ![CLI screenshot placeholder](docs/images/cli-placeholder.svg) |

## Output formats

| File | Content |
| --- | --- |
| `results/all-configs.txt` | every configuration that passed validation and did **not** fail its latest test (verified-working plus not-yet-tested when `include_untested_in_all: true`) |
| `results/working-configs.txt` | verified-working configurations (≥ `min_quality_score`, verified within `max_age_hours`), best first |
| `results/vmess.txt`, `vless.txt`, `trojan.txt`, `shadowsocks.txt`, `socks5.txt`, `http.txt` | protocol-specific working lists (`http.txt` contains HTTP and HTTPS proxies) |
| `results/telegram-proxies.txt` | working MTProto and Telegram SOCKS5 proxies as `https://t.me/...` (or `tg://`) links |
| `results/subscription.txt` | base64 subscription of working VMess/VLESS/Trojan/Shadowsocks links (configurable) |
| `results/working-configs.json`, `telegram-proxies.json` | the same data with metadata (latency, jitter, score, category, validation level, timestamps, sources) |
| `results/statistics.json` | totals, protocol distribution, quality, Telegram stats, latency, sources, history - **no links or secrets** |

Published remarks are normalised with `publishing.remark_template`
(default `{protocol} | {latency} | {category} | ProxyHunter`) so source advertising is not republished.

## Quality scoring

`score = 100 × Σ wᵢ·cᵢ / Σ wᵢ` over the last `history_window` test runs:

| Component (default weight) | Definition |
| --- | --- |
| success rate (0.35) | Laplace-smoothed successful attempts: `(s + 1) / (n + 2)` |
| latency (0.25) | median recent latency mapped logarithmically from 1 (≤ 300 ms) to 0 (≥ 5000 ms) |
| stability (0.20) | `0.6 × run consistency + 0.4 × (1 − jitter / latency)` |
| recency (0.10) | `0.5 ^ (hours since last success / 24)` |
| validation (0.10) | protocol 1.0 · handshake 0.8 · transport 0.6 · TLS 0.5 · TCP 0.3 |

Categories: **Excellent** ≥ 80, **Good** ≥ 60, **Average** ≥ 40, **Poor** < 40, **Offline** when the
latest test failed. Latency is the end-to-end time of the verification request through the proxy.

## Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| `0 working` although sources were collected | Your network may block many endpoints or the test URL; try another `testing.test_url`, run in CI, or use `python main.py check <uri>` to see the failing stage. |
| Telegram channel sources time out | `t.me` is blocked on your network; they work from GitHub-hosted runners. |
| VMess always fails at the tunnel stage | VMess AEAD rejects clocks off by > 120 s - sync your system clock (NTP). |
| `host ... is not in security.source_allowlist` | add the domain to `security.source_allowlist` (subdomains match automatically). |
| `blocked by policy: ... not public` | private/loopback targets are blocked by design; for a lab use `security.allowed_networks` or `allow_private_addresses: true`. |
| GitHub `HTTP 403` for `pattern` sources | API rate limit - set `GITHUB_TOKEN` (automatic in Actions). |
| `database is locked` | only one writer at a time on SQLite; don't run two pipelines on the same file (the API only reads). |
| REALITY / Vision / gRPC configs are only "tls" level | by design - those transports are verified up to TLS; set `publishing.require_protocol_verification: true` to publish fully verified configs only. |
| Want more detail | `--log-level DEBUG`, `--log-format json`. Logs never contain credentials. |

## Security policy

Highlights (full policy and reporting process: [SECURITY.md](SECURITY.md)):

* **SSRF protection** - only http(s) source URLs without credentials, on allowed ports, on allowlisted
  domains; redirects are followed manually and re-validated; `Authorization` is dropped on cross-host
  redirects; environment proxies are ignored.
* **Private & loopback restrictions** - private, loopback, link-local, CGNAT, multicast, reserved and
  documentation ranges (including IPv4-mapped / 6to4 / NAT64 embeddings) are blocked by default.
* **DNS rebinding protection** - names are resolved once, every address is validated, and connections
  go to the validated IP (also inside the aiohttp connector).
* **Authorization policy for tests** - blocked/allowed ports, endpoint allow/deny lists; only the
  proxy endpoint itself and the configured test URL / Telegram DC are contacted; per-IP concurrency
  and global connection-rate limits prevent hammering.
* **Resource limits** - response size caps, timeouts everywhere, bounded concurrency, test budgets.
* **Secret redaction** - share links, UUIDs, passwords, MTProto secrets and tokens are scrubbed from
  every log record and error stored in the database; `statistics.json` contains no links.
* **Supply chain** - pinned dependencies with hashes, Dependabot, plugins disabled by default.

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Quick checklist:

```bash
make dev        # install dev dependencies
make lint       # ruff + mypy
make test       # unit + integration tests
make interop    # optional: tests against Xray-core (PROXYHUNTER_XRAY_BIN)
```

## License

[MIT](LICENSE) © ProxyHunter contributors.
