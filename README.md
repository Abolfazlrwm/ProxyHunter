<div align="center">

<img src="proxyhunter/dashboard/static/favicon.svg" width="88" alt="ProxyHunter logo">

# ProxyHunter

**Automated multi-source proxy aggregator, validator, quality scorer and Telegram proxy monitor.**

[![CI](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/ci.yml)
[![Update proxies](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/update-proxies.yml/badge.svg)](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/update-proxies.yml)
[![Docker](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/docker.yml/badge.svg?branch=main)](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/docker.yml)
[![Pages](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/pages.yml/badge.svg)](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/pages.yml)
<br>
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License](https://img.shields.io/github/license/Abolfazlrwm/ProxyHunter)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Abolfazlrwm/ProxyHunter?sort=semver)](https://github.com/Abolfazlrwm/ProxyHunter/releases)
[![Ruff](https://img.shields.io/badge/lint-ruff-261230)](https://docs.astral.sh/ruff/)
[![mypy](https://img.shields.io/badge/types-mypy-2a6db2)](https://mypy-lang.org/)
[![Desktop](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/desktop.yml/badge.svg)](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/desktop.yml)
[![Windows](https://img.shields.io/badge/desktop-Windows%20x64-0078D4?logo=windows&logoColor=white)](docs/desktop.md)

[Live dashboard](https://abolfazlrwm.github.io/ProxyHunter/) · [Subscription](https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/subscription.txt) ·
[Telegram proxies](https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/telegram-proxies.txt) · [Quick start](#quick-start) · [API](#rest-api) ·
[Security](#security-and-privacy) · **[Desktop app](#desktop-application-windows)**

</div>

> [!TIP]
> **ProxyHunter Desktop (MVP preview) for Windows.** Collect, browse, validate and
> export configurations in a native app. No Python is needed.
> **[Download from Releases](https://github.com/Abolfazlrwm/ProxyHunter/releases?q=desktop&expanded=true)** ·
> [User guide](docs/desktop.md) · [راهنمای فارسی](docs/fa/desktop.md)

ProxyHunter discovers publicly shared proxy and VPN configurations, **proves** that they work with
real protocol handshakes, scores their quality over time and publishes only verified results as plain
text, JSON and base64 subscriptions - automatically, every few hours, through GitHub Actions.

> [!IMPORTANT]
> **Responsible use.** ProxyHunter is intended for legitimate network testing, research and education.
> It only reads *public* sources through public interfaces, never bypasses authentication or access
> controls, and only contacts the endpoints listed in the configurations it tests plus the test URL you
> configure. You are responsible for complying with the laws and terms of service that apply to you.

> [!WARNING]
> **Public proxies are untrusted.** Their operators can monitor or modify traffic that is not
> end-to-end encrypted. A *working* status and a high score only mean that a test request was relayed;
> they say nothing about privacy, anonymity or security.

> [!NOTE]
> **ProxyHunter 2.0** (release candidate, branch `develop`) adds database migrations, a failure
> taxonomy, explainable scores with confidence, proxy detail/history/status APIs, a searchable proxy
> table, validated publication with checksums and stricter privacy defaults. Upgrading from 1.x:
> [docs/MIGRATION_v2.md](docs/MIGRATION_v2.md).

## Table of contents

- [Why ProxyHunter](#why-proxyhunter)
- [Features](#features)
- [Supported protocols and verification depth](#supported-protocols-and-verification-depth)
- [Architecture](#architecture)
- [Using the published lists](#using-the-published-lists)
- [Telegram proxy support](#telegram-proxy-support)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Desktop application (Windows)](#desktop-application-windows)
- [CLI reference](#cli-reference)
- [Docker deployment](#docker-deployment)
- [Configuration](#configuration)
- [Sources](#sources)
- [GitHub Actions](#github-actions)
- [REST API](#rest-api)
- [Dashboard and screenshots](#dashboard-and-screenshots)
- [Output formats](#output-formats)
- [Quality scoring](#quality-scoring)
- [Security and privacy](#security-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Why ProxyHunter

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
   URL (for Telegram proxies: a `req_pq_multi` exchange with a Telegram data center).
5. **Score** quality from success rate, latency, stability, recency and verification depth; keep
   history for reliability trends.
6. **Publish** only configurations that passed, per protocol, as text/JSON/base64 subscription, with
   a separate Telegram proxy list and a live dashboard.

## Features

| Area | Highlights |
| --- | --- |
| Sources | GitHub (paths or glob patterns via API), public Telegram channels (`t.me/s/<channel>` web preview), subscriptions (honours `Subscription-Userinfo` expiry), websites, URLs, local files, plugins (`module:Class`, entry points) |
| Collection | asyncio + aiohttp, bounded concurrency, per-source timeouts, retries with exponential backoff + jitter (`Retry-After` aware), per-host token-bucket rate limiting, response size caps, source reliability statistics |
| Formats | share links, base64 (nested), HTML (links + text), Clash/Clash.Meta YAML, sing-box JSON, SIP008, generic JSON lists, `ip:port`, `user:pass@ip:port`, `ip:port:user:pass` |
| Validation | syntax & structural validation, endpoint normalisation (IDNA, IPv6), policy checks (ports, private ranges, allow/deny lists), DNS, TCP, TLS, protocol handshakes, end-to-end tunnel test, latency, jitter, stability (repeated attempts), optional byte-capped throughput, expiry detection, duplicate detection, **failure taxonomy** (timeout, unreachable, DNS, TLS, certificate, handshake, tunnel, ...) |
| Fair scheduling | a share of every run re-verifies working configurations, untested ones are tested round-robin across protocols, offline ones are retried with exponential backoff |
| Telegram | MTProto (simple, `dd` secure, `ee` fake-TLS with HMAC-verified ServerHello) and SOCKS5 proxies verified against a Telegram DC; only data-center-verified proxies are published as Telegram proxies, with `t.me` and `tg://` links |
| Scoring | transparent model v2: configurable weights, lifetime reliability, expiry factor, stored explanation (points per component) and confidence level; categories Excellent / Good / Average / Poor / Offline |
| Storage | SQLAlchemy 2 (SQLite by default, PostgreSQL tested in CI), versioned migrations with backup (`migrate`), test history with retention, pruning of dead entries |
| Publishing | text, JSON and base64 subscription files, protocol-specific files, statistics, publication policies (quality threshold, max age, trusted/untrusted/excluded/private sources, protocol-verified only), whole-output validation before writing, `manifest.json` with SHA-256 checksums |
| API & UI | optional read-only FastAPI service (credential-free by default) with listings, details, history, status, search, pagination and rate limiting; dependency-free dark dashboard with failure and latency charts and a searchable proxy table, also on GitHub Pages |
| Security | SSRF protection, private/loopback blocking, DNS-rebinding protection, URL validation, source allowlist, redirect re-validation, plugin gating, concurrency/resource limits, secret redaction, hash-pinned dependencies |
| Operations | CLI, structured JSON logging, hardened Docker image, docker-compose (API + worker), Makefile, scheduled collection and validation workflows with a freshness watchdog, CI with lint/type-check/tests (coverage gate)/dependency audit/CodeQL and an Xray-core interoperability job, reproducible benchmarks |

## Supported protocols and verification depth

Every check runs against the **validated IP** of the proxy only. *Protocol* level means a complete
request travelled through the proxy and the expected answer came back. Configurations are published
as *working* only after end-to-end protocol verification. A separate, metadata-only reachability
report includes partial checks satisfying `publishing.min_validation_level`; the level is recorded in `working-configs.json`. Details,
including what gRPC, XHTTP, REALITY and uTLS fingerprints mean for verification:
[docs/protocol-support.md](docs/protocol-support.md).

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

## Using the published lists

The scheduled workflow commits fresh results to [`results/`](results/) every six hours. Use the raw
URLs directly in clients or scripts (files are created by the first successful run):

| What | URL |
| --- | --- |
| Base64 subscription (VMess, VLESS, Trojan, Shadowsocks) | `https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/subscription.txt` |
| All verified-working configurations | `https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/working-configs.txt` |
| VLESS only (likewise `vmess.txt`, `trojan.txt`, `shadowsocks.txt`, `socks5.txt`, `http.txt`) | `https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/vless.txt` |
| Telegram proxies (`https://t.me/proxy?...` / `t.me/socks` links) | `https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/telegram-proxies.txt` |
| Metadata (latency, score, validation level, sources) | `https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/working-configs.json` |
| Statistics (no links or secrets) | `https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/main/results/statistics.json` |

**Subscription clients.** Add `subscription.txt` as a subscription URL in any client that accepts
base64-encoded share-link subscriptions (for example v2rayN, v2rayNG, NekoBox or Hiddify). The decoded
content is one share link per line; published remarks follow `publishing.remark_template`:

```text
vless://<uuid>@203.0.113.7:443?encryption=none&security=tls&sni=<sni>&type=ws&path=%2Fws#VLESS%20%7C%20182ms%20%7C%20Excellent%20%7C%20ProxyHunter
trojan://<password>@198.51.100.9:443?security=tls&sni=<sni>&type=tcp#Trojan%20%7C%20240ms%20%7C%20Good%20%7C%20ProxyHunter
ss://<base64url(method:password)>@192.0.2.33:8388#Shadowsocks%20%7C%20310ms%20%7C%20Good%20%7C%20ProxyHunter
```

*Placeholders and documentation IP ranges are shown above; the real files contain the actual
published configurations.* JSON entries look like this:

```json
{
  "protocol": "vless",
  "uri": "vless://<uuid>@203.0.113.7:443?...#VLESS%20%7C%20182ms%20%7C%20Excellent%20%7C%20ProxyHunter",
  "host": "203.0.113.7",
  "port": 443,
  "network": "ws",
  "security": "tls",
  "latency_ms": 182.3,
  "jitter_ms": 11.0,
  "quality_score": 91.4,
  "quality_category": "excellent",
  "validation_level": "protocol",
  "last_success_at": "2026-01-15T06:20:44Z",
  "sources": ["barry-far"]
}
```

Public configurations change quickly - always use the latest files, and prefer entries with
`validation_level: protocol` (see [verification depth](#supported-protocols-and-verification-depth)).

## Telegram proxy support

ProxyHunter has a dedicated Telegram subsystem ([`proxyhunter/telegram_proxy`](proxyhunter/telegram_proxy)):

* **Discovery** - `tg://proxy`, `tg://socks`, `https://t.me/proxy` and `https://t.me/socks` links in any
  source (including HTML pages of public channels), plus JSON lists with `server`/`port`/`secret`.
* **Secrets** - hex and base64 secrets; simple (16 bytes), secure (`dd`) and fake-TLS (`ee` + domain).
* **Verification** - MTProto proxies are checked with the obfuscated2 transport (and, for fake-TLS, a
  ClientHello whose ServerHello must carry the correct HMAC). A `req_pq_multi` request must then return
  a `resPQ` with our nonce from a Telegram data center - so a decoy web server can never pass. Telegram
  SOCKS5 proxies must relay the same exchange to the configured DC (`testing.telegram.*`).
* **Publication** - working proxies go to `telegram-proxies.txt` (link style `https` or `tg` via
  `publishing.telegram_link_style`) and `telegram-proxies.json` (latency, score, secret type).
* **Privacy** - secrets are redacted from every log line, error message and statistics file.

```text
https://t.me/proxy?server=203.0.113.20&port=443&secret=<secret>
https://t.me/socks?server=198.51.100.44&port=1080
```

## Installation

Requirements: **Python 3.12+** (CI tests 3.12 and 3.13 on Linux and 3.13 on Windows).

```bash
git clone https://github.com/Abolfazlrwm/ProxyHunter.git
cd ProxyHunter
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements.txt   # pinned runtime dependencies
pip install --no-deps -e .                         # optional: installs the `proxyhunter` command
```

Development setup (tests, linters): `pip install --require-hashes -r requirements-dev.txt && pip install --no-deps -e .`
or simply `make dev`.

PostgreSQL (optional): `pip install -e ".[postgres]"` and set
`PROXYHUNTER__DATABASE__URL=postgresql+psycopg://<user>:<password>@<host>:5432/proxyhunter`.

## Quick start

```bash
python main.py collect          # fetch all enabled sources from config/sources.yaml
python main.py test --limit 500 # validate + test up to 500 configurations
python main.py publish          # write results/*
python main.py stats            # show statistics
python main.py run              # collect + test + publish in one go
python main.py serve            # REST API + dashboard on http://127.0.0.1:8000/
```

### Offline demo (no internet, about 10 seconds)

```bash
python examples/local_demo.py           # add --serve to open the dashboard afterwards
```

The demo starts local SOCKS5, HTTP, Shadowsocks, Trojan (TLS), VLESS (WebSocket), VMess, MTProto and
fake Telegram data-center servers on `127.0.0.1`, writes a subscription with their share links plus
a dead, a blocked and two malformed entries, and runs `collect`, `test`, `publish`, `stats` and
`sources` through the real CLI. Every working result comes from a real protocol handshake and a
request through the local proxy; nothing outside your machine is contacted. Output of one run:

```text
$ python main.py test
Tested 9/9 configs in 2.05s: 8 working, 1 offline, 0 invalid, 0 untestable
  http              1 / 1      working
  mtproto           1 / 1      working
  shadowsocks       1 / 1      working
  socks5            2 / 3      working
  trojan            1 / 1      working
  vless             1 / 1      working
  vmess             1 / 1      working
  failures: timeout 1
```

## Desktop application (Windows)

<p align="center">
  <img src="docs/images/desktop-dashboard-light.png" width="860" alt="ProxyHunter Desktop dashboard (light theme)">
</p>

**ProxyHunter Desktop** is a native Windows app (PySide6) built on the same core: collection,
local import, a searchable proxy table, honest validation and verified local exports, with no
command line and no Python installation. Everything runs on your computer. There are no accounts,
no telemetry and no uploads.

| | |
|---|---|
| **Dashboard** | Live totals, protocol donut chart, status breakdown, recent activity, one-click actions |
| **Collect** | Bundled public sources with per-source progress and cancellation, or import your own file (text, Base64, Clash, sing-box, JSON) |
| **Proxies** | Paged, searchable and sortable table; verification level, latency, score breakdown and history. Credentials are never shown |
| **Validation** | Only end-to-end evidence counts as *Verified*. Fail-closed authorized scope, plus a free **local lab mode** for your own servers |
| **Export** | Credential-free JSON, CSV and TXT metadata; share links and subscriptions only with explicit consent. Every file is re-read and verified |
| **Backup and recovery** | Verified one-file backups, validated restores with a safety copy and automatic rollback, recovery from a damaged database, a backup before "Delete all" |
| **Diagnostics** | Health checks (database integrity, storage, sources, logs) with a report to [review before sharing](docs/desktop.md#diagnostics) |
| **Quality of life** | Light and dark themes, menus and shortcuts (F1, F5, Ctrl+F, Ctrl+1 to Ctrl+7, Ctrl+Shift+D), toasts, welcome screen, source health on the dashboard, multi-select export, single-instance activation |

<p align="center">
  <img src="docs/images/desktop-proxies-dark.png" width="425" alt="Proxy table (dark theme)">
  <img src="docs/images/desktop-diagnostics-light.png" width="330" alt="Diagnostics with a sanitized report">
</p>

<sub>The screenshots show real data: 22,180 configurations collected from the bundled public
sources (three Telegram sources were unreachable from the build machine's network). The three *verified* entries are local SOCKS5 test servers checked with the local lab mode.</sub>

**Get it:**
[Desktop 0.2.0 pre-release](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/desktop-v0.2.0) (installer or portable zip,
with SHA-256 checksums and signed build provenance) ·
[User guide](docs/desktop.md) ·
[راهنمای فارسی](docs/fa/desktop.md) ·
[Build from source](docs/desktop-build.md) ·
[Roadmap](docs/desktop-roadmap.md)

**Supported systems:** 64-bit Windows. Tested on Windows 11 and on Windows Server 2025 (the CI runner); Windows 10 is targeted but not yet verified.

From source: `pip install -e ".[desktop]"`, then `proxyhunter-desktop`.

## CLI reference

| Command | Purpose |
| --- | --- |
| `collect [--source NAME ...]` | collect from enabled (or the named) sources and store new configurations |
| `test [--limit N] [--protocol P ...] [--concurrency N]` | validate and connectivity-test stored configurations |
| `publish [--output DIR]` | write all result files |
| `run [--limit N] [--skip-collect] [--skip-test] [--loop --interval S]` | full pipeline, optionally as a long-running worker |
| `stats [--json]` | statistics (totals, protocols, Telegram, quality, sources) |
| `sources [--json]` | sources and their reliability |
| `check URI [--json]` | test one share link ad hoc (nothing is stored, credentials are never echoed) |
| `serve [--host H] [--port P]` | REST API and dashboard |
| `migrate [--check]` | create or upgrade the database schema (`--check` only reports; `init-db` is an alias) |
| `prune` | apply retention rules |

Global options: `--config PATH`, `--log-level {DEBUG,INFO,WARNING,ERROR}`, `--log-format {console,json}`,
`--version`. Exit codes: `0` success, `1` failure, `2` usage or configuration error.

`check` output against a local SOCKS5 test server (port shown as 1080; the password is never echoed):

```text
endpoint          socks5://127.0.0.1:1080
status            working
success           True
validation_level  protocol
stage             complete
latency_ms        13.69
connect_ms        4.34
jitter_ms         12.78
attempts          3
successes         3
```

and for an address the security policy does not allow (nothing is contacted):

```text
endpoint          socks5://192.0.2.10:1080
status            invalid
success           False
validation_level  none
stage             policy
attempts          0
successes         0
failure           blocked
error             blocked by policy: address 192.0.2.10 is not public (private)
```

Full reference: [docs/cli.md](docs/cli.md).


## Docker deployment

```bash
cp .env.example .env                 # optional overrides
docker compose up -d --build         # api (127.0.0.1:8000) + worker (runs every hour)
docker compose logs -f worker
docker compose run --rm worker stats # one-off commands
```

* `api` serves the REST API and dashboard; `worker` runs `run --loop`.
* Data lives in the `proxyhunter-data` volume (SQLite); published files in `./results`.
* Containers run as a non-root user with a read-only root filesystem, no capabilities and a health
  check (`/api/v1/health`). The [Docker workflow](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/docker.yml) builds the image and validates
  exactly this hardened runtime on every relevant change.

Standalone: `docker build -t proxyhunter . && docker run --rm -v "$PWD/results:/app/results" proxyhunter run`.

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
| `api` | `host`, `port`, `rate_limit_per_minute`, `rate_limit_burst`, `cors_origins`, `trust_forwarded_headers`, `trusted_proxies`, `expose_config_uris` |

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
  GitHub Secret in CI, see below). Sources loaded from that file default to `private: true` (any
  source may set it): their location and error details are hidden from logs, the database,
  `statistics.json` and the dashboard. Add `publish: false` to keep their configurations out of the
  public lists as well.
* The bundled list contains public community repositories that were reachable when it was written;
  public lists change often - review them with `python main.py sources`.
* Custom sources: see [docs/plugins.md](docs/plugins.md) and [`examples/plugins`](examples/plugins).

## GitHub Actions

| Workflow | Trigger | What it does |
| --- | --- | --- |
| [CI](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/ci.yml) | push (`main`, `develop`) / pull request | Ruff lint + format check, mypy, actionlint, `pip-audit` on the runtime, development and release lock files, dependency review (PRs), pytest on Linux (3.12, 3.13) and Windows (3.13) with a coverage gate, headless-browser dashboard tests and JUnit/coverage reports, the database tests on PostgreSQL 16 and 17 (including upgrades of and rollback to the released v1.0.0 code), Xray-core interoperability tests |
| [CodeQL](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/codeql.yml) | push / pull request / weekly | static analysis of Python, the dashboard JavaScript and the workflows |
| [Update proxies](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/update-proxies.yml) | every 6 hours (full), every 6 hours offset by 3 h (validation only), manual | migrate → collect → validate/test → deduplicate/score → publish → statistics → commit `results/` when changed; manual runs can be dry runs (`publish: false`) |
| [Results freshness](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/freshness.yml) | twice a day, manual | fails (and notifies) when the published results are older than `PROXYHUNTER_MAX_RESULTS_AGE_HOURS` (18) |
| [Docker](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/docker.yml) | Docker-related changes, tags, manual | build, Trivy vulnerability scan (fails on fixable critical findings; high too for tags) with image SBOM, CLI smoke tests, hardened container start, health check, API probes; optional GHCR publish |
| [Release artifacts](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/release.yml) | version tags, manual dry run, PRs changing release tooling (build only) | wheel + sdist built twice and compared (reproducibility), CycloneDX SBOM, `SHA256SUMS`, wheel smoke test, signed build provenance; for tags: upload to the release or create a **draft** |
| [Pages](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/pages.yml) | after each update on `main`, dashboard changes, manual | deploys the dashboard and public results to <https://abolfazlrwm.github.io/ProxyHunter/> |
| [Benchmarks](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/benchmarks.yml) | changes on `develop`, manual | CPU-bound stages against a baseline version on the same runner ([results](docs/benchmarks.md)) |

Security design of the workflows:

* Every action is pinned to a full commit SHA; Dependabot keeps pins, Python and Docker dependencies current.
* The default `GITHUB_TOKEN` is read-only; each job requests only what it needs.
* The update pipeline processes untrusted public content in a **read-only** job without persisted git
  credentials; a separate job with `contents: write` only commits the generated files. Commits made with
  `GITHUB_TOKEN` do not trigger other workflows, so there are no loops.
* Manual inputs are validated before use; secrets are passed only through environment variables.
* Actions caches of the default branch can be restored by pull-request workflows, so the SQLite
  database is cached only when no private sources are configured.

Configuration (*Settings → Secrets and variables → Actions*):

| Name | Kind | Purpose |
| --- | --- | --- |
| `PROXYHUNTER_DATABASE_URL` | secret | optional external database (default: SQLite persisted with `actions/cache`) |
| `PROXYHUNTER_PRIVATE_SOURCES` | secret | optional YAML list of private sources (`private: true` by default), never committed; while it is set the SQLite database is not cached, so use `PROXYHUNTER_DATABASE_URL` to keep history |
| `PROXYHUNTER_TEST_LIMIT` | variable | configurations tested per run (default 3000) |
| `PROXYHUNTER_TEST_CONCURRENCY` | variable | parallel tests (default 128) |
| `PROXYHUNTER_MIN_QUALITY` | variable | minimum score for working lists (default 0) |
| `PROXYHUNTER_MAX_RESULTS_AGE_HOURS` | variable | age after which the freshness watchdog fails (default 18) |
| `PUBLISH_DOCKER_IMAGE` | variable | `true` to publish `ghcr.io/abolfazlrwm/proxyhunter` for version tags / manual runs |

To change the schedule, edit the `cron` expression in
[`update-proxies.yml`](.github/workflows/update-proxies.yml) (GitHub requires literal values).

## REST API

Start with `python main.py serve` (interactive docs at `/docs`, OpenAPI at `/openapi.json`; full
reference in [docs/api.md](docs/api.md)). All endpoints are read-only `GET`s, rate limited per client
IP (`429` + `Retry-After` when exceeded), only expose configurations allowed by the publication
policy and never name private sources. **Share links are omitted by default**
(`api.expose_config_uris: false`) because they embed proxy credentials.

| Method & path | Description |
| --- | --- |
| `GET /api/v1/health` | liveness: service + database status, last collection/test timestamps |
| `GET /api/v1/ready` | readiness: `200` when the database answers and its schema is current, else `503` |
| `GET /api/v1/status` | schema version, totals, latest collection / validation / publication runs |
| `GET /api/v1/stats` | full statistics document (same as `results/statistics.json`, incl. failure kinds) |
| `GET /api/v1/configs` | published configurations (working, plus untested when allowed) |
| `GET /api/v1/configs/working` | configurations whose latest test succeeded |
| `GET /api/v1/configs/{protocol}` | working configurations of one protocol (`vmess`, `vless`, `trojan`, `shadowsocks`, `socks5`, `http`, `https`, `mtproto`) |
| `GET /api/v1/telegram-proxies` | Telegram-verified MTProto / SOCKS5 proxies (`type=mtproto\|socks5`) |
| `GET /api/v1/proxies/{id}` | one configuration with score explanation, confidence, failure kind and recent tests |
| `GET /api/v1/proxies/{id}/history` | recent tests of one configuration |
| `GET /api/v1/sources` | source reliability statistics (public sources), pauses of failing sources and rejected links per category |
| `GET /api/v1/history?days=30` | daily test aggregates |

Prometheus metrics (aggregates only, no links or secrets) are available at `/metrics` with
`api.enable_metrics: true` - see [monitoring](docs/deployment.md#monitoring).

Common query parameters: `page` (1-based), `page_size` (≤ `api.max_page_size`), `protocol`
(repeatable), `category` (`excellent|good|average|poor`), `min_score`, `max_latency_ms`, `source`,
`telegram`, `q` (host search), `sort` (`score|latency|last_checked|first_seen`), `order` (`asc|desc`).

```bash
curl "http://127.0.0.1:8000/api/v1/configs/working?protocol=vless&sort=latency&order=asc&page_size=20"
```

Response generated against a local test database (documentation address):

```json
{
  "items": [
    {
      "id": "a5cd2be55c915452",
      "protocol": "vless",
      "uri": null,
      "host": "192.0.2.10",
      "port": 443,
      "network": "tcp",
      "security": "tls",
      "telegram": false,
      "status": "working",
      "quality_score": 90.47,
      "quality_category": "excellent",
      "validation_level": "protocol",
      "latency_ms": 184.5,
      "jitter_ms": 6.2,
      "throughput_kbps": null,
      "first_seen_at": "2026-12-09T21:13:15.816080Z",
      "last_checked_at": "2026-12-09T21:13:15.816080Z",
      "last_success_at": "2026-12-09T21:13:15.816080Z",
      "sources": [
        "example-list"
      ],
      "confidence": "low"
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 20,
  "pages": 1
}
```

## Dashboard and screenshots

The dashboard is published at **<https://abolfazlrwm.github.io/ProxyHunter/>** after each update and is also served locally by
`python main.py serve` at <http://127.0.0.1:8000/>. It shows totals, working/offline counts, protocol
distribution, quality categories, Telegram statistics, average latency, failure reasons, latency per
protocol, a searchable, sortable and paginated proxy table, source reliability, the last collection time
and historical reliability. It is a static page without third-party scripts (strict
Content-Security-Policy) and never displays links or credentials.

![ProxyHunter dashboard](docs/images/dashboard.png)

*The 2.0 dashboard showing the published results of a real pipeline run (develop dry run
[48414256448](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48414256448), 2026-12-09 21:56 UTC:
12 public sources, 22,498 unique configurations, 3,000 tested in that run). The numbers change with every
run.*

The interactive API documentation is served at `/docs` (OpenAPI schema at `/openapi.json`):

![ProxyHunter API documentation](docs/images/api-docs.png)

`python main.py stats` after the same run (copied from the job log):

```text
ProxyHunter 2.0.0rc1 statistics (2026-12-09T21:56:23Z)
  discovered 22498  working 1392  offline 6905  pending 14132  invalid 69  expired 0  untestable 0
  latency avg 1316.5 ms, median 1101.5 ms
  protocols:
    vmess        total    6842  working    505  avg 589.6 ms
    socks5       total    6283  working     39  avg 3076.6 ms
    vless        total    4176  working    320  avg 942.1 ms
    shadowsocks  total    2697  working     46  avg 1190.9 ms
    http         total    1070  working    131  avg 4466.9 ms
    trojan       total    1000  working     12  avg 865.2 ms
    mtproto      total     430  working    339  avg 1366.0 ms
  telegram: 339 working / 430 total (MTProto 339, SOCKS5 0)
  quality:  excellent 776  good 543  average 73  poor 0
  last collection: 2026-12-09T21:54:28Z   last test: 2026-12-09T21:56:20Z
```

Newer versions add a `failures:` line (for example `failures: timeout 2779  unreachable 670 ...`).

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

Configurations that failed validation (invalid, offline, expired, untestable) are never published.

## Quality scoring

Scoring model v2: `score = 100 × expiry_factor × Σ wᵢ·cᵢ / Σ wᵢ` over the last `history_window` runs.

| Component (default weight) | Definition |
| --- | --- |
| success rate (0.30) | recent availability: Laplace-smoothed successful attempts `(s + 1) / (n + 2)` |
| latency (0.25) | median recent latency mapped logarithmically from 1 (≤ 300 ms) to 0 (≥ 5000 ms) |
| stability (0.15) | `0.6 × run consistency + 0.4 × (1 − jitter / latency)` |
| recency (0.10) | `0.5 ^ (hours since last success / 24)` |
| validation (0.10) | handshake depth: protocol 1.0 · handshake 0.8 · transport 0.6 · TLS 0.5 · TCP 0.3 |
| reliability (0.10) | lifetime success ratio of all runs: `(good runs + 1) / (runs + 2)` |

The expiry factor fades a score to 50 % during the last `expiry_warning_hours` (72) before an expiry
date announced by the source. Every score is stored with an **explanation** (the points each
component contributed - they add up to the score) and a **confidence** level (`high` from 5 runs,
`medium` from 2, lowered when the last check is older than 24 h), visible in
`GET /api/v1/proxies/{id}`, `working-configs.json` and the dashboard.

Categories: **Excellent** ≥ 80, **Good** ≥ 60, **Average** ≥ 40, **Poor** < 40, **Offline** when the
latest test failed. Latency is the end-to-end time of the verification request through the proxy. A
score measures reachability and performance only - **never privacy, anonymity or security**.

## Security and privacy

Full policy and private reporting: [SECURITY.md](SECURITY.md) - report vulnerabilities through
[GitHub private vulnerability reporting](https://github.com/Abolfazlrwm/ProxyHunter/security/advisories/new).

* **SSRF protection** - only http(s) source URLs without credentials, on allowed ports, on allowlisted
  domains; redirects are followed manually and re-validated; `Authorization` is dropped on cross-host
  redirects; environment proxies are ignored.
* **Private & loopback restrictions** - private, loopback, link-local, CGNAT, multicast, reserved and
  documentation ranges (including IPv4-mapped / 6to4 / NAT64 embeddings) are blocked by default.
* **DNS rebinding protection** - names are resolved once, every address is validated, and connections
  go to the validated IP (also inside the aiohttp connector).
* **Safe testing** - blocked/allowed ports, endpoint allow/deny lists; only the proxy endpoint itself and
  the configured test URL / Telegram DC are contacted; per-IP concurrency and global connection-rate
  limits; no port scanning.
* **Resource limits** - response size caps, timeouts everywhere, bounded concurrency, test budgets.
* **Secret redaction** - share links, UUIDs, passwords, MTProto secrets and tokens are scrubbed from every
  log record and stored error; `statistics.json` and the dashboard contain no links.
* **Data minimisation** - no raw source documents, HTTP headers, tokens or resolved addresses are stored;
  `.env`, databases and private source files are git-ignored.
* **Supply chain** - hash-pinned lock files, SHA-pinned actions, Dependabot, `pip-audit` in CI, secret
  scanning with push protection, plugins disabled by default; digest-pinned container base image
  scanned with Trivy; release artifacts with a reproducibility check, CycloneDX SBOM, `SHA256SUMS`
  and signed build provenance ([verification](docs/security.md#verifying-release-artifacts)).
* **Reverse proxies** - `X-Forwarded-For` is honoured only from the addresses in
  `api.trusted_proxies` ([deployment](docs/deployment.md#behind-a-reverse-proxy)).
* **Public proxies are untrusted** - a working status is not evidence of privacy or safety; their
  operators can read and modify unencrypted traffic ([risks](docs/security.md#risks-of-public-proxies)).

## Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| `0 working` although sources were collected | Your network may block many endpoints or the test URL; try another `testing.test_url`, run in CI, or use `python main.py check <uri>` to see the failing stage. |
| Telegram channel sources time out | `t.me` is blocked on your network; they work from GitHub-hosted runners. |
| VMess always fails at the tunnel stage | VMess AEAD rejects clocks off by more than 120 s - sync your system clock (NTP). |
| `host ... is not in security.source_allowlist` | add the domain to `security.source_allowlist` (subdomains match automatically). |
| `blocked by policy: ... not public` | private/loopback targets are blocked by design; for a lab use `security.allowed_networks` or `allow_private_addresses: true`. |
| GitHub `HTTP 403` for `pattern` sources | API rate limit - set `GITHUB_TOKEN` (automatic in Actions). |
| `database is locked` | only one writer at a time on SQLite; don't run two pipelines on the same file (the API only reads). |
| REALITY / Vision / gRPC / XHTTP are only TLS-level | These transports are not verified end to end by the built-in clients. They are excluded from working outputs. See [protocol support](docs/protocol-support.md). |
| A configuration is in inventory but not in the working list | Inventory is not end-to-end verification. Inspect the level in the separate reachability report; transport reachability alone never qualifies as working. |
| Raw result URLs return 404 | the update workflow has not completed a run yet - start it from the Actions tab. |
| Want more detail | `--log-level DEBUG`, `--log-format json`. Logs never contain credentials. |

## Documentation

| Topic | Document |
| --- | --- |
| Installation (Linux, Windows PowerShell, Docker, PostgreSQL) | [docs/installation.md](docs/installation.md) |
| Command line | [docs/cli.md](docs/cli.md) |
| REST API | [docs/api.md](docs/api.md) |
| Configuration reference | [docs/configuration.md](docs/configuration.md) |
| Architecture, publishing, scoring | [docs/architecture.md](docs/architecture.md) |
| Protocol support and verification depth | [docs/protocol-support.md](docs/protocol-support.md) |
| Deployment, reverse proxy, health checks, monitoring | [docs/deployment.md](docs/deployment.md) |
| Database migrations, backups and rollback | [docs/database-migrations.md](docs/database-migrations.md) |
| Security model, audit findings, accepted alerts | [docs/security.md](docs/security.md) |
| Final release audit (2.0) | [docs/FINAL_RELEASE_AUDIT.md](docs/FINAL_RELEASE_AUDIT.md) |
| Source plugins | [docs/plugins.md](docs/plugins.md) |
| Troubleshooting and failure kinds | [docs/troubleshooting.md](docs/troubleshooting.md) |
| Upgrading from 1.x | [docs/MIGRATION_v2.md](docs/MIGRATION_v2.md) |
| Benchmarks | [docs/benchmarks.md](docs/benchmarks.md) |
| Roadmap | [docs/V2_ROADMAP.md](docs/V2_ROADMAP.md) |

## Contributing

Contributions are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md), and use [Discussions](https://github.com/Abolfazlrwm/ProxyHunter/discussions)
for questions. Quick checklist:

```bash
make dev        # install dev dependencies (hash-pinned)
make lint       # ruff + mypy
make test       # unit + integration tests
make interop    # optional: tests against Xray-core (PROXYHUNTER_XRAY_BIN)
```

## License

[MIT](LICENSE) © ProxyHunter contributors. See [CHANGELOG.md](CHANGELOG.md) for release history.

Hosted jobs require explicit [endpoint authorization](docs/hosted-authorization.md) and upload only aggregate statistics.

After `publish`, use `python main.py snapshot` to locate the verified output directory. Pin it once when reading multiple files; see [snapshot migration](docs/deployment.md#publication-snapshots-v2-migration).
