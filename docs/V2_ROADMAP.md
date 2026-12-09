# ProxyHunter 2.0 roadmap

This roadmap is based on an audit of the `main` branch at `333b2d2` (tag `v1.0.0`) performed on
2026-12-09. Every finding below was verified against the code, the test suite or the GitHub API;
nothing is copied from earlier reports. Work happens on the `develop` branch; `main` and the
`v1.0.0` release stay untouched until a reviewed pull request is merged.

Status legend: **done** = implemented, tested and committed on `develop`; **issue** = tracked as a
GitHub issue for a later release. Status as of `v2.0.0-rc.2` preparation (2026-12-10); the review
between rc.1 and rc.2 is summarised in section 6.

## 1. Audit summary

| Area | Verified state of v1.0.0 |
| --- | --- |
| Tests | 220 passed, 0 skipped (incl. 2 Xray-core interop), strict `-X dev -W error::ResourceWarning`, line+branch coverage 88 % (6 027 statements). No coverage threshold is enforced. |
| CI | Ruff, mypy, actionlint, pip-audit, pytest (Linux 3.12/3.13, Windows 3.13), Xray interop, Docker build + hardened run, Pages. All green on `333b2d2`. |
| Scheduling | The `Update proxies` cron (`17 */6 * * *`) produced **no scheduled run** in the first slot after it was registered (18:17 UTC); only manual runs exist. GitHub may delay or drop scheduled events. |
| Database | SQLite/PostgreSQL via SQLAlchemy. **No migration system**: `create_schema()` calls `create_all()` and stamps version 1, so new columns would never reach existing databases (including the one cached by the update workflow). |
| Collection | 7 source types, retries with backoff, per-host token buckets, allowlist, redirect re-validation, source statistics. Parse errors are only counted, not categorised. |
| Validation | DNS → TCP → TLS → transport → handshake → tunnel stages, real protocol clients, attempts/jitter, offline backoff. Failures are free-text strings only; timeout / unreachable / TLS / handshake failures cannot be distinguished in data or statistics. |
| Scoring | Five weighted components (configurable) computed per test, but components are **not stored or exposed**; no confidence indicator, no long-term reliability or expiry factor. |
| API | Read-only FastAPI with pagination, filters, sorting, rate limiting, security headers. `api.expose_config_uris` defaults to **true** (share links incl. credentials in API responses). No proxy detail, history or run-status endpoints. |
| Publishing | Atomic per-file writes, policy filters. No manifest/checksums, no validation of the generated set, ordering depends on scores that change every run. |
| Telegram | Real MTProto (`req_pq_multi`) and SOCKS5→DC checks. When `verify_socks_via_telegram` is disabled, SOCKS5 proxies flagged `telegram` are still listed as Telegram proxies after an HTTP-only test. |
| Security | SSRF/DNS-rebinding protection, private/reserved ranges blocked, plugin gating, redaction, hardened container and compose file. See findings below. |
| GitHub | Public, MIT, Issues + Discussions on, read-only default token, fork-PR approval for all external contributors, secret scanning + push protection, Dependabot alerts/updates, private vulnerability reporting. **No branch protection or rulesets, CodeQL not configured, SHA pinning not enforced.** One open Dependabot PR (#1). |

## 2. Findings

### Bugs

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| B1 | high | No schema migrations; schema changes break existing databases. | `database/engine.py` (`create_all` + version stamp only) |
| B2 | medium | Deeply nested YAML raises an uncaught `RecursionError` that aborts extraction for the whole source. | reproduced with a 5 000-level document |
| B3 | medium | Private / non-publishable source **names** leak through `sources` in API responses and `working-configs.json`, because attribution lists every linked source. | `ProxyView.source_names`, `Publisher._entry` |
| B4 | medium | Private sources are published unless `publish: false` is set explicitly. | `SourceDefinition.publish` default |
| B5 | low | SOCKS5 proxies can be published as Telegram proxies without a Telegram data-center test (when `verify_socks_via_telegram: false`). | `Publisher.publish` telegram selection |
| B6 | low | Scheduled update did not run in its first slot; there is no alerting when results go stale. | Actions run list |
| B7 | high | *(found during implementation)* Working configurations were only re-tested when the budget remained after **all** untested ones; with ~18 700 pending they were not re-verified for many runs and aged out of the published lists. | `select_for_testing` |
| B8 | medium | *(found during implementation)* Upgraded 1.x databases showed private sources by name until the next collection (v1 never stored the flag). | dashboard render of the migrated fixture |
| B9 | medium | *(found by CodeQL)* The dashboard's `?data=` parameter accepted any URL; on GitHub Pages (no CSP header) a crafted link displayed third-party data on the official site. Live in 1.0.0. | reproduced with headless Edge |

### Security weaknesses

| ID | Severity | Finding |
| --- | --- | --- |
| S1 | high | API returns share links with credentials by default (`expose_config_uris: true`). |
| S2 | medium | B2/B3/B4 above (parser DoS, attribution leak, private publishing default). |
| S3 | medium | `statistics.json` and `/api/v1/sources` list private sources by name. |
| S4 | low | No CodeQL / dependency-review in CI; SHA pinning not enforced at repository level. |
| S5 | low | No coverage gate: test quality can regress silently. |

### Technical debt and missing features

| ID | Area | Item |
| --- | --- | --- |
| T1 | data | No failure taxonomy (`timeout`, `unreachable`, `dns`, `tls`, `certificate`, `handshake`, `tunnel`, `invalid`, `expired`, ...). |
| T2 | scoring | Score explanation, confidence and long-term reliability are not persisted or exposed. |
| T3 | API | Missing proxy detail, per-proxy history, collection/validation status endpoints. |
| T4 | dashboard | No proxy table with search, filters and pagination; no latency or failure charts. |
| T5 | publishing | No manifest with counts/checksums; no pre-publication validation; unstable ordering. |
| T6 | CI | No workflow trigger for `develop`; no dry-run mode for the update pipeline; no separate re-validation schedule. |
| T7 | docs | No installation guide per OS, CLI/API/configuration references, migration guide or benchmarks. |
| T8 | perf | No reproducible benchmarks for extraction, storage and validation throughput. |

## 3. Prioritised work

P0 = required for `v2.0.0-rc.1`, P1 = should be in 2.0 if time allows, P2 = later (GitHub issues).

| Priority | Task | Phase | Status |
| --- | --- | --- | --- |
| P0 | Versioned database migrations (SQLite + PostgreSQL DDL), `migrate` CLI, v1 → v2 upgrade test on a real v1 schema | 4 | done (PostgreSQL CI: #2) |
| P0 | Parser hardening: YAML/JSON depth limits, `RecursionError` handling, security regression tests (B2) | 2 | done |
| P0 | Private-source policy: private ⇒ not published by default, attribution limited to public sources everywhere (B3, B4, S3) | 2 | done (incl. B8) |
| P0 | API credential policy: credential-free responses by default with documented opt-in (S1) | 2 | done |
| P0 | Failure taxonomy stored per test and per proxy, surfaced in statistics, API and dashboard (T1) | 3 | done |
| P0 | Telegram verification flag; only Telegram-verified SOCKS5 proxies in Telegram outputs (B5) | 6 | done |
| P0 | Transparent scoring: persisted components, explanation, confidence, reliability and expiry factors (T2) | 4 | done |
| P0 | API: proxy detail, history, status endpoints; status filter (T3) | 5 | done |
| P0 | Publishing: manifest with checksums, pre-publication validation, deterministic ordering (T5) | 6 | done (ordering is deterministic for a given database state; scores change between runs) |
| P0 | CI: develop triggers, coverage gate, CodeQL, dependency review, update dry-run input (T6, S4, S5) | 7 | done |
| P0 | Documentation set (installation, CLI, API, configuration, migration, benchmarks) (T7) | 7 | done |
| P1 | Dashboard proxy table with search/filter/pagination, latency and failure charts (T4) | 5 | done (incl. B9) |
| P1 | Reproducible benchmarks v1 vs v2 (T8) | 4 | done (runner workflow) |
| P1 | Stale-results watchdog / alert (B6) | 7 | done (effective once merged to `main`; #6) |
| P2 | Source cooldown after repeated failures; categorised parser errors per source | 3 | done in rc.2 (#5) |
| P2 | PostgreSQL CI job (service container) | 7 | done in rc.2: PostgreSQL 16 + 17, v1 upgrade (#2) |
| P2 | Validation of gRPC / xhttp transports and uTLS fingerprints | 3 | issue #3 |
| P2 | Results on a dedicated branch so `main` can be protected by rulesets | 7 | issue #4 (repository settings: #7) |
| P0 | Re-verification budget for working configurations (B7) | 3 | done |

## 4. Phases and acceptance criteria

1. **Audit and roadmap** - this document; findings verified.
2. **Architecture and security** - B2, B3, B4, S1, S3 fixed; each fix has a regression test; no test
   weakened.
3. **Collection and validation** - every failed test stores a failure kind; integration tests prove
   `timeout`, `unreachable`, `certificate`, `handshake` and `tunnel` classification against local
   servers; nothing is reported as working without a successful protocol check.
4. **Database and scoring** - migrations upgrade a v1.0.0 database without data loss (tested);
   fresh installs and upgraded databases have identical schemas; score explanation sums to the
   stored score; benchmarks are reproducible with a documented environment.
5. **API and dashboard** - new endpoints documented in OpenAPI and tested; no endpoint returns
   credentials unless explicitly enabled; dashboard renders only via `textContent`.
6. **Publishing and Telegram** - `results/manifest.json` lists every file with its SHA-256;
   publication aborts if validation fails; Telegram outputs contain only Telegram-verified proxies.
7. **Testing, CI/CD, documentation** - Ruff, mypy, actionlint, pip-audit, pytest with coverage gate
   green locally and in CI on `develop`; docs reviewed for real commands and URLs.
8. **Release candidate** - all of the above green; v1 → v2 upgrade verified with the real cached
   database in an Actions dry run; `v2.0.0-rc.1` pre-release only if every criterion passes.

## 5. Risks

| Risk | Mitigation |
| --- | --- |
| Migration corrupts the cached production database | migrations are additive (new columns/indexes only), run in a transaction, verified on a v1 fixture and in an Actions dry run before merging |
| Changing API defaults breaks clients | documented migration path (`api.expose_config_uris: true`), entry in `docs/MIGRATION_v2.md` and CHANGELOG |
| New score model changes published ordering | documented weights; explanation exposed so users can audit scores |
| Workflow changes affect production schedules | schedules only run from `main`; `develop` runs are manual dry runs without commits |
| Network-dependent tests become flaky | classification tests use local servers only; public-internet tests stay opt-in |

## 6. Second review (rc.1 to rc.2)

A second pass over the 2.0 code with exploratory fuzzing, 15 property-based tests (Hypothesis) and
code reading. Every finding was reproduced first and is fixed on `develop` with a regression test
that fails without the fix.

| ID | Severity | Finding | Fix |
| --- | --- | --- | --- |
| B10 | high | B9 is live on the 1.0.0 GitHub Pages dashboard. | hotfix `1.0.1` for `main` (pull request #8), merged into `develop` |
| B11 | high | A ~700-byte Clash document with nested YAML aliases in a proxy's `name` made extraction build gigabytes of text: one listed source could exhaust the pipeline's CPU and memory. The existing alias-bomb test did not reach this path. | alias-expanded size bounded while the document is composed; recursive aliases rejected |
| B12 | high | One malformed structured entry (`sni: [a, b]`) discarded its whole document; `username: [x]` passed validation and aborted the entire collection run in the deduplicator. | explicit value conversion in the Clash / sing-box / SIP008 / JSON builders, `ProxyConfig.type_errors()` in validation, collector guard |
| B13 | medium | YAML 1.1 coercion changed Clash credentials: `0123` → `83`, `1:30` → `90`, `yes` → `True`. | Clash scalars are loaded as text and converted per field |
| B14 | medium | Offline configurations whose retest backoff had elapsed could be skipped indefinitely behind long-dead ones (fixed-size window filtered in Python). | backoff evaluated in SQL (`CASE` over failure counts) |
| B15 | medium | With `api.trust_forwarded_headers` the rate limiter keyed clients by the left-most, client-controlled `X-Forwarded-For` entry: rotating a forged header bypassed the limit. | right-most entry, new `api.trusted_proxy_count` |
| B16 | low | Re-raising a cached DNS failure grew its traceback for every configuration on the same host. | traceback reset on re-raise |

Also in rc.2: source cooldown and rejected-link categories (#5), PostgreSQL 16/17 CI with a v1 upgrade
(#2), cached host normalisation (validation 2.6x faster on repeated hosts), real screenshots, failure
reasons in `stats`, tests for every SOCKS5 failure path and HTTP `CONNECT` tunnels.
