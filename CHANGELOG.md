# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased] - ProxyHunter Desktop 0.2.0 (prepared, not released)

Release notes: [docs/releases/desktop-v0.2.0.md](docs/releases/desktop-v0.2.0.md).

### Added

- Database **backup and restore** (`proxyhunter.desktop.backup`):
  - consistent online backups that are integrity-checked and self-contained;
  - restores accept only validated files and refuse newer schemas;
  - the replaced database is kept as a safety copy, and a failed reopen is rolled back automatically.
- **Diagnostics** (`proxyhunter.desktop.diagnostics`, Help → Diagnostics…, Ctrl+Shift+D):
  - real health checks of versions, storage, database integrity and schema, sources, validation mode and logs;
  - a sanitized report (redacted, home folder shown as `~`, no endpoints or share links).
- Dashboard **source health** (OK, failing, paused and never-fetched counts, with the latest errors).
- Multi-select in the proxy table and **Export selected rows**.
- Single-instance activation: a second launch brings the running window to the front (local named pipe, one fixed message).
- Accessible names and descriptions for navigation, filters, tables and charts.
- Regression tests for data safety (`tests/desktop/test_data_safety.py`, `tests/desktop/test_ui_data_safety.py`),
  restore fault injection at every rename and crash point (`tests/desktop/test_restore_transaction.py`)
  and error classification with real SQLite failures (`tests/desktop/test_error_classification.py`).
- `ProxyHunterDesktop.exe --check-data REPORT`: opens the existing user data like a normal start and
  reports integrity, counts and settings (used by the CI upgrade test).
- CI installs into a folder with spaces and non-ASCII characters and checks that the installed app opens
  data in a folder whose name contains `%20`, `#` and non-ASCII characters.
- Release-readiness regression tests (`tests/desktop/test_release_hardening.py`, `tests/desktop/test_ui_release_hardening.py`).
- CI upgrade test with a **real database written by the previous release's code**, verified after the
  upgrade by the upgraded application and independently with sqlite3 (same records, settings kept),
  and again after uninstalling.

### Changed

- **Network:** downloads from public sources accept up to 20 MiB (the core default is 10 MiB), the
  same limit as local imports. Authorization rules, verification levels and contacted hosts are unchanged.
- CI: uninstall keeps user data; in-place upgrade from the newest published desktop release, with stale-file detection.

### Fixed

- Desktop imports between 10 and 20 MiB failed because the core's 10 MiB default contradicted the
  documented 20 MiB limit. Import failures of local files now give an actionable message.
- Backups inherited WAL mode and could depend on side files; they are now single self-contained files.
- Installer upgrades could leave stale bundled libraries; `[InstallDelete]` now clears `{app}\_internal`.
- Local imports were silently cut at 20,000 configurations (the per-source cap for public sources). Imports
  now allow 200,000 (`MAX_IMPORT_CONFIGS`, equal to the core's total limit). The core reports sources cut
  by a size limit in `CollectSummary.truncated`, also when `max_total_configs` is reached, and the desktop
  shows truncated imports and collections as warnings.
- SQLite "database or disk is full", "locked", "readonly" and "malformed" errors (also when wrapped by
  SQLAlchemy) now map to actionable messages instead of "Unexpected error (OperationalError)". The
  classifier (`proxyhunter.desktop.errors`, Qt-free) follows only *explicit* causes (`raise ... from`,
  SQLAlchemy's `orig`), never suppressed or implicit context, never treats network errors as storage
  errors, and keeps the message of user-facing errors (backup, restore, settings). Backup and restore
  failures say which drive is affected (backup destination or data folder).
- **Restore is a journaled transaction** (`proxyhunter.db.restore-journal.json`): the backup is staged
  with SQLite's backup API (committed data still in a `-wal` file is included) and its record count
  verified; the swap is recorded before every step; any failed rename or reopen is undone at once; the
  restored database is reopened and its record count verified before success is reported. A crash at
  any step is completed or undone at the next start (idempotent, rename-only, never deleting the only
  copy; leftovers are kept as `…restore-unapplied/-failed/-damaged-<date>`). When recovery cannot prove
  where the user's data is, the app does not start with an empty database silently. A connection guard
  stops SQLite from recreating an empty `proxyhunter.db` while the file is missing or being replaced.
- Restore checks and the restore itself run as background jobs; cancellation is honoured only before
  the swap. Jobs that run blocking code are no longer reported as cancelled while their worker thread
  is still running.
- Restoring from the live database (also via a hard link, a `\\?\` path, or its `-wal`/`-shm` files) is refused.
- Backup destinations that are Windows device names (also `CONIN$`, `CONOUT$`, `COM¹`…, names with
  trailing spaces) or files managed by ProxyHunter are refused.
- An import that stops early because of the parser's work limit is no longer described as hitting the
  200,000-configuration limit; collection failures no longer hide size-limit warnings.
- A data folder whose name contains `%` plus two hex digits (for example `%20`) was decoded by the SQLite
  URL, so the database was written to a different folder than backup, restore, recovery and diagnostics
  used. The URL is now built with `URL.create`; a database left in the decoded folder is moved back at
  start when the configured folder has none (`adopt_legacy_database`; nothing is overwritten).
- Restores verify configurations by identity (a fingerprint digest) in addition to counts, both for the
  staged copy and after the swap.
- Backing up a damaged database reports that the database may be damaged instead of naming an internal
  temporary file; the "cannot be opened" message also covers a missing or disconnected data folder.
- Jobs report "cancelled" (or any outcome) only after their worker threads have stopped. Quitting while a
  restore, backup or export runs waits for it instead of abandoning it after 15 s. Diagnostics shows a
  busy cursor while it reads a large database.
- A failed start (for example a damaged database) now releases the database file immediately.
- The user guide no longer claims Windows 10 support that has not been tested.

## [desktop-v0.1.1] - ProxyHunter Desktop 0.1.1

Quality and reliability update from a full QA audit of the 0.1.0 preview. Release notes:
[docs/releases/desktop-v0.1.1.md](docs/releases/desktop-v0.1.1.md).

### Fixed

- Task notifications now reflect the real outcome. A collection where every source fails is an error, and partial failures are a warning (previously "success").
- A second task start no longer resets the running task's progress and activity log.
- Collection progress totals exclude sources paused by cooldown. When all sources are paused, a clear error is shown.
- Proxy table: keyboard navigation updates the details panel.
- The status breakdown now includes untestable configurations.
- Runs left `running` by a crash are marked `interrupted` at startup.
- Small-window layouts: the dashboard no longer clips, the search box no longer collapses, and Settings no longer scrolls horizontally.
- An import that contains no supported links is now reported as such.

### Added

- Recovery from an unreadable database: the file is moved aside, never deleted.
- A backup before "Delete all stored configurations".
- Sort indicator, Clear filters and tooltips.
- Restored last validation summary and remembered window geometry and page.
- Live system-theme switching.
- The export folder follows the real Documents folder.
- 21 regression tests (`tests/desktop/test_regressions_0_1_1.py`).

## [desktop-v0.1.0] - ProxyHunter Desktop 0.1.0 (MVP, branch `feature/desktop-mvp`)

### Added

- **ProxyHunter Desktop** (`proxyhunter.desktop`, optional `desktop` extra, `proxyhunter-desktop`
  GUI entry point). This PySide6 Windows application provides a dashboard, collection with
  per-source progress and cancellation, local file import, a paged, searchable proxy table with
  verification details, scoped active validation, verified local exports, persistent settings,
  light and dark themes, a single-instance lock, a redacted rotating log file, and an offline
  `--self-test`. See [docs/desktop.md](docs/desktop.md).
- **Local lab mode** in the desktop app is a free way to try end-to-end validation against proxy
  servers on the same computer, such as v2rayN's local SOCKS port or a local Xray instance. Only the
  loopback literals `127.0.0.1` and `::1` are tested, and only configurations imported from local
  files qualify. Public collection never gets the loopback exemption.
- Persian user guide: [docs/fa/desktop.md](docs/fa/desktop.md).
- Desktop polish:
  - gradient dashboard header with quick actions, a protocol donut chart and a status breakdown bar;
  - line icons in the navigation, menus and keyboard shortcuts;
  - non-blocking toast notifications, a first-run welcome screen, and a database size indicator in the status bar.
- Desktop release pipeline: a `desktop-vX.Y.Z` tag builds and self-tests the Windows packages,
  records signed build provenance, and creates a draft pre-release. Also added: a desktop issue
  template, a [roadmap](docs/desktop-roadmap.md) and real product screenshots.
- Windows packaging: PyInstaller spec, Inno Setup script, `scripts/build_desktop.py` (build, frozen
  self-test, zip, checksums), hash-pinned `requirements-desktop.txt`, and the
  `.github/workflows/desktop.yml` CI job (tests, coverage gate, package, installer, installed self-test).
- Core hooks for interactive front ends, all backward compatible and optional:
  - `Collector(on_source_finished=...)`;
  - `Pipeline.test(candidates=..., on_progress=...)`;
  - `ProxyQuery.partial_only`;
  - `TestCandidate.host`.

### Changed

- `Pipeline.collect()` and `Pipeline.test()` record cancelled runs as `cancelled` instead of leaving
  them `running`. A cancelled test run stores the results that were already measured.

### Security

- Desktop active tests fail closed. They require an explicitly confirmed scope of public IPs, ranges
  of at most /16 (IPv4) or /32 (IPv6), or domains, plus a plain HTTPS test URL. Candidates are
  filtered against the scope **before** DNS. The scope is enforced again by the core tester at
  resolution and dial time. The collection pipeline refuses to run tests.
- In the desktop app, TLS certificates are verified even when a share link sets `allowInsecure`. Users can opt out.
- Credentials are never displayed in the UI, metadata exports or logs. Credential-bearing exports
  need explicit consent. Untrusted text is rendered as plain text only. CSV exports neutralise
  spreadsheet formulas.

## [2.0.0-rc.3] - unreleased (prepared; the tag needs maintainer approval)

Third release candidate: findings of the final release audit
([docs/FINAL_RELEASE_AUDIT.md](docs/FINAL_RELEASE_AUDIT.md)) - reverse-proxy trust, publishing
recovery, verification depth of published configurations, performance of persistence and
publishing, observability and release supply chain. No database schema change. Breaking for rc.2
configurations: `api.trusted_proxy_count` is replaced by `api.trusted_proxies`; working outputs
require end-to-end protocol verification. `publishing.min_validation_level` controls only the separate reachability report.

### Publication compatibility

- Result sets now activate transactionally. Obtain the immutable directory using `snapshot`; existing flat files are not refreshed. See the deployment guide before migrating readers.

### Security

- Forwarding headers are only honoured from explicitly trusted reverse proxies. rc.2's
  `api.trusted_proxy_count` picked an entry from the right of `X-Forwarded-For` but accepted the
  header from **any** peer, so a client that could reach the API directly still escaped the rate limit
  by rotating forged values (reproduced: 10 of 10 requests allowed with a burst of 2). The client
  address is now resolved by uvicorn's `ProxyHeadersMiddleware` from peers listed in
  `api.trusted_proxies` only (IPs / CIDRs, wildcards rejected); `serve` no longer lets uvicorn trust
  `127.0.0.1` implicitly.
- IPv6 clients are rate limited per /64 network, so rotating addresses inside one subscriber block
  does not create new buckets.
- Source URLs are rejected when `urllib.parse` (used by the policy) and yarl (used by aiohttp for the
  request) disagree about host or port, or when yarl refuses the URL. Zero-width and soft-hyphen
  characters, for example, were silently dropped by IDNA during validation while the request failed;
  no bypass of the allowlist or of private-address blocking was found (resolved addresses are
  validated again at connect time).

### Tests

- Dashboard regression tests in a real headless browser (Chrome / Edge / Chromium; required on CI):
  `?data=` cannot load third-party statistics - neither cross-origin URLs nor same-origin paths of
  another project on the same `<user>.github.io` origin, which the Content-Security-Policy cannot
  block - and tampered `statistics.json` / `working-configs.json` values are rendered as text without
  executing or loading anything. Static checks forbid HTML sinks and require the CSP. Verified by
  mutation: re-introducing a `?data=` URL or `innerHTML` rendering fails the tests.

- Migration recovery on SQLite and PostgreSQL 16/17: a crash inside a migration or after its DDL
  but before the version is recorded leaves the completed steps recorded and all data intact; the next
  start finishes the upgrade, repeated runs change nothing. Unique constraints (fingerprint, source
  name, proxy-source link, meta key) and every model index are verified on the migrated schema.
- Rollback compatibility: the released 1.0.0 code reads and writes a database upgraded to schema 3,
  and 2.0 continues with that data afterwards (CI fetches the `v1.0.0` tag for these tests).

- `tests/fixtures/protocol_links.json`: valid and invalid gRPC, XHTTP, uTLS-fingerprint, MTProto and
  SOCKS5 links with the expected outcome - parse error (with category), parsed but structurally
  invalid, or valid with the deepest level a check can reach and the fields a published link must
  keep; plus endpoints the default policy refuses.
- Xray-core interop: gRPC and XHTTP inbounds (VLESS and Trojan over TLS) - the check reaches exactly
  the TLS level, a wrong UUID is indistinguishable there (documented limitation), a port without TLS
  fails; serviceName, mode and `fp` survive the round trip.

### Performance

- Persisting test results uses four batched statements per 500 results (state, history, one
  multi-row history INSERT, one executemany UPDATE) instead of ORM objects with two UPDATEs per
  proxy: 1 200 results went from 1 203 UPDATE statements to 3. Scores are computed in memory from
  the stored history plus the new results; a test recomputes them from the database.
- New proxies are inserted in batches: the unique fingerprint is declared an insert sentinel, so
  SQLAlchemy no longer falls back to one `INSERT .. RETURNING` per row on SQLite (6 000 new proxies:
  6 012 INSERT statements before, 24 after).
- Publishing and the API listing load proxies and their source attribution with two Core queries
  instead of ORM objects with eagerly loaded relationships.
- Parsing skips the URL-splitting Telegram check for every scheme other than `tg`, `http` and
  `https` (it ran for each of the 2 x 20 000 links parsed while publishing the benchmark data set,
  and for every extracted link).
- `tests/integration/test_large_dataset.py` runs 6 000 configurations (plus duplicates) through
  extraction, de-duplication, storage, scoring and publishing on SQLite and PostgreSQL and fails if
  the number of SQL statements grows with the number of proxies.

### Fixed

- A failed publish no longer leaves a mix of new and previous result files. Every file is first
  written and `fsync`ed as a temporary file; only when all were staged are they moved into place
  (`os.replace`), `manifest.json` last. A write error (disk full, permissions) removes the temporary
  files and keeps every previous output byte for byte (reproduced: before, an error on the 12th file
  left `working-configs.json` from the new run next to the previous `statistics.json` and
  `manifest.json`). If a rename itself fails half-way, the previous manifest stays in place, so
  consumers that check its SHA-256 sums detect the mismatch; the next publish repairs it.

- Sources that 1.0.0 recorded as private (it marked them only by the location `private`) stay
  private when they are no longer configured; previously such a source - for example one added while
  the application was rolled back to 1.0.0 - could be named in public attributions.

### Observability

- `GET /api/v1/ready`: readiness probe - `200` when the database answers and its schema is the
  version this code expects, `503` with a reason otherwise (`/api/v1/health` stays the liveness
  check and answers `200` while the process serves requests).
- Enabling metrics now requires `PROXYHUNTER_METRICS_TOKEN` and bearer authentication; the API rate limit also applies. See the monitoring guide before upgrading.
- Optional Prometheus endpoint `/metrics` (`api.enable_metrics`, default off): proxies per status and
  protocol, failure kinds, quality, Telegram proxies, latency, health of every public source (private
  sources only as a count), time / duration / status of the latest collect, test, publish and run,
  per-protocol results of the latest test, plus this process's HTTP requests, request durations and
  database statement durations. Derived from the public statistics document and run counts only;
  tests assert that no link, host, credential, source URL, error text or private source name appears.

### Supply chain

- The Docker base image is pinned by digest (`python:3.13-slim`, Python 3.13.18 on Debian trixie;
  Dependabot proposes updates) and carries OCI labels. Every image build is scanned with Trivy 0.77.0
  (release binary verified against a pinned SHA-256): fixable CRITICAL vulnerabilities fail the
  build, HIGH and CRITICAL findings are listed in the job summary, the full report and an image SBOM
  are kept as artifacts.
- New `release.yml` (tags and manual dry runs only, separate from pull-request workflows): wheel and
  sdist built twice from clean trees with the hash-pinned build backend (`requirements-release.txt`)
  and compared - the wheel must be bit-for-bit identical, the sdist must contain the same files and
  contents; a CycloneDX 1.6 SBOM of the runtime dependencies; `SHA256SUMS`; a smoke test of the wheel;
  signed SLSA build provenance (Sigstore, `gh attestation verify`); and, for pushed tags only, upload
  to the existing release or a new **draft** release (assets are never replaced).
- `pip-audit` also checks the release tool lock file.
- The image applies Debian security updates at build time and no longer contains pip. The first scan
  of the pinned base image (the newest official `python:3.13-slim`) found 0 CRITICAL and 56 HIGH
  Debian findings - fixes available for libc, OpenSSL and zstd - plus fixable HIGH findings in pip's
  vendored urllib3 and msgpack. For version tags the scan also fails on fixable HIGH findings.

- VMess / VLESS / Trojan over WebSocket or HTTP-upgrade are checked end to end again when the link
  carries a `headerType` (v2rayN `"type"`), which only applies to raw TCP and which clients ignore for
  these transports. Links with `"type": "auto"` were verified at TCP / TLS level only: in the rc.2
  dry run (Update proxies run 48436409086) 286 of 1 043 published "working" configurations - all
  VMess over WS - were affected. Reproduced and verified against Xray-core.

### Changed

- Working outputs (working lists, subscription, protocol files and the API's working listings) only
  contain configurations whose last check reached at least the TLS handshake - new setting
  `publishing.min_validation_level`, default `tls`. Configurations whose check could only open a TCP
  connection (Shadowsocks 2022 / stream ciphers, plugins, TCP HTTP-header obfuscation, H2 without TLS)
  are still listed in `all-configs.txt` but are no longer published as *working*: an open port says
  nothing about the proxy. Of the 1 043 configurations the rc.2 dry run published as working, 791 can
  now be verified end to end, 219 up to TLS and 33 only with a TCP connect. `min_validation_level: tcp` restores the rc.2 behaviour;
  `require_protocol_verification: true` remains the shortcut for `protocol`. `manifest.json` records
  the level in effect.

### Documentation

- New: `docs/FINAL_RELEASE_AUDIT.md` (release audit), `docs/security.md` (threat model, findings,
  accepted code-scanning alerts with protocol references, reverse proxies, risks of public proxies,
  release verification), `docs/protocol-support.md` (what each validation level proves, gRPC, XHTTP,
  uTLS, MTProto, SOCKS5), `docs/deployment.md` (Docker, reverse proxy, health checks, monitoring),
  `docs/database-migrations.md` (upgrades, interrupted upgrades, rollback, constraints).
- Updated README, SECURITY.md, CONTRIBUTING.md (tests, release procedure), API, architecture,
  configuration, troubleshooting and benchmark documents.

### Removed (breaking since 2.0.0-rc.2)

- `api.trusted_proxy_count` (introduced in rc.2): replace it with `api.trusted_proxies` - the
  addresses of your proxies. Unknown keys are rejected at start-up, so the old key must be removed.

### Added

- `examples/local_demo.py`: offline end-to-end demo against local SOCKS5, HTTP, Shadowsocks, Trojan,
  VLESS, VMess, MTProto and Telegram data-center servers, driven through the real CLI (`--serve` opens
  the dashboard); covered by an integration test.
- `api.enable_docs` (default `true`): `/docs` loads Swagger UI from a CDN; deployments that allow no
  third-party scripts can switch it off (`/openapi.json` stays available).

## [2.0.0-rc.2] - 2026-12-10

Second release candidate: findings of a second review (fuzzing, property-based tests, code reading)
plus the source-health and PostgreSQL work planned for 2.0. The database schema moves to version 3
(one additive column, upgraded automatically; SQLite files are backed up first).

### Security

- Clash YAML subscriptions: alias ("billion laughs") expansion is now bounded while the document is
  parsed. A 700-byte document with nested aliases in a proxy's `name` made the collector build
  gigabytes of text (CPU and memory exhaustion of the scheduled pipeline by a single source).
- API rate limiting with `api.trust_forwarded_headers: true` keyed clients by the left-most,
  client-supplied `X-Forwarded-For` entry, so rotating a forged header bypassed the limit. The client
  is now the entry `api.trusted_proxy_count` (new, default `1`) positions from the right.

### Fixed

- One malformed entry in a Clash, sing-box, SIP008 or JSON subscription (for example `sni: [a, b]`)
  discarded the whole document; an entry such as `username: [x]` passed validation and then aborted the
  entire collection run. Structured values are converted explicitly, every configuration is
  type-checked during validation, and the collector counts configurations that cannot be rendered as
  invalid instead of failing.
- Clash values keep their literal text: `password: 0123`, `short-id: 01234567`, `password: 1:30` and
  `username: yes` were turned into YAML 1.1 numbers and booleans (`83`, `342391`, `90`, `True`).
- Re-raising a cached DNS failure grew its traceback (and kept every earlier frame alive) for each
  configuration on the same host during a test run.
- Extraction work per document is bounded (at most ten candidates per allowed configuration).
- Offline configurations whose retest backoff had elapsed could be skipped indefinitely: selection
  looked only at a fixed window of the longest-unchecked rows and filtered the backoff afterwards, so
  enough long-dead configurations hid every due one. The exponential backoff is now evaluated in SQL.

### Added

- Property-based tests (Hypothesis) for share-link round trips, hostile structured documents, secret
  redaction, the network policy and URL validation; `HYPOTHESIS_PROFILE=thorough` runs 2,000 examples
  per property.
- CI jobs running the database, API, pipeline and publishing tests on PostgreSQL 16 and 17, including an
  upgrade of a database created by the released v1.0.0 code (`PROXYHUNTER_TEST_DATABASE_URL`).
- `stats` prints the failure reasons of non-working configurations.
- Sources that failed `collection.failure_cooldown_after` (3) times in a row are paused for
  `failure_cooldown_hours` (6 h, doubling per further failure, at most `failure_cooldown_max_hours`, 48 h)
  instead of being fetched on every run; `cooldown_until` in `statistics.json`, the API, `sources`,
  `collect` and the dashboard; `collect --source NAME` ignores the pause.
- Rejected links are counted per category (`malformed`, `encoding`, `host`, `port`, `credentials`,
  `cipher`, `transport`, `type`, `too_long`, `invalid`) and stored per source (`last_rejected`, schema
  version 3, additive migration); shown in `statistics.json`, `/api/v1/sources`, `sources` and the
  dashboard. Categories never contain input data.
- Dashboard: latency points in the history chart and a written summary while only one day of history
  exists.
- Tests for every SOCKS5 negotiation failure, HTTP `CONNECT` tunnels, entry-point source plugins and the
  MTProto handler.

### Changed

- `normalize_hostname` results are cached (validation 2.6x, parsing 1.7x faster on repeated hosts).
- README screenshots are real captures (dashboard with the results of a pipeline run, API docs) and the
  CLI example is real output; the placeholder images were removed.

## [2.0.0-rc.1] - 2026-12-09

First release candidate of ProxyHunter 2.0. Upgrading from 1.x: see
[docs/MIGRATION_v2.md](docs/MIGRATION_v2.md).

### Added

- Versioned, additive schema migrations (`python main.py migrate [--check]`) with automatic SQLite
  backup; upgrade tested against a database produced by the released 1.0.0 code.
- Failure taxonomy for every failed test (`timeout`, `unreachable`, `dns`, `tls`, `certificate`,
  `handshake`, `tunnel`, `unstable`, `invalid`, `blocked`, `expired`, `unsupported`), stored per test and
  per configuration and reported in statistics, CLI, API and dashboard.
- Transparent scoring model v2: lifetime reliability, expiry factor, stored explanation (points per
  component) and a confidence level.
- API: `GET /api/v1/proxies/{id}`, `GET /api/v1/proxies/{id}/history`, `GET /api/v1/status`, host
  search `q`, `confidence` on listed items.
- Dashboard: failure-reason and latency charts, proxy table with search, filters, sorting and
  pagination (share links are never displayed).
- `results/manifest.json` with entry counts and SHA-256 checksums; JSON results carry `id` and
  `confidence`; Telegram entries carry `type`, both link styles and `telegram_verified`.
- Workflows: CodeQL, dependency review for pull requests, coverage gate, a validation-only schedule
  between full runs, dry-run input for the update pipeline, results-freshness watchdog.
- Documentation: installation (Linux, Windows PowerShell, Docker), CLI, API, configuration
  reference, troubleshooting, migration guide, benchmarks, roadmap.

### Changed

- **Breaking:** `api.expose_config_uris` defaults to `false`; API responses carry no share links
  unless enabled.
- **Breaking:** private sources are not published unless `publish: true` is set explicitly.
- Telegram outputs only list SOCKS5 proxies verified against a Telegram data center.
- Publication validates the whole output before writing anything.
- Default score weights rebalanced for the new `reliability` component.

### Fixed

- Working configurations were never re-verified while a large backlog of untested ones existed, so
  they aged out of the published lists (`testing.working_retest_share`).
- Deeply nested YAML (`RecursionError`) and numbers beyond Python's integer-conversion limit
  (`ValueError`, YAML and JSON) aborted extraction for a whole source.
- Private and unpublished source names appeared in API attribution and `working-configs.json`;
  upgraded 1.x databases showed private sources until the next collection.
- The dashboard's `?data=` parameter accepted any URL; on static hosting without CSP headers a crafted
  link could make the dashboard display third-party data (content spoofing, no script execution).
  `?data=` now only selects a fixed source (`api`, `static`, `checkout`) and the page declares
  `connect-src 'self'` itself.

### Security

- Dashboard: `?data=` selects fixed sources only; Content-Security-Policy meta tag for static hosting.
- CodeQL configuration excludes the test helpers (protocol servers use protocol-mandated MD5/SHA-224).
- Depth-limited YAML loader, size limit for structured documents, per-document isolation.
- Private sources are never named publicly; the API `source` filter cannot probe them.
- Regression test that the API is read-only and accepts no target to contact.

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

[2.0.0-rc.3]: https://github.com/Abolfazlrwm/ProxyHunter/compare/v2.0.0-rc.2...develop
[2.0.0-rc.2]: https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v2.0.0-rc.2
[2.0.0-rc.1]: https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v2.0.0-rc.1
[1.0.1]: https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.1
[1.0.0]: https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.0
