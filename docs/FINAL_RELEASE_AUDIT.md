# ProxyHunter 2.0 - final release audit

Audit of the repository state on 2026-12-10 and of the work done to prepare a safe 2.0.0 release.
Every statement below was checked against the repository, the GitHub API or a recorded workflow run;
numbers come from those runs. The work is on two branches, each with a pull request that has **not**
been merged:

* `hotfix/dashboard-security` → `main`, [PR #10](https://github.com/Abolfazlrwm/ProxyHunter/pull/10)
  (1.0.1 hotfix for the live dashboard);
* `feature/v2-release-hardening` → `develop`, [PR #11](https://github.com/Abolfazlrwm/ProxyHunter/pull/11)
  (draft; this audit's fixes for 2.0.0-rc.3).

**Recommendation.** No critical or unresolved high-severity issue remains in the 2.0 code on PR #11.
After review and merge of PR #11 and a green CI run on the resulting `develop` commit, tag
**v2.0.0-rc.3** (version 2.0.0rc3 is already prepared). Do **not** release v2.0.0 yet: the live
dashboard still runs the vulnerable 1.0.0 code until PR #10 is merged, the scheduled pipeline has
never triggered ([#6](https://github.com/Abolfazlrwm/ProxyHunter/issues/6)), and the publication
changes of rc.3 should be observed in at least one real pipeline run first.

## 1. Verified repository state

| Item | State (2026-12-10, about 07:00 UTC) |
| --- | --- |
| Default branch | `main` at `333b2d2` = tag `v1.0.0`; release "ProxyHunter v1.0.0 - Initial Stable Release" is *Latest* - untouched |
| `develop` | `b50842a` (2.0.0rc2 plus two commits: offline demo, `api.enable_docs`) |
| Tags / releases | `v1.0.0` (`333b2d2`), `v2.0.0-rc.1` (`9715e9f`, pre-release), `v2.0.0-rc.2` (`ffa206d`, pre-release); no v2.0.0 |
| Branches | `main`, `develop`, `hotfix/1.0.1` (`fa6219a`), `hotfix/dashboard-security` (`33cef63`, new), `feature/v2-release-hardening` (new), one Dependabot branch |
| Open pull requests | #1 (Dependabot), #8, #9, #10 (new), #11 (new, draft) - none merged |
| GitHub Pages | built by `pages.yml`; last deployment 2026-12-10 00:07 UTC from `333b2d2`. The live `app.js` still contains the 1.0.0 `?data=` code and the page has no Content-Security-Policy (checked 07:00 UTC) |
| Code scanning | `develop` and the feature branch: 0 open alerts; 3 dismissed as *won't fix* (protocol-mandated cryptography, see [security.md](security.md#accepted-code-scanning-alerts)); 12 fixed (including the two `js/client-side-request-forgery` alerts of the dashboard). `main` (1.0.0) has no CodeQL workflow |
| Dependabot / secret scanning | 0 open alerts / 0 open alerts; secret scanning with push protection enabled; private vulnerability reporting enabled |
| Actions settings | default `GITHUB_TOKEN` read-only, Actions cannot approve pull requests, all actions pinned to commit SHAs (the optional "require SHA pinning" setting is off) |
| Scheduled runs | 0 ever for `update-proxies.yml` (issue #6); the published `results/` on `main` come from manual runs |
| Open issues | #2 PostgreSQL in CI (implemented on `develop`), #3 gRPC/XHTTP/uTLS verification (investigated, see section 6), #4 results outside `main`, #5 source health (implemented in rc.2), #6 scheduled runs, #7 settings for the owner |

## 2. Pull requests #8, #9 (and #10, #11, #1)

| PR | Purpose | Size | Mergeable / CI / reviews | Security implications | Safe to merge? |
| --- | --- | --- | --- | --- | --- |
| [#8](https://github.com/Abolfazlrwm/ProxyHunter/pull/8) `hotfix/1.0.1` → `main` | 1.0.1: `?data=` selects fixed sources, CSP `<meta>` | 5 files, 1 commit (`fa6219a`), +35/-4 | clean / 8 passed, 1 skipped (opt-in GHCR) / no reviews | fixes the live dashboard issue; no regression test | correct, but **superseded by #10**, which contains the same commit plus browser regression tests. Merge #10 instead |
| [#9](https://github.com/Abolfazlrwm/ProxyHunter/pull/9) `develop` → `main` | 2.0.0-rc.2 into `main` | 93 files, 42 commits, +7 716/-474 | clean / 30 passed, 3 skipped / only a code-scanning bot comment | rc.2 contains the `X-Forwarded-For` rate-limit bypass and the issues fixed in #11; merging also switches the scheduled pipeline and Pages to 2.0 | **No, not now.** Merge #11 into `develop`, tag rc.3, observe a pipeline run, then update this PR |
| [#10](https://github.com/Abolfazlrwm/ProxyHunter/pull/10) `hotfix/dashboard-security` → `main` | #8 plus headless-browser and static regression tests | 7 files, 3 commits, +298/-4 | clean / 8 passed (browser tests ran on Linux and Windows), 1 skipped / no reviews | fixes the live issue; merging **deploys** it to GitHub Pages (`pages.yml` runs on dashboard changes on `main`) | yes, after review |
| [#11](https://github.com/Abolfazlrwm/ProxyHunter/pull/11) `feature/v2-release-hardening` → `develop` | this audit's fixes | about 50 files and 20 commits, about +5 000/-300 | draft, mergeable / all checks green (section 9) / no reviews | contains the security fixes of section 4 | yes, after review |
| [#1](https://github.com/Abolfazlrwm/ProxyHunter/pull/1) Dependabot → `main` | raises lower bounds `setuptools>=84.2.1`, `psycopg[binary]>=3.3.9` in `pyproject.toml` | 1 file | clean / 7 passed | routine, no security fix | not needed for the release; rebase on `develop` later |

## 3. Dashboard vulnerability (priority zero)

* **Component:** `proxyhunter/dashboard/static/app.js` of 1.0.0, `candidateUrls()`: the value of the
  `?data=` query parameter was put first in the list of URLs to fetch (`const custom =
  params.get("data")`), and the response was rendered as the project's statistics.
* **Affected:** the deployed site <https://abolfazlrwm.github.io/ProxyHunter/> (still, see section 1)
  and every 1.0.0 dashboard served by `serve`. 2.0 (`develop`) already used a fixed selector.
* **Impact:** a crafted link makes a visitor's browser request an arbitrary URL (client-side request
  forgery: the visitor's IP address and browser reach a third party) and display attacker-chosen
  statistics, source names and locations under the project's domain (content spoofing). **No script
  execution:** all values were rendered with `textContent`; no `innerHTML` or URL-valued attributes
  exist. **No secret leakage:** the dashboard has no secrets or credentials to leak.
* **Fix (minimal):** `?data=` only selects one of the fixed sources (`api`, `static`, `checkout`);
  a strict Content-Security-Policy in a `<meta>` tag (`default-src 'self'`, `connect-src 'self'`,
  no inline scripts) because GitHub Pages cannot send headers; `referrer` policy `no-referrer`. No
  library was needed.
* **Regression tests:** `tests/integration/test_dashboard_security.py` serves the dashboard and real
  published results, loads it in headless Chrome / Edge / Chromium and checks that cross-origin,
  protocol-relative, `javascript:` and **same-origin paths of another project** do not load foreign
  data (every project page of a GitHub account shares one origin, so the CSP cannot block those),
  that a second server receives no request, and that script and markup payloads in tampered
  `statistics.json` / `working-configs.json` are rendered as text. `tests/unit/test_dashboard_static.py`
  forbids HTML sinks and requires the CSP. Verified: the tests fail against the 1.0.0 files (and,
  for the same-origin case, against the 1.0.0 `app.js` even with the new CSP kept) and pass with
  the fix; mutation checks on 2.0 (re-adding a fetched `?data=` URL, rendering with `innerHTML`)
  fail them. CI runs them on Linux and Windows and fails if no browser is found.
* **Deployment:** not deployed - merging PR #10 deploys it (needs approval).

## 4. Security findings and remediation

| # | Finding | Severity | Status | Commit |
| --- | --- | --- | --- | --- |
| S1 | Dashboard `?data=` request forgery and content spoofing (section 3) | Medium | Fixed (2.0; 1.0.1 in PR #10) | `fa6219a`, `1296c76`, `33cef63`, `42271f9` |
| S2 | `api.trusted_proxy_count` (rc.2) took `X-Forwarded-For` from **any** peer: a direct client rotating forged values got 10 of 10 requests through a burst of 2 | Medium | Fixed: uvicorn `ProxyHeadersMiddleware` with `api.trusted_proxies` (IPs/CIDRs, wildcards rejected); `serve` no longer trusts `127.0.0.1` implicitly; IPv6 clients limited per /64. Tests cover spoofed, missing, malformed/empty, multi-hop and all-trusted chains and untrusted peers | `1fb915f` |
| S3 | Source URLs parsed differently by `urllib` (policy) and yarl (request), e.g. zero-width characters silently dropped by IDNA | Low - no allowlist or private-address bypass found (addresses are re-validated at connect time) | Hardened: such URLs are rejected; corpus tests | `9b5851f` |
| S4 | A failed publish could leave new files next to old ones and an old manifest | Low (integrity) | Fixed: staged, all-or-nothing replacement | `a754d6f` |
| S5 | A private source written by 1.0.0 after an application rollback could be named publicly once removed from the configuration | Low (privacy) | Fixed | `5dccac1` |
| S6 | Container base image not pinned; fixable HIGH vulnerabilities in libc (CVE-2026-136270), OpenSSL (CVE-2026-107494), zstd (CVE-2026-124851) and in pip's vendored urllib3 / msgpack | Medium | Fixed: digest pin, Debian updates at build time, pip removed, Trivy gate. Scan after the fix: 0 critical, no high finding with an available fix | `8890bce`, `302cd1c` |
| S7 | Configurations checked only with a TCP connect were published as *working* | Integrity of published claims | Changed: `publishing.min_validation_level` (default `tls`) | `96d84cc` |
| S8 | `headerType` on WS / HTTP-upgrade links stopped end-to-end checks (286 of 1 043 published configurations in the rc.2 dry run were never verified end to end) | Integrity of published claims | Fixed; verified against Xray-core | `4f408c0` |

Reviewed without a finding (details in [security.md](security.md)): SSRF and redirects, DNS
rebinding, IPv4/IPv6 address classes (including mapped, 6to4, Teredo, NAT64), TLS verification
(`allowInsecure` only for links that request it; `testing.tls_verify: always` overrides), rate
limiting, authentication and authorization (read-only API without accounts; no endpoint makes the
server contact other hosts), secret redaction (logs, stored errors, API, statistics, metrics; two
real CI logs searched without finding credentials), subscription URL leakage (only the host of a
source URL is ever logged), SQL injection, path traversal, YAML/JSON limits, command injection,
untrusted HTML/JavaScript, Docker privileges (non-root, read-only, no capabilities,
`no-new-privileges`), workflow permissions (least privilege, no `pull_request_target`, no
expressions in `run:` scripts), dependency vulnerabilities (`pip-audit`: none in the runtime,
development and release lock files).

**CodeQL cryptography alerts** #10, #11 and #15 (AES-128-ECB for the VMess AuthID, MD5
`EVP_BytesToKey` for Shadowsocks, SHA-224 for Trojan) were re-examined: each computation is
mandated by the protocol specification, protects no stored data, and has no safer alternative
within the protocol (Shadowsocks 2022 is a different protocol version chosen by server operators).
The rationale with specification references is in [security.md](security.md#accepted-code-scanning-alerts).

## 5. Performance

The reported rc.2 regression was reproduced on a GitHub-hosted runner before optimising
(run [48459296282](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48459296282)):
persisting results **+25 %** and publishing **+50 %** against 1.0.0 (the rc.2 report: +34 % / +55 %).
Same workload, same runner, identical inputs, Python 3.13.18, SQLite 3.46.1, medians of 5
alternating rounds ([method](benchmarks.md#method)).

| Stage | rc.2 → rc.3 (run 48491371480, EPYC 9V74) | 1.0.0 → rc.3 (run 48491023726, Xeon 6975P-C) |
| --- | ---: | ---: |
| persist test results + scoring | 3.977 s → 1.891 s (**-52 %**) | 2.558 s → 1.414 s (**-45 %**) |
| publish all files | 3.410 s → 2.545 s (**-25 %**) | 1.979 s → 2.097 s (+6 %) |
| store (insert) | 3.049 s → 2.533 s (-17 %) | 2.179 s → 2.007 s (-8 %) |
| extract 20 000 links | 0.570 s → 0.539 s (-5 %) | 0.734 s → 0.563 s (-23 %) |

Causes and fixes: ORM persistence with two UPDATEs per proxy (1 200 results issued 1 203 UPDATE
statements, now 3); one `INSERT` per new proxy on SQLite for lack of an insert sentinel (6 000
proxies: 6 012 INSERTs, now 24); ORM-loaded listings (now two Core queries); a URL split for every
parsed link (Telegram check, now only for `tg`/`http`/`https`); repeated encoding of each output file.
Indexes were checked with `EXPLAIN QUERY PLAN` on a 6 000-proxy database: no hot path scans a large
table. Publishing remains 6 % slower than 1.0.0 because the complete output is validated, hashed
and `fsync`ed before it replaces the previous files - accepted and documented. Performance
regression tests count SQL statements (independent of timing) on SQLite and PostgreSQL.

## 6. Protocol interoperability

Details: [protocol-support.md](protocol-support.md).

| Protocol / feature | Parsed | Structurally valid | Deepest check | Evidence |
| --- | --- | --- | --- | --- |
| gRPC (VMess, VLESS, Trojan) | yes; `serviceName`, `mode`, `authority` kept | yes; header injection rejected | TLS handshake (TCP without TLS) | Xray-core gRPC inbounds: reaches exactly `tls`; a wrong UUID is indistinguishable at that level |
| XHTTP / SplitHTTP | yes; `path`, `host`, `mode`, JSON `extra` kept | yes | TLS handshake (TCP without TLS) | Xray-core XHTTP inbound, same result |
| uTLS fingerprint (`fp`) | yes; kept, not part of the identity, dropped without TLS | n/a (free-form client hint) | not emulated - Python/OpenSSL ClientHello; possible false negatives, never false positives | fixture tests; Xray interop with `fp` set |
| REALITY | yes; `pbk` required | yes | TLS handshake only (relayed to the camouflage site) | unit tests |
| MTProto (simple, `dd`, `ee` fake-TLS) | yes; hex and base64 secrets | yes; malformed secrets/ports rejected | end to end: obfuscated2 (+ fake-TLS HMAC), `req_pq_multi` → `resPQ` from a Telegram DC | local protocol servers in CI; real proxies: 277/349 verified (1.0.0 run 48362755806), 343/359 (rc.2 dry run 48436409086). No reference server in CI (it would need Telegram's data centers) |
| SOCKS5 (incl. `tg://socks`) | yes | yes | end to end: greeting, RFC 1929 auth, `CONNECT`, request | Xray-core SOCKS inbound, wrong password rejected |

Found and fixed on the way: S8 (headerType). Not implemented: gRPC and XHTTP clients, uTLS
emulation (each would need a new dependency or TLS stack; documented as partial verification).
`tests/fixtures/protocol_links.json` adds valid and invalid links for all five topics.

## 7. Database migrations

| Check | SQLite | PostgreSQL 16 | PostgreSQL 17 |
| --- | --- | --- | --- |
| Empty database → latest schema | pass | pass | pass |
| Database written by the released 1.0.0 code → schema 3, no data lost, private flags backfilled | pass (fixture + release code) | pass (release code) | pass |
| Upgraded schema identical to a fresh install | pass | pass | pass |
| Repeated / partially applied migrations | pass | pass | pass |
| Crash inside migration 2 and after the DDL of migration 3 → completed steps recorded, next run finishes | pass | pass | pass |
| Unique constraints (fingerprint, source name, proxy-source link, meta key) and every model index | pass | pass | pass |
| Rollback: 1.0.0 code reads and writes the upgraded database; 2.0 continues afterwards | pass | pass | pass |

Rollback/recovery strategy: SQLite backups `<db>.schema-vN.bak` before each upgrade,
`pg_dump` for PostgreSQL, or running 1.0.0 on the upgraded schema (tested). No credentials are
added to the schema; all databases in tests are disposable (temporary files or per-test schemas).
See [database-migrations.md](database-migrations.md).

## 8. Tests and coverage

| Run | Passed | Skipped | Failed |
| --- | ---: | ---: | ---: |
| CI Linux, Python 3.12 / 3.13 (SQLite) | 438 / 438 | 5 / 5 | 0 |
| CI Windows, Python 3.13 (SQLite) | 438 | 5 | 0 |
| CI PostgreSQL 16 / 17 (full suite on PostgreSQL) | 442 / 442 | 1 / 1 | 0 |
| CI Xray-core interop | 3 | 0 | 0 |
| Local Windows 11, Python 3.13 (SQLite) | 438 | 4 | 0 |

CI run [48489738104](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48489738104) on
`96d84cc` (last functional change); identical counts on `9d4324c` with version 2.0.0rc3
([48492780023](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48492780023)). Skips: the 4 PostgreSQL-specific tests in
SQLite jobs and the Xray module in jobs other than *Interop* - each covered by another job.
Coverage (line + branch): **91.56 %** (Linux), 91.54 % (Windows); gate 85 %.

New tests in this audit: dashboard XSS/forgery in a browser, reverse-proxy trust (spoofed, missing,
malformed, multi-hop headers), URL parser differentials, publishing failure recovery, large datasets
with statement-count guards, migration recovery/constraints/rollback, metrics without secrets and
readiness, verification-level policy, protocol fixtures, gRPC/XHTTP interop, release reproducibility
helpers. Ruff lint and format, mypy (67 files), actionlint and `pip-audit` pass.

## 9. CI, Docker and supply chain

* **CI** on the code commits of PR #11: lint, format, mypy, actionlint, dependency audit and review,
  tests on Linux/Windows/PostgreSQL 16/17, Xray-core interop, CodeQL (Python, JavaScript, Actions),
  Docker build and validation, release build - all green.
* **Docker** (validated in CI only - no local Docker engine): digest-pinned base image, Debian
  updates, no pip, non-root, read-only root filesystem, no capabilities; health check, CLI and HTTP
  probes pass. Trivy 0.77.0 (checksum-pinned), first scan (run
  [48469067651](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48469067651)): Debian 245
  findings (56 high, 0 critical) with fixes available for libc, OpenSSL and zstd, plus 8 in pip's
  vendored packages (5 high, fixable). After the fix (run
  [48470643378](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48470643378)): 187 findings
  (17 unknown, 68 low, 55 medium, 47 high, 0 critical), **none of the high ones with an available
  fix** (util-linux, ncurses, systemd libraries, SQLite, perl-base, acl); two CVEs rated critical
  by NVD or other distributions but low/unrated by Debian (CVE-2019-1010022 in glibc, disputed;
  CVE-2025-69720 in ncurses) have no fix either. The scan fails on fixable CRITICAL findings, for
  tags also on fixable HIGH ones. No image is published (opt-in variable not set).
* **Release workflow** (`release.yml`, new): hash-pinned build tools, wheel built twice from clean
  trees - **bit-for-bit identical**; sdist content-identical (archive timestamps depend on the
  checkout); CycloneDX 1.6 SBOM (reproducible); `SHA256SUMS`; wheel smoke test; Sigstore-signed
  provenance via `actions/attest-build-provenance` v4.2.2 (pinned SHA); upload to the release or a
  new **draft** for pushed tags only; read-only job for pull requests. The build job ran green on
  the PR; the attestation and upload jobs run only for tags and have **not run yet**. Release
  artifacts contain only the package, license and metadata (checked).
* All actions are pinned to commit SHAs, tokens are least-privilege, privileged jobs are separated
  from jobs that process untrusted input or pull requests.

## 10. Files changed

PR #10 (`hotfix/dashboard-security`, against `main`): `proxyhunter/dashboard/static/app.js`,
`proxyhunter/dashboard/static/index.html`, `proxyhunter/__init__.py` (1.0.1), `CHANGELOG.md`,
`tests/integration/test_api.py` (from #8), `tests/integration/test_dashboard_security.py`,
`tests/unit/test_dashboard_static.py`.

PR #11 (`feature/v2-release-hardening`, against `develop`):

* Code: `proxyhunter/api/app.py`, `proxyhunter/api/metrics.py` (new), `proxyhunter/api/middleware.py`,
  `proxyhunter/api/schemas.py`, `proxyhunter/cli.py`, `proxyhunter/core/config.py`,
  `proxyhunter/core/publisher.py`, `proxyhunter/core/security.py`, `proxyhunter/database/models.py`,
  `proxyhunter/database/repository.py`, `proxyhunter/protocols/registry.py`,
  `proxyhunter/protocols/xray_common.py`, `proxyhunter/__init__.py`.
* Build and CI: `Dockerfile`, `.github/workflows/ci.yml`, `.github/workflows/docker.yml`,
  `.github/workflows/release.yml` (new), `requirements-release.in` / `requirements-release.txt` (new),
  `scripts/release_checks.py` (new), `config/settings.yaml`.
* Tests: `tests/integration/test_api.py`, `test_dashboard_security.py`, `test_large_dataset.py`,
  `test_migration_recovery.py`, `test_observability.py` (new), `tests/interop/test_xray.py`,
  `tests/unit/test_dashboard_static.py`, `test_database.py`, `test_protocol_fixtures.py`,
  `test_protocol_parsing.py`, `test_publisher.py`, `test_ratelimit_retry.py`, `test_release_checks.py`,
  `test_security.py`, `tests/fixtures/protocol_links.json`, `pyproject.toml` (coverage note).
* Documentation: `README.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `docs/FINAL_RELEASE_AUDIT.md`, `docs/security.md`, `docs/protocol-support.md`,
  `docs/deployment.md`, `docs/database-migrations.md` (new), `docs/api.md`, `docs/architecture.md`,
  `docs/benchmarks.md`, `docs/configuration.md`, `docs/troubleshooting.md`, `docs/MIGRATION_v2.md`.

## 11. Commits

`hotfix/dashboard-security`: `fa6219a` (fix, from #8), `1296c76` (browser regression tests),
`33cef63` (same-origin cases).

`feature/v2-release-hardening` (oldest first): `1fb915f` trusted reverse proxies · `9b5851f` URL
parser differentials · `8bfd933` batched persistence, inserts and listings · `698be39` test
formatting · `a754d6f` staged publishing · `cee236c` parser fast path · `42271f9` dashboard browser
tests · `5dccac1` private 1.0.0 sources · `ea9449b` migration recovery, constraints, rollback ·
`8890bce` image digest pin and Trivy · `3324f38` release workflow · `c898fb8` release build for PRs
· `c402e92` readiness and metrics · `302cd1c` Debian updates, no pip · `4f408c0` headerType ·
`96d84cc` minimum verification level · `3279754` version 2.0.0rc3 · `def9ba1`, `e29b9ec` and the
commit adding this audit - documentation.

## 12. Branches

| Branch | Base | Purpose | Pull request |
| --- | --- | --- | --- |
| `hotfix/dashboard-security` | `hotfix/1.0.1` (`fa6219a`) | 1.0.1 hotfix with regression tests | #10 → `main` |
| `feature/v2-release-hardening` | `develop` (`b50842a`) | 2.0.0-rc.3 hardening | #11 → `develop` (draft) |

`main`, `develop`, the tags and the releases were not modified; nothing was force-pushed, deleted or
merged.

## 13. Remaining risks

* **Live site** keeps serving the 1.0.0 dashboard until PR #10 is merged.
* **Scheduled pipeline** has never triggered (#6); published results depend on manual runs.
* **Partial verification**: REALITY, gRPC, XHTTP and Vision configurations are published at `tls`
  level; wrong credentials are not detectable there (documented, measured). Setting
  `publishing.min_validation_level: protocol` trades coverage for certainty - a product decision.
* **uTLS** is not emulated (false negatives possible); **MTProto** has no reference-server test in CI.
* **Container**: 47 high-severity Debian findings without an available fix (and two CVEs rated
  critical by NVD but not by Debian); rebuild when Debian ships fixes (Dependabot proposes new base
  digests; the build applies Debian updates). A distroless or Alpine base would shrink this list
  but was not evaluated.
* **Release workflow**: attestation and upload jobs are untested until the first tag; the Docker
  publish job is unchanged and opt-in.
* **`/metrics`** was unauthenticated at the audited commit. The subsequent hardening requires a scrape token and applies the API rate limit (see the monitoring guide).
* **Behaviour changes for rc.2 users**: `api.trusted_proxy_count` → `api.trusted_proxies`; fewer
  configurations published as working (`min_validation_level`).
* No human review of PR #10 and #11 yet.

## 14. Manual approvals required

1. **Review and merge PR #10** into `main` - this deploys the fixed dashboard to GitHub Pages. Then
   tag `v1.0.1` on the merge commit and publish a release; close PR #8 as superseded.
2. **Review PR #11**, mark it ready, merge it into `develop`.
3. **Tag `v2.0.0-rc.3`** on the `develop` merge commit after CI passed on it; `release.yml` then
   creates a draft pre-release with wheel, sdist, SBOM, `SHA256SUMS` and provenance - review and
   publish it.
4. **Decide on PR #9** (`develop` → `main`) after a real pipeline run of rc.3 - merging switches the
   scheduled pipeline and Pages to 2.0.
5. **Repository settings** (issue #7, owner decision): optionally require SHA-pinned actions and add
   branch protection / rulesets requiring CI on `main` and `develop`.
6. **Scheduled runs** (issue #6): check that the *Update proxies* workflow is enabled in the Actions
   tab and trigger it once manually.
7. Optional: set `PUBLISH_DOCKER_IMAGE=true` only when container images should be published.

## 15. Recommended next release steps

1. Approvals 1-3 above; run *Update proxies* manually on `develop` as a dry run (`publish: false`)
   to observe the rc.3 publication changes on real data (protocol-level share, Telegram counts).
2. Fix the scheduled trigger (#6) and let rc.3 run on schedule for a few days.
3. Verify the rc.3 release assets (`sha256sum --check SHA256SUMS`,
   `gh attestation verify`), then plan v2.0.0: merge `develop` into `main` through a reviewed PR,
   tag `v2.0.0`, and watch the first scheduled runs and the Pages deployment.
4. Later: gRPC/XHTTP clients or an external verifier for partial transports (#3), publishing results
   outside `main` (#4), authentication options for `/metrics`.

## Status overview

| Status | Items |
| --- | --- |
| **Implemented and tested** | dashboard fix and browser tests (S1); trusted reverse proxies (S2); URL parser differentials (S3); staged publishing and recovery (S4); private 1.0.0 sources (S5); image digest pin, Debian updates, pip removal and Trivy gate (S6, CI); minimum verification level (S7); headerType (S8, Xray); batched persistence, inserts and listings with statement-count tests (SQLite, PostgreSQL 16/17) and before/after benchmarks; migration recovery, constraints and rollback tests; readiness and metrics; protocol fixtures and gRPC/XHTTP interop; release build job (reproducibility, SBOM, checksums) |
| **Implemented, not fully tested** | release attestation and upload jobs (run only for tags); HIGH gate of the image scan for tags; Prometheus alert examples and the nginx snippet in the documentation (not run against Prometheus/nginx) |
| **Investigated, not fixed** | gRPC, XHTTP, REALITY and Vision end-to-end checks; uTLS emulation; MTProto reference-server test in CI; unfixed Debian vulnerabilities; scheduled-run trigger (#6); live-site deployment (awaits approval); bit-for-bit reproducible sdists and container images |
| **Not implemented** | container image signing (no images are published); authentication for `/metrics`; a live worker-queue metric (the pending backlog is exported instead); results outside `main` (#4) |
