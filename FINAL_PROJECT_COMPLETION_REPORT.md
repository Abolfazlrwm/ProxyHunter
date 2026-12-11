# Final v2 operational readiness — 2026-12-10 UTC

**Decision: engineering changes integrated; operational release gate not met. Do not tag or publish RC.3 or v2.0.0.**

- Stable: [v1.0.1](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.1), tag peeled to `4df564028577bd752f64686fc1b9983d0712cb2b`. Earlier v1.0.0 and both existing v2 prereleases were preserved. No history rewrite, force push or deployment to production.
- Main: `a0cf00ee0293169941cad303604d9dfd1c85de94`. Develop started at `b50842ad4ed48dbcd2217598ea6b9100b46f486e`. [PR #11](https://github.com/Abolfazlrwm/ProxyHunter/pull/11) was reviewed against develop, tested at `1b6eda8b0ca4b22f7211df95fb100c2d907074e8`, marked ready and merged with exact-head protection. GitHub independently confirms develop merge `ba5c297f918a5d13515128aea7cf359b2b89fd2a` at 2026-12-10T11:15:04Z. Verified ancestry and byte-identical Git tree between the reviewed head and develop merge. No independent human approval is claimed.
- [PR #15](https://github.com/Abolfazlrwm/ProxyHunter/pull/15) is the documentation-only handoff; [issue #14](https://github.com/Abolfazlrwm/ProxyHunter/issues/14) remains open. Existing main/develop ruleset prevents deletion and non-fast-forward updates. No protection or CI threshold was lowered.
- The live production site still serves the reviewed v1.0.1 dashboard. The 13-case headless browser check was rerun: no unexpected page requests, displayed count matched the public aggregate, CSP and reviewed JavaScript matched. Latest successful production Pages run [48510480461](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510480461). This verifies production v1, not a deployment of v2.

## Tests and artifacts at the reviewed head

| JUnit artifact | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| `test-reports-interop` | 3 | 0 | 0 |
| `test-reports-postgresql-16` | 500 | 0 | 1 |
| `test-reports-postgresql-17` | 500 | 0 | 1 |
| `test-reports-ubuntu-latest-py3.12` | 496 | 0 | 5 |
| `test-reports-ubuntu-latest-py3.13` | 496 | 0 | 5 |
| `test-reports-windows-latest-py3.13` | 496 | 0 | 5 |

Linux Python 3.13 XML line coverage: **93.58%**. These are per-job counts, not distinct cross-platform totals. SQLite jobs skip four PostgreSQL-specific tests and the Xray module; PostgreSQL jobs skip that module, which runs separately. Network-marked tests are excluded, not reported as passes. CI caught two missing configuration-reference entries before merge; the reference was corrected and the complete matrix rerun without changing the assertions.

Evidence: [CI, Ruff, mypy, actionlint and dependency audit](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48532835584), [CodeQL](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48532835877), [Docker, runtime checks and Trivy](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48532836114), [package build and reproducibility](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48532835711). Downloaded and verified all three checksum-listed build artifacts (wheel, sdist, CycloneDX SBOM). These are CI artifacts, **not** a release, attestation, or signature. The v2 tree no longer tracks raw subscription/endpoint files. The absence of open scanning alerts and the archive review do not establish that historical third-party feeds were credential-free.

## Develop merge verification

Verified the reviewed head is an ancestor of the merge and both have tree `9fdfa7aba9a2fbead9652cac01f8cb2a3b671729`. Post-merge hosted workflow observations: [Docker](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48533477256) — success; [CodeQL](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48533477202) — success; [Benchmarks](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48533477322) — success; [CI](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48533477251) — success.

## Current engineering evidence

- **Publication:** the output store's SQLite transaction serializes writers and selects an immutable generation. Bytes are staged, flushed and checked against the complete manifest before activation. Readers pin one path; `snapshot --previous` still returns the previous valid generation. Nine real child-process abort points cover lock acquisition, directory creation, individual files, verification, seal, pointer update and completed commit. Separate tests cover simultaneous writers, a pinned reader, invalid checksums, permission failure and write failures at all 15 output positions. Recovery is tested on local Windows and Linux, not arbitrary network filesystems or sudden hardware power loss. Immutable generations are retained for pinned readers; monitor disk use and prune offline. The flat-file migration is documented in the deployment guide.
- **Verification depth:** the working list, subscription and working API require `protocol` evidence. Public statistics and test summaries now split `reachable` from `working`. Telegram counts require the appropriate data-center evidence. Generic SOCKS5 success is not Telegram compatibility. gRPC, XHTTP, REALITY and uTLS remain bounded by the documented transport-level limitations. Xray interoperability is a separate local-reference CI job; it does not prove field reliability or privacy.
- **Authorization:** hosted validation rejects hostnames before DNS, admits only individually authorized literal public IPs, checks the control-URL syntax and rejects private/local target literals. Hosted limits are four workers, one per IP, two new connections per second and 100 configurations. The profile disables secondary Telegram DC and throughput tests; private DB and source secrets are not used for dry runs. Hosted collection reports aggregate counts and fails if no source succeeds. The hosted publishing gate now requires at least one fresh end-to-end success in that run. No external proxy testing was performed during this audit.
- **Public data boundary:** twelve generated credential-bearing feeds are no longer tracked in v2, without rewriting history. Existing stable releases and the audit worktree's local copies were left intact. Only projected statistics are eligible for the hosted artifact. The v2 Pages view fetches only project-local aggregates and never the raw configuration table. Its built artifact was tested in a real browser. The deployed website is still the v1 security hotfix, not a v2 deployment.
- **Metrics and migrations:** opt-in metrics authenticate before cache access, are rate-limited, and reject unauthorized scrapes. Disposable SQLite and PostgreSQL 16/17 runs cover v1 upgrade, schema agreement, restart after interruption, uniqueness/indexes and backwards operation. No production database was touched. CodeQL, parser and network-policy checks are evidence of tested cases, not a proof that a codebase or its history contains no secrets.
- **Image:** the old Debian image had 47 HIGH binary-package findings across 18 packages (11 distinct IDs). The rebuilt official digest-pinned Alpine 3.25 runtime uses hash-locked wheels, no compiler, and runs non-root. Its machine-readable scan covers Alpine and Python packages, reports zero findings, and its image SBOM has 58 components. Both the scan and startup/health tests ran in CI. Each old finding's package, disposition and vendor evidence are in the v2 container-findings guide. EOL-list coverage and other platforms remain scanner limitations; no vulnerability suppression or image publication was performed.
- **Performance:** the original direction reproduced but not the percentages. Paired `v1.0.0` vs `94b79d7`: deduplication +12%, publishing +29%, persistence/scoring −35%. Direct `94b79d7` vs `7f4a943` medians: deduplication 0.665 → 0.316 s; publishing with snapshot verification 5.869 → 5.611 s. The publishing change is small enough to warrant caution. Same Windows machine, Python 3.13.5, SQLite 3.49.1, 20,000 deterministic records, 400 loopback validations, concurrency 64, five alternating fresh-process trials. In three separate instrumented runs, median dedup CPU fell from 1.359 to 1.156 s; peak traced Python allocation after parsing was unchanged at 11,731,765 bytes. Other machine activity was not isolated. These are not internet speed or production throughput claims. See the v2 benchmark guide.

## External release gate — still open

Neither `PROXYHUNTER_AUTHORIZED_ENDPOINTS` nor `PROXYHUNTER_AUTHORIZED_TEST_URL` was present in the repository Actions secrets at the final check. Only names were queried. The latest natural Update proxies run remained [48497600669](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48497600669), from **v1.0.0**, not v2. The earlier feature dry run [48510791768](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510791768) correctly failed closed and is not a successful scheduled run. No active external proxy probes, fabricated scope, substitute endpoints or manual production deployment were used for this verification. Discovered/verified counts, persistence and prior-generation recovery under a real v2 schedule remain **unverified**, not zero.

**To clear this gate:** obtain explicit permission for the intended proxy endpoints, ports, load and time window and for a controlled HTTPS test URL. Set the two named Actions secrets securely; do not paste values in an issue or chat. Ensure the approved configurations enter the scoped collection and the control endpoint has the expected certificate and response. Start with `publish=false` and `test_limit=1` on reviewed v2 code; verify a fresh protocol-level success and only projected statistics in the artifact. Then observe a natural scheduled invocation running that exact v2 code with no production deployment side effects, as described in the [hosted guide](https://github.com/Abolfazlrwm/ProxyHunter/blob/ba5c297f918a5d13515128aea7cf359b2b89fd2a/docs/hosted-authorization.md). GitHub schedules run from the default branch: a v1-only schedule cannot certify develop. If a v2 canary is needed, review and pin its implementation before enabling its scope. Preserve evidence for run ID, commit, scope policy, per-level counts, source failures, durable history, current/previous generation checks and Pages isolation. A green job with no authorized evidence is not acceptance. [Issue #14](https://github.com/Abolfazlrwm/ProxyHunter/issues/14) remains open.

**Release decision:** no `v2.0.0-rc.3` or `v2.0.0` tag/release, no signatures and no GHCR publication. Keep v1.0.1 stable. After operational acceptance, rerun the exact candidate checks, verify any tag attestations and promote stable via a reviewed develop-to-main PR only.

---

<details><summary>Earlier handoff, retained as a historical record (superseded by the evidence above)</summary>

# Release verification and completion report — 2026-12-10 UTC

**Decision:** v1.0.1 is published and its production dashboard is verified. **Do not tag RC.3 or v2.0.0.** The authorized operational validation gate has not passed. This is an evidence report, not a declaration of v2 production readiness. No ten-hour soak is claimed.

## Git and production state

| Item | Verified state |
| --- | --- |
| Starting main | `85002f9142c6abdf016db1568a9d4d217504c685` (scheduled results update) |
| Current main at observation | `a0cf00ee0293169941cad303604d9dfd1c85de94` |
| Develop | `b50842ad4ed48dbcd2217598ea6b9100b46f486e` |
| Tested v2 feature head | `94b79d7247fb953d5c95dec7efa77d92082df4ed`, `feature/v2-release-hardening` |
| v1.0.0 | `333b2d2ba034ad36224c483e067cad70863b80cc`; existing release and tag left intact |
| v1.0.1 | annotated tag peeled to `4df564028577bd752f64686fc1b9983d0712cb2b`; [published release](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.1) |
| RC / stable v2 | RC.2 remains the latest prerelease. No RC.3 or v2.0.0 tag or release created. |

* **#10:** five commits, eight changed files, reviewed head `898ceed4e34dcba1532cfe78fac6f233ad6a4733`; checked green tests and clean mergeability, merged using the authorized merge strategy and exact-head protection. Verified the reviewed commits in main ancestry. #8 was automatically marked merged.
* **#12:** merged a Pages artifact allowlist, typed statistics projection and source-export exclusions **before** merging #10. Live distribution files contained credential-shaped strings; this is not proof that they were private, but the dashboard did not need them. No values were logged. The interim build at `e8900ef` refused to upload the CSP-less dashboard; it was not a successful deployment. The subsequent #10 deployment succeeded.
* **#13:** after tagging v1.0.1, merged an operational guard: explicit authorized public IPs and a controlled HTTPS target are required before hosted collection/testing. The workflow uploads and commits only aggregate statistics, not proxy lists, and no longer saves or restores raw SQLite Actions caches. Existing archives, history and caches were not erased.
* **#11:** draft targeting develop, updated but **not merged**. Added mandatory bearer authentication and rate limiting for opt-in metrics, including cache hits (`40e365e`); separated end-to-end working outputs from partial metadata (`2bca965`); integrated the production hotfix and scheduler safeguards without rewriting history (`94b79d7`). Retained both branches' browser test suites and restricted commit jobs to main.
* **#9:** closed **without merging**. Its exact head is still develop and a verified ancestor of #11; the RC.2 promotion request predates the hotfix and should not be used to release. No useful commits were deleted.
* **Repository safeguards:** GitHub confirmed active ruleset `29179143` protecting main and develop against branch deletion and non-fast-forward updates. Mandatory review/status-check rules were not enabled: the current trusted statistics job writes directly to main; design a reviewed results branch or narrow bot integration first. No existing protection was disabled.

## Production verification

Hotfix deployment [48509172143](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48509172143) succeeded from `4df564028577bd752f64686fc1b9983d0712cb2b`. The subsequent production deployment [48510480461](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510480461) succeeded from `a0cf00ee0293169941cad303604d9dfd1c85de94`, completed **2026-12-10T09:02:59Z**. Compared the uploaded tar and the live JavaScript with the reviewed SHA-256: `0223f4d986b68da10cc26ce1389a62efca5ba9600c7358b21fb6a78f71b581b5`. The downloaded Pages artifact contains the four fixed dashboard assets and one projected statistics JSON document; the upload action omits the staging directory's hidden no-Jekyll marker. No subscription, endpoint list, database, raw source label, source URL or diagnostic field was included.

A real headless Edge profile loaded the [production site](https://abolfazlrwm.github.io/ProxyHunter/). Thirteen cases covered no selector, all three supported selectors, an unknown selector, absolute and protocol-relative values, another project path, backslash, mixed-case scheme, data/script schemes and a user-info URL form. The observed initial statistics request matched the selected built-in path, all cases ultimately loaded project statistics, and the displayed **23,167 discovered** matched the production aggregate. This is a historical discovery count, **not** 23,167 verified working proxies. The requested script matched the reviewed bytes, the restrictive CSP was present, and the page made zero unexpected requests in this matrix. The harness rejected any unexpected request before sending it. No uncaught JavaScript exception was observed. Two built-in fallbacks outside the project returned HTTP 404 on the owner Pages origin; they are unnecessary on Pages and remain an owner-origin trust dependency, not third-party URL selection. The old Pages subscription URL returned 404. This is not an assertion that prior copies or caches no longer exist.

The last natural schedule observed was [48497600669](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48497600669), **before** the hotfix. No post-fix natural schedule success is claimed. Main-only workflow filtering and SHA-bound checkout were inspected; a feature/RC run cannot use the reviewed production deployment path. The operational dry run [48510791768](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510791768) requested no publishing and stopped at the authorization preflight. Collection, active testing, upload and commit were skipped; zero artifacts. No missing scope was substituted with a public proxy list.

## Test and security evidence

| Exact commit / check | Actual outcome |
| --- | --- |
| v1.0.1 [CI](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48509172025) | Ubuntu Python 3.12 / 3.13 and Windows 3.13: **227 passed, 1 skipped per job**. Separate Xray job: **2 passed**. Ruff, format, mypy, workflow lint and dependency audit succeeded. |
| v1.0.1 [Docker](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48509172045) | Build and hardened runtime/health validation passed in CI. No GHCR publishing variable configured. |
| v2 [CI](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510771928) at `94b79d7247fb` | Ubuntu 3.12 and 3.13 and Windows 3.13: **474 passed, 5 skipped per job**. PostgreSQL 16 and 17: **478 passed, 1 skipped per job**. Separate Xray job: **3 passed**. Zero JUnit failures. Linux 3.13 XML line coverage **93.73%**. Do not sum duplicate platform tests as unique tests. |
| Skip reasons | SQLite jobs skip four PostgreSQL-specific tests; regular matrix jobs skip the external Xray module, which runs separately. Network-marked tests are excluded by the CI marker expression, not passed tests. |
| Local supporting checks | Metrics change: **443 passed, 4 PostgreSQL-only skips**, including local Xray, rounded combined coverage 92%. Publisher/API suite after adjusting the file-count regression: **47 passed**. Hosted authorization and artifact minimization: **20 passed**. All checks above are tied to their own revisions, not substituted for current hosted CI. |
| v2 security | [CodeQL](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510771631) succeeded; dependency audit/review passed. Github API reported zero open code-scanning, Dependabot and secret-scanning alerts at observation. Dismissed alerts 10, 11 and 15 remain dismissed; none was newly suppressed. Previous protocol rationale is in the v2 audit. Zero alerts is not proof of secret-free history. |
| v2 [Docker / Trivy](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510771618) | Build and runtime checks succeeded. Downloaded scan: **187 findings**, including **47 HIGH and 0 CRITICAL**. The workflow's fix-available severity gate passed; an unfixed finding still requires risk review. Image SBOM contained 116 components. No image was published. |
| v2 [release build](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510771570) | Build/reproducibility job passed. CI artifact contains candidate wheel, sdist, CycloneDX SBOM and checksums. Attestation and release upload were skipped on the PR; do not describe these files as signed or released. |

## Stable release artifacts

Built the v1 artifacts from a clean detached worktree on the hotfix merge using hash-locked build tools. Verified wheel metadata, RECORD hashes/sizes, sdist metadata and the dashboard inside each archive. Installed the wheel in a clean environment; the installed CLI returned version 1.0.1. Downloaded GitHub's generated source export for the exact commit and verified the generated result feeds were excluded. Published an annotated tag without overwriting any tag. Downloaded each of the three public release assets and compared it byte-for-byte by SHA-256 with the local copy. No artifact signature is claimed.

| Download | SHA-256 |
| --- | --- |
| wheel | `8619903456be0e9b9d0a4177e47ad403fcdc13d6eceb1b93dc23891ea30e55d6` |
| sdist | `5a7862a330e556bca97db9ebcba558d2ee8cfa52090a43cffc596b1769ed4f97` |

## Performance (not a public network test)

Fresh run comparing v1.0.0 with `94b79d7247fb`: deterministic 20,000 configuration dataset, 400 loopback validations, concurrency 64. Separate fresh processes with warm-up; alternating baseline/candidate order, five rounds, medians. Windows 11 build 26300, Core i5-1235U, 12 logical CPUs, Python 3.13.5, SQLite 3.49.1. Same machine and workload, not isolated hardware. The synthetic publisher workload is not evidence about live endpoint availability.

| Stage | 1.0.0 | 2.0.0rc3 | Change |
| --- | ---: | ---: | ---: |
| extract 20000 links | 1.408 s | 1.315 s | -7 % |
| de-duplicate | 0.444 s | 0.549 s | +24 % |
| store (insert) | 6.482 s | 4.841 s | -25 % |
| store (update) | 3.232 s | 3.065 s | -5 % |
| persist test results + scoring | 7.389 s | 3.700 s | -50 % |
| publish all files | 4.456 s | 5.099 s | +14 % |
| validate 400 configs (local SOCKS5, concurrency 64) | 1.515 s | 1.329 s | -12 % |

The previously reported percentage changes are not universal: on this run persistence improved but publication and deduplication slowed. This run does not benchmark PostgreSQL throughput, production network behavior, CPU or peak RSS. Reproduce from the tested v2 checkout with `python benchmarks/run_benchmarks.py --baseline v1.0.0 --configs 20000 --validate 400 --repeat 5`.

## Remaining release gates and maintenance

1. **Authorization:** obtain endpoint-owner permission and a controlled HTTPS probe target. Configure the two Actions secrets named in [issue #14](https://github.com/Abolfazlrwm/ProxyHunter/issues/14) via a secure channel. Do not place values in issues, PRs, logs or chat. The repository has no such secrets at observation. The workflow's real-world counts, source failure rate, stability and post-fix natural schedule have **not** been verified.
2. **Publication integrity:** staged writes preserve prior outputs on staging failure; individual replacements are atomic, not an atomic directory transaction. A crash or rename failure during the final sequence can leave mixed generations. Verify the manifest, do not serve the mixed generation, and design/test snapshot promotion or recovery before claiming crash-atomic publication. Review legacy raw results in git and past artifacts separately; no history rewrite was performed.
3. **Protocol and exposure limits:** gRPC, XHTTP, REALITY and related flows are not verified end to end. uTLS parameters are preserved, not emulated; MTProto lacks an independent reference server in CI. Working lists/subscriptions/API now require protocol evidence; weaker checks go to metadata-only reachability results. Persisted operational status and historical aggregates are not synonymous with end-to-end success. Local CLI operators must explicitly constrain their probe policy; the hosted guard is not a universal restriction on every local invocation.
4. **Dashboard and deployment:** v2 Pages is aggregate-only. The richer dashboard's optional configuration table must not depend on publishing credential-bearing JSON. Recheck the hosted UX and confine static fallback paths to the project. The production browser verification in this report is for v1, not v2.
5. **Supply chain:** reassess the 47 HIGH findings on an updated image and document remaining risk. Verify release provenance in a real authorized tag run; no v2 attestation has been produced here. Review the full final release diff, not just CI counts. Check PostgreSQL backup/restore and crash recovery with disposable representative data. Dependency scans and redaction tests cannot certify the whole history contains no credentials.
6. **Promotion order:** keep #11 out of main. After the blockers are resolved, verify a non-publishing scoped run and an actual scheduled run, rerun the matrix on the exact candidate, merge into develop, then use a fresh reviewed promotion PR. Check immutable tag targets before creating any new release.

**Operator handoff:** use the tagged README for supported installation/Docker commands and its example configuration. Install locked dependencies in a clean Python 3.12+ environment; inspect `python main.py --help` before running anything network-active. Back up the database before upgrades. Use the hosted-authorization guide on main; keep databases and scope secrets private. Diagnose failed jobs from the first failed step; a preflight denial is not a network outage. Contributions should use feature branches, tests and PRs. Future releases require exact-commit CI, a scoped pipeline observation, archive inspection, an immutable tag and verification of the public downloads.

</details>
