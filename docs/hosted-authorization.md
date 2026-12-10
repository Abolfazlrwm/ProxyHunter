# Hosted pipeline authorization

Before the scheduled or manual Update proxies job can run, the repository owner must configure both Actions secrets:

* `PROXYHUNTER_AUTHORIZED_ENDPOINTS`: a JSON array of 1–128 individual, public unicast IP addresses. Include **only** endpoints for which the operator has explicit permission to perform connectivity and protocol tests. A publicly posted proxy link is not authorization. Prefixes, wildcards and hostnames are not accepted by the hosted job.
* `PROXYHUNTER_AUTHORIZED_TEST_URL`: an HTTPS endpoint that the operator owns or has permission to use as the control target. Do not include credentials, query strings or fragments. Configure it to return the status expected by the validator.

Missing scope is a deliberate failed preflight, not a successful validation. The check runs before collection or database access and does not print the inputs. No repository variable or CLI default grants permission. Treat all GitHub-hosted artifacts as public: only aggregate statistics, not the raw proxy feeds, leave the job as a results artifact. Previously tracked files and historical releases are not retroactively removed. Do not use those historical feeds as current verification evidence.

Hosted jobs do not restore or upload SQLite caches. For cross-run history, configure a protected external database; otherwise each run starts empty. Existing caches remain subject to their existing expiration policy.

### Operational checks

Confirm authorization outside GitHub for the exact individual IPs, ports, test window and HTTPS control endpoint. A maintainer who has permission from those operators configures both secrets in Settings → Secrets and variables → Actions. Never put their values in PRs, issues, diagnostic logs or `workflow_dispatch` inputs. Secret presence alone does not prove permission. Use a stable, operator-controlled public hostname with a valid TLS certificate and public DNS, or a public IP with an appropriate certificate. There are no arbitrary target inputs on the API.

Hosted limits: at most 100 configurations per run, four workers, one connection per IP at a time, two new connections per second. Only literal approved addresses may be dialed. No speed tests or Telegram DC probes. MTProto is untestable in this profile; Telegram SOCKS5 can be tested as generic SOCKS5 only. Generic SOCKS5 success does not establish Telegram compatibility. A manual run with `publish=false` uses its own disposable SQLite store even when dispatched on main.

Start with one permitted configuration and a non-publishing dry run. Check the preflight and each real stage; inspect only counts and verification levels. Then observe a **natural** scheduled run using the exact reviewed v2 code, not a manual dispatch or a v1 schedule. If v2 is not yet on the default branch, use a separately reviewed, read-only default-branch canary pinned to the approved v2 commit, with an isolated database, no publish/deploy permissions and the same scope limits. An unconfigured or skipped job is not operational success.

The hosted collection step fails when all sources fail or none ran. The validation step requires at least one end-to-end success **in that run**; an empty database, policy rejection, or a TLS-only result cannot turn the operational gate green. Local `test` without `--require-evidence` remains useful for monitoring offline targets.
