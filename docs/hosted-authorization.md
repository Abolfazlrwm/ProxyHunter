# Hosted pipeline authorization

Before the scheduled or manual Update proxies job can run, the repository owner must configure both Actions secrets:

* `PROXYHUNTER_AUTHORIZED_ENDPOINTS`: a JSON array of 1–128 individual, public unicast IP addresses. Include **only** endpoints for which the operator has explicit permission to perform connectivity and protocol tests. A publicly posted proxy link is not authorization. Prefixes, wildcards and hostnames are not accepted by the hosted job.
* `PROXYHUNTER_AUTHORIZED_TEST_URL`: an HTTPS endpoint that the operator owns or has permission to use as the control target. Do not include credentials, query strings or fragments. Configure it to return the status expected by the validator.

Scheduled runs are off until the owner also sets the repository variable `PROXYHUNTER_SCHEDULED_UPDATES` to `enabled`; until then each scheduled run is skipped instead of failing every six hours. The variable only turns the schedule on and grants no permission: the preflight below still checks both secrets on every run.

Missing scope is a deliberate failed preflight, not a successful validation. The check runs before collection or database access and does not print the inputs. No repository variable or CLI default grants permission. Treat all GitHub-hosted artifacts as public: only aggregate statistics, not the raw proxy feeds, leave the job as a results artifact. Previously tracked files and historical releases are not retroactively removed. Do not use those historical feeds as current verification evidence.

Hosted jobs do not restore or upload SQLite caches. For cross-run history, configure a protected external database; otherwise each run starts empty. Existing caches remain subject to their existing expiration policy.
