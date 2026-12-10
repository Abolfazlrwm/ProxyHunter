# Maintainer status — 2026-12-10 UTC

**Stable:** [v1.0.1](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.1). No RC.3 or stable v2 tag or release exists.

**Development:** [PR #11](https://github.com/Abolfazlrwm/ProxyHunter/pull/11) merged into `develop` as `ba5c297f918a5d13515128aea7cf359b2b89fd2a`. Its tree matches the checked head `1b6eda8b0ca4b22f7211df95fb100c2d907074e8`. [Platform, database and interop CI](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48532835584) passed. [Runtime container scan](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48532836114) found no HIGH or CRITICAL findings in this image. V2 publication is generation-pinned; use `python main.py snapshot` and the deployment migration instructions instead of reading legacy flat files.

**Production:** main `a0cf00ee0293169941cad303604d9dfd1c85de94` continues to serve the reviewed v1 dashboard. Thirteen live browser cases passed. This is not a v2 deployment.

**Release blocker:** there are no configured repository Actions secrets for the authorized proxy endpoint scope and controlled HTTPS URL. No external proxies were tested. The latest natural production schedule predates v2. Do not substitute a manual run, a successful build, or public endpoint listings for operational evidence. See [issue #14](https://github.com/Abolfazlrwm/ProxyHunter/issues/14), the [scoped-run guide](https://github.com/Abolfazlrwm/ProxyHunter/blob/ba5c297f918a5d13515128aea7cf359b2b89fd2a/docs/hosted-authorization.md), and the complete report for exact next steps.
