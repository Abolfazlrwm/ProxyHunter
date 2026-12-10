# Maintainer status — 2026-12-10 UTC

**Stable:** [v1.0.1](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/v1.0.1), `4df564028577bd752f64686fc1b9983d0712cb2b`. Public downloads verified. v1.0.0 remains intact.

**Production:** the [dashboard](https://abolfazlrwm.github.io/ProxyHunter/) serves the reviewed security fix. Latest verified Pages run [48510480461](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510480461) from main `a0cf00ee0293169941cad303604d9dfd1c85de94`. Thirteen live Edge selector cases passed. The site serves aggregate statistics, not subscriptions.

**Development:** develop `b50842ad4ed48dbcd2217598ea6b9100b46f486e`; [PR #11](https://github.com/Abolfazlrwm/ProxyHunter/pull/11) `94b79d7247fb953d5c95dec7efa77d92082df4ed` is open. Platform, database, Docker, CodeQL and release-build checks passed. [PR #9](https://github.com/Abolfazlrwm/ProxyHunter/pull/9) was closed without merge and its commits are preserved. RC.3 and stable v2 **have not been released**.

**Next action:** supply an explicitly authorized endpoint scope and controlled HTTPS target using Actions secrets, not in chat or an issue. [Gate #14](https://github.com/Abolfazlrwm/ProxyHunter/issues/14) tracks the missing operational validation. The dry run failed before collection, testing or publication. Do not broaden the allowlist to get a green run. Follow the complete report for remaining atomicity, scan, protocol and deployment risks.
