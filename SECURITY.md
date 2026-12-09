# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | :white_check_mark: |
| < 1.0 | :x: |

## Reporting a vulnerability

Please **do not open public issues for security problems.** Use GitHub's private vulnerability
reporting: **[Report a vulnerability](https://github.com/Abolfazlrwm/ProxyHunter/security/advisories/new)** (Security tab → "Report a
vulnerability") and include:

* affected version / commit and configuration (redact credentials),
* steps to reproduce and impact,
* any suggested fix.

We aim to acknowledge reports within 72 hours and to publish a fix or mitigation within 30 days for
confirmed issues. Credit is given in the release notes unless you prefer otherwise.

## Scope

In scope: SSRF or policy bypasses (reaching private/internal addresses, non-allowlisted hosts or
non-allowed ports), DNS rebinding, secret leakage in logs, database or published files, injection
through untrusted source content (HTTP header injection, XSS in the dashboard, path traversal),
denial of service through crafted sources (unbounded memory/CPU), plugin-gating bypasses and
supply-chain issues in the build or workflows.

Out of scope: the content or behaviour of third-party proxies and public sources, issues requiring a
malicious operator configuration (for example enabling plugins from untrusted code), and rate-limit
tuning of public deployments.

## Security design

* **Untrusted input everywhere** - source documents, share links and remarks are treated as hostile:
  size limits, strict parsers, header-injection checks for paths/hosts, sanitised remarks, and the
  dashboard renders data with `textContent` only under a strict Content-Security-Policy.
* **SSRF protection for collection** - http(s) only, no embedded credentials, allowed ports, domain
  allowlist (enforced by default), manual and re-validated redirects, `trust_env=False`, private /
  loopback / link-local / CGNAT / multicast / reserved / documentation ranges blocked (including
  IPv4-mapped, 6to4, Teredo and NAT64 embeddings), single-label and `.local`/`.internal` names
  rejected.
* **DNS rebinding protection** - hostnames are resolved once, every address is validated and the
  connection uses the validated address (custom aiohttp resolver; direct IP dialing in the tester).
* **Authorization policy for connectivity tests** - only the endpoint named in the configuration and
  the operator's test URL / Telegram DC are contacted. Blocked ports (SMTP, SMB, ...), optional port
  and endpoint allowlists, denylists, per-IP concurrency, global connection-rate limiting, per-run
  budgets and deadlines prevent intrusive behaviour. No port scanning is performed.
* **Secrets** - credentials in share links, MTProto secrets, UUIDs, passwords and tokens are redacted
  from every log record (including third-party libraries) and from error messages stored in the
  database. API tokens come from the environment / GitHub Secrets only. `statistics.json` never
  contains links.
* **Private sources** - sources from `collection.extra_sources_file` (in CI: the
  `PROXYHUNTER_PRIVATE_SOURCES` secret) are `private` by default: their URL and error details never
  reach logs, the database, `statistics.json` or the dashboard. Error messages and logs mention only
  the host of any source URL, because subscription URLs often carry access tokens in their path.
  GitHub Actions caches of the default branch can be restored by pull-request workflows, so the
  update workflow does not cache the SQLite database while private sources are configured - use
  `PROXYHUNTER_DATABASE_URL` for persistent history.
* **Data minimisation** - stored: configuration URI (needed to re-test and publish), non-sensitive
  metadata, test history. Not stored: raw source documents, HTTP headers, tokens, resolved addresses.
* **Plugins** - executing plugin code requires `security.allow_plugins: true`; modules can be
  restricted with `security.allowed_plugin_modules`.
* **Supply chain** - pinned dependencies with hashes, Dependabot updates for pip, Docker and Actions,
  non-root read-only container.

## Responsible use

ProxyHunter is meant for legitimate testing, research and education with public data. Do not use it
to access private resources, bypass access controls or overload third-party infrastructure.
