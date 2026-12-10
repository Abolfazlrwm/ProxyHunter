# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 2.0 release candidates (`develop`) | :white_check_mark: (pre-release, fixes land here first) |
| 1.0.x | :white_check_mark: security fixes (1.0.1 fixes the dashboard `?data=` issue) |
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

The threat model, the findings of the 2.0 release audit and the rationale for accepted
code-scanning alerts are documented in [docs/security.md](docs/security.md).

## Security design

* **Untrusted input everywhere** - source documents, share links and remarks are treated as hostile:
  size limits, strict parsers, header-injection checks for paths/hosts, sanitised remarks, and the
  dashboard renders data with `textContent` only under a strict Content-Security-Policy, which the
  page also declares itself for static hosting (GitHub Pages cannot send headers). The dashboard's
  `?data=` parameter only selects one of its fixed data sources; it never fetches a URL taken from
  the query string.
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
* **Credential-free API by default** - API responses omit share links unless
  `api.expose_config_uris: true`; test history never exposes error text or addresses. The API is
  read-only and has no parameter that makes the server contact another host, so it cannot be used
  as a proxy or port scanner (regression-tested against the OpenAPI schema).
* **Private sources** stay private end to end: not published unless explicitly opted in, never named
  in the API, published JSON, statistics or dashboard, and the API `source` filter cannot probe them.
  Upgraded 1.x databases are backfilled so this holds before the next collection.
* **Hostile structured documents** - YAML is parsed with a depth-limited safe loader (64 levels),
  JSON and YAML documents above 8 MiB are scanned as plain text, and numbers beyond Python's
  integer-conversion limit or recursion bombs are contained to the offending document
  (regression-tested). Each document of a source is isolated, so one hostile document cannot discard
  the others.
* **Validated publication** - every published file is generated in memory and validated as a whole
  (links re-parsed, protocols, duplicates, attribution) before anything is written;
  `results/manifest.json` lists SHA-256 checksums.
* **Data minimisation** - stored: configuration URI (needed to re-test and publish), non-sensitive
  metadata, test history. Not stored: raw source documents, HTTP headers, tokens, resolved addresses.
* **Plugins** - executing plugin code requires `security.allow_plugins: true`; modules can be
  restricted with `security.allowed_plugin_modules`.
* **Reverse proxies** - `X-Forwarded-For` / `X-Forwarded-Proto` are honoured only from the addresses
  listed in `api.trusted_proxies` (and only with `api.trust_forwarded_headers: true`), so clients
  cannot pick their own rate-limit bucket.
* **Observability without secrets** - `/metrics` (opt-in) is derived from the public statistics and
  run counts; it never contains links, hosts, credentials, source URLs, error texts or private source
  names. Expose it to the monitoring network only.
* **Supply chain** - pinned dependencies with hashes, Dependabot updates for pip, Docker and Actions,
  `pip-audit` and dependency review in CI, CodeQL (Python, JavaScript, workflows), every action pinned
  to a full commit SHA, non-root read-only container with all capabilities dropped, digest-pinned
  base image without pip, Trivy scan of every image build.
* **Release integrity** - release artifacts are built by a dedicated workflow from hash-pinned build
  tools, checked for reproducibility, and published with a CycloneDX SBOM, `SHA256SUMS` and a
  Sigstore-signed build provenance attestation:
  `gh attestation verify <file> --repo Abolfazlrwm/ProxyHunter`.
* **Not a privacy tool** - a working status and a high score only mean that a test request was
  relayed. Public proxies are untrusted; their operators can monitor or modify traffic that is not
  end-to-end encrypted.

## Desktop application

ProxyHunter Desktop (`proxyhunter.desktop`) runs locally and has no network listener.

- Active endpoint tests are **disabled by default**. They need an explicitly confirmed scope of
  public IP addresses, bounded CIDR ranges or domains, plus a plain HTTPS test URL. Private, loopback,
  link-local, CGNAT, documentation, multicast and reserved ranges, and local names, are rejected.
- Candidates are filtered against the scope before any DNS lookup. The core tester enforces the same
  scope at resolution and dial time. The collection pipeline refuses to run tests.
- Credentials are not shown in the UI and are redacted from logs, including tracebacks. Metadata
  exports contain no share links. Exports that contain credentials need explicit confirmation.
- Untrusted strings are rendered as plain text. CSV exports neutralise formula cells.
- Database backups (Settings → Back up database now) and the files kept by recovery
  (`*.before-clear.bak`, `*.before-restore.bak`, `*.corrupt-*`) contain the stored share links,
  including credentials. They stay on your computer; treat them as private.
- Restores only accept files that pass SQLite integrity checks, contain the ProxyHunter schema and
  were not created by a newer version. The replaced database is kept, and a failed restore is rolled back.
- The diagnostics report redacts credentials and never lists authorized endpoints or share links.
- No telemetry, no accounts, no automatic uploads. Single-instance activation uses a local named pipe
  that accepts only one fixed message.
- Builds are currently **not code-signed**. Verify the published SHA-256 checksums and the signed
  build provenance (`gh attestation verify <file> --repo Abolfazlrwm/ProxyHunter`).

Report desktop vulnerabilities through the same private channel as above.

## Responsible use

ProxyHunter is meant for legitimate testing, research and education with public data. Do not use it
to access private resources, bypass access controls or overload third-party infrastructure.

**Publication boundary:** the output store is private and must be writable only by the service operator. Readers pin one verified generation. Local manifests detect accidental corruption, not tampering by someone with write access. Only projected aggregate statistics belong in public hosted artifacts.

The v2 runtime uses digest-pinned CPython on Alpine. See the [runtime finding inventory](docs/container-findings.md) for all 47 previous HIGH findings, package dispositions and coverage limits.
