# Security

This page complements [SECURITY.md](../SECURITY.md) (reporting and the security design) with the
threat model, the results of the 2.0 release audit, the rationale for accepted code-scanning
alerts and guidance for operators. The audit itself is summarised in
[FINAL_RELEASE_AUDIT.md](FINAL_RELEASE_AUDIT.md).

## Threat model

| Asset | Threat | Main controls |
| --- | --- | --- |
| The host's network | Sources or share links that make ProxyHunter reach internal services (SSRF, DNS rebinding, redirects) or scan ports | Public-address policy re-checked on every resolved address and redirect, dialing the validated IP only, domain allowlist for sources, blocked ports, per-IP concurrency and connection-rate limits, budgets and deadlines |
| Credentials in share links, private source URLs | Leakage through logs, the database, published files, the API, metrics or CI logs | Redaction of every log record and stored error, private sources never named or published, API without links by default, metrics derived from the public statistics only |
| Published results | Corrupted, partial or misleading output; attribution to private sources | In-memory rendering and validation of every file, all-or-nothing replacement with `manifest.json` last, minimum verification level for *working* lists |
| Dashboard visitors | Script injection through result data, content spoofing through crafted links | `textContent` rendering only, strict Content-Security-Policy (also as `<meta>` for static hosting), `?data=` limited to fixed sources |
| The API | Abuse, rate-limit evasion with forged forwarding headers, resource exhaustion | Read-only endpoints, token-bucket rate limiting per client (IPv6 per /64), forwarding headers honoured only from `api.trusted_proxies`, bounded pagination |
| The release and CI pipeline | Tampered dependencies or actions, secrets in untrusted workflows, unverifiable artifacts | Hash-pinned lock files, actions pinned to commit SHAs, least-privilege tokens, no `pull_request_target`, separate release workflow with signed provenance, SBOM and checksums, container scanning |

Out of scope: the behaviour of third-party proxies and sources. Public proxies are untrusted - see
[below](#risks-of-public-proxies).

## Findings of the 2.0 release audit

| Finding | Severity | Status |
| --- | --- | --- |
| Dashboard `?data=` fetched any URL and rendered the response (1.0.0 and the live GitHub Pages site): client-side request forgery and content spoofing, no script execution | Medium | Fixed in 2.0; hotfix for 1.0.1 in PR #10 (not deployed until approved) |
| `api.trusted_proxy_count` (rc.2) accepted `X-Forwarded-For` from any peer: rotating forged values bypassed the rate limit (10 of 10 requests allowed with a burst of 2) | Medium | Fixed: `api.trusted_proxies` (breaking for rc.2 configurations) |
| Source URLs that `urllib` and yarl parse differently (zero-width characters dropped by IDNA) | Low (no bypass found) | Hardened: such URLs are rejected |
| A failed publish could leave new files next to old ones and an old manifest | Low (integrity) | Fixed: staged, all-or-nothing replacement |
| A private source written by 1.0.0 after a rollback could be named publicly once unconfigured | Low (privacy) | Fixed |
| Container image: fixable HIGH vulnerabilities in the base image (libc, OpenSSL, zstd) and in pip's vendored libraries; base image not pinned | Medium | Fixed: digest pin, Debian updates at build time, pip removed, Trivy scan gate |
| Partial checks published as working | Integrity of claims | Working outputs and API require end-to-end protocol verification; reachability is reported separately. |
| `headerType` on WS / HTTP-upgrade links prevented end-to-end checks of 286 of 1 043 published configurations | Integrity of claims | Fixed |
| Operational metrics exposure | Mitigated | Opt-in, bearer-authenticated, rate limited and cached for 15 s. Use TLS and restrict network access. |

No critical issue remains open. Investigated without a finding: SQL injection (only bound
parameters; raw SQL is limited to constant statements and quoted identifiers in migrations),
command injection (no subprocess or shell in the package), path traversal (output file names are
constants; `file` sources read only paths from the operator's configuration, never paths taken
from fetched content), YAML/JSON resource limits
(depth-limited safe loader, alias expansion bounded, 8 MiB structured-document limit),
TLS verification (certificates are verified unless a link sets `allowInsecure`; `testing.tls_verify:
always` enforces verification for every check), secrets in CI logs (two real workflow logs searched:
no share links with credentials, MTProto secrets or tokens).

## Accepted code-scanning alerts

CodeQL reports three cryptography alerts in protocol clients. Each algorithm is mandated by the
protocol: the server only accepts exactly this computation, so a "safer" algorithm would simply fail
to authenticate. None of them protects data at rest or stores passwords.

| Alert | Code | Why it exists | Safer alternative |
| --- | --- | --- | --- |
| #15 `py/weak-sensitive-data-hashing` | `trojan_request_header()` in `proxyhunter/protocols/trojan.py` | The Trojan protocol authenticates every connection with `hex(SHA224(password))` as the first line of the request ([protocol](https://github.com/trojan-gfw/trojan/blob/master/docs/protocol.md)). It is sent inside TLS and never stored. | None within Trojan; the hash is the credential the server compares. |
| #11 `py/weak-sensitive-data-hashing` | `evp_bytes_to_key()` in `proxyhunter/protocols/shadowsocks.py` | Shadowsocks AEAD ciphers derive the master key from the password with OpenSSL's `EVP_BytesToKey` (MD5) and per-session subkeys with HKDF-SHA1 ([AEAD spec](http://shadowsocks.org/doc/aead)). Confidentiality and integrity come from the AEAD cipher. | Shadowsocks 2022 ([SIP022](https://shadowsocks.org/doc/sip022.html)) uses random base64 keys and BLAKE3 - a different protocol version chosen by the server operator; ProxyHunter checks those configurations at TCP level only. |
| #10 `py/weak-cryptographic-algorithm` | `create_auth_id()` in `proxyhunter/protocols/vmess.py` | VMess AEAD encrypts its 16-byte AuthID (timestamp, random value, CRC32) with AES-128 in ECB mode under `KDF(cmdKey, "AES Auth ID Encryption")` ([VMess](https://www.v2fly.org/en_US/developer/protocols/vmess.html)). It is a single block with random content, so ECB leaks no pattern. | None within VMess. |

The alerts are dismissed as *won't fix* with these reasons on GitHub; they are re-raised if the code
changes. MD5 calls pass `usedforsecurity=False`.

## Running the API behind a reverse proxy

* Leave `api.trust_forwarded_headers: false` when clients connect directly.
* Behind a proxy (nginx, Caddy, Traefik, a load balancer), set `api.trust_forwarded_headers: true`
  and list the proxy's addresses in `api.trusted_proxies` (IPs or CIDR networks; wildcards are
  rejected). `X-Forwarded-For` and `X-Forwarded-Proto` from any other peer are ignored, so a client
  that reaches the API directly cannot choose its rate-limit bucket.
* The client address is the right-most address in `X-Forwarded-For` that is not a trusted proxy.
  Configure the proxy to *append* to the header (nginx `$proxy_add_x_forwarded_for`), and list
  every proxy of a multi-hop chain.
* Do not publish `/metrics` through the proxy; serve it to the monitoring network only.

## Risks of public proxies

* The operator of a public proxy - or anyone between it and the destination - can read and modify
  traffic that is not end-to-end encrypted (plain HTTP, DNS, unencrypted protocols) and can see the
  destinations of encrypted traffic.
* A proxy can log connections, inject content, serve fake certificates (clients that skip
  certificate checks are fully exposed) or disappear at any time.
* `allowInsecure` links disable certificate verification in the *client*; such links are published
  unchanged because clients need them, but they offer no protection against interception.
* Working status, latency and score describe reachability during the last checks - not privacy,
  anonymity, integrity or legal use. Use public proxies only for traffic you would be comfortable
  sending in the clear.

## Verifying release artifacts

Release assets are built by `.github/workflows/release.yml`:

```bash
sha256sum --check SHA256SUMS                       # integrity of the downloaded files
gh attestation verify proxyhunter-<version>-py3-none-any.whl --repo Abolfazlrwm/ProxyHunter
```

The attestation is a Sigstore-signed SLSA provenance statement naming the workflow, commit and
runner that built the file. `proxyhunter-<version>.cdx.json` is a CycloneDX SBOM of the runtime
dependencies (with their hashes). Container images are only published when the repository
variable `PUBLISH_DOCKER_IMAGE` is `true`; every image build is scanned with Trivy and fails on
fixable critical vulnerabilities (fixable high ones too for version tags).

## Security tests

Regression tests exist for each finding above and for the long-standing controls, for example:
`tests/integration/test_dashboard_security.py` (real browser: `?data=` forgery, script injection
through tampered results), `tests/integration/test_api.py` (forwarding headers from trusted and
untrusted peers, rate limits), `tests/unit/test_security.py` (SSRF, DNS rebinding, address
classes, parser differentials), `tests/unit/test_redaction_logging.py` (secret redaction),
`tests/unit/test_publisher.py` (private sources, validation, failure recovery),
`tests/integration/test_observability.py` (no secrets in metrics) and
`tests/unit/test_extractor.py` (hostile documents).
