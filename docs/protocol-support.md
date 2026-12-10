# Protocol support and verification depth

ProxyHunter never claims more than its checks showed. Every configuration carries the deepest
**validation level** its last successful check reached, and the published lists only contain
end-to-end (`protocol`) successes. Partial results appear separately as credential-free metadata in
`reachability.json` when they meet `publishing.min_validation_level` (default `tls`). This replaces
the RC.2 behavior of listing TLS-only evidence as working. `all-configs.txt` remains an inventory,
not a list of verified proxies.

## What each level proves

| Evidence | Level / field | What it proves - and what it does not |
| --- | --- | --- |
| Parsed | (no level; parse errors are counted per category) | The share link is well-formed for its scheme. Nothing about the server. |
| Structurally valid | `syntax` | UUID, cipher, port, SNI and header values are valid (no CR/LF injection, no oversized fields) and the endpoint passes the security policy (public address, allowed port). |
| Connection successful | `tcp`, `tls` | A TCP connection to the validated IP was accepted; for `tls` the TLS handshake completed (certificate verified unless the link sets `allowInsecure`). Any server on that port could produce this. |
| Handshake successful | `transport`, `handshake` | The WebSocket / HTTP-upgrade was accepted (`transport`) or the proxy protocol's own handshake was accepted (`handshake`: SOCKS5 authentication, VMess response header, fake-TLS HMAC, Shadowsocks first authenticated chunk). |
| End to end | `protocol` | A request travelled through the proxy to the operator's test URL and the expected answer came back - or, for MTProto, a Telegram data center answered `req_pq_multi` with `resPQ` through the proxy. |
| Stable over time | score components, `attempts` / `successes`, `jitter_ms`, failure kind `unstable` | Every check makes several attempts; the history of runs feeds the availability, stability and lifetime components of the score and its confidence. A proxy that succeeds only intermittently is marked `unstable`. |

A successful check, at any level, is **not** evidence of privacy, anonymity or safety: public
proxies are run by unknown operators who can log or modify unencrypted traffic.

## Per protocol

| Protocol | Accepted formats | Checked end to end (`protocol`) | Checked partially | Not checked (`untestable`) |
| --- | --- | --- | --- | --- |
| VMess | v2rayN `vmess://base64(JSON)`, Xray `vmess://uuid@host:port?...`, Shadowrocket | AEAD header over TCP, WS, HTTP-upgrade; none or TLS (links with alterId > 0 are checked with AEAD too - servers that accept only legacy MD5 authentication fail the check) | gRPC, XHTTP, H2, TCP with HTTP-header obfuscation → `tls` / `tcp` | KCP, QUIC |
| VLESS | `vless://uuid@host:port?...` | `encryption=none`, no flow, TCP / WS / HTTP-upgrade, none / TLS | REALITY, XTLS-Vision flows, VLESS encryption, gRPC, XHTTP, H2 → `tls` / `tcp` | KCP, QUIC |
| Trojan | `trojan://password@host:port?...` | TCP / WS / HTTP-upgrade over TLS (or none) | REALITY, gRPC, XHTTP, H2 → `tls` | KCP, QUIC |
| Shadowsocks | SIP002, legacy base64, SIP008, Clash, sing-box | AEAD `aes-128/192/256-gcm`, `chacha20-ietf-poly1305` | 2022-BLAKE3 ciphers, stream ciphers, plugins → `tcp` | - |
| SOCKS5 | `socks5://`, `socks://base64(user:pass)@`, `tg://socks`, `ip:port` lists | RFC 1928 greeting, RFC 1929 authentication, `CONNECT`, request | `testing.tunnel_test: false` → `handshake` | UDP associate |
| HTTP / HTTPS | `http(s)://[user:pass@]host:port`, `ip:port` lists | absolute-form `GET` (HTTP test URL) or `CONNECT` + request; TLS to the proxy for HTTPS | | |
| MTProto | `tg://proxy`, `https://t.me/proxy`, hex or base64 secrets | obfuscated2 (plain, `dd` padded, `ee` fake-TLS with HMAC check of the server hello) and `req_pq_multi` → `resPQ` from a Telegram DC | | |

`tests/fixtures/protocol_links.json` holds valid and invalid examples for gRPC, XHTTP, uTLS,
MTProto and SOCKS5 with the expected outcome of each step (`tests/unit/test_protocol_fixtures.py`).

### gRPC

* **Parsed and kept:** `serviceName`, `mode` (`gun` / `multi`), `authority` and other parameters
  survive the round trip into published links; header injection in `serviceName` is rejected.
* **Checked:** the TLS handshake (or a TCP connect without TLS). There is no HTTP/2 / gRPC client,
  so the check cannot tell a working proxy from any TLS server on that port: the Xray-core interop
  test shows that a configuration with a **wrong UUID** reaches the same `tls` level.
* **Not implemented:** a gRPC tunnel client (it would need an HTTP/2 implementation - a new
  dependency - for a transport that is mostly used behind CDNs, where TLS reaches the CDN edge
  rather than the proxy).

### XHTTP (formerly SplitHTTP)

* **Parsed and kept:** `path`, `host`, `mode` (`auto`, `packet-up`, `stream-up`, `stream-one`) and
  the JSON `extra` settings; `splithttp` is accepted as an alias.
* **Checked:** TLS handshake or TCP connect, as for gRPC, with the same limitation.
* **Not implemented:** the XHTTP client (request splitting, padding, download settings).

### uTLS fingerprints (`fp`)

* `fp` is preserved in published links, dropped when the link does not use TLS (clients ignore it
  there) and is **not** part of a proxy's identity: links that differ only in `fp` are duplicates.
* The checker does not emulate browser ClientHellos; it sends the TLS hello of Python/OpenSSL.
  Servers or middleboxes that filter by ClientHello can therefore reject the check although real
  clients work (a false negative, never a false positive).
* **REALITY** is verified up to the TLS handshake only. For REALITY that handshake is relayed to the
  server's camouflage site, so it shows that the REALITY server is running - not that the public
  key, short ID or UUID are valid.

### Telegram MTProto

* **Parsed:** `tg://proxy` and `https://t.me/proxy` (also `telegram.me`), hex or base64url secrets;
  simple, `dd` (padded intermediate) and `ee` (fake-TLS, with the domain decoded and kept).
  Malformed secrets, ports and missing servers are parse errors with a category.
* **Checked end to end:** obfuscated2 handshake (fake-TLS including verification of the server's
  HMAC), then `req_pq_multi` to a Telegram data center through the proxy; only a `resPQ` answer
  counts. Telegram outputs list only proxies with a successful data-center check.
* **Evidence:** local test servers implementing the protocol (`tests/integration`), and real
  proxies in the scheduled pipeline: 277 of 349 MTProto proxies verified in the 1.0.0 run of
  2026-12-09 (Update proxies run 48362755806) and 343 of 359 tested in the 2.0.0-rc.2 dry run
  (run 48436409086). There is no MTProto reference server in CI: MTProxy and mtg need to reach
  Telegram's data centers, which the offline test suite must not do.

### SOCKS5

* **Parsed:** `socks5://` with percent-encoded credentials, `socks://base64(user:pass)@host:port`,
  `tg://socks` (marked as a Telegram proxy), IPv6 literals; missing or out-of-range ports are parse
  errors.
* **Checked end to end:** greeting, username/password authentication, `CONNECT` and an HTTP request
  through the tunnel; verified against Xray-core's SOCKS inbound, including rejection of a wrong
  password. A `tg://socks` proxy is published as a Telegram proxy only after a data-center check.

## Interoperability tests

`tests/interop/test_xray.py` runs in CI against a checksum-verified Xray-core release (v26.11.9) and
covers VMess (TCP, WS, WS with `headerType` set), VLESS (TCP, WS + TLS, HTTP-upgrade), Trojan
(TLS, WS + TLS), Shadowsocks (AES-128-GCM, ChaCha20-Poly1305), SOCKS5 and HTTP with
authentication - all end to end - plus rejected wrong credentials, and gRPC / XHTTP inbounds that
must stop at the `tls` level.

## What gets published

`publishing.min_validation_level` decides which checks count as *working* for the published lists,
the subscription and the API:

* `tls` (default) - REALITY, gRPC, XHTTP and Vision configurations are published with
  `validation_level: "tls"` in `working-configs.json`; checks that only opened a TCP connection are
  not.
* `protocol` (or `require_protocol_verification: true`) - end-to-end verified configurations only.
* `tcp` - the 2.0.0-rc.2 behaviour.

Configurations below the minimum stay in `all-configs.txt`. Of the 1 043 configurations the rc.2
dry run published as working, the current checks can verify 791 end to end, 219 up to TLS and 33
only with a TCP connect.

Hosted runs use a narrower profile than controlled local interoperability tests: MTProto data-center probes and throughput tests are disabled. Generic SOCKS5 is not marked Telegram-verified. Public aggregate `working` requires the protocol level; `reachable` counts successful partial checks. Historical run-success ratios describe checks of their recorded depth, not anonymity or end-to-end certification.
