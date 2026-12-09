# Architecture

## Pipeline

```mermaid
sequenceDiagram
    participant CLI as CLI / scheduler
    participant COL as Collector
    participant EXT as Extractor
    participant VAL as Validator
    participant DB as Repository
    participant TST as Tester
    participant PUB as Publisher
    CLI->>COL: collect()
    COL->>COL: fetch sources concurrently (SafeHttpClient)
    COL->>EXT: documents
    EXT-->>COL: parsed + structurally valid configs
    COL->>COL: deduplicate (fingerprint = protocol identity)
    COL->>VAL: static policy check (ports, hosts)
    COL->>DB: upsert configs, source links, source statistics
    CLI->>TST: test()
    DB-->>TST: candidates (new, stale working, offline with backoff)
    TST->>TST: DNS (validated IPs) → TCP → TLS → transport → handshake → tunnel request
    TST->>DB: results + history → quality scores
    CLI->>PUB: publish()
    DB-->>PUB: publishable configs (policy)
    PUB->>PUB: atomic writes to results/
```

## Layers

| Layer | Modules | Notes |
| --- | --- | --- |
| Configuration | `core/config.py` | Pydantic models, YAML + `.env` + `PROXYHUNTER__*` overrides, strict (`extra="forbid"`). |
| Security | `core/security.py`, `core/http.py`, `core/redaction.py` | Network/URL/endpoint policies, safe resolver, redaction for logs and errors. |
| Collection | `sources/*` | Sources only fetch documents; extraction and validation are centralised. |
| Parsing | `core/extractor.py`, `protocols/*`, `telegram_proxy/links.py` | Format detection, share-link parsers, canonical URIs, identities for dedup. |
| Testing | `core/tester.py`, `protocols/*`, `telegram_proxy/*` | Stream stack: `TCPStream` → TLS → `WebSocketStream` → protocol stream → `TLSStream` (HTTPS test URL). |
| Scoring | `core/scoring.py` | Pure function of history; configurable weights/thresholds. |
| Storage | `database/*` | SQLAlchemy 2, portable SQL, UTC datetimes, read models (`ProxyView`). |
| Output | `core/publisher.py`, `core/stats.py`, `api/*`, `dashboard/*` | Publication policy shared by files and API. |

## Validation levels

| Level | Meaning |
| --- | --- |
| `syntax` | Parsed and structurally valid. |
| `dns` | Hostname resolved to permitted public addresses. |
| `tcp` | TCP connection to the validated address succeeded. |
| `tls` | TLS handshake succeeded (certificate verified unless `allowInsecure`). |
| `transport` | WebSocket / HTTP upgrade accepted. |
| `handshake` | Protocol handshake accepted (e.g. SOCKS5 auth, fake-TLS HMAC, VMess response header). |
| `protocol` | A complete request travelled through the proxy and the expected answer came back. |

Test stages (`tcp`, `tls`, `transport`, `handshake`, `tunnel`, `complete`) record where a failing check
stopped; results and errors (redacted) are stored as history.

## Status lifecycle

```
pending ──test ok──▶ working ──test fails──▶ offline ──(backoff)──▶ retest
   │                    ▲                         │
   │                    └────────test ok──────────┘
   ├─policy/structure──▶ invalid   (never tested, never published)
   ├─expiry date───────▶ expired   (never published)
   └─UDP-only transport▶ untestable (never published)
```

Offline configurations are retested with exponential backoff (`offline_backoff_minutes` doubled per
consecutive failure, capped at `offline_backoff_max_hours`) and pruned after
`prune_offline_after_days` without being seen or working.

## Database schema

| Table | Purpose |
| --- | --- |
| `sources` | configured sources, trust/publish flags, fetch statistics, last error |
| `proxies` | unique configurations (fingerprint), canonical URI, status, latency, score, counters |
| `proxy_sources` | many-to-many attribution with first/last seen timestamps |
| `test_results` | connectivity history (stage, level, latency, jitter, attempts, redacted error) |
| `runs` | pipeline runs (collect/test/publish/run) with summaries |
| `meta` | schema version |

PostgreSQL works by changing `database.url`; the schema is created automatically. For production
PostgreSQL deployments with schema changes, adding Alembic migrations is the recommended next step.

## Concurrency and limits

* Collection: `collection.concurrency` sources in parallel, `http.max_connections(_per_host)`,
  per-host token buckets, `source_timeout`, `max_response_bytes`, `max_configs_per_source`.
* Testing: worker pool of `testing.concurrency`, `per_ip_concurrency`, global
  `connections_per_second`, `attempt_timeout`, `max_tests_per_run`, `max_runtime_seconds`.
* Extraction runs in worker threads so parsing large documents never stalls network I/O.
