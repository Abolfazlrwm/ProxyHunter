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
    DB-->>TST: candidates (due working share, untested round-robin, offline with backoff)
    TST->>TST: DNS (validated IPs) → TCP → TLS → transport → handshake → tunnel request
    TST->>TST: classify failures (timeout, unreachable, tls, certificate, handshake, tunnel, ...)
    TST->>DB: results + history → quality scores with explanation and confidence
    CLI->>PUB: publish()
    DB-->>PUB: publishable configs (policy, public attribution only)
    PUB->>PUB: render all files in memory → validate the whole set
    PUB->>PUB: stage every file (fsync) → replace all, manifest.json (SHA-256) last
```

## Deployment

```mermaid
flowchart LR
    subgraph Actions["GitHub Actions (main)"]
        U["Update proxies<br/>read-only job"] -->|artifact| C["commit job<br/>contents: write"]
        U <-->|SQLite cache| K[(Actions cache)]
        F["Results freshness<br/>watchdog"]
    end
    C -->|results/*| R[(repository main)]
    R --> P["Pages: dashboard + results"]
    subgraph Self-hosted["Docker / self-hosted (optional)"]
        W["worker: run --loop"] --> D[(SQLite / PostgreSQL)]
        A["api: serve"] --> D
    end
    S["public sources<br/>(allowlisted)"] --> U
    S --> W
```

The update pipeline processes untrusted content in a job with a read-only token; only the commit job
can write, and it never executes project code on fetched data. The database is not cached while
private sources are configured (pull-request workflows can restore default-branch caches).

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
stopped; results, redacted errors and a **failure kind** are stored as history. Failure kinds are
derived from the exception chain and the stage (`core/failures.py`): `timeout`, `unreachable`, `dns`,
`tls`, `certificate`, `handshake`, `tunnel`, `unstable`, plus `invalid`, `blocked`, `expired` and
`unsupported` for configurations that are never connected to. See
[troubleshooting.md](troubleshooting.md#reading-failure-kinds).

## Scoring

`core/scoring.py` (model v2) combines six components - recent availability, latency, stability,
recency, handshake depth and lifetime reliability - with configurable weights, multiplies the result
by an expiry factor and stores an explanation (`proxies.score_details`): each component's value,
normalised weight and contributed points, the number of runs and a confidence level. Telegram
verification is tracked separately (`telegram_verified_at`): only a successful data-center check
makes a SOCKS5 proxy eligible for the Telegram outputs.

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
| `test_results` | connectivity history (stage, level, failure kind, latency, jitter, attempts, redacted error) |
| `runs` | pipeline runs (collect/test/publish/run) with summaries |
| `meta` | schema version |

Schema version 2 added `proxies.failure_kind`, `proxies.score_details`, `proxies.telegram_verified_at`,
`test_results.failure_kind`, `sources.private` and two indexes; version 3 added `sources.last_rejected`
(rejected links of the last fetch per category).

### Migrations

`database/migrations.py` upgrades databases in place (`python main.py migrate`, also run automatically
at start-up). Migrations are versioned, additive (never drop or rewrite data), idempotent, run in a
transaction per step, use frozen column definitions and DDL rendered for the connected dialect
(SQLite or PostgreSQL), and tolerate two processes upgrading at the same time. File-based SQLite
databases are copied to `<db>.schema-vN.bak` first. Upgrades are tested against
`tests/fixtures/proxyhunter_v1.sql` and `tests/fixtures/proxyhunter_v2.sql`, produced by the released
v1.0.0 and v2.0.0-rc.1 code (`scripts/generate_schema_fixture.py`), and - in the PostgreSQL CI jobs -
against a database created by v1.0.0 on PostgreSQL; the tests also check that an upgraded database
has exactly the schema of a fresh installation.

Details, recovery and rollback: [database-migrations.md](database-migrations.md).

## Publishing

`core/publisher.py` renders every output in memory from one database snapshot, validates the whole
set (each link re-parsed, protocol per file, duplicates, attribution, counts, no private source)
and only then writes. Writing is all-or-nothing as far as the file system allows: every file is
written and `fsync`ed as a temporary file next to its target; only when all are staged are they
renamed into place (`os.replace`, atomic per file), `manifest.json` last. A failure while staging
removes the temporary files and leaves every previous output intact. Working outputs contain only
configurations whose last check reached `publishing.min_validation_level`
([protocol support](protocol-support.md)).

## Observability

`/api/v1/health` (liveness), `/api/v1/ready` (database reachable and schema current) and the
optional Prometheus endpoint `/metrics` (`api/metrics.py`, no client library). Metrics are derived
from the public statistics document, the `runs` table and per-process counters, so they cannot
expose more than the published statistics; see [deployment.md](deployment.md#monitoring).

## Performance

Persisting results uses four batched statements per 500 results, new proxies are inserted in
batches (insert sentinel), and listings build views from two Core queries.
`tests/integration/test_large_dataset.py` fails if the number of SQL statements grows with the
number of proxies; timings are in [benchmarks.md](benchmarks.md).

## Concurrency and limits

* Collection: `collection.concurrency` sources in parallel, `http.max_connections(_per_host)`,
  per-host token buckets, `source_timeout`, `max_response_bytes`, `max_configs_per_source`.
* Testing: worker pool of `testing.concurrency`, `per_ip_concurrency`, global
  `connections_per_second`, `attempt_timeout`, `max_tests_per_run`, `max_runtime_seconds`.
* Extraction runs in worker threads so parsing large documents never stalls network I/O.

## Desktop application

ProxyHunter Desktop reuses the core unchanged, through a Qt-free service facade. Qt widgets never
touch the database or the network directly. Long operations run on a worker `QThread` with a
private asyncio loop, and they report back through queued signals.

```mermaid
flowchart LR
    subgraph UI["Qt UI (GUI thread)"]
        W[MainWindow + pages]
    end
    subgraph Jobs["Background job (QThread + asyncio)"]
        J[Job / JobManager<br/>one job at a time, cancellable]
    end
    subgraph Facade["proxyhunter.desktop (Qt-free)"]
        S[DesktopService]
        SC[AuthorizedScope<br/>fail-closed, pre-DNS filter]
        E[Exporter<br/>atomic write + re-read verification]
        P[PreferencesStore<br/>atomic JSON]
    end
    subgraph Core["ProxyHunter core"]
        CP[CollectionPipeline<br/>collect / import, tests refused]
        TP[Scoped Pipeline.test<br/>endpoint_allowlist = scope]
        DB[(SQLite)]
    end
    W -- reads (fast queries) --> S
    W -- start / cancel --> J
    J --> S
    S --> CP --> DB
    S --> SC --> TP --> DB
    S --> E
    W --> P
```

- **Collection and import** go through the core `Collector`, extractor, deduplicator and static
  validator into SQLite. A per-source callback drives the progress bar.
- **Validation** is only possible with an `AuthorizedScope`. The service filters stored candidates by
  scope, without DNS, and builds a separate pipeline whose `testing.policy.endpoint_allowlist` is the
  scope. When the scope contains only IP rules, the pipeline also sets `literal_endpoints_only`.
- **Exports** read a consistent snapshot through paged repository queries, write atomically, and
  verify the written file before success is reported.
