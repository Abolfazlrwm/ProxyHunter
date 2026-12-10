# Deployment

ProxyHunter has two parts that can run separately: the **pipeline** (`collect`, `test`, `publish`,
`run`) and the optional **API + dashboard** (`serve`). They share the database. Installation of
Python and the dependencies is covered in [installation.md](installation.md).

| Deployment | Pipeline | API / dashboard |
| --- | --- | --- |
| GitHub only | scheduled workflow `update-proxies.yml` commits `results/` | static dashboard on GitHub Pages (`pages.yml`) |
| Docker Compose | `worker` service (`run --loop`) | `api` service on `127.0.0.1:8000` |
| Any host | cron / systemd timer running `python main.py run` | `python main.py serve` behind a reverse proxy |

## Docker

The image (`Dockerfile`) is based on a digest-pinned `python:3.13-slim`, applies Debian security
updates at build time, installs the hash-pinned runtime dependencies, removes pip and runs as the
unprivileged user `10001`. `docker-compose.yml` runs it with a read-only root filesystem, all
capabilities dropped, `no-new-privileges` and the API bound to `127.0.0.1`:

```bash
cp .env.example .env              # optional: tokens and overrides (never commit .env)
docker compose up -d --build      # api + worker sharing the proxyhunter-data volume
docker compose run --rm api migrate --check   # exit code 1 while migrations are pending
docker compose logs -f worker
```

Settings come from `config/settings.yaml` and `PROXYHUNTER__SECTION__KEY` environment variables,
for example `PROXYHUNTER__DATABASE__URL=postgresql+psycopg://...` for PostgreSQL (install the
`postgres` extra; see [database-migrations.md](database-migrations.md) before upgrading).

Images are pushed to GitHub Container Registry only when the repository variable
`PUBLISH_DOCKER_IMAGE` is `true` (version tags and manual runs). Every image build in CI is scanned
with Trivy: fixable critical vulnerabilities fail the build (fixable high ones too for version tags),
the report and an image SBOM are kept as workflow artifacts.

## Behind a reverse proxy

Keep the container port on `127.0.0.1` and terminate TLS in a reverse proxy. Tell ProxyHunter which
peers may set forwarding headers, otherwise every client shares the proxy's rate-limit bucket:

```yaml
api:
  trust_forwarded_headers: true
  trusted_proxies: [127.0.0.1, "::1"]   # or the proxy's container network, e.g. 172.18.0.0/16
```

```nginx
location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
location = /metrics { return 404; }   # serve metrics to the monitoring network only
```

Forwarding headers from peers that are not listed are ignored; wildcards are rejected. For public
deployments keep `api.expose_config_uris: false` (no credentials in API responses) and consider
`api.enable_docs: false` if pages that load third-party scripts (Swagger UI) are not wanted.

## Health and readiness

| Endpoint | Use | Answers |
| --- | --- | --- |
| `GET /api/v1/health` | liveness (container `HEALTHCHECK`, Kubernetes `livenessProbe`) | `200` while the process serves requests; `status: degraded` and `database: false` when the database is unreachable |
| `GET /api/v1/ready` | readiness (`readinessProbe`, load balancer health checks) | `200` when the database answers and its schema is current; `503` with a `reason` otherwise |

```yaml
livenessProbe:
  httpGet: {path: /api/v1/health, port: 8000}
readinessProbe:
  httpGet: {path: /api/v1/ready, port: 8000}
```

Both are under `/api/` and therefore rate limited per client; probe intervals of a few seconds stay
far below the default limit (120 requests per minute, burst 30).

## Monitoring

Set `api.enable_metrics: true` to serve Prometheus metrics at `/metrics` (text format 0.0.4). The
endpoint requires a bearer token and uses the API client rate limit. Before enabling metrics,
set `PROXYHUNTER_METRICS_TOKEN` from a secret store to a random, URL-safe token (32–256 characters).
Startup fails if it is missing or malformed. This also applies to existing RC installations:
configure the token in both the service and scraper before upgrading. Restart both to rotate it.
Database-derived values are cached for 15 seconds. Terminate TLS at the reverse proxy; restrict
scrapes to the monitoring network and never log authorization headers.

```yaml
scrape_configs:
  - job_name: proxyhunter
    scrape_interval: 30s
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /run/secrets/proxyhunter-metrics-token
    static_configs:
      - targets: ["proxyhunter-monitoring:443"]
```

| Metric | Meaning |
| --- | --- |
| `proxyhunter_build_info{version}`, `proxyhunter_database_up`, `proxyhunter_schema_version`, `proxyhunter_schema_version_expected` | service state |
| `proxyhunter_proxies{status}`, `proxyhunter_protocol_proxies{protocol}`, `proxyhunter_protocol_working{protocol}`, `proxyhunter_protocol_latency_average_ms{protocol}` | stored configurations; `status="pending"` is the backlog waiting for a first test |
| `proxyhunter_failures{protocol,kind}`, `proxyhunter_quality{category}`, `proxyhunter_telegram_proxies{type,state}`, `proxyhunter_working_latency_average_ms`, `proxyhunter_working_latency_median_ms` | quality of the stored data |
| `proxyhunter_source_*{source}` (enabled, consecutive failures, cooldown, fetch success ratio, configurations, working, last fetch / success time, last fetch duration), `proxyhunter_private_sources` | source health - public sources by name, private ones only counted |
| `proxyhunter_last_run_timestamp_seconds{kind}`, `proxyhunter_last_run_duration_seconds{kind}`, `proxyhunter_last_run_status{kind,status}` | latest `collect`, `test`, `publish` and `run` (the pipeline runs as separate processes; its results reach the API through the database) |
| `proxyhunter_last_test_tested{protocol}`, `proxyhunter_last_test_working{protocol}`, `proxyhunter_last_test_failures{kind}`, `proxyhunter_last_collect{count}` | results of the latest test and collection run |
| `proxyhunter_http_requests_total{endpoint,code}`, `proxyhunter_http_request_duration_seconds`, `proxyhunter_db_statement_duration_seconds{operation}` | this API process (each uvicorn worker process counts separately) |

Labels never contain share links, hosts, credentials, source URLs, error texts or private source
names (tested). Example alerts:

```yaml
groups:
  - name: proxyhunter
    rules:
      - alert: ProxyHunterPipelineStale
        expr: time() - max(proxyhunter_last_run_timestamp_seconds{kind=~"run|publish"}) > 8 * 3600
      - alert: ProxyHunterDatabaseDown
        expr: proxyhunter_database_up == 0
        for: 5m
      - alert: ProxyHunterSourceFailing
        expr: proxyhunter_source_consecutive_failures >= 3
      - alert: ProxyHunterNoWorkingProxies
        expr: sum(proxyhunter_protocol_working) == 0
        for: 1h
```

Structured JSON logs (`logging.format: json`) carry the same events with durations per stage
(`pipeline.collect`, `pipeline.test` with `seconds`, `publish.finished`); secrets are redacted.

## GitHub Actions and Pages

* `update-proxies.yml` requires explicit scope and commits only projected aggregate statistics from eligible main runs. A non-publishing dry run uses disposable storage. See [hosted authorization](hosted-authorization.md).
* `pages.yml` deploys only fixed dashboard assets and projected statistics from main. The aggregate view does not request sibling-project fallbacks or raw proxy lists.
* `release.yml` builds release artifacts for version tags: reproducibility check, CycloneDX SBOM,
  `SHA256SUMS`, signed build provenance, and upload to the release (a draft is created when none
  exists). See [security.md](security.md#verifying-release-artifacts) for verification.

## Publication snapshots (v2 migration)

`publish` no longer updates independent flat files inside the configured output directory. It writes a private, immutable generation, verifies every file against its manifest, and activates it in one local SQLite transaction. This index is separate from the monitoring database, including on PostgreSQL installations. The API reads the monitoring database; the hosted job uses a verified snapshot and uploads only projected statistics.

Use `python main.py snapshot` once per read session. This prints the verified generation directory. Resolve **all** files for that session relative to the returned path, not by resolving the pointer separately for each file. `python main.py snapshot --previous` verifies and returns the previous active generation for recovery. Pass `--output` to either `publish` or `snapshot` when using a non-default root. Legacy flat files in an existing checkout are preserved, not updated. Migrate any old file consumers before switching writers. Never serve the entire output root over HTTP.

A writer obtains a SQLite `BEGIN IMMEDIATE` lock, writes and flushes a reserved staging directory, checks the file set, sizes and SHA-256 digests, seals the directory, then commits the new pointer. Process death before commit leaves the old generation readable; death after commit leaves the complete new generation readable. Restarting publication repairs the reserved staging slot. Immutable directories, including sealed but unactivated ones, are never automatically removed: old readers may still be pinned. Monitor free disk space; for offline retention, first stop writers and readers, back up the complete store, and preserve the active and previous generations. Staging failure is not success. Use a local, operator-owned filesystem supporting SQLite locking and atomic rename, not independent network mounts. Directory fsync is used where the OS supports it. Process-kill tests are not a claim of certification for sudden hardware power loss or malicious local modification.

The v2 runtime uses digest-pinned CPython on Alpine. See the [runtime finding inventory](container-findings.md) for all 47 previous HIGH findings, package dispositions and coverage limits.
