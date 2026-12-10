# REST API

`python main.py serve` starts a read-only FastAPI service (default `http://127.0.0.1:8000`). The
interactive OpenAPI documentation is served at `/docs` (Swagger UI, loaded from a CDN; disable it with
`api.enable_docs: false`) and the schema at `/openapi.json`. All
endpoints are `GET`, rate-limited per client (`api.rate_limit_per_minute`, `api.rate_limit_burst`;
`429` with `Retry-After` when exceeded) and send strict security headers. The API never starts tests,
fetches URLs or accepts input that would make the server contact other hosts, so it cannot be used as
a scanner.

## Data exposure

* Only configurations allowed by the publication policy are listed: working ones verified within
  `publishing.max_age_hours` whose check reached `publishing.min_validation_level` (default `tls`),
  plus untested ones when `publishing.include_untested_in_all` is on.
  Configurations seen only in excluded, untrusted or private sources are never returned.
* Share links (`uri`, `link`) embed proxy credentials and are **omitted** unless
  `api.expose_config_uris: true` (default `false`).
* Attribution (`sources`) only names public sources. Private sources are reported as a count
  (`private_sources` in `/stats`); the `source` filter cannot be used to probe them.
* Test history exposes stages, validation levels and failure kinds, never error text or addresses.

## Endpoints

| Endpoint | Parameters | Description |
| --- | --- | --- |
| `/api/v1/health` | | liveness: service and database health, last collection/test time (always `200`) |
| `/api/v1/ready` | | readiness: `200` when the database answers and its schema is current, otherwise `503` with a `reason` |
| `/api/v1/status` | | schema version, totals and the latest collection, validation and publication runs (counts only) |
| `/api/v1/stats` | | the `statistics.json` document (totals, protocols, failures, quality, Telegram, sources, history) |
| `/api/v1/sources` | | source reliability statistics (public sources): fetch success, consecutive failures, `cooldown_until` while a failing source is paused, and `last_rejected` - invalid links of the last fetch per category |
| `/api/v1/history` | `days` (1-365) | daily test aggregates |
| `/api/v1/configs` | `status` (working, pending), `protocol`, `category`, `min_score`, `max_latency_ms`, `source`, `telegram`, `q`, `sort`, `order`, `page`, `page_size` | published configurations |
| `/api/v1/configs/working` | as above without `status` | working configurations |
| `/api/v1/configs/{protocol}` | `category`, `min_score`, `max_latency_ms`, `q`, `sort`, `order`, `page`, `page_size` | working configurations of one protocol |
| `/api/v1/telegram-proxies` | `type` (mtproto, socks5), `max_latency_ms`, `sort`, `order`, `page`, `page_size` | Telegram-verified MTProto and SOCKS5 proxies |
| `/api/v1/proxies/{id}` | `history_limit` (0-100) | one configuration with score explanation and recent tests |
| `/api/v1/proxies/{id}/history` | `limit` (1-500) | recent tests of one configuration |

`sort` is `score`, `latency`, `last_checked` or `first_seen`; `order` is `asc` or `desc`; `q` matches
the host (case-insensitive substring, 1-64 characters). `id` is the first 16 hex digits of the
configuration fingerprint, as returned by the listings.

## Metrics

With `api.enable_metrics: true`, `GET /metrics` (bearer-authenticated, rate limited, not in the
OpenAPI schema) returns Prometheus metrics in text format 0.0.4: aggregates from the statistics
document, the latest pipeline runs and this process's request and database statement counters.
The metrics are listed in [deployment.md](deployment.md#monitoring); they contain no links, hosts,
credentials, source URLs, error texts or private source names.

## Examples

```bash
curl -s "http://127.0.0.1:8000/api/v1/configs/working?protocol=vless&sort=latency&order=asc&page_size=20"
curl -s "http://127.0.0.1:8000/api/v1/configs?status=pending&q=example.com"
curl -s "http://127.0.0.1:8000/api/v1/proxies/a5cd2be55c915452?history_limit=5"
curl -s "http://127.0.0.1:8000/api/v1/status"
```

Response of `/api/v1/proxies/{id}` (2.0.0rc2, generated against a local test database holding one
configuration on a documentation address and one recorded test result; component list shortened):

```json
{
  "id": "a5cd2be55c915452",
  "protocol": "vless",
  "uri": null,
  "host": "192.0.2.10",
  "port": 443,
  "network": "tcp",
  "security": "tls",
  "telegram": false,
  "status": "working",
  "quality_score": 90.47,
  "quality_category": "excellent",
  "validation_level": "protocol",
  "latency_ms": 184.5,
  "jitter_ms": 6.2,
  "throughput_kbps": null,
  "first_seen_at": "2026-12-09T23:56:44.681577Z",
  "last_checked_at": "2026-12-09T23:56:44.754855Z",
  "last_success_at": "2026-12-09T23:56:44.754855Z",
  "sources": [
    "example-list"
  ],
  "confidence": "low",
  "failure_kind": null,
  "telegram_verified": false,
  "expires_at": null,
  "check_count": 1,
  "success_count": 1,
  "score": {
    "model": 2,
    "score": 90.47,
    "category": "excellent",
    "confidence": "low",
    "samples": 1,
    "computed_at": "2026-12-09T23:56:44Z",
    "components": {
      "success_rate": {
        "value": 0.8,
        "weight": 0.3,
        "points": 24.0
      },
      "latency": {
        "value": 1.0,
        "weight": 0.25,
        "points": 25.0
      },
      "reliability": {
        "value": 0.6667,
        "weight": 0.1,
        "points": 6.67
      },
      "...": "stability, recency, validation"
    },
    "expiry_factor": 1.0,
    "reason": null
  },
  "history": [
    {
      "tested_at": "2026-12-09T23:56:44.754855Z",
      "success": true,
      "stage": "complete",
      "validation_level": "protocol",
      "failure_kind": null,
      "latency_ms": 184.5,
      "jitter_ms": 6.2,
      "attempts": 3,
      "successes": 3
    }
  ],
  "disclaimer": "Measures reachability and performance only; not an indication of privacy or security."
}
```

`score.components.*.points` add up to `score`; `confidence` is `low` until enough runs back the score.

Response of `/api/v1/status` from the same database:

```json
{
  "version": "2.0.0rc2",
  "schema_version": 3,
  "totals": {
    "pending": 0,
    "working": 1,
    "offline": 0,
    "invalid": 0,
    "expired": 0,
    "untestable": 0,
    "discovered": 1
  },
  "collection": null,
  "validation": {
    "kind": "test",
    "status": "success",
    "started_at": "2026-12-09T23:56:44.714888Z",
    "finished_at": "2026-12-09T23:56:44.814382Z",
    "summary": {
      "selected": 1,
      "tested": 1,
      "working": 1,
      "offline": 0,
      "invalid": 0,
      "untestable": 0,
      "duration_s": 0.09,
      "failures": {}
    }
  },
  "publication": null
}
```

Errors use `{"detail": ...}` with status `404` (unknown or unpublished id), `422` (invalid parameter)
or `429` (rate limit).
