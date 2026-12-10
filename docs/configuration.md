# Configuration reference

Settings come from `config/settings.yaml` (or the file given with `--config` / `PROXYHUNTER_CONFIG`).
Every key can be overridden with an environment variable: `PROXYHUNTER__<SECTION>__<KEY>`, e.g.
`PROXYHUNTER__TESTING__CONCURRENCY=32` or `PROXYHUNTER__API__EXPOSE_CONFIG_URIS=false`. Values are
validated on start-up; unknown keys are rejected.

The tables below list the code defaults of version 2.0.0rc3 (a test checks that every setting is documented).

## `app`

| Key | Default | Description |
| --- | --- | --- |
| `app.name` | `ProxyHunter` | display name |
| `app.data_dir` | `data` | directory for runtime data |
| `app.project_url` | `https://github.com/Abolfazlrwm/ProxyHunter` | URL used in the User-Agent and docs links |

## `logging`

| Key | Default | Description |
| --- | --- | --- |
| `logging.level` | `INFO` | DEBUG, INFO, WARNING or ERROR |
| `logging.format` | `console` | `console` (human) or `json` (one object per line) |

## `database`

| Key | Default | Description |
| --- | --- | --- |
| `database.url` | `sqlite:///data/proxyhunter.db` | SQLAlchemy URL; SQLite by default, PostgreSQL via `postgresql+psycopg://...` (optional extra) |
| `database.echo` | `false` | log every SQL statement (debugging only) |
| `database.history_retention_days` | `30` | keep test history for this many days |
| `database.prune_offline_after_days` | `14` | delete configurations offline for this long |
| `database.prune_invalid_after_days` | `3` | delete invalid configurations after this many days |
| `database.backup_before_migration` | `true` | copy a SQLite database file before upgrading its schema |

## `http`

| Key | Default | Description |
| --- | --- | --- |
| `http.user_agent` | `ProxyHunter/1.0.0 (+https://github.com/Abolfazlrwm/ProxyHunter)` | User-Agent for source requests |
| `http.connect_timeout` | `10.0` | seconds |
| `http.read_timeout` | `30.0` | seconds |
| `http.total_timeout` | `60.0` | seconds per request |
| `http.max_retries` | `3` | attempts per request (exponential backoff) |
| `http.backoff_base` | `1.0` | first retry delay (s) |
| `http.backoff_max` | `30.0` | maximum retry delay (s) |
| `http.max_response_bytes` | `10485760` | responses above this size are rejected |
| `http.max_redirects` | `5` | every hop is re-validated against the allowlist |
| `http.per_host_rate` | `2.0` | requests/second per host |
| `http.per_host_burst` | `4` | token bucket burst |
| `http.max_connections` | `32` | connection pool size |
| `http.max_connections_per_host` | `4` | per-host pool limit |
| `http.prefer_ipv4` | `true` | try IPv4 addresses first |

## `security`

| Key | Default | Description |
| --- | --- | --- |
| `security.allow_private_addresses` | `false` | allow private/loopback/link-local targets (labs only) |
| `security.allowed_networks` | `[]` | CIDRs allowed despite the private-range block |
| `security.blocked_networks` | `[]` | additional CIDRs to block |
| `security.enforce_source_allowlist` | `true` | only fetch from `source_allowlist` domains |
| `security.source_allowlist` | `["github.com", "raw.githubusercontent.com", "api.github.c...` | allowed source domains (subdomains included) |
| `security.allowed_source_ports` | `[80, 443, 8080, 8443]` | ports allowed for source URLs (empty = any) |
| `security.allow_plugins` | `false` | allow plugin sources to run code |
| `security.allowed_plugin_modules` | `[]` | module prefixes plugins may be loaded from |

## `collection`

| Key | Default | Description |
| --- | --- | --- |
| `collection.sources_file` | `config\sources.yaml` | public source list |
| `collection.extra_sources_file` | `null` | optional private sources (e.g. written from a CI secret), appended |
| `collection.concurrency` | `8` | sources fetched in parallel |
| `collection.source_timeout` | `180.0` | seconds per source |
| `collection.max_configs_per_source` | `20000` | cap per source |
| `collection.max_total_configs` | `200000` | cap per collection run |
| `collection.max_documents_per_source` | `50` | cap on fetched documents per source |
| `collection.failure_cooldown_after` | `3` | failed fetches in a row before a source is paused (`0` = never) |
| `collection.failure_cooldown_hours` | `6.0` | first pause; doubles with every further failure |
| `collection.failure_cooldown_max_hours` | `48.0` | longest pause; `collect --source NAME` ignores pauses |

## `testing`

| Key | Default | Description |
| --- | --- | --- |
| `testing.concurrency` | `64` | parallel tests |
| `testing.per_ip_concurrency` | `2` | parallel tests against the same IP |
| `testing.connections_per_second` | `50.0` | global rate of new connections |
| `testing.dns_timeout` | `5.0` | seconds |
| `testing.connect_timeout` | `5.0` | seconds |
| `testing.handshake_timeout` | `8.0` | seconds for TLS and protocol handshakes |
| `testing.attempt_timeout` | `15.0` | seconds per attempt |
| `testing.attempts` | `3` | attempts per configuration (stability) |
| `testing.attempt_interval` | `0.5` | seconds between attempts |
| `testing.min_success_ratio` | `0.34` | minimum successful attempts ratio to count as working |
| `testing.max_tests_per_run` | `5000` | test budget per run |
| `testing.max_runtime_seconds` | `1800.0` | deadline per run |
| `testing.retest_working_after_minutes` | `30.0` | re-verify working configurations after this age |
| `testing.working_retest_share` | `0.25` | share of each run's test budget reserved for re-verifying working configurations |
| `testing.offline_backoff_minutes` | `60.0` | first retry delay for offline configurations (doubles per failure) |
| `testing.offline_backoff_max_hours` | `24.0` | maximum retry delay for offline configurations |
| `testing.tunnel_test` | `true` | fetch the test URL through the proxy (otherwise handshake only) |
| `testing.test_url` | `http://www.gstatic.com/generate_204` | URL requested through each proxy |
| `testing.expected_status` | `[204]` | accepted HTTP status codes |
| `testing.tls_verify` | `config` | `config` (honour allowInsecure), `always` or `never` |
| `testing.max_ips_per_host` | `2` | addresses tried per hostname |
| `testing.policy.allowed_ports` | `[]` | empty = any port |
| `testing.policy.blocked_ports` | `[0, 25, 135, 137, 138, 139, 445]` | never test these ports |
| `testing.policy.endpoint_allowlist` | `[]` | domains or CIDRs; empty = any public endpoint |
| `testing.policy.literal_endpoints_only` | `false` | Require IP literals before DNS; forced on in hosted validation, together with the explicit authorization allowlist. |
| `testing.policy.endpoint_denylist` | `[]` | never test these domains/CIDRs |
| `testing.throughput.enabled` | `false` | measure throughput of working proxies (optional) |
| `testing.throughput.url` | `https://speed.cloudflare.com/__down?bytes=1000000` | download URL |
| `testing.throughput.max_bytes` | `1000000` | bytes downloaded at most |
| `testing.throughput.timeout` | `15.0` | seconds |
| `testing.telegram.allow_dc_checks` | `true` | Permit Telegram data-center destinations. Hosted jobs force this off: MTProto is untestable, and generic SOCKS5 is not Telegram-verified. |
| `testing.telegram.dc_id` | `2` | Telegram data center used for checks |
| `testing.telegram.dc_addresses` | `{"1": "149.154.175.50", "2": "149.154.167.51", "3": "149....` | data center addresses |
| `testing.telegram.dc_port` | `443` | data center port |
| `testing.telegram.verify_socks_via_telegram` | `true` | check Telegram SOCKS5 proxies against a data center |

## `scoring`

| Key | Default | Description |
| --- | --- | --- |
| `scoring.weights.success_rate` | `0.3` | recent availability |
| `scoring.weights.latency` | `0.25` | median recent latency |
| `scoring.weights.stability` | `0.15` | run consistency and jitter |
| `scoring.weights.recency` | `0.1` | time since the last success |
| `scoring.weights.validation` | `0.1` | depth of the verified handshake |
| `scoring.weights.reliability` | `0.1` | lifetime success ratio |
| `scoring.thresholds.excellent` | `80.0` | minimum score |
| `scoring.thresholds.good` | `60.0` | minimum score |
| `scoring.thresholds.average` | `40.0` | minimum score (below: poor) |
| `scoring.latency_excellent_ms` | `300.0` | latency mapped to 1.0 |
| `scoring.latency_max_ms` | `5000.0` | latency mapped to 0.0 |
| `scoring.recency_half_life_hours` | `24.0` | recency halves after this many hours |
| `scoring.history_window` | `20` | recent runs considered |
| `scoring.expiry_warning_hours` | `72.0` | scores fade to half as the announced expiry approaches |
| `scoring.confidence_high_samples` | `5` | runs needed for high confidence |
| `scoring.confidence_medium_samples` | `2` | runs needed for medium confidence |
| `scoring.confidence_max_age_hours` | `24.0` | older last checks lower the confidence by one level |

## `publishing`

| Key | Default | Description |
| --- | --- | --- |
| `publishing.output_dir` | `results` | where result files are written |
| `publishing.min_quality_score` | `0.0` | threshold for working lists |
| `publishing.max_age_hours` | `24.0` | only publish configurations verified within this window |
| `publishing.max_per_protocol` | `1000` | 0 = unlimited |
| `publishing.max_working` | `5000` | 0 = unlimited |
| `publishing.include_untested_in_all` | `true` | `all-configs.txt` also lists validated, untested configurations |
| `publishing.exclude_untrusted_sources` | `true` | never publish configurations seen only in `untrusted` sources |
| `publishing.excluded_sources` | `[]` | source names never published |
| `publishing.min_validation_level` | `tls` | minimum level in `reachability.json` (`tcp`, `tls`, `transport`, `handshake`, `protocol`); no credential or endpoint data is included. `protocol` omits all partial checks. The working API, lists and subscriptions always require protocol evidence. |
| `publishing.require_protocol_verification` | `false` | shortcut for `min_validation_level: protocol` - publish only end-to-end verified configurations |
| `publishing.rename_remarks` | `true` | replace remarks with `remark_template` |
| `publishing.remark_template` | `{protocol} | {latency} | {category} | ProxyHunter` | fields: protocol, latency, category, score, index, network, security |
| `publishing.telegram_link_style` | `https` | `https` (t.me) or `tg` |
| `publishing.subscription_protocols` | `["vmess", "vless", "trojan", "shadowsocks"]` | protocols in `subscription.txt` |
| `publishing.pretty_json` | `true` | indent JSON output |

## `api`

| Key | Default | Description |
| --- | --- | --- |
| `api.host` | `127.0.0.1` | bind address |
| `api.port` | `8000` | port |
| `api.rate_limit_per_minute` | `120.0` | requests per client per minute |
| `api.rate_limit_burst` | `30` | burst size |
| `api.trust_forwarded_headers` | `false` | use X-Forwarded-For (only behind a trusted proxy) |
| `api.trusted_proxies` | `["127.0.0.1", "::1"]` | IP addresses or CIDR networks of your reverse proxies. With `trust_forwarded_headers`, `X-Forwarded-For` / `X-Forwarded-Proto` are only honoured when the connection comes from one of them; the client is the right-most address that is not a trusted proxy. Wildcards are rejected. |
| `api.cors_origins` | `[]` | allowed CORS origins (GET only) |
| `api.enable_dashboard` | `true` | serve the dashboard at `/dashboard/` |
| `api.enable_docs` | `true` | serve the interactive documentation at `/docs`; it loads Swagger UI from a CDN, so set `false` where third-party scripts are not wanted (`/openapi.json` stays available) |
| `api.enable_metrics` | `false` | serve Prometheus metrics at `/metrics` (aggregates only - no links, hosts, credentials, source URLs, error texts or private source names); requires `PROXYHUNTER_METRICS_TOKEN`, is rate limited and cached for 15 s, so expose it to the monitoring network only - see [monitoring](deployment.md#monitoring) |
| `api.default_page_size` | `50` | items per page |
| `api.max_page_size` | `500` | maximum `page_size` |
| `api.expose_config_uris` | `false` | include share links (which embed proxy credentials) in API responses; keep false for public deployments - the same links are available in the published files |

## Sources (`config/sources.yaml`)

`sources:` is a list of definitions. Fields used depend on `type`; see
[plugins.md](plugins.md) for custom sources.

| Field | Default | Description |
| --- | --- | --- |
| `name` | `PydanticUndefined` | unique id (letters, digits, `.`, `_`, `-`) |
| `type` | `PydanticUndefined` | `github`, `telegram`, `subscription`, `website`, `url`, `file` or `plugin` |
| `enabled` | `true` | collect this source |
| `trust` | `community` | `trusted`, `community` or `untrusted` |
| `publish` | `true` | allow publishing configurations found here (default: `true`, `false` for private sources) |
| `private` | `false` | hide location and error details (logs, database, statistics, dashboard) |
| `description` | `null` | free text |
| `url` | `null` | URL for `subscription`/`website`/`url` sources |
| `repo` | `null` | `owner/name` for `github` sources |
| `ref` | `HEAD` | branch, tag or commit |
| `paths` | `[]` | files in the repository |
| `pattern` | `null` | regular expression selecting files |
| `max_files` | `20` | files per repository |
| `channel` | `null` | public channel name for `telegram` sources |
| `pages` | `1` | channel pages to read |
| `path` | `null` | local file for `file` sources |
| `format` | `auto` | parsing hint (`auto` detects) |
| `default_protocol` | `null` | protocol for bare `host:port` lines |
| `telegram` | `false` | mark SOCKS5/MTProto results as Telegram proxies |
| `allow_web_uris` | `false` | accept `http(s)://host:port` proxy links |
| `plugin` | `null` | `module:Class` for plugin sources |
| `options` | `{}` | plugin options |
| `timeout` | `null` | seconds (overrides `collection.source_timeout`) |
| `max_configs` | `null` | cap for this source |
| `tags` | `[]` | free-form labels |

## Scoring model

Each component is a value between 0 and 1; the score is `100 * sum(weight * value) / sum(weights)`
multiplied by the expiry factor. `GET /api/v1/proxies/{id}` and `working-configs.json` show the
points every component contributed and a confidence level (`high` needs
`confidence_high_samples` runs, `medium` `confidence_medium_samples`; a last check older than
`confidence_max_age_hours` lowers it by one level). A score measures reachability and performance
only - never privacy or security.
