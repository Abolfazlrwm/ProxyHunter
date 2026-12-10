# Upgrading from 1.x to 2.0

ProxyHunter 2.0 keeps the 1.x command line, configuration layout, REST paths and result file
names. The changes below are the ones that can affect an existing installation; each has a way to
keep the 1.x behaviour where that is safe.

## Upgrade steps

1. Back up the database (SQLite: `data/proxyhunter.db`). ProxyHunter also copies a SQLite file to
   `<database>.schema-v1.bak` before upgrading it (`database.backup_before_migration`, default on).
2. Install the new version (`git pull`, then `pip install --require-hashes -r requirements.txt`).
3. Merge your `config/settings.yaml` changes into the new file, or add the new keys listed below.
4. Check and apply the schema upgrade:

   ```bash
   python main.py migrate --check   # lists pending migrations, exit code 1 if any
   python main.py migrate           # upgrades (also happens automatically on first use)
   ```

5. Run the pipeline once (`python main.py run`) so scores, failure kinds and Telegram
   verification are recomputed with the new model.

The migration is additive (new columns, indexes and a backfill of the private-source flag); it is
tested against databases produced by the released 1.0.0 and 2.0.0-rc.1 code
(`tests/fixtures/proxyhunter_v1.sql`, `tests/fixtures/proxyhunter_v2.sql`) on SQLite and against a
1.0.0 database on PostgreSQL 16 and 17. Running an older ProxyHunter against an upgraded database
keeps working, because no column was removed or renamed. Databases created by 2.0.0-rc.1 (schema
version 2) are upgraded to version 3 the same way (one new column, `sources.last_rejected`).

## Behaviour changes

| Change | Why | Keep the 1.x behaviour |
| --- | --- | --- |
| `api.expose_config_uris` defaults to **false**: API responses carry no share links (`uri`, `link`). | Share links embed proxy credentials; a public API should not serve them by default. | `api.expose_config_uris: true` (private deployments). Links are still subject to the publication policy. |
| Sources with `private: true` are **not published** unless `publish: true` is set explicitly. Sources from `collection.extra_sources_file` are private by default. | Private feeds must never leak through public lists by accident. | Add `publish: true` to the private source definition. |
| Private sources are never *named* in public outputs (API `sources`, `working-configs.json`, `statistics.json`, dashboard); statistics only report `private_sources` as a count. | Source names can identify private feeds. | None - intentional. |
| `telegram-proxies.txt/json` and `/api/v1/telegram-proxies` list a SOCKS5 proxy only if its latest success was a Telegram data-center check. | A plain HTTP check does not prove Telegram compatibility. | Keep `testing.telegram.verify_socks_via_telegram: true` (default). |
| Scoring model v2 adds `reliability` (lifetime success ratio) and an expiry factor; default weights are rebalanced. Scores change after the next test. | Transparent, explainable scores with confidence. | Set `scoring.weights` to the 1.x values and `reliability: 0`, `expiry_warning_hours: 0`. |
| Custom `scoring.weights` written for 1.x get `reliability: 0.10` added implicitly. | New component. | Add `reliability: 0` to your weights. |
| A share of every test run (`testing.working_retest_share`, default 0.25) re-verifies working configurations before untested ones. | With a large backlog, 1.x stopped re-testing working proxies and they aged out of the published lists. | `testing.working_retest_share: 0`. |
| Publishing validates the whole output before writing and adds `results/manifest.json`; JSON entries gain `id`, `confidence`; Telegram entries gain `type`, `links`, `telegram_verified`. | Integrity and transparency. | Fields are additive; existing consumers keep working. |

## New settings

```yaml
database:
  backup_before_migration: true
collection:                       # 2.0.0-rc.2
  failure_cooldown_after: 3
  failure_cooldown_hours: 6
  failure_cooldown_max_hours: 48
api:                              # 2.0.0-rc.3 (replaces rc.2's trusted_proxy_count)
  trusted_proxies: [127.0.0.1, "::1"]
testing:
  working_retest_share: 0.25
scoring:
  weights:
    reliability: 0.10
  expiry_warning_hours: 72
  confidence_high_samples: 5
  confidence_medium_samples: 2
  confidence_max_age_hours: 24
```

See [configuration.md](configuration.md) for the full reference.

## New interfaces

* CLI: `migrate [--check]` (`init-db` is an alias).
* API: `GET /api/v1/proxies/{id}`, `GET /api/v1/proxies/{id}/history`, `GET /api/v1/status`,
  `q` host search on listings, `confidence` on listed items - see [api.md](api.md).
* Statistics: `failures` (failure kinds per protocol) and `private_sources`; per source
  `cooldown_until`, `last_invalid_count` and `last_rejected` (2.0.0-rc.2).

**Result layout change:** pin one verified directory via `python main.py snapshot` before consuming any generated files. Legacy flat files are not the active generation. See [publication snapshots](deployment.md#publication-snapshots-v2-migration).
