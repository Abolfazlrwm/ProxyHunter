# Database migrations

ProxyHunter stores its data in SQLite (default) or PostgreSQL. The schema is versioned in the `meta`
table (`schema_version`) and upgraded automatically by `proxyhunter.database.migrations.migrate()`,
which runs on `python main.py migrate` (alias `init-db`), at the start of every pipeline command and
when the API starts.

## Schema versions

| Version | Introduced by | Changes |
| --- | --- | --- |
| 1 | 1.0.0 | `sources`, `proxies`, `proxy_sources`, `test_results`, `runs`, `meta` |
| 2 | 2.0.0-rc.1 | `proxies.failure_kind`, `proxies.score_details`, `proxies.telegram_verified_at`, `test_results.failure_kind`, `sources.private` (backfilled from 1.0.0's `location = "private"`), indexes `ix_proxies_protocol_status`, `ix_test_results_failure_kind` |
| 3 | 2.0.0-rc.2 | `sources.last_rejected` (rejected candidates per category) |

2.0.0-rc.3 adds no schema change (`ProxyRecord.fingerprint` is declared an insert sentinel for
SQLAlchemy; the DDL is unchanged).

## How an upgrade runs

* **Empty database** - every table is created in the latest schema and the version is recorded.
* **Existing database** - each pending migration runs in its own transaction; its version is
  recorded only after it succeeded. A database without a version stamp but with the 1.0.0 tables
  is treated as version 1.
* **Newer database** - a schema newer than the code (for example after downgrading the package
  while keeping a database that 2.x upgraded later) is refused with an error instead of being
  modified.

Migrations only **add** tables, columns and indexes; they never drop or rewrite data. Every step
checks whether its column or index exists, so a step can run again after an interruption or while
another process (API and worker starting together) applies it at the same time. Column definitions
are frozen inside the migration, so later model changes cannot alter an old migration.

## Before upgrading

* **SQLite:** the file is copied to `<database>.schema-v<N>.bak` before the first pending migration
  (`database.backup_before_migration`, default `true`). The copy is taken after a WAL checkpoint, so
  it is complete.
* **PostgreSQL:** take a dump yourself - `pg_dump --format=custom --file=proxyhunter-v3.dump <url>` -
  ProxyHunter does not run external tools.
* Stop the scheduled pipeline while upgrading a shared database, or upgrade the API and the worker
  together; concurrent upgrades are tolerated but not necessary.

## Interrupted upgrades

Just start ProxyHunter again. What the interruption left behind depends on the database:

* **PostgreSQL** runs DDL inside the migration's transaction, so a crash rolls the whole step back.
* **SQLite** commits each `ALTER TABLE` as it runs, so a crash can leave some columns of a step in
  place. They are detected and skipped on the next run.

In both cases the versions of completed steps stay recorded, the failed step is not, and no rows are
lost; the next run applies exactly the remaining steps. This is tested for a crash inside migration
2 and for a crash after the DDL of migration 3 (`tests/integration/test_migration_recovery.py`).

## Rolling back

1. **Restore the backup** (exact rollback): stop ProxyHunter, replace the database with
   `<database>.schema-v<N>.bak` (or restore the PostgreSQL dump) and reinstall the previous version.
2. **Run the previous version on the upgraded database** (application rollback): 1.0.0 reads and
   writes a schema-3 database - it ignores the new columns, and the new columns are nullable or have
   defaults. When 2.0 runs again it needs no migration and continues with the data written in the
   meantime; configurations tested by 1.0.0 get their score explanation at their next 2.0 test.
   Configured sources follow the configuration again at the next run; unconfigured sources that
   1.0.0 recorded as private (location `private`) stay private. Both directions are tested
   against the real 1.0.0 code
   (`test_release_1_0_0_still_runs_on_an_upgraded_database`).

Downgrading to a 2.0 release candidate older than the database's schema version is refused (see
*Newer database*); restore the backup instead.

## Constraints and indexes

| Table | Unique | Indexes |
| --- | --- | --- |
| `proxies` | `fingerprint` | `protocol`, `is_telegram`, `status`, `last_checked_at`, `quality_score`, `(status, quality_score)`, `(protocol, status)` |
| `sources` | `name` | |
| `proxy_sources` | primary key `(proxy_id, source_id)` | |
| `test_results` | | `proxy_id`, `tested_at`, `(proxy_id, tested_at)`, `failure_kind` |
| `runs` | | `kind`, `started_at` |
| `meta` | primary key `key` | |

The query plans of the hot paths (selecting configurations to test, persisting results, publishing,
statistics, API listings, history, pruning) were checked with `EXPLAIN QUERY PLAN` on a 6 000-proxy
database: none scans a large table except the intended aggregations, which use covering indexes.
Tests verify that every model index exists with its uniqueness after migrating and that duplicate
fingerprints, source names, proxy-source links and meta keys are rejected.

## Tests

| What | Where | Databases |
| --- | --- | --- |
| Fresh install at the latest version | `tests/unit/test_migrations.py` | SQLite |
| Upgrade of a database written by the released 1.0.0 code, no data loss, backup | `tests/unit/test_migrations.py`, `tests/integration/test_postgresql.py` | SQLite, PostgreSQL 16 and 17 |
| Upgraded schema equals a fresh install (columns, types, nullability, defaults, indexes) | same | SQLite, PostgreSQL 16 and 17 |
| Upgrade from the rc.1 schema (version 2) | `tests/unit/test_migrations.py` | SQLite |
| Repeated and partially applied migrations, unversioned 1.0.0 tables, newer schema refused | `tests/unit/test_migrations.py` | SQLite |
| Interrupted upgrades, constraints and indexes, 1.0.0 on an upgraded database | `tests/integration/test_migration_recovery.py` | SQLite, PostgreSQL 16 and 17 |

The 1.0.0 databases are created by checking out the `v1.0.0` tag
(`scripts/generate_schema_fixture.py`), not by a hand-written approximation; CI fetches the tag and
fails if it is missing. All tests use disposable databases - never production data.
