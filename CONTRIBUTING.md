# Contributing to ProxyHunter

Thanks for helping! This document explains how to set up a development environment, the project's
conventions and what we look for in pull requests.

## Ground rules

* Be kind - see the [Code of Conduct](CODE_OF_CONDUCT.md).
* Security issues go through [private reporting](SECURITY.md), not public issues.
* Never commit real credentials, private sources, databases or `.env` files.
* Never add fake configurations or hard-coded "success" results - tests must exercise real code paths
  (local servers are fine and encouraged).

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
make dev                    # = pip install -r requirements-dev.txt && pip install -e . --no-deps
make test                   # unit + integration tests
make lint                   # ruff check + ruff format --check + mypy
make format                 # auto-format
```

Optional interoperability tests against Xray-core:

```bash
export PROXYHUNTER_XRAY_BIN=/path/to/xray   # or place the binary in .tools/xray/
make interop
```

Database tests use SQLite unless `PROXYHUNTER_TEST_DATABASE_URL` points at PostgreSQL; then every
database, API, pipeline and publishing test runs there (one schema per test, dropped afterwards) and
`tests/integration/test_postgresql.py` upgrades a database created by the released v1.0.0 code
(needs the `v1.0.0` tag locally):

```bash
docker run --rm -d -p 5432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=proxyhunter postgres:17-alpine
export PROXYHUNTER_TEST_DATABASE_URL=postgresql+psycopg://postgres@localhost:5432/proxyhunter
pytest
```

Property-based tests (Hypothesis) run 100 examples per property; `HYPOTHESIS_PROFILE=thorough pytest
tests/unit/test_properties.py` runs 2,000.

### Desktop app (Windows)

```powershell
py -3.13 -m venv .venv-desktop
.\.venv-desktop\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements-desktop.txt
python -m pip install --no-deps -e .
proxyhunter-desktop                                  # run from source
python -m pytest tests/desktop                       # Qt tests run offscreen
python scripts/build_desktop.py                      # package + frozen self-test
```

Keep Qt out of `proxyhunter/desktop/service.py`, `scope.py`, `exporter.py` and `preferences.py`,
so they stay testable without PySide6. Long operations must run through `jobs.Job`, never on the
GUI thread. Always render untrusted text as plain text. See [docs/desktop-build.md](docs/desktop-build.md).
Desktop releases use `desktop-vX.Y.Z` tags, which must match `proxyhunter.desktop.__version__`, plus
release notes in `docs/releases/desktop-vX.Y.Z.md`.

## Project layout

| Package | Responsibility |
| --- | --- |
| `proxyhunter/core` | configuration, logging/redaction, security policy, HTTP client, extraction, validation, testing, scoring, publishing, pipeline |
| `proxyhunter/protocols` | one module per protocol: parser (`parse`/`to_uri`/`identity`/`validate`) + client (`capability`/`open_tunnel`/`check`) |
| `proxyhunter/telegram_proxy` | Telegram links, MTProto obfuscation / fake-TLS, Telegram checks |
| `proxyhunter/sources` | one module per source type + concurrent collector |
| `proxyhunter/database` | SQLAlchemy models and repository (keep SQL here, portable to PostgreSQL) |
| `proxyhunter/api`, `proxyhunter/dashboard` | optional REST API and static dashboard |

## Coding standards

* Python 3.12+, type hints everywhere (`mypy` must pass), docstrings for public functions.
* `ruff` for linting and formatting (line length 110).
* Async code must be cancellation-safe and bounded (timeouts, semaphores, size limits).
* Treat all source content as hostile input. Validate before use, cap sizes, never log secrets
  (`proxyhunter.core.redaction.describe_exception` / `redact`).
* Network access from new code must go through `SafeHttpClient` (collection) or the tester's
  `SafeDialer` (proxy checks) so SSRF and rate-limit protections apply.
* Keep SQL portable (no SQLite-only syntax) and inside `database/repository.py`.

## Adding things

* **A source type** - subclass `BaseSource` (`proxyhunter/sources/base.py`), implement `fetch`, register
  it in `sources/registry.py` (or ship it as a plugin, see [docs/plugins.md](docs/plugins.md)), add tests
  with a fake HTTP client.
* **A protocol / transport** - implement a `ProtocolHandler` (`protocols/base.py`), register it in
  `protocols/registry.py`, add parser round-trip tests, a local test server in `tests/helpers/servers.py`
  and, if possible, an Xray interop case.
* **A public source to the default list** - open a *Source request* issue. Sources must be public,
  legal to access, reachable without authentication and respect the source allowlist.

## Tests

* `tests/unit` - pure logic, no network.
* `tests/integration` - local servers on `127.0.0.1` (SOCKS5, HTTP, Trojan, VLESS, VMess, Shadowsocks,
  MTProxy, fake Telegram DC), pipeline, API and CLI.
* `tests/interop` - optional, against Xray-core.
* `tests/unit/test_properties.py` - property-based tests (generated share links, hostile documents,
  redaction, network policy); add a property when a parser or policy gains a new invariant.
* Public-internet tests are not part of the suite; mark any such test with `@pytest.mark.network`.
* Security fixes come with a regression test (see `tests/unit/test_extractor.py` for hostile
  documents and `tests/integration/test_api.py` for exposure rules). Show that the test fails
  without the fix.
* `tests/integration/test_dashboard_security.py` drives a headless Chrome, Edge or Chromium
  (`PROXYHUNTER_BROWSER` overrides the search). Without a browser it is skipped locally; on CI
  (`CI=true`) it fails instead, so the dashboard regression tests cannot silently disappear.
* Migration and rollback tests (`tests/integration/test_migration_recovery.py`,
  `tests/integration/test_postgresql.py`) run the released v1.0.0 code from the `v1.0.0` tag:
  `git fetch origin tag v1.0.0` locally; CI sets `PROXYHUNTER_REQUIRE_RELEASE_FIXTURE=1` so a
  missing tag fails.
* `tests/fixtures/protocol_links.json` describes valid and invalid share links with the expected
  parse error, validation error or verification depth - extend it when a parser changes.
* Coverage (line + branch) must stay at or above the `fail_under` value in `pyproject.toml`.

## Database changes

* Never change the schema through the ORM models alone: add a migration step to
  `proxyhunter/database/migrations.py` and bump `SCHEMA_VERSION` in `database/models.py`.
* Migrations are additive (new tables, columns, indexes, backfills of new columns), idempotent and use
  frozen column definitions; the test `test_upgraded_schema_matches_a_fresh_install` fails if the
  migrated schema differs from the models.
* Upgrade tests use fixtures produced by released code. After a release, add a fixture for it with
  `python scripts/generate_schema_fixture.py --ref vX.Y.Z --output tests/fixtures/proxyhunter_vX.sql`.

## Performance

`python benchmarks/run_benchmarks.py --baseline <git ref>` compares a released version with the
working tree on the same machine (see [docs/benchmarks.md](docs/benchmarks.md)). Include the report
when a change claims a performance effect - preferably from the Benchmarks workflow, because timings
on a busy workstation are not comparable. Database code must not issue statements per row:
`tests/integration/test_large_dataset.py` and the statement-count tests in
`tests/unit/test_database.py` fail when the number of SQL statements grows with the data.

## Releases

1. Merge the release candidate into `develop`, bump `proxyhunter.__version__` and the `CHANGELOG.md`
   heading, wait for a green CI run on that exact commit.
2. A maintainer pushes the tag (`git tag -a v2.0.0-rc.N`, or `-s` to sign it); `release.yml` checks
   that the tag matches
   the version, builds and compares two builds, writes the SBOM and `SHA256SUMS`, records signed
   provenance and attaches everything to the release - creating a **draft** when none exists, which
   the maintainer reviews and publishes. `docker.yml` scans the image of the tag and fails on fixable
   high or critical vulnerabilities.
3. Container images are pushed only when the repository variable `PUBLISH_DOCKER_IMAGE` is `true`.

## Branches, commits & pull requests

* `main` holds released code and the published results; new work targets `develop` (2.x) via pull
  requests. Never push generated results to `develop`.
* Conventional commit messages are appreciated (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).
* Keep PRs focused; update docs and `CHANGELOG.md` for user-visible changes.
* CI must be green (lint, types, tests with the coverage gate, actionlint, pip-audit, CodeQL). Fill in
  the PR template checklist.
