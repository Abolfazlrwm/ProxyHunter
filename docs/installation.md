# Installation

ProxyHunter needs **Python 3.12 or 3.13** and outbound internet access for collection and testing.
Dependencies are installed from hash-pinned lock files, so every installation resolves to exactly the
versions tested in CI.

## Linux / macOS

```bash
git clone https://github.com/Abolfazlrwm/ProxyHunter.git
cd ProxyHunter
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements.txt

python main.py migrate          # create the SQLite database (data/proxyhunter.db)
python main.py run --limit 300  # collect, test 300 configurations, publish to results/
python main.py serve            # REST API + dashboard on http://127.0.0.1:8000/
```

## Windows (PowerShell)

```powershell
git clone https://github.com/Abolfazlrwm/ProxyHunter.git
Set-Location ProxyHunter
py -3.13 -m venv .venv
# If script execution is disabled: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.txt

python main.py migrate
python main.py run --limit 300
python main.py serve
```

Environment variables override settings in PowerShell like this:

```powershell
$env:PROXYHUNTER__TESTING__CONCURRENCY = "32"
$env:PROXYHUNTER__LOGGING__FORMAT = "json"
python main.py test --limit 100
```

## Docker

The image runs as a non-root user with `python main.py` as entrypoint and `serve` as default command.

```bash
docker compose up -d --build        # api (127.0.0.1:8000) + worker (runs every hour)
docker compose logs -f worker
docker compose run --rm api migrate --check
```

Without Compose:

```bash
docker build -t proxyhunter .
docker volume create proxyhunter-data
docker run --rm -v proxyhunter-data:/app/data proxyhunter run --limit 300
docker run -d --name proxyhunter -p 127.0.0.1:8000:8000 \
  -v proxyhunter-data:/app/data --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges proxyhunter
```

The container health check calls `GET /api/v1/health`. Bind the port to `127.0.0.1` and put a reverse
proxy in front of the API for public access.

## Development setup

```bash
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps -e .
pytest                      # unit + integration tests (no internet needed)
ruff check . && ruff format --check . && mypy
```

The optional Xray-core interoperability tests run when `PROXYHUNTER_XRAY_BIN` points to an `xray`
binary (CI downloads and checksum-verifies one). Tests marked `network` need internet access and are
skipped by default.

## PostgreSQL (optional)

SQLite is the default and is used by the scheduled GitHub Actions pipeline. PostgreSQL works through
SQLAlchemy with the `postgres` extra:

```bash
python -m pip install -e ".[postgres]"
export PROXYHUNTER__DATABASE__URL="postgresql+psycopg://proxyhunter:secret@db.example.internal/proxyhunter"
python main.py migrate
```

Migrations render their DDL for the connected database. CI runs every database, API, pipeline and
publishing test on PostgreSQL 16 and 17 and upgrades a database created by the released v1.0.0 code there.
Automatic backups before an upgrade exist only for SQLite files: take a `pg_dump` first.

## Upgrading

See [MIGRATION_v2.md](MIGRATION_v2.md). In short: back up the database, update the code, run
`python main.py migrate --check`, then `python main.py migrate`.
