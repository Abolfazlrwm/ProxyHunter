# Command line

```text
python main.py [-c CONFIG] [--log-level {DEBUG,INFO,WARNING,ERROR}] [--log-format {console,json}] COMMAND
```

`python -m proxyhunter` and the installed `proxyhunter` script are equivalent. Global options:

| Option | Meaning |
| --- | --- |
| `-c, --config CONFIG` | settings file (default: `$PROXYHUNTER_CONFIG` or `config/settings.yaml`) |
| `--log-level` | override `logging.level` |
| `--log-format` | `console` or `json` (one JSON object per line, used in CI) |
| `--version` | print the version |

## Commands

| Command | Options | What it does |
| --- | --- | --- |
| `collect` | `--source NAME` (repeatable) | fetch enabled sources, parse, validate and deduplicate; stores new configurations as `pending` |
| `test` | `--limit N`, `--protocol P` (repeatable), `--concurrency N` | test stored configurations (re-verification share, untested, offline with backoff) and update scores |
| `publish` | `--output DIR` | render, validate and write `results/` incl. `manifest.json` |
| `run` | `--limit N`, `--skip-collect`, `--skip-test`, `--loop`, `--interval SECONDS` | collect + test + publish; `--loop` keeps running (worker mode) |
| `stats` | `--json` | totals, protocols, failure kinds, Telegram and quality figures |
| `sources` | `--json` | configured sources with reliability statistics |
| `check URI` | `--json` | validate and test one share link without storing anything |
| `serve` | `--host`, `--port` | REST API and dashboard |
| `migrate` | `--check` | create or upgrade the database schema; `--check` only reports (exit code 1 if an upgrade is pending) |
| `init-db` | | alias of `migrate` |
| `prune` | | apply retention rules (`database.*_days`) |

Exit codes: `0` success, `1` failure (for `check`: the configuration does not work; for `migrate
--check`: migrations are pending), `2` usage error.

## Examples

```bash
python main.py collect --source barry-far --source hookzof-socks5
python main.py test --limit 500 --protocol vless --protocol trojan
python main.py run --skip-collect            # re-test and republish only
python main.py run --loop --interval 3600    # worker mode
python main.py check "socks5://203.0.113.5:1080" --json
python main.py migrate --check && python main.py serve --port 8000
```

`test` prints a per-protocol summary and the failure kinds of the run in this format:

```text
Tested <tested>/<selected> configs in <seconds>s: <n> working, <n> offline, <n> invalid, <n> untestable
  <protocol>   <working> / <tested>   working
  failures: <kind> <count>, <kind> <count>, ...
```

`check` never prints credentials: the endpoint is shown as `scheme://host:port`, errors are redacted,
and the output includes the failure kind (`timeout`, `unreachable`, `dns`, `tls`, `certificate`,
`handshake`, `tunnel`, `unstable`, `blocked`, `invalid`, `unsupported`) and whether the proxy was
verified through a Telegram data center.
