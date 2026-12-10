# Benchmarks

Performance of the CPU-bound pipeline stages, measured on GitHub-hosted runners by the
[Benchmarks workflow](https://github.com/Abolfazlrwm/ProxyHunter/actions/workflows/benchmarks.yml).

## Method

* `benchmarks/run_benchmarks.py` extracts the baseline from git and runs the identical workload
  against both versions in separate processes on the same runner: 20 000 deterministic synthetic
  share links (VLESS, Trojan, Shadowsocks, SOCKS5, VMess) on RFC 5737 documentation addresses, a
  SQLite file database, one successful test result per configuration, publishing of all 20 000
  working configurations, and 400 validations against a local SOCKS5 proxy and HTTP target. Nothing
  on the internet is contacted; the validation stage measures the engine, not the network.
* Every round starts one fresh process per version with an untimed warm-up; the order of the versions
  alternates between rounds; tables show medians of 5 rounds. Inputs, Python (3.13.18), SQLite
  (3.46.1), worker counts and the workload are identical for both versions of a run; runner hardware
  differs *between* runs, so compare the two columns of one table, not numbers across tables.
* Reproduce with `python benchmarks/run_benchmarks.py --baseline <ref> --configs 20000 --validate 400
  --repeat 5`, or run the workflow manually with the `baseline` input. Measurements on a busy
  workstation are not comparable.

## 2.0.0rc3 compared with 2.0.0rc2

Run [48491371480](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48491371480), commit
`def9ba1` against `b50842a` (rc.2), AMD EPYC 9V74, 4 vCPUs. Lower is better.

| Stage | 2.0.0rc2 | 2.0.0rc3 | Change |
| --- | ---: | ---: | ---: |
| extract 20000 links | 0.570 s | 0.539 s | -5 % |
| de-duplicate | 0.259 s | 0.266 s | +3 % |
| store (insert) | 3.049 s | 2.533 s | -17 % |
| store (update) | 1.557 s | 1.558 s | +0 % |
| persist test results + scoring | 3.977 s | 1.891 s | -52 % |
| publish all files | 3.410 s | 2.545 s | -25 % |
| validate 400 configs (local SOCKS5, concurrency 64) | 0.218 s | 0.216 s | -1 % |

## 2.0.0rc3 compared with 1.0.0

Run [48491023726](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48491023726), commit
`def9ba1` against `v1.0.0`, Intel Xeon 6975P-C, 4 vCPUs.

| Stage | 1.0.0 | 2.0.0rc3 | Change |
| --- | ---: | ---: | ---: |
| extract 20000 links | 0.734 s | 0.563 s | -23 % |
| de-duplicate | 0.236 s | 0.246 s | +5 % |
| store (insert) | 2.179 s | 2.007 s | -8 % |
| store (update) | 1.257 s | 1.253 s | -0 % |
| persist test results + scoring | 2.558 s | 1.414 s | -45 % |
| publish all files | 1.979 s | 2.097 s | +6 % |
| validate 400 configs (local SOCKS5, concurrency 64) | 0.194 s | 0.154 s | -20 % |

An earlier run of the same comparison on an AMD EPYC 7763 runner
([48464943661](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48464943661), commit
`cee236c`) gave -45 % for persisting and +6 % for publishing as well.

## The rc.2 regression, reproduced before optimising

Run [48459296282](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48459296282), `develop`
at `b50842a` (2.0.0rc2) against `v1.0.0`, AMD EPYC 9V74:

| Stage | 1.0.0 | 2.0.0rc2 | Change |
| --- | ---: | ---: | ---: |
| persist test results + scoring | 3.870 s | 4.854 s | +25 % |
| publish all files | 2.801 s | 4.192 s | +50 % |

The rc.2 report had measured +34 % and +55 % on another runner of the same type
([48435367007](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48435367007)).

## What changed

| Cause found (profiling and statement counts) | Change | Evidence |
| --- | --- | --- |
| Persisting results loaded ORM objects and emitted two UPDATEs per proxy in small groups (1 200 results: 1 203 UPDATE statements) | per 500 results: one SELECT of the state, one of the recent history, one multi-row INSERT, one executemany UPDATE (1 200 results: 3 UPDATEs) | `test_saving_results_uses_a_constant_number_of_statements_per_batch` |
| SQLite has no implicit insert sentinel for an autoincrement key, so new proxies were inserted one `INSERT .. RETURNING` per row (6 000 proxies: 6 012 INSERTs) | the unique fingerprint is declared the insert sentinel (6 000 proxies: 24 INSERTs) | `tests/integration/test_large_dataset.py` |
| Listings built ORM objects with eagerly loaded source links | two Core queries | same |
| Every parsed link went through `urlsplit` for a Telegram check, twice per published link | only `tg`, `http` and `https` links are checked | dispatch tests in `tests/unit/test_protocol_parsing.py` |
| Publishing re-encoded each file for the manifest | content encoded once; all files staged and `fsync`ed before replacement | `tests/unit/test_publisher.py` |

Publishing stays about 6 % slower than in 1.0.0 because 2.0 validates the complete output before
writing it (every link re-parsed and fingerprinted, JSON consistency and attribution checks), writes
a SHA-256 manifest and `fsync`s every file so a crash cannot leave truncated results - durability and
correctness checks that 1.0.0 did not have. Production publishes at most `publishing.max_working`
(5 000) working configurations, a quarter of this workload.

The statement-count tests make the database part of these results independent of timing: they fail
if the number of SQL statements grows with the number of proxies (they run on SQLite and on
PostgreSQL 16 and 17 in CI).

## Interpretation

* In a real run these stages are small next to network-bound testing: the test stage of the rc.2
  dry run took 136 s for 3 000 configurations
  ([48436409086](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48436409086)).
* Validation against the local proxy measures the engine only; it says nothing about real proxies.
