# Benchmarks

Performance of the CPU-bound pipeline stages, 1.0.0 compared with 2.0.0rc2, measured on a
GitHub-hosted runner by the [Benchmarks workflow](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48435367007)
for commit `739392a` (branch `develop`).

## Method

* `benchmarks/run_benchmarks.py` extracts the baseline (`v1.0.0`) from git and runs the identical
  workload against both versions: 20 000 deterministic synthetic share links (VLESS, Trojan,
  Shadowsocks, SOCKS5, VMess) on RFC 5737 documentation addresses, a SQLite file database, and
  400 validations against a local SOCKS5 proxy and HTTP target. Nothing on the internet is contacted;
  the validation stage measures the engine, not the network.
* Every round starts one fresh process per version with an untimed warm-up; the order of the versions
  alternates between rounds; the table shows medians of 5 rounds.
* Reproduce locally with
  `python benchmarks/run_benchmarks.py --baseline v1.0.0 --configs 20000 --validate 400 --repeat 5`
  or run the workflow manually. Measurements taken on a busy workstation are not comparable; the
  numbers below come from the dedicated runner only.

## Results (lower is better)

| Stage | 1.0.0 | 2.0.0rc2 | Change |
| --- | ---: | ---: | ---: |
| extract 20000 links | 0.720 s | 0.580 s | -19 % |
| de-duplicate | 0.273 s | 0.278 s | +2 % |
| store (insert) | 3.031 s | 3.218 s | +6 % |
| store (update) | 1.758 s | 1.783 s | +1 % |
| persist test results + scoring | 3.400 s | 4.565 s | +34 % |
| publish all files | 2.326 s | 3.595 s | +55 % |
| validate 400 configs (local SOCKS5, concurrency 64) | 0.288 s | 0.236 s | -18 % |

Counts (candidate): parsed 20000, unique 20000, published_working 20000, validated_working 400

Environment:

* os: Linux-7.0.0-1020-azure-x86_64-with-glibc2.43
* cpu: AMD EPYC 9V74 80-Core Processor
* logical_cpus: 4
* python: 3.13.18
* sqlite: 3.46.1
* date: 2026-12-10

## Interpretation

* **Extraction is 19 % faster** than 1.0.0: host and SNI normalisation is cached (hosts repeat across
  thousands of links), which more than pays for the per-configuration type check added in rc.2.
  2.0.0rc1 measured -0 %, so the difference comes from that change.
* De-duplication and storage are unchanged within run-to-run noise (about ±5 %).
* **Persisting test results is slower** (+23 % to +34 % across the runner measurements of rc.1 and
  rc.2) because every score update stores its explanation (`score_details`) and uses lifetime
  counters.
* **Publishing is slower** (+47 % to +61 % across the runner measurements; 2.3 s → 3.6 s for 20 000
  working configurations in the table) because the
  whole output is validated before it is written (every link re-parsed and fingerprinted once, JSON
  consistency, attribution checks) and `manifest.json` carries SHA-256 checksums. Production
  publishes at most `publishing.max_working` (5 000) working configurations.
* Validation against the local proxy was faster in every runner measurement (-14 % to -24 %); it is a
  loopback test and says nothing about real proxies.
* In a real run these stages are small next to network-bound testing: the test stage of the update
  workflow took 210 s for 3 000 configurations in dry run
  [48434045691](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48434045691).
