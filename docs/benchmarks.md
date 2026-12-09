# Benchmarks

Performance of the CPU-bound pipeline stages, 1.0.0 compared with 2.0.0rc1, measured on a
GitHub-hosted runner by the [Benchmarks workflow](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48413382069)
for commit `daf384e` (branch `develop`).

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

| Stage | 1.0.0 | 2.0.0rc1 | Change |
| --- | ---: | ---: | ---: |
| extract 20000 links | 0.716 s | 0.715 s | -0 % |
| de-duplicate | 0.272 s | 0.267 s | -2 % |
| store (insert) | 3.009 s | 3.122 s | +4 % |
| store (update) | 1.613 s | 1.637 s | +1 % |
| persist test results + scoring | 3.288 s | 4.192 s | +28 % |
| publish all files | 2.300 s | 3.694 s | +61 % |
| validate 400 configs (local SOCKS5, concurrency 64) | 0.280 s | 0.226 s | -19 % |

Counts (candidate): parsed 20000, unique 20000, published_working 20000, validated_working 400

Environment:

* os: Linux-7.0.0-1020-azure-x86_64-with-glibc2.43
* cpu: AMD EPYC 9V74 80-Core Processor
* logical_cpus: 4
* python: 3.13.18
* sqlite: 3.46.1
* date: 2026-12-09

## Interpretation

* Extraction, de-duplication and storage are unchanged within run-to-run noise (about ±5 %).
* **Persisting test results is 28 % slower** because every score update now stores its explanation
  (`score_details`) and uses lifetime counters.
* **Publishing is 61 % slower** (2.3 s → 3.7 s for 20 000 working configurations) because the whole
  output is validated before it is written (every link re-parsed and fingerprinted once, JSON
  consistency, attribution checks) and `manifest.json` carries SHA-256 checksums. A first version
  validated each link once per file and was 117 % slower; memoising parse results halved the cost.
  Production publishes at most `publishing.max_working` (5 000) working configurations.
* The validation stage is not slower; the difference is within the variance of a loopback test.
* In a real run these stages are small next to network-bound testing: the update workflow's test
  stage took about 145 s for 3 000 configurations.
