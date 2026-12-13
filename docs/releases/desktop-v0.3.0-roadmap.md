# Desktop 0.3.0: priorities after the 0.2.0 preview

**Planning document, not a release announcement.** The downloadable desktop build is the
[0.2.0 pre-release](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/desktop-v0.2.0),
commit `1a4a6bc518f65a0bd294d0695d235807b5b8ed48`. Core v1.0.1 is a separate stable release.
Changes described as *in review* are not part of those downloads. No version or schema bump is
needed for this maintenance work.

## Confirmed defects and fixes in review

| Priority | Released behavior and impact | Change and acceptance evidence |
|---|---|---|
| 1 · Data safety | Saving a diagnostics or CLI report to an existing file could truncate it, even through a hard link to the DB. | Reports use exclusive creation. A real data-check against a hard link to a fixture DB must fail with the original fingerprints intact; the GUI must preserve existing text and allow a new report. |
| 1 · Data safety | Clear Data ignored checkpoint exceptions and busy results. With a missing live DB it could proceed to create an empty replacement. | Require the live file and successful WAL checkpoint; refuse remaining side files before the swap. Test an injected I/O error and an actual reader with later committed WAL data. The live records and earlier backup must survive refusal. |
| 1 · Restore data safety | A real backup could be saved under the old staging or journal scratch filename, then deleted by startup cleanup or the next restore. | Write scratch files in exclusively created same-volume directories. Never clean up a file by its legacy name; refuse new backups under those names. With a missing live file and ambiguous legacy copy, stop until an explicit recovery decision. Tests preserve the byte-identical file across restart and restore. |
| 1 · Privacy | A support report exposed the test host or the text of an invalid scope entry. A data-check error could include DB exception text. | Omit scope values in both text and structured diagnostics. CLI reports give the failed check/error class, not SQL or exception parameters. On the published build, review and redact before sharing. |
| 2 · Export correctness | *All* or *Current filter* could silently export only the first 200,000 matches. Re-sorting full rows on each page made large exports expensive. | Refuse an oversized selection **before output**; sort narrow IDs once, then read fields and source associations in batches from the same snapshot. Tests cover the cutoff, preserving an earlier output, exact ordering, and a concurrent commit. |
| 2 · Documentation | Protocol docs disagreed about whether a TLS-only success could appear in a working list. Recovery guidance suggested manually moving the main DB file. | Document protocol-only working lists, separate partial reachability metadata, and the built-in restore workflow in both user guides. |

Regression entry points: `tests/desktop/test_post_release_qa.py`, `test_ui_release_hardening.py`,
`test_data_safety.py`, `test_restore_transaction.py` and `tests/unit/test_protocol_fixtures.py`.
No new collection sources, authorization rules, network probes, telemetry or update checks.

## Measured release baseline

One fresh Python 3.13.5 process per size on **Windows 11 x64 build 26300 (Insider)**, NTFS; not
a retail-device benchmark. Local synthetic Trojan/SOCKS5 imports, distinct documentation hosts,
no enabled sources and no network validation. *Start* is reopening the populated desktop
service, **not** frozen process launch or time-to-first-frame. *Page* is the default 100-row
query incl. total; *Search* a host substring filter; *Export* is the entire endpoint text file
incl. verification. Backup/restore use real standalone files with integrity and identity checks.
Elapsed seconds, one observation per cell; disk cache, power settings and other work affect them.

| Rows | Start | Page | Search | Dashboard | Diagnostics | Export | Backup | Restore | Import | CPU s¹ | Peak MiB | DB MiB |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 0.01 | 0.02 | 0.02 | 0.03 | 0.07 | 0.05 | 0.03 | 0.05 | 0.31 | 0.5 | 88.8 | 0.62 |
| 10,000 | 0.03 | 0.15 | 0.05 | 0.13 | 0.26 | 1.08 | 0.24 | 0.56 | 5.15 | 7.3 | 105.9 | 5.24 |
| 50,000 | 0.03 | 0.46 | 0.17 | 0.61 | 0.98 | 12.59 | 2.18 | 4.05 | 39.67 | 57.9 | 159.5 | 26.05 |
| 100,000 | 0.03 | 1.12 | 0.57 | 1.08 | 1.72 | 37.89 | 3.21 | 8.08 | 116.91 | 130.3 | 228.2 | 52.37 |
| 200,000 | 0.02 | 1.78 | 0.81 | 1.97 | 3.34 | 122.95 | 7.95 | 15.78 | 148.44 | 287.5 | 367.0 | 105.00 |

¹ Sum of process CPU seconds for the timed operations, not machine-wide CPU utilization. Peak
working set is the process high-water mark (including import), not persistent or per-operation
memory. The database sizes are from the verified, standalone backup. This fixture does not
model extensive test history, slow USB media or heavy multi-source overlap. Do not use these
numbers as promises or timing assertions in CI.

The maintenance branch's full endpoint export took **27.01 s elapsed / 24.33 s process CPU**
at 200,000 rows, compared with **122.95 s / 116.03 s CPU** on the published source. Peak process
working set was 368.1 vs 367.0 MiB. At 100,000 rows the measurements were 14.30 vs 37.89 s.
The maintenance measurements overlapped other QA work; these are individual observations, **not**
a controlled speedup ratio. Both runs verified all endpoint lines and the restored fingerprints.
The dashboard and diagnostics still run synchronously; this export change does not fix their pauses.

To reproduce with development dependencies installed, run one process per size from the checkout:

```powershell
foreach ($n in 1000, 10000, 50000, 100000, 200000) {
    python scripts/benchmark_desktop.py $n
    if ($LASTEXITCODE -ne 0) { throw "Benchmark failed at $n" }
}
```

Use a writable local work folder with space for the input, DB, export and multiple full DB
copies. Each run creates and removes its own fixture there. JSON output includes wall and CPU
seconds for each operation. Never submit a user's real database for performance analysis.

## Recommended fixes and proposed features (in priority order)

Ranking puts security and data preservation before speed or convenience. Effort is relative;
these are acceptance criteria for future PRs, not capabilities of the preview.

| Rank | Area / value | Proposed work | Complexity and gate |
|---|---|---|---|
| 1 | Security / private beta feedback | Audit support output by **field**, including custom folder/source names and exception paths. Prefer summaries over raw configuration or logs. | Low–medium. Test valid and invalid settings with synthetic canaries in UI, CLI and rotating logs. Keep consent for credential-bearing exports. |
| 2 | Data safety / storage changes | Exercise settings-save/open failures, interrupted legacy-path adoption, locked sidecars and disk-full restore on disposable volumes. Keep old DB and preferences usable or provide explicit recovery, never silently reset. | Medium. Fault-inject at real boundaries and restart twice; compare record content independently. Actual power loss remains untested. |
| 3 | Stability / responsive reads | Move dashboard and diagnostics reads off the UI thread, coalescing repeated refreshes. Keep full integrity checks; never display stale results from a replaced DB. | Medium. At 200k rows a Qt heartbeat must continue, old results must not win after refresh/restore, and shutdown must join the worker. |
| 4 | User value / search | Debounce host filtering, examine the query plan and render a bounded page. Keep deterministic sort order and distinguish reachable from verified. | Low–medium. Compare every page and count with an independent query; test empty and changing selections plus keyboard navigation. |
| 5 | Resource use / export | Consider streaming the reviewed snapshot into a temporary output, verifying it and replacing the destination only on success. | Medium. Bound memory on a 200k fixture; cancelled or disk-full writes preserve the previous file. Do not drop source attribution or export credentials without consent. |
| 6 | Usability / accessibility | Test first run, keyboard focus, Narrator, long text, and RTL layout on a retail Windows machine. Only then pilot translated UI with Persian speakers. | Medium. Verify navigation and full dialogs at 100%, 150% and 200%; distinguish translated docs from translated controls. |
| 7 | Protocol quality | Extend table-driven malformed-input and canonical round-trip fixtures where field coverage is missing. Keep protocol, transport and identity comparisons separate. | Low for fixtures; high for new transport implementations. Local controlled interop only; parsing is never connectivity evidence. |

## Compatibility and security gates

- **Rechecked:** unsigned published portable and per-user installer, checksums and signed GitHub
  build provenance; Windows Server 2025 CI install, upgrade from 0.1.1 and uninstall data retention.
  A local schema-3 fixture opened from 0.1.1 source on a **copy** of 0.2.0 data (25 identical proxy
  records, dark theme and integrity OK). This is not an installer downgrade guarantee.
- **Offscreen, not visual certification:** the published portable self-test passed with Qt scale
  factors 1, 1.5 and 2 on a fixed secondary NTFS volume with Persian, spaces, `%20` and `#` in the
  path. This does not test native display configuration, Narrator or a non-ASCII Windows account.
- **Still needed:** retail Windows 11 builds, Windows 10 x64, a restricted user account, removable
  media/disconnect, an actually full volume, and multi-monitor DPI changes. Do not infer Windows
  10 support from the installer's minimum version or from a Server runner. Do not downgrade the
  only copy of a real user's data.
- **Protocol limits:** VMess/VLESS/Trojan TCP and WebSocket, supported Shadowsocks AEAD,
  SOCKS5 and HTTP have controlled interoperability tests. HTTPS and MTProto have local fixture
  coverage. gRPC/XHTTP/REALITY do not prove an end-to-end exchange; uTLS `fp` is not emulated.
  None of these checks proves privacy or trust. See [protocol support](../protocol-support.md).
- **Beta intake:** report OS build, package type/version, operation, row count and timing if
  relevant; omit identifying data. Forms on `develop` do not become active until separately
  reviewed on the default branch. Use the existing general bug form in the meantime.

## Deferred

Schedulers, arbitrary sources, update notifications, cloud sync, richer charts, QR/share
profiles and new active tunnel implementations are **not** part of this maintenance cycle.
Revisit them only with a demonstrated user need and a separate security and usability review.
