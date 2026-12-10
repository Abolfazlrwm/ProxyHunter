# ProxyHunter Desktop roadmap

ProxyHunter Desktop **0.2.x** is the current preview: a complete, tested desktop flow from
collection to verified export, packaged for Windows. This page lists what is planned next. Items
move into a release only after they are implemented, tested and documented.

## 0.1.0: MVP preview (released)

- [x] Dashboard with live totals, protocol donut chart, status breakdown, recent activity and quick actions
- [x] Collection from the bundled public sources, with per-source progress, cancellation and automatic source cooldown
- [x] Local file import (plain text, Base64, Clash, sing-box, JSON)
- [x] Paged, searchable and sortable proxy table with verification details and score breakdown
- [x] Fail-closed scoped validation, plus the free **local lab mode** for your own servers
- [x] Verified exports: credential-free metadata (JSON, CSV, TXT) and, with consent, share links, subscriptions and per-protocol files
- [x] Persistent settings, light and dark themes, menus and keyboard shortcuts, toasts, first-run welcome screen
- [x] Single-instance lock, redacted rotating log, and offline `--self-test`
- [x] Windows packages (portable zip and per-user installer) built and self-tested in CI, with SHA-256 checksums
- [x] English and Persian user guides

## 0.1.1: quality and reliability (released)

- [x] Honest task outcomes: a collection where every source fails is reported as an error, partial failures as warnings, and a validation with no end-to-end success as info, not success
- [x] Starting a second task while one is running no longer resets the running task's progress
- [x] Progress totals exclude sources that are paused after repeated failures, with a clear message when every source is paused
- [x] Recovery from an unreadable database: the file is moved aside (kept, not deleted) and the app starts with an empty database
- [x] "Delete all stored configurations" keeps a backup of the previous database
- [x] Tasks interrupted by a crash are marked *interrupted* instead of showing "Running" forever
- [x] Keyboard navigation in the proxy table updates the details panel; added a sort indicator and a **Clear** filters button
- [x] Status breakdown includes *untestable* configurations; the last validation summary is restored after a restart
- [x] Small-screen layouts: the dashboard scrolls instead of clipping, the filter bar uses two rows, and the settings text wraps
- [x] Window size, position and last page are remembered; the *Follow Windows* theme reacts to theme changes
- [x] An import that contains no supported share links is reported clearly
- [x] The default export folder follows the real Documents folder (OneDrive redirection)
- [x] Higher-contrast dashboard header, plus tooltips for navigation, filters and actions

## 0.2.0: dependable everyday use (prepared)

- [x] Back up and restore the database (validated, atomic, with a safety copy and automatic rollback)
- [x] Diagnostics with a sanitized, shareable report
- [x] Source health on the dashboard
- [x] Multi-select and export of selected rows
- [x] A second launch brings the running window to the front
- [x] Accessible names for navigation, filters, tables and charts
- [x] Installer upgrades remove stale files; CI checks uninstall data retention and upgrades from the previous release
- [x] Large imports (up to 200,000 configurations) are stored completely, and any size-limit cut is reported
- [x] Clear messages for a full disk, a locked or read-only database; safer restores (the live database is refused, an interrupted restore is finished or rolled back at the next start)

## 0.3.0: everyday usability (planned)

- [ ] Custom public source URLs in the UI, validated against the source allowlist
- [ ] Optional scheduled collection while the app is open
- [ ] Column chooser and saved filters
- [ ] QR code for a selected share link (local only)
- [ ] Copy as Clash or sing-box snippet
- [ ] In-app update notice from the GitHub releases feed (opt-in, privacy-preserving)

## 0.4.0: insight (planned)

- [ ] Latency and availability history charts per configuration
- [ ] Source reliability view (success rate, unique yield, last error)
- [ ] Local dashboard export (HTML report without credentials)

## Later

- [ ] Linux (AppImage) and macOS builds. The code is Qt-based; packaging and testing are what remain
- [ ] Code signing, once a certificate is available
- [ ] Verified Windows 10 support (needs a Windows 10 test machine or runner)
- [ ] Full localisation (Persian UI strings, right-to-left layout)
- [ ] Optional GeoIP country column from a local, user-provided database

Have an idea or found a problem? Open an issue: <https://github.com/Abolfazlrwm/ProxyHunter/issues/new/choose>.
