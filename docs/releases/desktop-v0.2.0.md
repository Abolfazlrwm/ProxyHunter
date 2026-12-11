## ProxyHunter Desktop 0.2.0: dependable everyday use (pre-release)

**This is a pre-release (preview) of the desktop app.** It is published separately from the stable
ProxyHunter core (**v1.0.1** remains the latest stable release) and is built on the unreleased
ProxyHunter 2.0 core.

This update makes the preview dependable for everyday use: backups you can restore safely, built-in
diagnostics, source health on the dashboard, exporting exactly the rows you select, and safer upgrades.
It runs entirely on your computer: no telemetry, no accounts, no uploads, no auto-update.
**Verification rules and authorization gates are unchanged.**

### Download

| File | For |
|------|-----|
| `ProxyHunterDesktop-0.2.0-win64-setup.exe` | **Recommended.** Per-user installer, no administrator rights. Upgrades an existing installation in place |
| `ProxyHunterDesktop-0.2.0-win64-portable.zip` | Portable: extract and run `ProxyHunterDesktop.exe` |
| `SHA256SUMS-desktop.txt` | SHA-256 checksums of the files above |

> **SmartScreen:** the build is **not code-signed**, so Windows may show *"Windows protected your PC"*.
> Verify the checksum (below), then select **More info**, followed by **Run anyway**.

### Supported and tested environments

| Environment | Status |
|-------------|--------|
| Windows 11 x64 | Tested (portable build, data upgrade, restore fault and process-termination tests) |
| Windows Server 2025 x64 (GitHub Actions runner) | Tested in CI on every change: installer, silent install, portable and installed self-tests, upgrade from 0.1.1, uninstall |
| Installation folder and data folder with spaces, `#`, `%20` and non-ASCII (Persian) characters | Tested (CI and locally) |
| **Windows 10** | **Not verified.** It is targeted, but no Windows 10 machine or runner has been tested |
| Windows on ARM, 32-bit Windows, Linux, macOS | Not supported |

### New

- **Back up and restore.** *Settings → Back up database now…* writes a consistent, integrity-checked,
  single-file copy while the app is running. *Restore from backup…* checks the file in the background,
  shows what it contains, and asks before replacing anything. Backups contain credentials, so keep them private.
- **Diagnostics** (*Help → Diagnostics…*, Ctrl+Shift+D): versions, folders, free space, database
  integrity and schema, sources, validation mode and logs, with a **sanitized** report to copy or save
  for bug reports (no share links, credentials or authorized endpoints; your home folder shown as `~`).
- **Source health on the dashboard:** enabled sources that are OK, failing, paused or not fetched yet,
  with the latest errors.
- **Export selected rows:** select rows with Ctrl/Shift+click, right-click, *Export N selected…*.
- **A second launch brings the open window to the front.**
- `ProxyHunterDesktop.exe --check-data report.json` checks your existing data (integrity, counts and
  settings, no share links) without creating anything.
- Screen-reader names for navigation, filters, tables and charts.

### Reliability and data safety

- **Restore is a verified, journaled transaction.** The backup is copied with SQLite's backup API (data
  still in a `-wal` file next to it is included) and checked; the current database is kept as
  `proxyhunter.db.before-restore.bak`; after the swap the restored database is reopened and its
  configurations are verified **by identity**, not only by count, before success is reported. Any
  failed step puts the previous database back immediately.
- **Interrupted restores are recovered.** If the app is closed forcibly or crashes during a restore,
  the next start completes or undoes it and tells you which. Recovery only renames files and never
  deletes the only copy of your data; when it cannot prove where your data is, it asks instead of
  starting with an empty database.
- Restoring runs in the background; it can be cancelled until the database is replaced, and quitting
  waits for a running restore, backup or export to finish instead of abandoning it halfway.
- Large imports are no longer cut at 20,000 configurations without a warning: one import stores up to
  200,000, and any cut is reported. Collections that hit a size limit are warnings, not successes.

### Fixed

- **A data folder whose name contains `%` followed by two hex digits (for example `%20`) was silently
  replaced by a different folder** (`%20` became a space), so backups and restores could not find the
  database. The correct folder is used now; a database left in the wrong folder by 0.1.x is moved back
  automatically at the first start (nothing is overwritten).
- A failed rename during a restore (for example antivirus holding a file) could leave the app on an
  empty database. It is undone at once now.
- Imported files between 10 and 20 MiB failed with an opaque error although 20 MiB is the documented limit.
- Backups could depend on write-ahead-log side files; they are now one self-contained file.
- Installer upgrades could leave outdated bundled libraries behind; upgrades replace the program folder cleanly.
- A full disk, a locked database (for example held by antivirus or OneDrive) or a read-only or missing
  data folder showed "Unexpected error"; they now get clear, actionable messages. A damaged *backup*
  file, a full *backup drive*, a damaged database during backup and network errors are reported as what
  they are.
- "Cancelled" is shown only after a task has really stopped.
- Restoring from the live database file (also via a hard link) is refused; backups named after Windows
  devices (`NUL`, `CON`, `CONOUT$`, …) or files ProxyHunter manages are refused.

### Upgrading from 0.1.x

1. Close ProxyHunter Desktop. Optional but recommended: in 0.1.x, copy
   `%LOCALAPPDATA%\ProxyHunter Desktop\data\proxyhunter.db` somewhere safe.
2. Run `ProxyHunterDesktop-0.2.0-win64-setup.exe`. It upgrades the existing installation in place
   (one entry in *Installed apps*).
3. Start the app. Your settings and database are kept; they live in `%LOCALAPPDATA%\ProxyHunter Desktop`,
   outside the program folder. The database schema needs no change.

Portable users: extract the new zip to a new folder and start it; it uses the same data folder.
Uninstalling removes the program but **keeps** your data folder; delete it yourself to remove everything.

### Network behaviour

Downloads from public sources may now be up to 20 MiB (previously 10 MiB), the same limit as local
imports. Nothing else changed: the same sources, no new hosts, no telemetry.

### Verify what you downloaded

```powershell
Get-FileHash .\ProxyHunterDesktop-0.2.0-win64-setup.exe -Algorithm SHA256   # compare with SHA256SUMS-desktop.txt
gh attestation verify .\ProxyHunterDesktop-0.2.0-win64-setup.exe --repo Abolfazlrwm/ProxyHunter
.\ProxyHunterDesktop.exe --self-test report.json                           # offline check, exit code 0 = OK
```

The files are built and attested (Sigstore build provenance) by GitHub Actions from the tagged commit.
The build is not bit-for-bit reproducible; use the checksums and the attestation to verify a download.

### Known limitations

- Windows only; **not code-signed**; Windows 10 not verified.
- With very large databases (around 200,000 configurations, ~100 MB) the dashboard refresh and the
  Diagnostics checks can pause the window for a few seconds (a busy cursor is shown).
- Recovery after a forced termination is tested; recovery after an actual **power loss** is not.
- gRPC, XHTTP and REALITY configurations are never reported as fully verified. uTLS fingerprints are
  preserved but not emulated. No country column.
- No custom source URLs in the UI, no scheduler, no auto-update.
- Active validation needs an authorized scope, or lab mode for your own local servers.

Public proxies are untrusted: a verified result only means one test request succeeded at that time.
It says nothing about privacy, anonymity or safety.

[User guide](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop.md) ·
[راهنمای فارسی](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/fa/desktop.md) ·
[Roadmap](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop-roadmap.md) ·
[Report a problem](https://github.com/Abolfazlrwm/ProxyHunter/issues/new/choose)
