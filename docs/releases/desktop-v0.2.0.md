## ProxyHunter Desktop 0.2.0: dependable everyday use (MVP preview)

This update makes the preview dependable for everyday use. It adds backups you can restore, built-in
diagnostics, source health on the dashboard, exporting exactly the rows you select, and safer upgrades.
**Verification rules, authorization gates and network behaviour are unchanged.** It runs entirely on your
computer: no telemetry, no accounts, no uploads.

### Download

| File | For |
|------|-----|
| `ProxyHunterDesktop-0.2.0-win64-setup.exe` | **Recommended.** Per-user installer, no administrator rights. Upgrades an existing installation in place |
| `ProxyHunterDesktop-0.2.0-win64-portable.zip` | Portable: extract and run `ProxyHunterDesktop.exe` |
| `SHA256SUMS-desktop.txt` | Checksums |

64-bit Windows. Tested on Windows 11 and on Windows Server 2025 (the CI runner); Windows 10 is targeted but not yet verified. Upgrading keeps your settings and database, which live in
`%LOCALAPPDATA%\ProxyHunter Desktop`.

> **SmartScreen:** the build is not code-signed, so Windows may show *"Windows protected your PC"*.
> Verify the checksum, then select **More info**, followed by **Run anyway**.

### New

- **Back up and restore.** *Settings → Back up database now…* writes a consistent, integrity-checked,
  single-file copy while the app is running. *Restore from backup…* accepts only intact ProxyHunter
  databases from this or an older version, shows what the file contains, keeps the current database
  as `proxyhunter.db.before-restore.bak`, and rolls back automatically if the restored file cannot be
  opened. Backups contain credentials, so keep them private.
- **Diagnostics** (*Help → Diagnostics…*, Ctrl+Shift+D) checks versions, folders, free space, database
  integrity and schema, sources, validation mode and logs. It produces a **sanitized** report to copy
  or save for bug reports: no share links, credentials or authorized endpoints, and your home folder
  shown as `~`.
- **Source health on the dashboard:** how many enabled sources are OK, failing, paused or not fetched
  yet, with the latest errors and a shortcut to the Collect page.
- **Export selected rows:** select several configurations in the proxy table with Ctrl/Shift+click,
  then right-click and choose *Export N selected…*.
- **A second launch brings the open window to the front** instead of showing an "already running" message.
- Screen-reader names for navigation, filters, tables and charts.

### Fixed

- Imported files between 10 and 20 MiB failed with an opaque "details hidden" error, although 20 MiB
  is the documented limit. The limits now match, and unreadable files get an actionable message.
- A database backup could depend on write-ahead-log side files. Backups are now one self-contained file.
- Upgrading the installer over an older version could leave outdated bundled libraries behind. Upgrades
  now replace the program folder cleanly.
- **Large imports were cut at 20,000 configurations without a warning.** One import now stores up to
  200,000 configurations; if a file holds more, the app says exactly how many were stored. Collections
  that hit a size limit are reported as warnings, not successes.
- A full disk, a locked database (for example held by antivirus or OneDrive) or a read-only data folder
  showed "Unexpected error". These now get clear, actionable messages.
- **Restore is now a verified, journaled transaction.** A failed rename (for example antivirus holding
  a file) is undone at once instead of leaving an empty database; a crash or power loss at any step is
  completed or undone at the next start, with a notice; nothing is deleted. Backups copied from a
  running database (with a `-wal` file) restore every record, and the restored record count is
  verified before success is reported. Restoring runs in the background and can be cancelled until
  the database is replaced. Restoring from the live database file is refused.
- Error messages no longer blame the database for unrelated problems: a damaged *backup* file, a full
  *backup drive* and network errors are reported as what they are.
- Backups named after Windows devices (`NUL`, `CON`, …) or files ProxyHunter manages are refused with a
  clear message.

### Verified in CI before release

- Desktop test suite.
- A silent install and the installed app's self-test.
- **Uninstall keeps user data.**
- **An in-place upgrade from desktop 0.1.1 with a real database written by 0.1.1's code**: one
  uninstall entry, the new version, no stale files, a passing self-test, and the upgraded app opens
  the existing database (integrity ok, same records, settings kept), which also survives uninstalling.

### Network behaviour

Downloads from public sources may be up to 20 MiB (previously 10 MiB), the same limit as local imports.
Nothing else changed: the same sources, no new hosts, unchanged authorization and verification rules.

### Verify what you downloaded

```powershell
Get-FileHash .\ProxyHunterDesktop-0.2.0-win64-setup.exe -Algorithm SHA256   # compare with SHA256SUMS-desktop.txt
gh attestation verify .\ProxyHunterDesktop-0.2.0-win64-setup.exe --repo Abolfazlrwm/ProxyHunter
.\ProxyHunterDesktop.exe --self-test report.json                           # offline check, exit code 0 = OK
```

### Known limitations

- Windows only; not code-signed; no country column.
- gRPC, XHTTP and REALITY configurations are never reported as fully verified. uTLS fingerprints are preserved but not emulated.
- No custom source URLs in the UI, no scheduler, no auto-update.
- Active validation needs an authorized scope, or lab mode for your own local servers.
- Built on the unreleased ProxyHunter 2.0 core (`develop`). The stable core release remains **v1.0.1**.

Public proxies are untrusted: a verified result only means one test request succeeded at that time.
It says nothing about privacy, anonymity or safety.

[User guide](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop.md) ·
[راهنمای فارسی](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/fa/desktop.md) ·
[Roadmap](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop-roadmap.md) ·
[Report a problem](https://github.com/Abolfazlrwm/ProxyHunter/issues/new/choose)
