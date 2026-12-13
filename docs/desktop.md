# ProxyHunter Desktop

ProxyHunter Desktop is a Windows application for the ProxyHunter core. It collects public proxy
configurations, stores them in a local SQLite database, searches and filters them, validates
them within a scope you authorize, and exports verified local files. It runs entirely on your
computer: there are no accounts, no telemetry and no automatic uploads.

> **Status:** preview (0.2.x), built on the unreleased ProxyHunter 2.0 core
> (`2.0.0rc3`). See [Known limitations](#known-limitations).

- [Install](#install)
- [User guide](#user-guide)
- [Backup, restore and recovery](#backup-restore-and-recovery)
- [Diagnostics](#diagnostics)
- [Where data is stored](#where-data-is-stored)
- [Security and privacy](#security-and-privacy)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
- [Building from source](desktop-build.md)
- [Roadmap](desktop-roadmap.md)
- [راهنمای فارسی (Persian guide)](fa/desktop.md)

![Dashboard](images/desktop-dashboard-light.png)

## Install

**Requirements:** 64-bit Windows. Tested on Windows 11 and on Windows Server 2025 (the CI runner); Windows 10 is targeted but not yet verified. No Python installation is needed. If you run it on
Windows 10, please report the result in an issue.

### Portable build (zip)

1. Open the [Desktop 0.2.0 pre-release](https://github.com/Abolfazlrwm/ProxyHunter/releases/tag/desktop-v0.2.0) and download the portable ZIP and checksum file from the same release. The repository's **Latest** badge is for the stable core, not the desktop app.
2. Verify its checksum against `SHA256SUMS-desktop.txt` (optional but recommended):
   ```powershell
   Get-FileHash .\ProxyHunterDesktop-<version>-win64-portable.zip -Algorithm SHA256
   ```
3. Extract it, for example to `%LOCALAPPDATA%\Programs`.
4. Double-click `ProxyHunterDesktop\ProxyHunterDesktop.exe`. To pin it, right-click the
   executable, select **Show more options**, then **Pin to Start**, or create a desktop shortcut.

### Installer

Upgrading: run the new installer over the existing installation. The program files are replaced
(stale files from the old version are removed). Your settings and database are kept, because they
live in `%LOCALAPPDATA%\ProxyHunter Desktop`, outside the installation folder. Uninstalling also
keeps that folder. Delete it manually if you want to remove all data.

The CI desktop job builds `ProxyHunterDesktop-<version>-win64-setup.exe` with Inno Setup. It installs
per user, so administrator rights are not required, and creates a Start menu entry.
Uninstalling keeps your data folder. The portable build uses that same per-user data by default;
extracting it to another drive does not move your database. Back up first. Downgrading a live
database is not tested: if you must try an older version, use a separate data home with a copy
made by that version. Do not point it at your only database.

### SmartScreen

The executable is **not code-signed** yet. Windows SmartScreen may show
"Windows protected your PC". Check the SHA-256 checksum first. Then select **More info**,
followed by **Run anyway**. Only run builds from the project's GitHub Actions artifacts or releases.

### From source (developers)

```powershell
git clone https://github.com/Abolfazlrwm/ProxyHunter.git
cd ProxyHunter
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[desktop]"
proxyhunter-desktop        # or: python -m proxyhunter.desktop
```

## User guide

The left sidebar has seven sections.

### Dashboard

The Dashboard shows live totals from the local database:

| Card | Meaning |
|------|---------|
| Collected configurations | Unique configurations stored locally |
| Verified end-to-end | The latest test sent a request **through** the proxy and it succeeded (PROTOCOL level) |
| Reachable only | Only partial checks succeeded, such as TCP or TLS. **This is not proof that the proxy works** |
| Not tested yet | Parsed and structurally valid, but never actively tested |
| Failed | Offline, invalid (including blocked by the security policy) or expired |
| Average latency | Average across end-to-end verified configurations |

It also shows the protocol distribution, the status breakdown, last collection and validation
times, the current task and recent activity. **Source health** shows how many enabled sources are OK,
failing, paused after repeated failures, or not fetched yet, with the latest errors. The dashboard refreshes after every task and once a minute.

### Collect

- **Start collection** fetches every enabled public source in the bundled source list. The core
  collector applies HTTPS-only source allowlists, per-host rate limits, retries with backoff,
  size limits and timeouts. A progress bar counts finished sources. The activity list shows each
  source's result. A failing source never stops the others.
- **Stop** cancels the collection. A cancelled collection stores nothing from that run.
- **Import file…** reads a local text, Base64 subscription, Clash, sing-box or JSON file of up to 20 MiB
  and up to 200,000 configurations. If a file holds more, the first 200,000 are stored and a warning
  says so; nothing is dropped silently. Public sources keep their own limit of 20,000 per source.
  Downloads from public sources may now be up to 20 MiB as well (the core default is 10 MiB); this
  is the only change to network behaviour in 0.2.0.
  Imported configurations are marked *private*. The file path is never shown or exported.
- Untick a source to disable it. The choice is saved.

Collection only downloads lists. It never contacts the proxy servers themselves. Every
configuration is parsed and validated **offline**. Malformed links are dropped. Links that point to
private, loopback, link-local or reserved addresses, or to blocked ports, are stored as *invalid*.

### Proxies

The Proxies page is a paged table of 100 rows per page. It shows protocol, address, port, status,
verification level, latency, score and last-checked time.

- **Search** matches the server address only. Credentials are never searched or displayed.
- Filter by protocol, status (verified, reachable only, not tested, offline, invalid, expired or
  untestable) and minimum score. Sort by score, latency, last-checked time or first-seen time.
  Click the Latency, Score or Last checked column header to sort by that column.
- Select a row to see its details: the deepest verified level, the last failure reason, score
  breakdown and confidence, sources and recent checks.
- Select several rows with Ctrl+click or Shift+click. Right-click and choose **Export N selected…**
  to export exactly those rows. The Export page then has **Selected rows** preselected.
- Right-click a row to **Copy address** or **Copy share link**. The share link contains
  credentials, so the app asks you to confirm before copying it.

Country is not shown. The core has no reliable geolocation source, and the app does not guess.

### Validation

Validation actively tests stored configurations. Because this contacts third-party servers,
**it is disabled until you authorize a scope** in **Settings → Validation and authorization**:

1. **Authorized endpoints** must list one entry per line. Each entry is either a public IP address,
   a public CIDR range (at most `/16` for IPv4 and `/32` for IPv6) or a domain. A domain also covers
   its subdomains. Private, loopback, link-local, CGNAT, documentation, multicast and reserved
   addresses are rejected, as are local names such as `*.local` or `*.lan`.
2. **Test URL** is a plain `https://` URL on a public host that each proxy must fetch for
   end-to-end verification. It cannot contain credentials, a query or a fragment. Only port 443 is allowed.
3. Tick **I confirm I am authorized to test the endpoints listed above**.

Before any DNS lookup or connection, the app selects only stored configurations inside the scope.
IP literals must fall inside an authorized range. Hostnames must match an authorized domain. If you
list only IP entries, hostname-based configurations are never resolved. The core tester then repeats
the check when it resolves and dials each endpoint. The Validation page shows how many configurations
are in scope and how many will **not** be contacted.

Tests use bounded concurrency (16 by default), at most 2 connections per endpoint, a global limit of
10 new connections per second, strict timeouts and a 15-minute runtime cap. Throughput tests are
disabled. Telegram data-center checks are off unless you enable them. TLS certificates are verified
even when a share link sets `allowInsecure`. You can opt out of this in Settings. **Cancel** stops the run and keeps
the results already measured.

Results are reported per level:

| Level | Meaning |
|-------|---------|
| SYNTAX | Share link parsed and structurally valid. This check is offline and happens during collection |
| DNS | The name resolved to a permitted public address |
| TCP | A TCP connection was accepted |
| TLS | A TLS handshake completed |
| TRANSPORT | The WebSocket, HTTP upgrade or gRPC transport answered |
| HANDSHAKE | The proxy protocol handshake was accepted |
| PROTOCOL | **End-to-end**: a request to the test URL succeeded through the proxy |

#### Local lab mode (free, no external server needed)

Use **Settings → Local lab mode** to test proxy servers that run on this computer, such as v2rayN's
local SOCKS port (usually `socks5://127.0.0.1:10808`) or your own Xray instance. In this mode:

- only the IP literals `127.0.0.1` and `::1` are tested, and `localhost` is never resolved;
- only configurations **imported from a local file** qualify. Configurations from public sources are
  never tested in lab mode, even if they point at `127.0.0.1`;
- the endpoint list and confirmation above are not used, but an HTTPS test URL is still required;
- the loopback exemption applies only to file imports and to lab tests, never to public collection.

A step-by-step Persian guide, including an Xray server example, is in [fa/desktop.md](fa/desktop.md).

Only **PROTOCOL** is reported as *Verified*. Everything below it is *Reachable only*. For details on
each protocol, see [protocol-support.md](protocol-support.md).

### Export

Exports go to a local folder. The default is `Documents\ProxyHunter Exports`.

1. **What to export** offers three choices: *Verified end-to-end only*, *Current Proxies filter* or
   *All stored configurations*.
2. **Format**:

   | Format | Contains credentials? | Content |
   |--------|----------------------|---------|
   | Metadata (JSON) | No | Protocol, endpoint, status, level, latency, score, timestamps, public source names |
   | Metadata (CSV) | No | The same fields in spreadsheet form. Formula-like cells are neutralised |
   | Endpoint list (TXT) | No | One `protocol host:port` line per configuration |
   | Share links (TXT) | **Yes** | One importable share link per line |
   | Base64 subscription | **Yes** | The share links as a V2Ray-style subscription |
   | One file per protocol | **Yes** | A folder containing files such as `vless.txt` and `vmess.txt` |

   Formats that contain credentials require ticking *I understand that this file contains credentials*.
3. Choose the destination folder and select **Export**.

Every file is written atomically and then **re-read and verified**: record counts and structure are
checked, every share link must still parse, and metadata exports must not contain share links. Only
then does the app report success. Nothing is uploaded.

### Menus and shortcuts

| Shortcut | Action |
|----------|--------|
| Ctrl+1 to Ctrl+7 | Go to Dashboard, Collect, Proxies, Validation, Export, Settings or About |
| Ctrl+F | Search configurations |
| F5 | Refresh |
| Ctrl+I | Import a file |
| Ctrl+E | Export |
| Ctrl+R / Ctrl+T | Start collection / start validation |
| Ctrl+. | Cancel the running task |
| F1 | Open this guide |
| Ctrl+Shift+D | Diagnostics |
| Ctrl+Q | Quit |

The **Help** menu links to the guides, the issue tracker ("Report a problem"), the releases page
("Check for updates") and the security policy. These open in your browser; the app itself never
contacts these sites.

### Settings

Settings are saved to `preferences.json` and persist across restarts. They cover:

- **Collection:** sources fetched in parallel and the timeout per source.
- **Validation and authorization:** authorized scope, test URL, expected HTTP status codes,
  concurrency, timeout, attempts, maximum tests per run and Telegram data-center checks.
- **Storage:** database folder, default export folder, and **Delete all stored configurations**
  (asks for confirmation; exported files are not affected).
- **Logging:** log level, an optional log file and a button to open the log folder.
- **Appearance:** follow Windows, light or dark.

## Backup, restore and recovery

| Situation | What ProxyHunter does |
|-----------|-----------------------|
| **Settings → Back up database now…** (or File → Back up database…) | Writes a consistent copy with SQLite's online backup, even while the app is open. The copy is a single self-contained `.db` file. It is integrity-checked before success is reported |
| **Settings → Restore from backup…** | Runs in the background (the window stays usable). It first checks the file: it must be SQLite, pass `PRAGMA integrity_check`, contain the ProxyHunter tables and not come from a newer version. Then it shows the number of configurations and the last activity and asks for confirmation. It copies the backup with SQLite's backup API, so data that is still in a `-wal` file next to the backup is included, and verifies that the copy has exactly the previewed records. Only then is the database replaced. The previous database is kept as `proxyhunter.db.before-restore.bak`. After the swap the restored database is reopened and its record count verified; success is reported only after that. Any failure puts the previous database back |
| Quitting during a restore, backup or export | ProxyHunter waits until the task has finished (or stopped at a safe point) before it closes; these tasks are never abandoned halfway |
| Cancel during a restore | Possible until the database is replaced (while the backup is checked and copied). After that the restore finishes or is undone; it is never left half-done |
| Choosing the live database (also via a hard link, a `\\?\` path or one of its `-wal`/`-shm` files) as the restore source | Refused before anything changes |
| A rename fails during the restore (for example antivirus holds a file) | The completed steps are undone immediately and your current database stays in use. If even that fails, every file is kept, the app refuses to create a new empty database, and the next start finishes the recovery |
| App closed forcibly, killed or crashed **during** a restore | A small journal (`proxyhunter.db.restore-journal.json`) records each step. At the next start the restore is completed, or undone, and a notice says which. Repeated crashes are safe: recovery only renames files. If it cannot prove which file holds your data, the app does not start with an empty database silently; it explains which files exist and lets you decide |
| Leftover files | Unused or failed copies are never deleted; they are kept as `proxyhunter.db.restore-unapplied-<date>`, `…restore-failed-<date>` or `…restore-damaged-<date>`. You can restore them like any backup or delete them |
| Backup file name that is a Windows device name (`NUL`, `CON`, `COM1`, `CONOUT$`…) or a file ProxyHunter manages (`proxyhunter.db-wal`, `…before-restore.bak`, the journal) | Refused with a clear message; choose another name |
| **Delete all stored configurations** | Keeps the previous database as `proxyhunter.db.before-clear.bak` |
| Database damaged at startup | Offers to move the file aside as `proxyhunter.db.corrupt-<date>`. The file is kept, never deleted |
| App closed or crashed during a task | The task is marked *interrupted* at the next start. Results stored before that point are kept |
| Older database from a previous version | Upgraded automatically on first start. A copy of the old file is kept as `proxyhunter.db.schema-vN.bak` |

> **On the published 0.2.0 build, keep named backups outside the live data folder.** Do not use
> the staging or journal temporary filenames for user backups. If an older backup has such a
> name, close the app and copy the **whole data folder** to a separate location before restarting
> or restoring. The maintenance branch preserves these files; that fix is not in the downloads.
>
> **Backups contain the full database, including share links with their UUIDs, passwords or
> secrets.** Store backup files privately, as you would a share-link export.

Only the most recent `before-clear` and `before-restore` copies are kept. Use **Back up database
now…** for backups you want to keep.

## Diagnostics

**Help → Diagnostics…** (Ctrl+Shift+D), or **Settings → Logging → Diagnostics…**, runs real health checks:

- versions of the app, core, Python and Qt, and the operating system;
- data and export folders, and whether they are writable;
- database size, free disk space, integrity check and schema version;
- configuration counts, last collection and validation, interrupted tasks;
- failing and paused sources, with their last errors;
- the validation mode, shown as counts only;
- log and settings files, plus backup and recovery files present.

**Sharing a report is optional.** On the published **0.2.0** build, remove the *Test URL host*
and any invalid authorization entry quoted under *Active testing*. Review custom folder names,
source names and errors too. The maintenance branch omits the test host and invalid scope text;
that fix is **not** in the downloadable release. Save to a **new** text file, never your database,
settings or an existing backup. For `--self-test` and `--check-data`, choose a **new `.json` file**.

For a [beta report](https://github.com/Abolfazlrwm/ProxyHunter/issues/new/choose), include the
Desktop version, Windows build (`winver`), installer or portable, steps and expected vs actual
result. For slow operations, include the approximate row count, elapsed time and display scaling;
for upgrades include the previous version. A few reviewed lines are enough. **Never attach the
database, a backup, preferences, subscriptions, share links, passwords, private keys or tokens.**
If the Desktop issue form is not visible, use the general bug form; forms are served from `main`.

## Where data is stored

| Item | Location |
|------|----------|
| Database | `%LOCALAPPDATA%\ProxyHunter Desktop\data\proxyhunter.db` (configurable) |
| Preferences | `%LOCALAPPDATA%\ProxyHunter Desktop\preferences.json` |
| Logs | `%LOCALAPPDATA%\ProxyHunter Desktop\logs\proxyhunter-desktop.log` (rotated, 4 × 2 MB) |
| Exports | `Documents\ProxyHunter Exports` (configurable) |

Set `PROXYHUNTER_DESKTOP_HOME` to use a different folder, for example a portable setup on a USB drive.
Folder names may contain spaces and non-ASCII characters. Versions before 0.2.0 stored the database in
a wrong folder when the data folder's name contained `%` followed by two hex digits (for example
`%20`, which became a space); 0.2.0 moves such a database back to the configured folder at the first
start (only if the configured folder has no database yet, so nothing is overwritten).
Environment variables and `.env` files used by the CLI do **not** affect the desktop app.

## Security and privacy

- **Public proxies are untrusted.** Their operators can monitor, log or modify traffic. A *verified*
  result only means one test request succeeded at that time. It says nothing about privacy,
  anonymity or safety.
- Active tests are **fail-closed**. With no confirmed scope, no endpoint is ever contacted. The
  collection pipeline's own test entry point refuses to run.
- Credentials (UUIDs, passwords and secrets) are never shown in the table, the details panel, the
  dashboard, metadata exports or logs. The log file is redacted, including exception tracebacks.
- Untrusted text is always displayed as plain text, never as HTML. This applies to source errors,
  hosts and dialog messages.
- TLS certificate verification is always on for source downloads. During proxy tests it is also
  on by default, even for share links that set `allowInsecure`. Those links fail with a
  *certificate* error unless you enable **Honour 'allowInsecure' in share links** in Settings.
- Only one instance runs at a time, so two windows never write to the same database. Launching the
  app again brings the open window to the front, using a local-only named pipe that accepts a single
  fixed message.
- **No telemetry, no accounts, no automatic uploads.** The app contacts only the public source lists
  you collect from and, if you enabled validation, the endpoints in your authorized scope and the test
  URL. Help-menu links open in your browser.
- The app never executes downloaded content and never runs plugins. Custom source plugins are disabled.

## Troubleshooting

| Problem | Solution |
|---------|----------|
| "Windows protected your PC" | The build is unsigned. Verify the checksum, then select **More info**, followed by **Run anyway** |
| "ProxyHunter Desktop is already running" | Normally a second launch just brings the open window to the front. This message appears only if the open window does not respond. After a crash, the stale lock clears automatically on the next start |
| Something else is wrong | Describe the problem in a [bug report](https://github.com/Abolfazlrwm/ProxyHunter/issues/new/choose); if sharing a diagnostics excerpt, [review it first](#diagnostics) |
| Startup takes a few seconds | The splash screen stays up while the core libraries load. The first start after an install is the slowest |
| Validation button is disabled | Read the red banner on the Validation page. A scope, an HTTPS test URL and the confirmation are required, and at least one stored configuration must be inside the scope |
| Every source fails | Check your internet connection, or a proxy or firewall that blocks `raw.githubusercontent.com`. A source that keeps failing is paused automatically, with an exponential cooldown |
| "Your settings file could not be read" | `preferences.json` was corrupted. It was renamed to `preferences.json.invalid` and defaults are used |
| "The disk that holds the ProxyHunter data folder is full" | Free space on the drive that holds the data folder (shown in **Help → Diagnostics…**), then repeat the task. Work stored before the error is kept |
| "The database is busy" | Another program (often antivirus or a backup/sync tool such as OneDrive) has the database open. Wait a moment and try again, or exclude the data folder from that tool |
| "The database cannot be opened or written" | The data folder is missing (for example on a disconnected drive), read-only, or your account cannot write to it. Reconnect the drive or fix the folder permissions, or choose another database folder in **Settings** |
| "Import stopped at the limit of 200,000 configurations per file" | One import stores at most 200,000 configurations (and reads at most 20 MiB). Split the file and import the parts one after another |
| "Import stopped early … a safety limit on parsing work" | The file contains so many invalid, unsupported or repeated lines that ProxyHunter stopped reading it before the 200,000 limit. Remove the invalid lines or split the file |
| "The backup was not created. The drive that holds the backup folder (…) is full" | The *backup destination* is full, not your data folder. Choose another location or free space there |
| "A network error occurred" | A download failed (connection, DNS or timeout). Your database is not affected
| Other database errors | Close the app and keep the data folder intact, including any SQLite side files. Check disk space and permissions. Use **Settings → Restore from backup…** with a known-good backup rather than moving individual files |
| "The local database could not be opened" | The database file is damaged, for example after a power loss. Choose **Move aside and start fresh**: the file is renamed to `proxyhunter.db.corrupt-<date>` and kept, and an empty database is created. Choose **Cancel** to change nothing |
| Deleted all configurations by mistake | **Delete all stored configurations** keeps the previous database as `data\proxyhunter.db.before-clear.bak`. Use **Settings → Restore from backup…** and select the before-clear copy. Do not rename the live file or delete side files. Only the most recent before-clear backup is kept |
| "Every enabled source is paused" | Sources that fail repeatedly are paused, with the pause doubling each time (6 h up to 48 h). The Collect page shows the last error for each source. Check your connection or enable other sources |
| "Task(s) from the previous session did not finish" | The app was closed forcibly or crashed during a task. The task is marked *interrupted* in Recent activity, and results stored before that point are kept |
| Verify an installation | Run `ProxyHunterDesktop.exe --self-test report.json`. This runs offline, and exit code 0 means all checks passed |
| Check your existing data | Close the running app, then run `ProxyHunterDesktop.exe --check-data report.json` with a new output filename. It opens your database as a normal start does, runs the integrity check and writes counts and settings (no share links) to the report. Nothing is created when there is no database |

## Known limitations

- **Desktop 0.2.0 export limit:** if more than 200,000 rows match, the published build may report
  success for just the first 200,000. Compare the matching count on the Proxies page with the
  export result; narrow the filter or export selected rows. The maintenance branch refuses
  oversized selections before writing a file.
- **Before clearing data on 0.2.0**, make a separate verified backup and close other programs
  using the database. Do not clear data if the drive is missing or there is an I/O error.
- The interface is in English. The Persian guide is translated; Persian UI and complete RTL
  keyboard/screen-reader behavior have **not** been implemented or certified.

- **Windows only for now, and Windows 10 is not yet verified.** Builds are tested on Windows 11 and Windows Server 2025.
  The code uses Qt, so Linux and macOS packages are possible, but they are not built or tested.
- **The executable is not code-signed.** SmartScreen warnings are expected.
- **No reliable country information.** The core has no GeoIP data.
- **The Validation page needs an explicit authorization scope.** Testing "everything collected" is
  intentionally not offered. Ordinary users rarely have permission to test arbitrary third-party servers.
- **Protocol coverage depends on the core.** gRPC, XHTTP and REALITY configurations are parsed, but
  they are never reported as end-to-end verified. uTLS fingerprints are preserved but not emulated.
  See [protocol-support.md](protocol-support.md).
- **No custom source URLs in the UI.** Use **Import file…**, or edit `config/sources.yaml` when building from source.
- **No scheduler or auto-update.** Collection and validation run when you start them.
- **Very large databases pause the window briefly.** Around the 200,000-configuration limit (~100 MB),
  refreshing the dashboard takes about 3 s and **Help → Diagnostics…** about 6 s (measured on a
  laptop); a busy cursor is shown. Typical databases (about 20,000 configurations) take well under a second.
- **Power loss is not tested.** Recovery from a crash or a forcibly closed app is tested at every step
  of a restore; an actual power cut during a restore has not been tested.
- The **installer** is built by CI. The portable build is verified locally, as described in
  [desktop-build.md](desktop-build.md).
