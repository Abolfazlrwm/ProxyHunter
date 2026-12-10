## ProxyHunter Desktop 0.1.1: quality and reliability (MVP preview)

A maintenance update to the 0.1.0 preview, based on a full QA audit of every screen. **No new
network behaviour and no change to verification rules.** It runs entirely on your computer, and
nothing is uploaded.

### Download

| File | For |
|------|-----|
| `ProxyHunterDesktop-0.1.1-win64-setup.exe` | **Recommended.** Per-user installer, no administrator rights |
| `ProxyHunterDesktop-0.1.1-win64-portable.zip` | Portable: extract and run `ProxyHunterDesktop.exe` |
| `SHA256SUMS-desktop.txt` | Checksums |

Windows 10 or 11, 64-bit. Upgrading keeps your settings and database, which live in
`%LOCALAPPDATA%\ProxyHunter Desktop`.

> **SmartScreen:** the build is not code-signed, so Windows may show *"Windows protected your PC"*.
> Verify the checksum, then select **More info**, followed by **Run anyway**.

### Fixed

- **Honest task results.** A collection where every source fails (for example, with no internet) was
  announced with a green "finished" notification. It is now reported as an error, partial failures
  as a warning, and a validation without any end-to-end success as information.
- Starting a task while another was running (for example by pressing Ctrl+R again) reset the
  running task's progress and activity log. Second starts are now refused with a notice.
- The collection progress bar counted sources that are paused after repeated failures, so it never
  reached its total. When every source is paused, a clear message is now shown.
- Arrow-key navigation in the proxy table did not update the details panel.
- *Untestable* configurations were missing from the status breakdown.
- Tasks interrupted by a crash or forced exit showed "Running" forever. They are now marked *interrupted*.
- Small windows, such as 1366 × 768 at 125 % scaling, clipped dashboard numbers and the search box,
  and showed a horizontal scrollbar in Settings.
- Importing a file without supported share links reported success with zero results.

### Improved

- **Damaged database recovery:** if the database cannot be opened, the app offers to move the file aside (it is kept, not deleted) and start with an empty one.
- **Delete all stored configurations** now keeps a backup of the previous database.
- Sort indicator, a **Clear** filters button and tooltips in the proxy table. The last validation summary is restored after a restart.
- Window size, position and last page are remembered. The *Follow Windows* theme now follows theme changes immediately.
- The dashboard header has higher contrast. The default export folder follows the real Documents folder (OneDrive redirection).

### Verify

```powershell
Get-FileHash .\ProxyHunterDesktop-0.1.1-win64-setup.exe -Algorithm SHA256   # compare with SHA256SUMS-desktop.txt
gh attestation verify .\ProxyHunterDesktop-0.1.1-win64-setup.exe --repo Abolfazlrwm/ProxyHunter
.\ProxyHunterDesktop.exe --self-test report.json                           # offline check, exit code 0 = OK
```

### Unchanged limitations

Windows only; no code signing; no country column. gRPC, XHTTP and REALITY configurations are never
reported as fully verified. The app is built on the unreleased ProxyHunter 2.0 core (`develop`); the
stable core release remains **v1.0.1**. Public proxies are untrusted: a verified result only means one test request succeeded at that time.

[User guide](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop.md) ·
[راهنمای فارسی](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/fa/desktop.md) ·
[Roadmap](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop-roadmap.md)
