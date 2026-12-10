## ProxyHunter Desktop 0.1.0: MVP preview

The first desktop release of ProxyHunter: a native Windows application to collect, browse,
validate and export public proxy configurations. **No Python and no account are needed. It runs entirely on your computer. Nothing is uploaded.**

![ProxyHunter Desktop dashboard](https://raw.githubusercontent.com/Abolfazlrwm/ProxyHunter/develop/docs/images/desktop-dashboard-light.png)

### Download

| File | For |
|------|-----|
| `ProxyHunterDesktop-0.1.0-win64-setup.exe` | **Recommended.** Per-user installer, no administrator rights, Start menu entry |
| `ProxyHunterDesktop-0.1.0-win64-portable.zip` | Portable: extract anywhere and run `ProxyHunterDesktop.exe` |
| `SHA256SUMS-desktop.txt` | Checksums of the files above |

Windows 10 or 11, 64-bit.

> **SmartScreen:** the build is not code-signed yet, so Windows may show *"Windows protected your PC"*.
> Verify the checksum, then select **More info**, followed by **Run anyway**.

### Highlights

- **Dashboard** with live totals, a protocol distribution chart, a status breakdown, recent activity and quick actions.
- **Collect** from the bundled public sources, with per-source progress, cancellation and automatic
  cooldown for failing sources. You can also **import** your own file (plain text, Base64, Clash, sing-box or JSON).
- **Proxies**: a fast, paged, searchable and sortable table with verification details and a score
  breakdown. Credentials are never displayed.
- **Validation is honest and fail-closed:**
  - Only end-to-end protocol evidence counts as *Verified*. A TCP/TLS-only success is shown as *Reachable only*.
  - Active tests run only inside the scope you authorize.
  - The free **local lab mode** tests your own servers on this computer, such as v2rayN's local SOCKS port or a local Xray instance.
- **Verified exports:**
  - credential-free metadata as JSON, CSV or TXT;
  - with explicit consent, share links, Base64 subscriptions and one file per protocol.
  - Every file is re-read and checked before success is reported.
- Light and dark themes, menus and keyboard shortcuts (F1 help, F5 refresh, Ctrl+F search, Ctrl+1 to Ctrl+7 pages), toasts and a first-run welcome screen.
- A redacted log file, a single-instance lock and an offline `--self-test`.
- Guides in **English** and **Persian**.

### Verify what you downloaded

```powershell
Get-FileHash .\ProxyHunterDesktop-0.1.0-win64-setup.exe -Algorithm SHA256   # compare with SHA256SUMS-desktop.txt
gh attestation verify .\ProxyHunterDesktop-0.1.0-win64-setup.exe --repo Abolfazlrwm/ProxyHunter
.\ProxyHunterDesktop.exe --self-test report.json   # offline functional check, exit code 0 = OK
```

The files are built by GitHub Actions from the tagged commit, and they carry signed build
provenance. CI ran the test suite, built the package, installed it silently and self-tested the installed application before this release was created.

### Known limitations (MVP)

- Windows only; no code signing; no country column.
- No custom source URLs in the UI yet; no scheduler or auto-update.
- gRPC, XHTTP and REALITY configurations are never reported as fully verified. uTLS fingerprints are preserved but not emulated.
- The desktop app is built on the unreleased ProxyHunter 2.0 core (`develop`). The stable core release remains **v1.0.1**.

### Safety

Public proxies are operated by unknown third parties. They can log or modify your traffic.
A verified result only means one test request succeeded at that time. Use ProxyHunter only with
sources and endpoints you are allowed to access and test.

**Documentation:** [User guide](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop.md) ·
[راهنمای فارسی](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/fa/desktop.md) ·
[Roadmap](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/docs/desktop-roadmap.md) ·
[Changelog](https://github.com/Abolfazlrwm/ProxyHunter/blob/develop/CHANGELOG.md)
