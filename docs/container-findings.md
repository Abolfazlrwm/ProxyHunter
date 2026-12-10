# Final runtime image findings

Baseline CI run [48510771618](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48510771618): Debian 13.8, 187 findings; 47 HIGH, 0 CRITICAL. These were **47 binary-package findings**, not 47 distinct defects. The inventory below is from the final runtime scan, not a builder stage; versions were checked against that image's CycloneDX SBOM. Trivy supplied no fixed Debian version in these rows at scan time.

Rebuilt CI run [48530524413](https://github.com/Abolfazlrwm/ProxyHunter/actions/runs/48530524413): official digest-pinned CPython 3.13 on Alpine 3.25, updated APK packages, hash-checked binary wheels only, no compiler or pip in the application environment. Runtime startup, CLI, non-root and health checks passed. The machine-readable report has both Alpine OS and Python package targets and **zero reported findings**, hence zero HIGH and zero CRITICAL. SBOM: 58 components, versus 116 before. Both scans use the same Trivy workflow. Every PR now fails on **any** CRITICAL or a HIGH with an available fix. The complete, unfiltered scan is retained. No CVE exception list was added.

The refreshed runtime uses musl instead of glibc. Alpine [3.25 main security data](https://secdb.alpinelinux.org/v3.25/main.json) was available at review. Four util-linux IDs have vendor fix records; the libuuid installed in this image is 2.42.4-r3. Other replacements are stated as package/scan evidence, **not** proof that all related upstream code is invulnerable. Trivy warned that its EOL list did not yet contain Alpine 3.25; monitor distro support and scanning coverage. The container remains non-root and the validated deployment drops capabilities and uses a read-only root. Keep host kernel and runtime current; image scanning does not certify host security. Only CI's actual runtime platform was tested; validate additional deployment architectures and native extensions before shipping them.

| Baseline installed package | HIGH ID | Debian fixed version | Rebuilt image disposition | Vendor / mitigation evidence |
| --- | --- | --- | --- | --- |
| bsdutils 1:2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| bsdutils 1:2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r1 |
| bsdutils 1:2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| bsdutils 1:2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libacl1 2.3.2-2+b1 | CVE-2026-54369 | none reported | Debian package absent in APK SBOM | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libblkid1 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libblkid1 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r1 |
| libblkid1 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libblkid1 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| liblastlog2-2 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| liblastlog2-2 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r1 |
| liblastlog2-2 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| liblastlog2-2 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libmount1 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libmount1 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r1 |
| libmount1 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libmount1 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libncursesw6 6.5+20250216-2 | CVE-2025-69720 | none reported | libncursesw 6.6_p20261114-r0 | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libsmartcols1 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libsmartcols1 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r1 |
| libsmartcols1 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libsmartcols1 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | Debian package absent in APK SBOM | util-linux secfix 2.42.3-r0 |
| libsqlite3-0 3.46.1-7+deb13u2 | CVE-2026-119373 | none reported | sqlite-libs 3.54.1-r0 | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libsqlite3-0 3.46.1-7+deb13u2 | CVE-2026-119374 | none reported | sqlite-libs 3.54.1-r0 | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libsqlite3-0 3.46.1-7+deb13u2 | CVE-2026-119379 | none reported | sqlite-libs 3.54.1-r0 | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libsystemd0 257.13-1~deb13u1 | CVE-2026-16742 | none reported | Debian package absent in APK SBOM | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libtinfo6 6.5+20250216-2 | CVE-2025-69720 | none reported | ncurses family; libncursesw 6.6_p20261114-r0 | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libudev1 257.13-1~deb13u1 | CVE-2026-16742 | none reported | Debian package absent in APK SBOM | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| libuuid1 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | libuuid 2.42.4-r3 | util-linux secfix 2.42.3-r0 |
| libuuid1 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | libuuid 2.42.4-r3 | util-linux secfix 2.42.3-r1 |
| libuuid1 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | libuuid 2.42.4-r3 | util-linux secfix 2.42.3-r0 |
| libuuid1 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | libuuid 2.42.4-r3 | util-linux secfix 2.42.3-r0 |
| login 1:4.16.0-2+really2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | no Debian login package; BusyBox utilities remain | util-linux secfix 2.42.3-r0 |
| login 1:4.16.0-2+really2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | no Debian login package; BusyBox utilities remain | util-linux secfix 2.42.3-r1 |
| login 1:4.16.0-2+really2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | no Debian login package; BusyBox utilities remain | util-linux secfix 2.42.3-r0 |
| login 1:4.16.0-2+really2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | no Debian login package; BusyBox utilities remain | util-linux secfix 2.42.3-r0 |
| mount 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | no Debian mount package; BusyBox utilities remain | util-linux secfix 2.42.3-r0 |
| mount 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | no Debian mount package; BusyBox utilities remain | util-linux secfix 2.42.3-r1 |
| mount 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | no Debian mount package; BusyBox utilities remain | util-linux secfix 2.42.3-r0 |
| mount 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | no Debian mount package; BusyBox utilities remain | util-linux secfix 2.42.3-r0 |
| ncurses-base 6.5+20250216-2 | CVE-2025-69720 | none reported | ncurses-terminfo-base 6.6_p20261114-r0 | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| ncurses-bin 6.5+20250216-2 | CVE-2025-69720 | none reported | standalone Debian utilities absent; ncurses runtime retained | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| perl-base 5.40.1-6+deb13u1 | CVE-2026-9538 | none reported | Debian package absent in APK SBOM | Not flagged in rebuilt runtime; no CVE-specific Alpine fix assertion. |
| util-linux 2.41.5-0+deb13u1 | CVE-2026-76642 | none reported | no Debian util-linux suite; Alpine libuuid retained | util-linux secfix 2.42.3-r0 |
| util-linux 2.41.5-0+deb13u1 | CVE-2026-78408 | none reported | no Debian util-linux suite; Alpine libuuid retained | util-linux secfix 2.42.3-r1 |
| util-linux 2.41.5-0+deb13u1 | CVE-2026-78409 | none reported | no Debian util-linux suite; Alpine libuuid retained | util-linux secfix 2.42.3-r0 |
| util-linux 2.41.5-0+deb13u1 | CVE-2026-78410 | none reported | no Debian util-linux suite; Alpine libuuid retained | util-linux secfix 2.42.3-r0 |
