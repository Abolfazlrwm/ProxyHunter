"""Measure desktop service operations on a synthetic database, never a user's data.

Run once per size in a fresh Python process. Each timing is [elapsed seconds, process CPU
seconds]; peak working set is available on Windows. No public collection or active tests.
"""

import argparse
import asyncio
import ctypes
import json
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

from proxyhunter.desktop.diagnostics import collect_diagnostics
from proxyhunter.desktop.exporter import ExportFormat
from proxyhunter.desktop.paths import AppPaths
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.service import DesktopService, ProxyFilter


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
        (name, ctypes.c_size_t)
        for name in (
            "peak_working_set",
            "working_set",
            "peak_paged",
            "paged",
            "peak_nonpaged",
            "nonpaged",
            "pagefile",
            "peak_pagefile",
        )
    ]


def peak_working_set_mib():
    if sys.platform != "win32":
        return None
    counters = MemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    ctypes.windll.kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(MemoryCounters),
        wintypes.DWORD,
    ]
    handle = ctypes.windll.kernel32.GetCurrentProcess()
    ok = ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
    if not ok:
        raise ctypes.WinError()
    return round(counters.peak_working_set / 2**20, 1)


def profile(n, directory):
    report = {"rows": n, "timings": {}}

    def measure(name, function):
        wall = time.perf_counter()
        cpu = time.process_time()
        answer = function()
        report["timings"][name] = [round(time.perf_counter() - wall, 4), round(time.process_time() - cpu, 4)]
        return answer

    prefs = Preferences()
    prefs.storage.export_dir = str(directory / "exports")
    paths = AppPaths(directory / "home %20 # آزمایش").ensure()

    def start():
        return DesktopService(paths, prefs, sources_file=directory / "no-sources.yaml")

    source = directory / "synthetic.txt"
    with source.open("w", encoding="utf-8") as stream:
        for i in range(n):
            scheme = "trojan" if i % 3 else "socks5"
            userinfo = "fixture" if scheme == "trojan" else "fixture:example"
            stream.write(f"{scheme}://{userinfo}@n{i:06d}.example.net:443\n")
    service = start()
    try:
        summary = measure("import", lambda: asyncio.run(service.import_file(source)))
        assert summary.discovered == n, summary.discovered
    finally:
        service.close()
    service = measure("service_start", start)
    try:
        page, count = measure("page", lambda: service.query(ProxyFilter()))
        assert len(page) == 100 and count == n
        page, count = measure("host_search", lambda: service.query(ProxyFilter(search="0000")))
        assert count > 0 and page
        dashboard = measure("dashboard", service.dashboard)
        assert dashboard.total == n
        diag = measure("diagnostics", lambda: collect_diagnostics(service, logs_dir=paths.logs_dir))
        assert diag.status != "error", diag.problems
        exported = measure(
            "endpoints_export",
            lambda: service.export(ProxyFilter(), ExportFormat.ENDPOINTS_TXT, directory / "endpoints.txt"),
        )
        assert exported.items == n and exported.verified
        backup = directory / "snapshot.db"
        info = measure("backup", lambda: service.backup_database(backup))
        assert info.proxies == n
        before = info.fingerprints_sha256
        restored, safety = measure("restore", lambda: service.restore_database(backup))
        assert safety and safety.is_file() and restored.fingerprints_sha256 == before
        assert service._count_proxies() == n and service._fingerprint_digest() == before
        report["db_mib"] = round(backup.stat().st_size / 2**20, 2)
        report["peak_working_set_mib"] = peak_working_set_mib()
    finally:
        service.close()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rows", type=int, help="Number of distinct synthetic configurations (100 to 200000)")
    parser.add_argument("--work-dir", type=Path, default=Path.cwd(), help="Parent of the temporary fixture")
    args = parser.parse_args()
    if not 100 <= args.rows <= 200_000:
        parser.error("rows must be between 100 and 200000")
    with tempfile.TemporaryDirectory(prefix="desktop-benchmark-", dir=args.work_dir) as temp:
        print(json.dumps(profile(args.rows, Path(temp))), flush=True)
