"""Diagnostics: real health checks and a sanitized, shareable report (Qt-free).

Every value is measured from the running application: versions, storage, database integrity,
sources, validation mode and logs. The text report replaces the user's home folder with
``~`` and runs every value through :func:`proxyhunter.core.redaction.redact`. It never
contains share links, credentials, authorized endpoints or the test URL path, so it can be
attached to a bug report.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from proxyhunter import __version__ as CORE_VERSION
from proxyhunter.core.redaction import describe_exception, redact
from proxyhunter.core.utils import isoformat, utcnow
from proxyhunter.database.migrations import LATEST_VERSION
from proxyhunter.desktop import __version__ as DESKTOP_VERSION

if TYPE_CHECKING:
    from proxyhunter.desktop.service import DesktopService

LOW_DISK_BYTES = 500 * 1024 * 1024
RECOVERY_PATTERNS = ("*.before-clear.bak", "*.before-restore.bak", "*.corrupt-*", "*.schema-v*.bak")


@dataclass(slots=True)
class Check:
    label: str
    value: str
    level: str = "info"  # ok | info | warning | error


@dataclass(slots=True)
class Section:
    title: str
    checks: list[Check] = field(default_factory=list)

    def add(self, label: str, value: object, level: str = "info") -> None:
        self.checks.append(Check(label, str(value), level))


@dataclass(slots=True)
class Diagnostics:
    generated_at: str
    sections: list[Section]

    @property
    def problems(self) -> list[tuple[str, Check]]:
        return [
            (section.title, check)
            for section in self.sections
            for check in section.checks
            if check.level in ("warning", "error")
        ]

    @property
    def status(self) -> str:
        levels = {check.level for _title, check in self.problems}
        return "error" if "error" in levels else ("warning" if "warning" in levels else "ok")


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _human(size: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def _writable(folder: Path) -> bool:
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=folder, prefix=".ph-write-test-", delete=True):
            pass
        return True
    except OSError:
        return False


def collect_diagnostics(
    service: DesktopService,
    *,
    logs_dir: Path,
    log_file: Path | None = None,
    preferences_file: Path | None = None,
    preferences_recovered: str | None = None,
    extra: dict[str, str] | None = None,
) -> Diagnostics:
    sections: list[Section] = []

    app = Section("Application")
    app.add("ProxyHunter Desktop", DESKTOP_VERSION)
    app.add("ProxyHunter core", CORE_VERSION)
    app.add("Python", platform.python_version())
    for key, value in (extra or {}).items():
        app.add(key, value)
    app.add("Operating system", platform.platform())
    app.add("Packaged build", "yes" if getattr(sys, "frozen", False) else "no (running from source)")
    sections.append(app)

    storage = Section("Storage")
    data_dir = service.data_dir
    storage.add("Data folder", data_dir)
    writable = _writable(data_dir)
    storage.add("Data folder writable", "yes" if writable else "NO", "ok" if writable else "error")
    database_file = service.database_path
    storage.add("Database file", f"{database_file.name}, {_human(_size(database_file))}")
    wal = Path(str(database_file) + "-wal")
    if wal.exists():
        storage.add("Write-ahead log", _human(_size(wal)))
    try:
        free = shutil.disk_usage(data_dir).free
        storage.add("Free disk space", _human(free), "warning" if free < LOW_DISK_BYTES else "ok")
    except OSError as exc:
        storage.add("Free disk space", f"unknown ({type(exc).__name__})", "warning")
    export_ok = _writable(service.export_dir)
    storage.add("Export folder", service.export_dir)
    storage.add("Export folder writable", "yes" if export_ok else "NO", "ok" if export_ok else "warning")
    recovery = sorted(
        {
            path
            for pattern in RECOVERY_PATTERNS
            for path in database_file.parent.glob(pattern)
            if path.is_file()
        }
    )
    storage.add(
        "Backup and recovery files",
        ", ".join(f"{path.name} ({_human(_size(path))})" for path in recovery) or "none",
    )
    sections.append(storage)

    database = Section("Database")
    try:
        with service.database.engine.connect() as connection:
            result = connection.exec_driver_sql("PRAGMA quick_check").scalar()
        database.add("Integrity check", result, "ok" if result == "ok" else "error")
    except Exception as exc:
        database.add("Integrity check", f"failed: {describe_exception(exc)}", "error")
    try:
        version = service.database.schema_version()
        level = "ok" if version == LATEST_VERSION else "warning"
        database.add("Schema version", f"{version} (this app: {LATEST_VERSION})", level)
        data = service.dashboard()
        database.add(
            "Configurations",
            f"{data.total:,} stored: {data.verified:,} verified end-to-end, "
            f"{data.reachable:,} reachable only, {data.pending:,} not tested, "
            f"{data.failed:,} failed, {data.untestable:,} untestable",
        )
        database.add("Last collection", data.last_collection_at or "never")
        database.add("Last validation", data.last_test_at or "never")
        interrupted = sum(
            1
            for run in service.repository.recent_runs(["collect", "test"], limit=50)
            if run["status"] == "interrupted"
        )
        database.add("Interrupted tasks (last 50)", interrupted, "warning" if interrupted else "ok")
    except Exception as exc:
        database.add("Database statistics", f"unavailable: {describe_exception(exc)}", "error")
    sections.append(database)

    sources = Section("Sources")
    try:
        listed = service.sources()
        enabled = [source for source in listed if source.enabled]
        sources.add("Configured", f"{len(listed)} ({len(enabled)} enabled)", "ok" if enabled else "warning")
        _fetch, paused = service.collection_plan()
        sources.add("Paused after repeated failures", len(paused), "warning" if paused else "ok")
        for source in enabled:
            if source.consecutive_failures:
                sources.add(
                    f"Failing: {source.name}",
                    f"{source.consecutive_failures} failure(s) in a row; "
                    f"last error: {source.last_error or 'unknown'}",
                    "warning",
                )
    except Exception as exc:
        sources.add("Sources", f"unavailable: {describe_exception(exc)}", "error")
    sections.append(sources)

    validation = Section("Validation")
    prefs = service.preferences.validation
    try:
        scope = service.validation_scope()
        mode = (
            "local lab mode (127.0.0.1 / ::1, local imports only)"
            if scope.lab
            else (f"authorized scope: {len(scope.networks)} address range(s), {len(scope.domains)} domain(s)")
        )
        validation.add("Active testing", mode, "ok")
        validation.add("Test URL", "configured (address omitted)")
    except Exception:
        # ScopeError may quote the offending entry. Never copy raw settings into a support report.
        validation.add("Active testing", "disabled - review authorization settings in Settings", "info")
    validation.add(
        "TLS certificate verification",
        "relaxed for share links with allowInsecure" if prefs.honor_allow_insecure else "always on",
    )
    validation.add("Telegram data-center checks", "allowed" if prefs.allow_telegram_dc_checks else "off")
    sections.append(validation)

    logging_section = Section("Logs and settings")
    logging_section.add("Log folder", logs_dir)
    if log_file is not None:
        logging_section.add("Log file size", _human(_size(log_file)))
    logging_section.add("Log level", service.preferences.logging.level)
    if preferences_file is not None:
        logging_section.add("Settings file", preferences_file)
    logging_section.add(
        "Settings file status",
        f"recovered from an invalid file ({preferences_recovered})" if preferences_recovered else "valid",
        "warning" if preferences_recovered else "ok",
    )
    sections.append(logging_section)
    return Diagnostics(isoformat(utcnow()) or "", sections)


def _sanitize(text: str) -> str:
    home = str(Path.home())
    value = text.replace(home, "~") if home and home != os.sep else text
    return redact(value)


def write_new_report(path: Path, content: str, suffix: str) -> None:
    """Never truncate an existing file or follow a link to one when writing a support report."""
    if (
        path.suffix.lower() != suffix
        or path.name.lower() == "preferences.json"
        or path.name.lower().endswith(".restore-journal.json")
    ):
        raise ValueError(f"Choose a new {suffix} report file, not an application data file.")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        stream.write(content)


def render_report(diagnostics: Diagnostics) -> str:
    """Plain-text report that is safe to attach to a public bug report."""
    marks = {"ok": "OK  ", "info": "    ", "warning": "WARN", "error": "FAIL"}
    lines = [
        "ProxyHunter Desktop diagnostics report",
        f"Generated: {diagnostics.generated_at}",
        f"Overall status: {diagnostics.status.upper()}",
        "Contains no share links, credentials or authorized endpoints. Home folder shown as ~.",
        "",
    ]
    for section in diagnostics.sections:
        lines.append(f"[{section.title}]")
        for check in section.checks:
            lines.append(f"  {marks.get(check.level, '    ')} {check.label}: {_sanitize(check.value)}")
        lines.append("")
    return "\n".join(lines)


def summary_line(diagnostics: Diagnostics) -> str:
    problems = diagnostics.problems
    if not problems:
        return "All checks passed."
    return f"{len(problems)} item(s) need attention: " + "; ".join(
        f"{title} - {check.label}" for title, check in problems[:4]
    )


def as_dict(diagnostics: Diagnostics) -> dict[str, Any]:
    return {
        "generated_at": diagnostics.generated_at,
        "status": diagnostics.status,
        "sections": {
            section.title: {check.label: _sanitize(check.value) for check in section.checks}
            for section in diagnostics.sections
        },
    }
