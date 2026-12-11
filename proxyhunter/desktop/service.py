"""Qt-free facade over the ProxyHunter core used by the desktop UI.

The service owns the core :class:`~proxyhunter.core.pipeline.Pipeline` (collection,
parsing, deduplication, static validation, scoring and SQLite storage) and exposes the
small set of operations the desktop needs. Long-running operations are ``async`` and
are executed by :mod:`proxyhunter.desktop.jobs` on a background thread; read operations
are synchronous and cheap.

Two pipelines are used on purpose:

* the *collection* pipeline uses the core's default endpoint policy only for **static**
  classification (private / loopback / blocked ports are marked invalid; nothing is
  contacted);
* active tests use a separate pipeline built from the user's validated
  :class:`~proxyhunter.desktop.scope.AuthorizedScope`, and are only ever given candidates
  that already passed the scope check. Without a scope no test pipeline exists.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import event, update
from sqlalchemy.engine import URL, make_url

from proxyhunter import __version__ as CORE_VERSION
from proxyhunter.core.config import Settings, load_sources_file
from proxyhunter.core.exceptions import ConfigurationError, StorageError
from proxyhunter.core.models import Protocol, ProxyStatus, ValidationLevel
from proxyhunter.core.pipeline import CollectSummary, Pipeline, TestSummary
from proxyhunter.core.redaction import describe_exception
from proxyhunter.core.stats import StatisticsService
from proxyhunter.core.utils import utcnow
from proxyhunter.database.engine import Database
from proxyhunter.database.models import RunRecord
from proxyhunter.database.repository import ProxyQuery, ProxyView, TestCandidate
from proxyhunter.desktop.backup import (
    BackupCancelled,
    BackupError,
    BackupInfo,
    RestoreRecovery,
    RestoreUnresolvedError,
    create_backup,
    discard_staged,
    fingerprint_digest,
    finish_restore,
    install_staged,
    recover_interrupted_restore,
    roll_back_installed,
    stage_restore,
)
from proxyhunter.desktop.exporter import (
    MAX_EXPORT_ITEMS,
    Exporter,
    ExportFormat,
    ExportResult,
)
from proxyhunter.desktop.paths import AppPaths, bundled_sources_file
from proxyhunter.desktop.preferences import Preferences
from proxyhunter.desktop.scope import LAB_NETWORKS, AuthorizedScope, ScopeError, lab_scope, parse_scope
from proxyhunter.protocols.registry import ProtocolRegistry, create_default_registry
from proxyhunter.sources.collector import Collector, SourceRunResult
from proxyhunter.sources.cooldown import SourceCooldown

log = logging.getLogger("proxyhunter.desktop")

MAX_IMPORT_BYTES = 20 * 1024 * 1024
# Local imports are capped by the core's total limit (200,000), not the 20,000 per public source.
MAX_IMPORT_CONFIGS = 200_000
IMPORT_PREFIX = "import-"  # source names of local file imports (never used by bundled sources)
STATUS_FILTERS = ("verified", "reachable", "pending", "offline", "invalid", "expired", "untestable")
SORT_KEYS = ("score", "latency", "last_checked", "first_seen")


@dataclass(slots=True)
class _ConnectionGuard:
    file_created: bool = False


class CollectionPipeline(Pipeline):
    """Pipeline for collection, import and reads only.

    Its endpoint policy is the core default, which the collector uses for *static*
    classification (no network access). Active tests through this pipeline would not be
    restricted to an authorized scope, so they are refused outright.
    """

    async def test(self, *args: Any, **kwargs: Any) -> TestSummary:
        raise ScopeError("Active tests require an authorized scope (DesktopService.validate).")

    async def run(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ScopeError("The combined pipeline run is not available in the desktop application.")


@dataclass(slots=True)
class ProxyFilter:
    """Filters, sorting and paging for the proxy table (search matches hosts only)."""

    search: str = ""
    protocol: Protocol | None = None
    status: str | None = None
    min_score: float | None = None
    sort: str = "score"
    descending: bool = True
    offset: int = 0
    limit: int = 100

    def to_query(self) -> ProxyQuery:
        query = ProxyQuery(
            search=self.search.strip()[:200] or None,
            protocols=[Protocol(self.protocol)] if self.protocol else None,
            min_score=self.min_score,
            sort=self.sort if self.sort in SORT_KEYS else "score",
            descending=self.descending,
            offset=max(0, self.offset),
            limit=max(1, min(self.limit, 5000)),
        )
        if self.status == "verified":
            query.statuses = [ProxyStatus.WORKING]
            query.min_level = ValidationLevel.PROTOCOL
        elif self.status == "reachable":
            query.partial_only = True
        elif self.status in STATUS_FILTERS:
            query.statuses = [ProxyStatus(self.status)]
        return query

    def describe(self) -> str:
        parts = [
            f"status={self.status or 'any'}",
            f"protocol={self.protocol.value if self.protocol else 'any'}",
        ]
        if self.search.strip():
            parts.append("host search applied")
        if self.min_score is not None:
            parts.append(f"min_score={self.min_score:g}")
        return ", ".join(parts)


@dataclass(slots=True)
class DashboardData:
    total: int = 0
    verified: int = 0
    reachable: int = 0
    pending: int = 0
    failed: int = 0
    offline: int = 0
    invalid: int = 0
    expired: int = 0
    untestable: int = 0
    average_latency_ms: float | None = None
    protocols: list[dict[str, Any]] = field(default_factory=list)
    last_collection_at: str | None = None
    last_test_at: str | None = None
    recent_runs: list[dict[str, Any]] = field(default_factory=list)
    sources_enabled: int = 0
    sources_ok: int = 0
    sources_never_fetched: int = 0
    sources_paused: int = 0
    failing_sources: list[tuple[str, int, str]] = field(default_factory=list)  # name, failures, last error


@dataclass(slots=True)
class SourceInfo:
    name: str
    type: str
    enabled: bool
    trust: str
    location: str
    configs: int = 0
    verified: int = 0
    last_fetch_at: datetime | None = None
    last_success_at: datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0


@dataclass(slots=True)
class SourceProgress:
    """One finished source during a collection (no document content, no credentials)."""

    name: str
    ok: bool
    configs: int
    error: str | None
    finished: int
    total: int


@dataclass(slots=True)
class ValidationPlan:
    """What an active validation run would test (computed without network access)."""

    scope: AuthorizedScope
    candidates: list[TestCandidate]
    eligible: int
    out_of_scope: int


def _sqlite_url(path: Path) -> str:
    # URL.create escapes the path: a folder name such as "a%20b" must not be decoded to "a b".
    return URL.create("sqlite", database=path.resolve().as_posix()).render_as_string(hide_password=False)


def _legacy_database_file(database_file: Path) -> Path:
    """Where 0.1.x / 0.2.0 development builds put the database (the URL decoded ``%XX`` in the path)."""
    decoded = make_url("sqlite:///" + database_file.resolve().as_posix()).database or ""
    return Path(decoded)


def adopt_legacy_database(database_file: Path) -> Path | None:
    """Move a database written to the wrongly decoded location back to ``database_file``.

    Only when the correct location has no database yet; nothing is overwritten or deleted.
    Returns the old location when a database was moved.
    """
    legacy = _legacy_database_file(database_file)
    if legacy == database_file.resolve() or database_file.exists() or not legacy.is_file():
        return None
    database_file.parent.mkdir(parents=True, exist_ok=True)
    os.replace(legacy, database_file)
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(legacy) + suffix)
        if side.exists():
            os.replace(side, Path(str(database_file) + suffix))
    log.warning("desktop.database_relocated from=%s", legacy.parent.name)
    return legacy


def database_file_for(paths: AppPaths, preferences: Preferences) -> Path:
    configured = preferences.storage.data_dir.strip()
    data_dir = Path(configured).expanduser() if configured else paths.default_data_dir
    return data_dir / "proxyhunter.db"


def quarantine_database(database_file: Path) -> Path:
    """Move an unreadable database aside (never deleted) so the app can start with an empty one."""
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    target = database_file.with_name(f"{database_file.name}.corrupt-{stamp}")
    os.replace(database_file, target)
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(database_file) + suffix)
        if side.exists():
            os.replace(side, Path(str(target) + suffix))
    return target


def _checked_import_path(path: Path) -> Path:
    file_path = path.expanduser().resolve()
    if not file_path.is_file():
        raise ConfigurationError(f"File not found: {file_path.name}")
    if file_path.stat().st_size > MAX_IMPORT_BYTES:
        raise ConfigurationError(f"{file_path.name} is larger than {MAX_IMPORT_BYTES // (1024 * 1024)} MiB")
    return file_path


def _import_source_name(path: Path) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", path.stem).strip("-._")[:40] or "file"
    digest = hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()[:8]
    return f"{IMPORT_PREFIX}{stem}-{digest}"


class DesktopService:
    """Operations behind every desktop screen."""

    def __init__(
        self,
        paths: AppPaths,
        preferences: Preferences,
        *,
        registry: ProtocolRegistry | None = None,
        sources_file: Path | None = None,
    ) -> None:
        self.paths = paths
        self.registry = registry or create_default_registry()
        self.sources_file = sources_file if sources_file is not None else bundled_sources_file()
        self.preferences = preferences.model_copy(deep=True)
        self._source_definitions = self._load_source_definitions()
        self.settings = self.build_settings(self.preferences)
        self._maintenance = False  # True while a restore replaces the database file
        self.last_import: SourceRunResult | None = None
        self.relocated_from = adopt_legacy_database(self.database_path)
        self.restore_recovery = self._recover_restore(self.database_path)
        self.interrupted_runs = self._open_database()
        self.exporter = Exporter(self.registry)

    @staticmethod
    def _recover_restore(database_file: Path) -> RestoreRecovery | None:
        recovery = recover_interrupted_restore(database_file)  # RestoreUnresolvedError stops the start
        if recovery is not None:
            log.warning(
                "desktop.restore_recovery outcome=%s kept=%s message=%s",
                recovery.outcome,
                ",".join(recovery.kept) or "-",
                recovery.message,
            )
        return recovery

    def _open_database(self) -> int:
        """Open (and migrate) the database at :attr:`database_path`; returns the interrupted runs.

        The file handle is released again if opening fails, so a damaged file can be moved aside.
        """
        database = Database(self.settings.database)
        # Guarded before anything (including the service) can use it: if a later step fails, a
        # restore rolls back while this engine is still reachable and must not recreate the file.
        guard = self._guard_connections(database, self.database_path)
        try:
            pipeline = CollectionPipeline(self.settings, database=database, registry=self.registry)
            guard.file_created = True  # the schema step created or opened the file
            self.database, self.pipeline = database, pipeline
            pipeline.sync_sources()
            interrupted = self.mark_interrupted_runs()
        except BaseException:
            database.dispose()
            raise
        self._open_database_path = self.database_path
        return interrupted

    def _guard_connections(self, database: Database, database_file: Path) -> _ConnectionGuard:
        """Never let SQLite silently create a new, empty database file in place of the user's.

        A missing file during a restore (or after an unresolved one) must surface as an error;
        otherwise the next query would create an empty ``proxyhunter.db`` and hide the user's data.
        Until the schema step has created or opened the file (``file_created``), the only refusal
        is the maintenance one, so a first start can still create its database.
        """
        guard = _ConnectionGuard()

        def refuse(*_args: Any) -> None:
            if self._maintenance:
                raise StorageError("The database is being restored. Try again when the restore has finished.")
            if guard.file_created and not database_file.exists():
                raise StorageError(
                    "The database file is missing. Close ProxyHunter Desktop and start it again "
                    "to recover it."
                )

        event.listen(database.engine, "do_connect", refuse)
        return guard

    # ---------------------------------------------------------------- settings

    def _load_source_definitions(self) -> list[dict[str, Any]]:
        if self.sources_file is None or not self.sources_file.is_file():
            return []
        try:
            return load_sources_file(self.sources_file)
        except ConfigurationError as exc:
            log.warning("Bundled source list could not be read: %s", describe_exception(exc))
            return []

    def data_dir_for(self, preferences: Preferences) -> Path:
        configured = preferences.storage.data_dir.strip()
        return Path(configured).expanduser() if configured else self.paths.default_data_dir

    @property
    def data_dir(self) -> Path:
        return self.data_dir_for(self.preferences)

    @property
    def database_path(self) -> Path:
        return self.data_dir / "proxyhunter.db"

    @property
    def export_dir(self) -> Path:
        configured = self.preferences.storage.export_dir.strip()
        return Path(configured).expanduser() if configured else self.paths.default_export_dir

    def build_settings(
        self,
        preferences: Preferences,
        *,
        extra_sources: list[dict[str, Any]] | None = None,
        testing: dict[str, Any] | None = None,
        lab_loopback: bool = False,
        max_configs_per_source: int | None = None,
    ) -> Settings:
        """Core settings for the desktop (environment variables and .env are ignored)."""
        disabled = set(preferences.collection.disabled_sources)
        sources = [
            {
                **definition,
                "enabled": bool(definition.get("enabled", True)) and definition["name"] not in disabled,
            }
            for definition in self._source_definitions
            if isinstance(definition, dict) and isinstance(definition.get("name"), str)
        ]
        data_dir = self.data_dir_for(preferences)
        data: dict[str, Any] = {
            "app": {"name": "ProxyHunter Desktop", "data_dir": str(data_dir)},
            "logging": {"level": preferences.logging.level, "format": "console"},
            "database": {"url": _sqlite_url(data_dir / "proxyhunter.db")},
            # One limit for local imports and downloaded lists (the core default is 10 MiB).
            "http": {"max_response_bytes": MAX_IMPORT_BYTES},
            "collection": {
                "concurrency": preferences.collection.concurrency,
                "source_timeout": preferences.collection.source_timeout,
                **({"max_configs_per_source": max_configs_per_source} if max_configs_per_source else {}),
            },
            "testing": testing or {"throughput": {"enabled": False}},
            "publishing": {"output_dir": str(data_dir / "results")},
            "sources": sources + list(extra_sources or []),
        }
        if lab_loopback:  # local lab only: exempt this computer's loopback addresses, nothing else
            data["security"] = {"allowed_networks": [str(network) for network in LAB_NETWORKS]}
        try:
            return Settings.model_validate(data)
        except Exception as exc:
            raise ConfigurationError(f"invalid desktop configuration: {describe_exception(exc)}") from exc

    def apply_preferences(self, preferences: Preferences) -> None:
        """Use new preferences; reopens the database when the storage location changed."""
        self.preferences = preferences.model_copy(deep=True)
        self.settings = self.build_settings(self.preferences)
        if self.database_path != self._open_database_path:
            self.database.dispose()
            self.relocated_from = adopt_legacy_database(self.database_path)
            self.restore_recovery = self._recover_restore(self.database_path)
            self._open_database()
            return
        self.pipeline = CollectionPipeline(self.settings, database=self.database, registry=self.registry)
        self.pipeline.sync_sources()

    def close(self) -> None:
        self.database.dispose()

    # ------------------------------------------------------------ backup/restore

    def _checkpoint(self) -> None:
        with contextlib.suppress(Exception), self.database.engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")

    def backup_database(self, destination: Path) -> BackupInfo:
        """Write a verified copy of the database to ``destination``."""
        self._checkpoint()
        return create_backup(self.database_path, Path(destination))

    def restore_database(
        self,
        backup_file: Path,
        *,
        should_cancel: Callable[[], bool] | None = None,
        progress: Callable[[str], None] | None = None,
    ) -> tuple[BackupInfo, Path | None]:
        """Replace the database with a verified backup. Returns (info, safety copy of the old one).

        Steps (see :mod:`proxyhunter.desktop.backup`): stage and verify a standalone copy, swap it
        in under a journal, reopen and verify the record count, then drop the journal. Every
        failure puts the previous database back and raises :class:`BackupError`; cancellation is
        honoured only before the swap. :class:`RestoreUnresolvedError` means the files were kept
        for the recovery that runs at the next start.
        """
        report = progress or (lambda _text: None)
        database_file = self.database_path
        report("Checking and copying the backup\u2026")
        staged = stage_restore(Path(backup_file), database_file, should_cancel)
        if should_cancel is not None and should_cancel():  # last safe point: nothing replaced yet
            discard_staged(staged)
            raise BackupCancelled()
        report("Replacing the database\u2026")
        self._checkpoint()
        self._maintenance = True
        self.database.dispose()
        try:
            safety = install_staged(staged, database_file)
        except RestoreUnresolvedError:
            self._maintenance = False  # the guard still refuses to recreate the missing file
            raise
        except BackupError:
            self._maintenance = False
            self._open_database()  # the previous database is in place
            raise
        journal = {
            "staged_sha256": staged.sha256,
            "staged_size": staged.size_bytes,
            "expected_proxies": staged.info.proxies,
            "schema_version": staged.info.schema_version,
            "live_existed": safety is not None,
            "source_name": staged.info.path.name,
        }
        self._maintenance = False
        report("Verifying the restored database\u2026")
        try:
            self._open_database()  # migrates an older schema forward
            restored, restored_digest = self._count_proxies(), self._fingerprint_digest()
            if restored != staged.info.proxies:
                raise BackupError(
                    f"the restored database contains {restored:,} configurations, "
                    f"{staged.info.proxies:,} were expected"
                )
            if restored_digest != staged.info.fingerprints_sha256:
                raise BackupError("the restored configurations differ from the ones in the backup")
        except Exception as exc:
            log.error("desktop.restore_verification_failed", exc_info=exc)
            with contextlib.suppress(Exception):
                self.database.dispose()
            self._maintenance = True
            kept = roll_back_installed(database_file, safety, journal)  # may raise RestoreUnresolvedError
            self._maintenance = False
            self._open_database()
            reason = str(exc) if isinstance(exc, BackupError) else describe_exception(exc)
            raise BackupError(
                f"The restored database could not be opened or verified ({reason}). Your previous "
                f"database was put back; the restored copy was kept as {kept.name}."
            ) from None
        finish_restore(database_file)
        log.info(
            "desktop.restore_completed proxies=%s safety=%s",
            staged.info.proxies,
            safety.name if safety else "-",
        )
        return staged.info, safety

    def _count_proxies(self) -> int:
        with self.database.engine.connect() as connection:
            return int(connection.exec_driver_sql("SELECT count(*) FROM proxies").scalar_one())

    def _fingerprint_digest(self) -> str:
        with self.database.engine.connect() as connection:
            return fingerprint_digest(connection)

    def mark_interrupted_runs(self) -> int:
        """Close runs left ``running`` by a crash or forced exit (only one instance runs at a time)."""
        with self.database.session() as session:
            result = session.execute(
                update(RunRecord)
                .where(RunRecord.status == "running")
                .values(status="interrupted", finished_at=utcnow())
            )
            return int(getattr(result, "rowcount", 0) or 0)

    def clear_data(self) -> Path | None:
        """Start with an empty database. The previous one is kept as ``proxyhunter.db.before-clear.bak``.

        Returns the backup path (``None`` when there was no database file).
        """
        database_file = self.database_path
        with contextlib.suppress(Exception), self.database.engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")  # fold the WAL into the file
        self.database.dispose()
        backup = database_file.with_name(database_file.name + ".before-clear.bak")
        kept: Path | None = None
        if database_file.exists():
            os.replace(database_file, backup)
            kept = backup
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(database_file) + suffix).unlink(missing_ok=True)
        self._open_database()
        return kept

    # ------------------------------------------------------------------- reads

    @property
    def repository(self) -> Any:
        return self.pipeline.repository

    def dashboard(self) -> DashboardData:
        stats = StatisticsService.for_settings(self.repository, self.settings).compute()
        totals = stats["totals"]
        offline = int(totals.get("offline", 0))
        invalid = int(totals.get("invalid", 0))
        expired = int(totals.get("expired", 0))
        return DashboardData(
            total=int(totals.get("discovered", 0)),
            verified=int(totals.get("working", 0)),
            reachable=int(totals.get("reachable", 0)),
            pending=int(totals.get("pending", 0)),
            failed=offline + invalid + expired,
            offline=offline,
            invalid=invalid,
            expired=expired,
            untestable=int(totals.get("untestable", 0)),
            average_latency_ms=stats.get("average_latency_ms"),
            protocols=list(stats.get("protocols") or []),
            last_collection_at=stats.get("last_collection_at"),
            last_test_at=stats.get("last_test_at"),
            recent_runs=self.repository.recent_runs(["collect", "test", "run"], limit=10),
            **self._source_health(),
        )

    def _source_health(self) -> dict[str, Any]:
        enabled = [source for source in self.sources() if source.enabled]
        _fetch, paused = self.collection_plan()
        failing = sorted(
            (
                (source.name, source.consecutive_failures, source.last_error or "unknown error")
                for source in enabled
                if source.consecutive_failures
            ),
            key=lambda item: -item[1],
        )
        never = sum(1 for source in enabled if source.last_fetch_at is None)
        return {
            "sources_enabled": len(enabled),
            "sources_ok": len(enabled) - len(failing) - never,
            "sources_never_fetched": never,
            "sources_paused": len(paused),
            "failing_sources": failing,
        }

    def query(self, proxy_filter: ProxyFilter) -> tuple[list[ProxyView], int]:
        views, total = self.repository.query(proxy_filter.to_query())
        return list(views), int(total)

    def select_all(self, proxy_filter: ProxyFilter, limit: int = MAX_EXPORT_ITEMS) -> list[ProxyView]:
        """Every configuration matching ``proxy_filter`` (paged reads, capped at ``limit``)."""
        page = 5000
        views: list[ProxyView] = []
        offset = 0
        while len(views) < limit:
            batch_filter = ProxyFilter(
                search=proxy_filter.search,
                protocol=proxy_filter.protocol,
                status=proxy_filter.status,
                min_score=proxy_filter.min_score,
                sort=proxy_filter.sort,
                descending=proxy_filter.descending,
                offset=offset,
                limit=min(page, limit - len(views)),
            )
            batch, _total = self.query(batch_filter)
            views.extend(batch)
            if len(batch) < batch_filter.limit:
                break
            offset += len(batch)
        return views

    def last_validation(self) -> dict[str, Any] | None:
        """Details of the most recent finished validation run (counts only, no endpoints)."""
        run = self.repository.last_run(["test"])
        return dict(run["details"]) if run else None

    def proxy_history(self, fingerprint: str) -> list[dict[str, Any]]:
        return list(self.repository.proxy_history(fingerprint, limit=50))

    def sources(self) -> list[SourceInfo]:
        rows = {row["name"]: row for row in self.repository.source_rows()}
        result: list[SourceInfo] = []
        for definition in self.settings.sources:
            row = rows.get(definition.name, {})
            result.append(
                SourceInfo(
                    name=definition.name,
                    type=definition.type,
                    enabled=definition.enabled,
                    trust=definition.trust.value,
                    location=definition.repo or definition.channel or "",
                    configs=int(row.get("configs", 0) or 0),
                    verified=int(row.get("working", 0) or 0),
                    last_fetch_at=row.get("last_fetch_at"),
                    last_success_at=row.get("last_success_at"),
                    last_error=row.get("last_error"),
                    consecutive_failures=int(row.get("consecutive_failures", 0) or 0),
                )
            )
        return result

    # -------------------------------------------------------------- collection

    async def collect(self, on_source: Callable[[SourceProgress], None] | None = None) -> CollectSummary:
        """Fetch every enabled public source through the core collector."""
        if not self.settings.enabled_sources():
            raise ConfigurationError("No sources are enabled. Enable at least one source.")
        fetch, paused = self.collection_plan()
        if not fetch:
            until = min(paused.values())
            raise ConfigurationError(
                "Every enabled source is paused after repeated failures (the first resumes at "
                f"{until.astimezone():%Y-%m-%d %H:%M}). "
                "Check your internet connection or enable other sources."
            )
        total = len(fetch)
        finished = 0

        def report(result: SourceRunResult) -> None:
            nonlocal finished
            finished += 1
            if on_source is not None:
                on_source(
                    SourceProgress(result.name, result.ok, result.configs, result.error, finished, total)
                )

        collector = Collector(self.settings, self.registry, on_source_finished=report)
        return await self.pipeline.collect(collector)

    def collection_plan(self) -> tuple[list[str], dict[str, datetime]]:
        """Enabled sources that a collection fetches now, and those paused after repeated failures.

        Mirrors the core pipeline's cooldown rule so progress totals match the work done.
        """
        cooldown = SourceCooldown.from_settings(self.settings.collection)
        state = self.repository.source_fetch_state()
        now = utcnow()
        fetch: list[str] = []
        paused: dict[str, datetime] = {}
        for definition in self.settings.enabled_sources():
            failures, last_fetch = state.get(definition.name, (0, None))
            until = cooldown.active_until(failures, last_fetch, now)
            if until is None:
                fetch.append(definition.name)
            else:
                paused[definition.name] = until
        return fetch, paused

    async def import_file(self, path: Path) -> CollectSummary:
        """Import share links from a local text, Base64, Clash, sing-box or JSON file."""
        file_path = await asyncio.to_thread(_checked_import_path, Path(path))
        name = _import_source_name(file_path)
        definition = {
            "name": name,
            "type": "file",
            "path": str(file_path),
            "private": True,  # local paths are never disclosed; imports are never published
            "publish": False,
            "trust": "community",
            "max_configs": MAX_IMPORT_CONFIGS,
        }
        settings = self.build_settings(
            self.preferences,
            extra_sources=[definition],
            max_configs_per_source=MAX_IMPORT_CONFIGS,
            lab_loopback=self.preferences.validation.lab_mode,  # own local servers stay testable
        )
        pipeline = CollectionPipeline(settings, database=self.database, registry=self.registry)
        finished: list[SourceRunResult] = []
        collector = Collector(settings, self.registry, on_source_finished=finished.append)
        summary = await pipeline.collect(collector, only=[name])
        self.last_import = finished[0] if finished else None
        if summary.failed_sources:
            # Imports are "private" sources, so the core hides error details; the file is the
            # user's own, so explain the likely causes instead of an opaque error class.
            raise ConfigurationError(
                f"{file_path.name} could not be read. Check that the file still exists, is not locked "
                "by another program, is readable by your account and is at most "
                f"{MAX_IMPORT_BYTES // (1024 * 1024)} MiB."
            )
        if summary.discovered == 0:
            raise ConfigurationError(
                f"No supported share links were found in {file_path.name}. Supported: vmess, vless, "
                "trojan, ss, socks5, http(s) and Telegram proxy links, as plain text, Base64, Clash, "
                "sing-box or JSON."
            )
        return summary

    # -------------------------------------------------------------- validation

    def validation_scope(self) -> AuthorizedScope:
        """The user's authorized scope, or :class:`ScopeError` explaining why testing is disabled."""
        validation = self.preferences.validation
        if validation.lab_mode:
            return lab_scope(validation.test_url, expected_status=validation.expected_status)
        return parse_scope(
            validation.authorized_endpoints,
            validation.test_url,
            confirmed=validation.authorization_confirmed,
            expected_status=validation.expected_status,
        )

    def plan_validation(self, protocols: list[Protocol] | None = None) -> ValidationPlan:
        """Select stored configurations inside the authorized scope (no network access)."""
        scope = self.validation_scope()
        testing = self.settings.testing
        candidates = self.repository.select_for_testing(
            limit=MAX_EXPORT_ITEMS,
            retest_working_after=timedelta(minutes=testing.retest_working_after_minutes),
            offline_backoff=timedelta(minutes=testing.offline_backoff_minutes),
            offline_backoff_max=timedelta(hours=testing.offline_backoff_max_hours),
            protocols=protocols,
            working_share=testing.working_retest_share,
        )
        in_scope = [candidate for candidate in candidates if scope.allows_host(candidate.host)]
        if scope.lab:  # never let a public list point the tester at services on this computer
            in_scope = [candidate for candidate in in_scope if self._only_locally_imported(candidate)]
        limit = self.preferences.validation.max_tests_per_run
        return ValidationPlan(
            scope=scope,
            candidates=in_scope[:limit],
            eligible=len(in_scope),
            out_of_scope=len(candidates) - len(in_scope),
        )

    def _only_locally_imported(self, candidate: TestCandidate) -> bool:
        view = self.repository.get(candidate.fingerprint)
        return bool(
            view is not None
            and view.sources
            and all(source.private and source.name.startswith(IMPORT_PREFIX) for source in view.sources)
        )

    def testing_settings(self, scope: AuthorizedScope) -> dict[str, Any]:
        validation = self.preferences.validation
        return {
            "concurrency": validation.concurrency,
            "per_ip_concurrency": 2,
            "connections_per_second": 10.0,
            "connect_timeout": validation.connect_timeout,
            "attempts": validation.attempts,
            "max_tests_per_run": validation.max_tests_per_run,
            "max_runtime_seconds": 900.0,
            "tunnel_test": True,
            "test_url": scope.test_url,
            "expected_status": list(scope.expected_status),
            "throughput": {"enabled": False},
            "telegram": {"allow_dc_checks": validation.allow_telegram_dc_checks},
            "tls_verify": "config" if validation.honor_allow_insecure else "always",
            "policy": {"endpoint_allowlist": scope.rules, "literal_endpoints_only": scope.ip_only},
        }

    async def validate(
        self,
        plan: ValidationPlan,
        on_progress: Callable[[int, int], None] | None = None,
    ) -> TestSummary:
        """Actively test ``plan.candidates`` with the scoped core tester."""
        if not plan.candidates:
            raise ScopeError("No stored configuration is inside the authorized scope.")
        settings = self.build_settings(
            self.preferences, testing=self.testing_settings(plan.scope), lab_loopback=plan.scope.lab
        )
        pipeline = Pipeline(settings, database=self.database, registry=self.registry)
        return await pipeline.test(candidates=plan.candidates, on_progress=on_progress)

    # ------------------------------------------------------------------ export

    def export(
        self,
        proxy_filter: ProxyFilter,
        fmt: ExportFormat,
        destination: Path,
        *,
        include_credentials: bool = False,
    ) -> ExportResult:
        views = self.select_all(proxy_filter)
        return self.exporter.export(
            views,
            fmt,
            destination,
            include_credentials=include_credentials,
            description=proxy_filter.describe(),
        )

    def export_views(
        self,
        views: list[ProxyView],
        fmt: ExportFormat,
        destination: Path,
        *,
        include_credentials: bool = False,
    ) -> ExportResult:
        """Export exactly ``views`` (e.g. the rows selected in the table)."""
        return self.exporter.export(
            views,
            fmt,
            destination,
            include_credentials=include_credentials,
            description=f"{len(views)} selected configuration(s)",
        )

    @staticmethod
    def versions() -> dict[str, str]:
        from proxyhunter.desktop import __version__ as desktop_version

        return {"desktop": desktop_version, "core": CORE_VERSION}
