"""Main window: navigation, background-job coordination and page wiring."""

from __future__ import annotations

import asyncio
import functools
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import QByteArray, QSize, Qt, QTimer, QUrl
from PySide6.QtGui import (
    QAction,
    QActionGroup,
    QCloseEvent,
    QDesktopServices,
    QGuiApplication,
    QIcon,
    QKeySequence,
    QResizeEvent,
)
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from proxyhunter.core.pipeline import CollectSummary, TestSummary
from proxyhunter.database.repository import ProxyView
from proxyhunter.desktop import APP_NAME
from proxyhunter.desktop.backup import (
    BackupError,
    BackupInfo,
    default_backup_name,
    inspect_database_file,
    validate_restore_source,
)
from proxyhunter.desktop.diagnostics import Diagnostics, collect_diagnostics
from proxyhunter.desktop.exporter import ExportResult, default_filename
from proxyhunter.desktop.jobs import Job, JobManager, user_message
from proxyhunter.desktop.paths import AppPaths, icon_file
from proxyhunter.desktop.preferences import Preferences, PreferencesStore
from proxyhunter.desktop.scope import ScopeError, lab_scope, parse_scope
from proxyhunter.desktop.service import (
    MAX_IMPORT_CONFIGS,
    DesktopService,
    ProxyFilter,
    SourceProgress,
    ValidationPlan,
)
from proxyhunter.desktop.ui.about import AboutPage
from proxyhunter.desktop.ui.collect import CollectPage
from proxyhunter.desktop.ui.dashboard import DashboardPage
from proxyhunter.desktop.ui.diagnostics import DiagnosticsDialog
from proxyhunter.desktop.ui.dialogs import confirm, show_error, show_info
from proxyhunter.desktop.ui.export import ExportPage
from proxyhunter.desktop.ui.icons import ICON_SIZE, icon
from proxyhunter.desktop.ui.proxies import ProxiesPage
from proxyhunter.desktop.ui.settings import SettingsPage
from proxyhunter.desktop.ui.theme import COLORS, apply_theme
from proxyhunter.desktop.ui.toast import Toast
from proxyhunter.desktop.ui.validation import ValidationPage
from proxyhunter.sources.collector import SourceRunResult

log = logging.getLogger("proxyhunter.desktop.ui")
SILENT = object()  # returned by a job's success handler that reports its result itself
PAGES = ("Dashboard", "Collect", "Proxies", "Validation", "Export", "Settings", "About")
NAV_TIPS = {
    "Dashboard": "Live figures from the local database",
    "Collect": "Fetch public sources or import a file",
    "Proxies": "Search, filter and inspect stored configurations",
    "Validation": "Test configurations inside your authorized scope",
    "Export": "Write verified local files",
    "Settings": "Collection, validation, storage, logging and appearance",
    "About": "Version, data folder and license",
}
PAGE_ICONS = ("dashboard", "collect", "proxies", "validation", "export", "settings", "about")
PROJECT_URL = "https://github.com/Abolfazlrwm/ProxyHunter"
LINKS = {
    "guide": f"{PROJECT_URL}/blob/develop/docs/desktop.md",
    "guide_fa": f"{PROJECT_URL}/blob/develop/docs/fa/desktop.md",
    "issue": f"{PROJECT_URL}/issues/new/choose",
    "releases": f"{PROJECT_URL}/releases",
    "security": f"{PROJECT_URL}/security/policy",
}


def collection_outcome(summary: CollectSummary) -> tuple[str, str]:
    """Toast text and severity that reflect what a collection actually achieved."""
    ok = summary.sources - summary.failed_sources
    if summary.sources and ok == 0:
        return (
            f"Collection failed: none of the {summary.sources} source(s) could be fetched. "
            "Check your internet connection.",
            "error",
        )
    truncated = (
        f" {len(summary.truncated)} source(s) exceeded the size limit and were cut short "
        f"({', '.join(summary.truncated[:3])})."
        if summary.truncated
        else ""
    )
    if summary.failed_sources:
        return (
            f"Collection finished with problems: {summary.discovered:,} configurations; "
            f"{summary.failed_sources} of {summary.sources} source(s) failed.{truncated}",
            "warning",
        )
    if summary.truncated:
        return (
            f"Collection finished: {summary.discovered:,} configurations, but "
            f"{len(summary.truncated)} source(s) exceeded the size limit and were cut short "
            f"({', '.join(summary.truncated[:3])}).",
            "warning",
        )
    if summary.discovered == 0:
        return "Collection finished, but the sources returned no configurations.", "info"
    return f"Collection finished: {summary.discovered:,} configurations.", "success"


def import_truncation_message(name: str, summary: CollectSummary, source: SourceRunResult | None) -> str:
    """Why an import stopped early: the configuration limit, or the parser's work limit."""
    stored = f"{summary.discovered:,} configurations from {name} were stored"
    if source is not None and source.configs >= MAX_IMPORT_CONFIGS:
        return (
            f"Import stopped at the limit of {MAX_IMPORT_CONFIGS:,} configurations per file: {stored}. "
            "Split the file to import the rest."
        )
    return (
        f"Import stopped early: {stored}. The file contains so many invalid, unsupported or repeated "
        "entries that ProxyHunter stopped reading it (a safety limit on parsing work, not the "
        f"{MAX_IMPORT_CONFIGS:,}-configuration limit). Remove the invalid lines or split the file."
    )


class MainWindow(QMainWindow):
    def __init__(
        self,
        service: DesktopService,
        store: PreferencesStore,
        paths: AppPaths,
        *,
        on_preferences_changed: Callable[[Preferences], None] | None = None,
    ) -> None:
        super().__init__()
        self.service = service
        self.store = store
        self.paths = paths
        self.on_preferences_changed = on_preferences_changed
        self.jobs = JobManager(self)
        self.validation_plan: ValidationPlan | None = None
        self.theme = "light"
        self._closing = False
        self.setWindowTitle(APP_NAME)
        icon = icon_file()
        if icon is not None:
            self.setWindowIcon(QIcon(str(icon)))
        self.setMinimumSize(QSize(900, 560))
        screen = QGuiApplication.primaryScreen()
        if screen is not None:  # fit small / high-DPI laptop screens (e.g. 1366x768 at 125 %)
            available = screen.availableGeometry()
            self.resize(min(1240, int(available.width() * 0.92)), min(820, int(available.height() * 0.9)))
        else:
            self.resize(1240, 820)

        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        sidebar = QWidget()
        sidebar.setFixedWidth(210)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        brand = QLabel("ProxyHunter")
        brand.setObjectName("Brand")
        versions = service.versions()
        brand_sub = QLabel(f"Desktop {versions['desktop']}")
        brand_sub.setObjectName("BrandSub")
        self.nav = QListWidget()
        self.nav.setObjectName("NavList")
        self.nav.setIconSize(ICON_SIZE)
        self.nav.setAccessibleName("Main navigation")
        self.nav.setAccessibleDescription("Pages: " + ", ".join(PAGES))
        for index, name in enumerate(PAGES):
            item = QListWidgetItem(name, self.nav)
            item.setToolTip(f"{NAV_TIPS[name]} (Ctrl+{index + 1})")
        sidebar_layout.addWidget(brand)
        sidebar_layout.addWidget(brand_sub)
        sidebar_layout.addWidget(self.nav, 1)
        root.addWidget(sidebar)

        self.stack = QStackedWidget()
        self.dashboard = DashboardPage()
        self.collect = CollectPage()
        self.proxies = ProxiesPage()
        self.validation = ValidationPage()
        self.export = ExportPage()
        self.settings = SettingsPage()
        self.about = AboutPage(versions, str(service.data_dir))
        for page in (
            self.dashboard,
            self.collect,
            self.proxies,
            self.validation,
            self.export,
            self.settings,
            self.about,
        ):
            self.stack.addWidget(page)
        root.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.nav.currentRowChanged.connect(self._on_navigate)

        self.status_label = QLabel("Ready")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.busy_bar = QProgressBar()
        self.busy_bar.setRange(0, 0)
        self.busy_bar.setMaximumWidth(160)
        self.busy_bar.setVisible(False)
        self.cancel_button = QPushButton("Cancel task")
        self.cancel_button.setVisible(False)
        self.db_label = QLabel("")
        self.db_label.setObjectName("Muted")
        self.statusBar().addWidget(self.status_label, 1)
        self.statusBar().addPermanentWidget(self.db_label)
        self.statusBar().addPermanentWidget(self.busy_bar)
        self.statusBar().addPermanentWidget(self.cancel_button)
        self.toast = Toast(central)
        self._build_menus()
        self.set_theme("light")

        self._connect()
        self.settings.load(service.preferences)
        self.export.set_folder(service.export_dir)
        self.nav.setCurrentRow(0)
        self.refresh_timer = QTimer(self)
        self.refresh_timer.setInterval(60_000)
        self.refresh_timer.timeout.connect(self._periodic_refresh)
        self.refresh_timer.start()
        self.refresh_all()

    # ------------------------------------------------------------------ wiring

    def _connect(self) -> None:
        self.cancel_button.clicked.connect(self.cancel_job)
        self.jobs.busy_changed.connect(self._on_busy_changed)
        self.jobs.job_finished.connect(self._after_job)
        self.dashboard.refresh_button.clicked.connect(self.refresh_all)
        self.dashboard.collect_requested.connect(self.start_collection)
        self.dashboard.sources_requested.connect(lambda: self.go_to("Collect"))
        self.dashboard.import_requested.connect(self.import_file)
        self.dashboard.export_requested.connect(self.show_verified_export)
        self.collect.start_requested.connect(self.start_collection)
        self.collect.stop_requested.connect(self.cancel_job)
        self.collect.import_requested.connect(self.import_file)
        self.collect.source_toggled.connect(self.toggle_source)
        self.proxies.filter_changed.connect(self.refresh_proxies)
        self.proxies.table.selectionModel().selectionChanged.connect(
            lambda _selected, _deselected: self._show_selected_details()
        )
        self.proxies.copy_link_requested.connect(self.copy_share_link)
        self.proxies.export_selected_requested.connect(self.show_selected_export)
        self.validation.start_requested.connect(self.start_validation)
        self.validation.stop_requested.connect(self.cancel_job)
        self.validation.open_settings_requested.connect(
            lambda: self.nav.setCurrentRow(PAGES.index("Settings"))
        )
        self.export.export_requested.connect(self.start_export)
        self.export.open_folder_requested.connect(self.open_export_folder)
        self.settings.save_requested.connect(self.save_settings)
        self.settings.open_logs_requested.connect(lambda: self._open_folder(self.paths.logs_dir))
        self.settings.clear_data_requested.connect(self.clear_data)
        self.settings.backup_requested.connect(self.backup_database)
        self.settings.restore_requested.connect(self.restore_database)
        self.settings.diagnostics_requested.connect(self.show_diagnostics)

    def _on_navigate(self, row: int) -> None:
        self.stack.setCurrentIndex(row)
        if PAGES[row] == "Validation":
            self.refresh_validation_plan()

    def set_theme(self, theme: str) -> None:
        self.theme = theme
        colors = COLORS[theme]
        self.proxies.model.theme = theme
        self.proxies.model.layoutChanged.emit()
        self.dashboard.set_theme_colors(colors["text"], colors["muted"], colors["border"])
        for row, name in enumerate(PAGE_ICONS):
            item = self.nav.item(row)
            if item is not None:
                item.setIcon(icon(name, colors["muted"]))
        for action in getattr(self, "theme_actions", {}).values():
            action.setChecked(action.data() == self.service.preferences.appearance.theme)

    # ------------------------------------------------------------------- menus

    def _action(self, menu: Any, text: str, slot: Callable[[], Any], shortcut: str | None = None) -> QAction:
        action = QAction(text, self)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(lambda _checked=False: slot())
        menu.addAction(action)
        return action

    def _build_menus(self) -> None:
        bar = self.menuBar()
        file_menu = bar.addMenu("&File")
        self._action(file_menu, "Import file\u2026", self.import_file, "Ctrl+I")
        self._action(file_menu, "Export\u2026", lambda: self.go_to("Export"), "Ctrl+E")
        file_menu.addSeparator()
        self._action(file_menu, "Back up database\u2026", self.backup_database)
        self._action(file_menu, "Restore from backup\u2026", self.restore_database)
        file_menu.addSeparator()
        self._action(file_menu, "Open data folder", lambda: self._open_folder(self.service.data_dir))
        self._action(file_menu, "Open export folder", self.open_export_folder)
        self._action(file_menu, "Open log folder", lambda: self._open_folder(self.paths.logs_dir))
        file_menu.addSeparator()
        self._action(file_menu, "Quit", self.close, "Ctrl+Q")

        view_menu = bar.addMenu("&View")
        for index, name in enumerate(PAGES):
            self._action(view_menu, name, functools.partial(self.go_to, name), f"Ctrl+{index + 1}")
        view_menu.addSeparator()
        self._action(view_menu, "Refresh", self.refresh_all, "F5")
        self._action(view_menu, "Search configurations", self.focus_search, "Ctrl+F")
        theme_menu = view_menu.addMenu("Theme")
        group = QActionGroup(self)
        self.theme_actions: dict[str, QAction] = {}
        for value, label in (("system", "Follow Windows"), ("light", "Light"), ("dark", "Dark")):
            action = QAction(label, self, checkable=True)
            action.setData(value)
            action.setChecked(self.service.preferences.appearance.theme == value)
            action.triggered.connect(lambda _checked=False, choice=value: self.change_theme(choice))
            group.addAction(action)
            theme_menu.addAction(action)
            self.theme_actions[value] = action

        tasks_menu = bar.addMenu("&Tasks")
        self._action(tasks_menu, "Start collection", self.start_collection, "Ctrl+R")
        self._action(tasks_menu, "Start validation", self.start_validation, "Ctrl+T")
        self._action(tasks_menu, "Cancel running task", self.cancel_job, "Ctrl+.")

        help_menu = bar.addMenu("&Help")
        self._action(help_menu, "User guide", lambda: self.open_link("guide"), "F1")
        self._action(
            help_menu,
            "\u0631\u0627\u0647\u0646\u0645\u0627\u06cc \u0641\u0627\u0631\u0633\u06cc (Persian guide)",
            lambda: self.open_link("guide_fa"),
        )
        self._action(help_menu, "Report a problem\u2026", lambda: self.open_link("issue"))
        self._action(help_menu, "Check for updates\u2026", lambda: self.open_link("releases"))
        self._action(help_menu, "Security policy", lambda: self.open_link("security"))
        help_menu.addSeparator()
        self._action(help_menu, "Diagnostics\u2026", self.show_diagnostics, "Ctrl+Shift+D")
        help_menu.addSeparator()
        self._action(help_menu, "Show welcome screen", lambda: self.show_welcome(force=True))
        self._action(help_menu, "About ProxyHunter Desktop", lambda: self.go_to("About"))

    def bring_to_front(self) -> None:
        """Show and focus the window (used when the app is launched a second time)."""
        if self.isMinimized():
            self.showNormal()
        self.show()
        self.raise_()
        self.activateWindow()

    def go_to(self, page: str) -> None:
        self.nav.setCurrentRow(PAGES.index(page))

    def focus_search(self) -> None:
        self.go_to("Proxies")
        self.proxies.search.setFocus()
        self.proxies.search.selectAll()

    def open_link(self, key: str) -> None:
        """Open a project page in the browser (the app itself never contacts these sites)."""
        QDesktopServices.openUrl(QUrl(LINKS[key]))

    def show_selected_export(self) -> None:
        self.export.set_selected_count(len(self.proxies.selected_views()))
        if self.export.selected_count:
            self.export.selected_button.setChecked(True)
        self.go_to("Export")

    def show_verified_export(self) -> None:
        self.export.selection_group.button(0).setChecked(True)
        self.go_to("Export")

    def change_theme(self, theme: str) -> None:
        preferences = self.service.preferences.model_copy(deep=True)
        preferences.appearance.theme = theme  # type: ignore[assignment]
        self._persist(preferences)

    def notify(self, text: str, kind: str = "info") -> None:
        self.toast.show_message(text, kind)

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        if self.toast.isVisible():
            self.toast.reposition()

    # ----------------------------------------------------------------- welcome

    def show_welcome(self, *, force: bool = False) -> bool:
        """Show the welcome dialog on first run (or when requested). Returns ``True`` if shown."""
        if not force and self.service.preferences.interface.welcome_shown:
            return False
        from proxyhunter.desktop.ui.welcome import WelcomeDialog

        dialog = WelcomeDialog(self)
        dialog.exec()
        if dialog.dont_show.isChecked() != self.service.preferences.interface.welcome_shown:
            preferences = self.service.preferences.model_copy(deep=True)
            preferences.interface.welcome_shown = dialog.dont_show.isChecked()
            self._persist(preferences)
        return True

    # ----------------------------------------------------------------- refresh

    def _guard(self, action: str, function: Callable[[], Any]) -> Any:
        try:
            return function()
        except Exception as exc:
            log.error("ui.refresh_failed action=%s", action, exc_info=exc)
            self.status_label.setText(f"Could not {action}: {user_message(exc)}")
            return None

    def refresh_all(self) -> None:
        self._guard("load the dashboard", self._refresh_dashboard)
        self._guard("load sources", lambda: self.collect.set_sources(self.service.sources()))
        self.refresh_proxies()
        self.refresh_validation_plan()

    def _refresh_dashboard(self) -> None:
        data = self.service.dashboard()
        self.dashboard.update_data(data)
        try:
            size = self.service.database_path.stat().st_size / 1_048_576
        except OSError:
            size = 0.0
        self.db_label.setText(f"{data.total:,} configurations \u00b7 database {size:.1f} MB")

    def _periodic_refresh(self) -> None:
        if not self.jobs.busy and self.isVisible():
            self._guard("load the dashboard", self._refresh_dashboard)

    def refresh_proxies(self) -> None:
        def load() -> None:
            rows, total = self.service.query(self.proxies.current_filter())
            self.proxies.set_results(rows, total)
            self.export.set_selected_count(0)  # a reload clears the table selection

        self._guard("load configurations", load)

    def refresh_validation_plan(self) -> None:
        if self.jobs.busy:
            return
        if not self.validation.has_result:
            self._guard(
                "load the last validation", lambda: self.validation.show_last(self.service.last_validation())
            )
        try:
            self.validation_plan = self.service.plan_validation()
            self.validation.set_scope_state(self.validation_plan, None)
        except ScopeError as exc:
            self.validation_plan = None
            self.validation.set_scope_state(None, str(exc))
        except Exception as exc:
            log.error("ui.plan_failed", exc_info=exc)
            self.validation_plan = None
            self.validation.set_scope_state(None, user_message(exc))

    def _show_selected_details(self) -> None:
        self.export.set_selected_count(len(self.proxies.selected_views()))
        view = self.proxies.selected_view()
        if view is None:
            return
        history = self._guard("load history", lambda: self.service.proxy_history(view.fingerprint)) or []
        self.proxies.show_details(view, history)

    # -------------------------------------------------------------------- jobs

    def _on_busy_changed(self, busy: bool) -> None:
        job = self.jobs.current
        title = job.title if job is not None else ""
        self.busy_bar.setVisible(busy)
        self.cancel_button.setVisible(busy and title in ("Collection", "Validation", "Import"))
        self.cancel_button.setEnabled(True)
        self.collect.set_running(busy, collecting=title in ("Collection", "Import"))
        self.validation.set_running(busy, validating=title == "Validation")
        self.export.set_running(busy)
        self.settings.save_button.setEnabled(not busy)
        self.settings.clear_button.setEnabled(not busy)
        self.settings.backup_button.setEnabled(not busy)
        self.settings.restore_button.setEnabled(not busy)
        self.dashboard.set_task_status(f"{title.lower()} running" if busy else "idle")
        if busy:
            self.status_label.setText(f"{title} in progress\u2026")

    def _run(self, job: Job, on_success: Callable[[Any], Any], label: str) -> None:
        def succeeded(result: Any) -> None:
            outcome = on_success(result)
            if self._closing or outcome is SILENT:
                return
            if isinstance(outcome, tuple):  # (message, kind) chosen from the actual result
                self.notify(str(outcome[0]), str(outcome[1]))
            else:
                self.notify(self.status_label.text() or f"{label} finished.", "success")

        def failed(message: str) -> None:
            self.status_label.setText(f"{label} failed.")
            if not self._closing:
                self.notify(f"{label} failed.", "error")
                show_error(self, f"{label} failed", message)

        def cancelled() -> None:
            self.status_label.setText(f"{label} cancelled. Results gathered so far were kept.")
            if not self._closing:
                self.notify(f"{label} cancelled.", "warning")

        job.succeeded.connect(succeeded)
        job.failed.connect(failed)
        job.cancelled.connect(cancelled)
        if not self.jobs.start(job):
            show_info(self, APP_NAME, "Another task is still running. Wait for it to finish or cancel it.")

    def _after_job(self, _job: object = None) -> None:
        if not self._closing:
            self.refresh_all()

    def _ensure_idle(self) -> bool:
        """Refuse to start a second task (and never touch the running task's progress UI)."""
        if self.jobs.busy:
            title = self.jobs.current.title if self.jobs.current is not None else "A task"
            self.notify(f"{title} is still running. Wait for it to finish or cancel it first.", "warning")
            return False
        return True

    def cancel_job(self) -> None:
        if self.jobs.busy:
            job = self.jobs.current
            self.jobs.cancel()
            self.cancel_button.setEnabled(False)
            if job is not None and not job.interruptible:
                self.status_label.setText("Stopping at the next safe point\u2026")
            else:
                self.status_label.setText("Stopping\u2026")

    # -------------------------------------------------------------- collection

    def start_collection(self) -> None:
        if not self._ensure_idle():
            return
        if not self.service.settings.enabled_sources():
            show_error(self, "Collection", "No sources are enabled. Tick at least one source.")
            return
        fetch, paused = self.service.collection_plan()
        if not fetch:
            show_error(
                self,
                "Collection",
                "Every enabled source is paused after repeated failures. Check your internet connection, "
                "or wait until the pause ends (shown on the Collect page).",
            )
            return
        self.collect.begin(len(fetch))
        if paused:
            self.collect.add_activity(
                f"\u23f8 {len(paused)} source(s) paused after repeated failures: {', '.join(sorted(paused))}"
            )
        job = Job("Collection", lambda progress: self.service.collect(on_source=progress), self)
        job.progress.connect(self._on_source_progress)

        def done(summary: CollectSummary) -> tuple[str, str]:
            self.collect.finish("Collection finished.", summary)
            self.status_label.setText(f"Collection finished: {summary.discovered:,} configurations.")
            return collection_outcome(summary)

        job.cancelled.connect(
            lambda: self.collect.finish("Collection cancelled. Nothing was stored from this run.")
        )
        job.failed.connect(lambda message: self.collect.finish(f"Collection failed: {message}"))
        self._run(job, done, "Collection")

    def _on_source_progress(self, progress: object) -> None:
        if isinstance(progress, SourceProgress):
            self.collect.source_finished(progress)

    def import_file(self) -> None:
        if not self._ensure_idle():
            return
        path, _filter = QFileDialog.getOpenFileName(
            self,
            "Import configurations",
            str(Path.home()),
            "Configuration lists (*.txt *.json *.yaml *.yml *.conf);;All files (*)",
        )
        if not path:
            return
        file_path = Path(path)
        self.collect.begin(0, f"Importing {file_path.name}")
        job = Job("Import", lambda _progress: self.service.import_file(file_path), self)

        def done(summary: CollectSummary) -> tuple[str, str]:
            self.collect.finish(f"Imported {file_path.name}.", summary)
            self.status_label.setText(f"Import finished: {summary.discovered:,} configurations.")
            if summary.truncated:
                return import_truncation_message(file_path.name, summary, self.service.last_import), "warning"
            return f"Imported {summary.discovered:,} configurations from {file_path.name}.", "success"

        job.cancelled.connect(lambda: self.collect.finish("Import cancelled."))
        job.failed.connect(lambda message: self.collect.finish(f"Import failed: {message}"))
        self._run(job, done, "Import")

    def toggle_source(self, name: str, enabled: bool) -> None:
        if self.jobs.busy:
            return
        preferences = self.service.preferences.model_copy(deep=True)
        disabled = set(preferences.collection.disabled_sources)
        if enabled:
            disabled.discard(name)
        else:
            disabled.add(name)
        preferences.collection.disabled_sources = sorted(disabled)
        self._persist(preferences)

    # -------------------------------------------------------------- validation

    def start_validation(self) -> None:
        if not self._ensure_idle():
            return
        self.refresh_validation_plan()
        plan = self.validation_plan
        if plan is None or not plan.candidates:
            show_info(self, "Validation", "There is nothing to test inside the authorized scope.")
            return
        count = len(plan.candidates)
        if not confirm(
            self,
            "Start validation",
            f"Test {count:,} stored configuration(s) inside your authorized scope?\n\n"
            f"This contacts up to {count:,} server(s) and sends test requests to the configured test URL "
            "through them. Endpoints outside the scope are never contacted.",
            accept="Start",
        ):
            return
        self.validation.begin(count)
        job = Job(
            "Validation",
            lambda progress: self.service.validate(
                plan, on_progress=lambda done, total: progress((done, total))
            ),
            self,
        )
        job.progress.connect(self._on_validation_progress)

        def done(summary: TestSummary) -> tuple[str, str]:
            self.validation.finish("Validation finished.", summary)
            self.status_label.setText(f"Validation finished: {summary.working:,} verified end-to-end.")
            if summary.working:
                return f"Validation finished: {summary.working:,} verified end-to-end.", "success"
            return (
                f"Validation finished: none of {summary.tested:,} tested configuration(s) "
                "passed the end-to-end check.",
                "info",
            )

        job.cancelled.connect(
            lambda: self.validation.finish("Validation cancelled; finished results were saved.")
        )
        job.failed.connect(lambda message: self.validation.finish(f"Validation failed: {message}"))
        self._run(job, done, "Validation")

    def _on_validation_progress(self, value: object) -> None:
        if isinstance(value, tuple) and len(value) == 2:
            self.validation.update_progress(int(value[0]), int(value[1]))

    # ------------------------------------------------------------------ export

    def export_filter(self) -> ProxyFilter:
        selection = self.export.selection
        if selection == "verified":
            return ProxyFilter(status="verified")
        if selection == "filter":
            return self.proxies.current_filter(paged=False)
        return ProxyFilter(sort="first_seen")

    def start_export(self) -> None:
        if not self._ensure_idle():
            return
        fmt = self.export.selected_format
        if fmt.contains_credentials and not self.export.credentials_acknowledged:
            show_error(self, "Export", "Confirm that you understand the file will contain credentials.")
            return
        folder_text = self.export.folder.text().strip()
        if not folder_text:
            show_error(self, "Export", "Choose a destination folder.")
            return
        folder = Path(folder_text).expanduser()
        destination = folder / default_filename(fmt)
        include = fmt.contains_credentials and self.export.credentials_acknowledged
        if self.export.selection == "selected":
            views = self.proxies.selected_views()
            if not views:
                show_error(self, "Export", "Select one or more rows on the Proxies page first.")
                return
            job = Job.from_callable(
                "Export",
                lambda: self.service.export_views(views, fmt, destination, include_credentials=include),
                self,
            )
        else:
            proxy_filter = self.export_filter()
            job = Job.from_callable(
                "Export",
                lambda: self.service.export(proxy_filter, fmt, destination, include_credentials=include),
                self,
            )
        self.last_export_folder = folder

        def done(result: ExportResult) -> None:
            paths = "\n".join(str(path) for path in result.paths)
            skipped = (
                f" {result.skipped:,} configuration(s) without a valid share link were skipped."
                if result.skipped
                else ""
            )
            self.export.show_result(
                f"Exported and verified {result.items:,} configuration(s).{skipped}\n{paths}"
            )
            self.status_label.setText(f"Export finished: {result.items:,} configurations.")

        job.failed.connect(lambda message: self.export.show_result(f"Export failed: {message}"))
        self._run(job, done, "Export")

    def open_export_folder(self) -> None:
        folder = Path(self.export.folder.text().strip() or self.service.export_dir).expanduser()
        folder.mkdir(parents=True, exist_ok=True)
        self._open_folder(folder)

    @staticmethod
    def _open_folder(folder: Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def copy_share_link(self, view: object) -> None:
        if not isinstance(view, ProxyView):
            return
        if confirm(
            self,
            "Copy share link",
            "The share link contains the credentials (UUID, password or secret) of this configuration. "
            "Copy it to the clipboard?",
            accept="Copy",
        ):
            QGuiApplication.clipboard().setText(view.uri)
            self.status_label.setText("Share link copied to the clipboard.")

    # ---------------------------------------------------------------- settings

    def _persist(self, preferences: Preferences) -> bool:
        try:
            self.store.save(preferences)
            self.service.apply_preferences(preferences)
        except Exception as exc:
            log.error("ui.save_failed", exc_info=exc)
            show_error(self, "Settings", f"Settings could not be saved: {user_message(exc)}")
            return False
        if self.on_preferences_changed is not None:
            self.on_preferences_changed(preferences)
        self.settings.load(preferences)
        self.about.set_data_dir(str(self.service.data_dir))
        return True

    def save_settings(self) -> None:
        if self.jobs.busy:
            show_info(self, "Settings", "Wait for the running task to finish before saving settings.")
            return
        try:
            preferences = self.settings.collect_preferences()
        except ValueError as exc:
            show_error(self, "Settings", user_message(exc))
            return
        validation = preferences.validation
        if validation.lab_mode:
            try:
                lab_scope(validation.test_url, expected_status=validation.expected_status)
            except ScopeError as exc:
                show_error(self, "Local lab mode", str(exc))
                return
        elif validation.authorization_confirmed:
            try:
                parse_scope(
                    validation.authorized_endpoints,
                    validation.test_url,
                    confirmed=True,
                    expected_status=validation.expected_status,
                )
            except ScopeError as exc:
                show_error(self, "Authorized scope", str(exc))
                return
        old_dir = self.service.data_dir
        if self.service.data_dir_for(preferences) != old_dir and not confirm(
            self,
            "Change database folder",
            "ProxyHunter will use the database in the new folder (a new, empty one is created if none "
            "exists). The current database is kept where it is.",
        ):
            return
        if self._persist(preferences):
            self.export.set_folder(self.service.export_dir)
            self.status_label.setText("Settings saved.")
            self.refresh_all()

    def clear_data(self) -> None:
        if self.jobs.busy:
            return
        if not confirm(
            self,
            "Delete stored configurations",
            "Delete every stored configuration, test result and source statistic from the local "
            "database? Exported files are not affected. A backup of the current database is kept "
            "(proxyhunter.db.before-clear.bak, replacing any older backup).",
            accept="Delete",
        ):
            return
        try:
            backup = self.service.clear_data()
        except Exception as exc:
            log.error("ui.clear_failed", exc_info=exc)
            show_error(self, "Delete data", user_message(exc))
            return
        message = "Local database cleared." + (f" Backup: {backup}" if backup else "")
        self.status_label.setText(message)
        self.notify("Local database cleared. A backup was kept in the data folder.", "info")
        self.refresh_all()

    # ------------------------------------------------------- backup and restore

    def backup_database(self, destination: Path | None = None) -> None:
        if not self._ensure_idle():
            return
        if destination is None:
            chosen, _filter = QFileDialog.getSaveFileName(
                self,
                "Back up database",
                str(self.service.export_dir / default_backup_name()),
                "ProxyHunter database (*.db)",
            )
            if not chosen:
                return
            destination = Path(chosen)
        target = destination
        job = Job.from_callable("Backup", lambda: self.service.backup_database(target), self)

        def done(info: BackupInfo) -> tuple[str, str]:
            self.status_label.setText(f"Backup written: {info.path}")
            return f"Backup verified: {info.proxies:,} configurations saved to {info.path.name}.", "success"

        self._run(job, done, "Backup")

    def restore_database(self, source: Path | None = None) -> bool:
        """Check the chosen backup in the background, ask for confirmation, then restore it.

        Returns ``True`` when the check started. Both steps run as background jobs, so the
        window stays responsive; the restore can be cancelled only until the swap begins.
        """
        if not self._ensure_idle():
            return False
        if source is None:
            chosen, _filter = QFileDialog.getOpenFileName(
                self,
                "Restore from backup",
                str(self.service.export_dir),
                "ProxyHunter database (*.db *.bak);;All files (*)",
            )
            if not chosen:
                return False
            source = Path(chosen)
        backup_file = source
        try:
            validate_restore_source(backup_file, self.service.database_path)
        except BackupError as exc:
            show_error(self, "Restore from backup", str(exc))
            return False
        checked: dict[str, BackupInfo] = {}
        job = Job.from_callable("Check backup", lambda: inspect_database_file(backup_file), self)

        def done(info: BackupInfo) -> object:
            checked["info"] = info
            return SILENT

        def finished(finished_job: object) -> None:
            if finished_job is not job:
                return
            self.jobs.job_finished.disconnect(finished)
            if "info" in checked and not self._closing:
                self._confirm_restore(backup_file, checked["info"])

        self.jobs.job_finished.connect(finished)
        self.status_label.setText(f"Checking {backup_file.name}\u2026")
        self._run(job, done, "Check backup")
        return True

    def _confirm_restore(self, source: Path, info: BackupInfo) -> None:
        if not confirm(
            self,
            "Restore from backup",
            f"Replace the current database with {source.name}?\n\n"
            f"The backup contains {info.proxies:,} configuration(s); "
            f"last activity: {info.last_run_at or 'none'}.\n"
            "The current database is kept as proxyhunter.db.before-restore.bak "
            "(replacing an older safety copy). The restored database is verified before the "
            "restore is reported as successful.",
            accept="Restore",
        ):
            self.status_label.setText("Restore cancelled. Nothing was changed.")
            return

        def work(progress: Callable[[Any], None]) -> Any:
            return asyncio.to_thread(
                self.service.restore_database,
                source,
                should_cancel=lambda: job.cancel_requested,
                progress=progress,
            )

        job = Job("Restore", work, self, interruptible=False)
        job.progress.connect(lambda text: self.status_label.setText(str(text)))

        def done(result: tuple[BackupInfo, Path | None]) -> tuple[str, str]:
            restored, safety = result
            self.validation.has_result = False
            self.status_label.setText(
                f"Restored {source.name}." + (f" Previous database kept as {safety.name}." if safety else "")
            )
            return f"Backup restored and verified: {restored.proxies:,} configurations.", "success"

        self._run(job, done, "Restore")

    # ------------------------------------------------------------- diagnostics

    def collect_diagnostics(self) -> Diagnostics:
        from PySide6 import __version__ as pyside_version
        from PySide6.QtCore import qVersion

        log_file = self.paths.logs_dir / "proxyhunter-desktop.log"
        return collect_diagnostics(
            self.service,
            logs_dir=self.paths.logs_dir,
            log_file=log_file if log_file.exists() else None,
            preferences_file=self.store.path,
            preferences_recovered=self.store.recovered_from_error,
            extra={"Qt": qVersion(), "PySide6": pyside_version},
        )

    def show_diagnostics(self) -> DiagnosticsDialog:
        dialog = DiagnosticsDialog(
            self.collect_diagnostics,
            lambda: self._open_folder(self.paths.logs_dir),
            self.service.export_dir,
            self,
        )
        dialog.open()
        return dialog

    # ---------------------------------------------------------------- shutdown

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._closing and self.jobs.busy:  # already waiting for the task to end
            event.ignore()
            return
        if self.jobs.busy:
            job = self.jobs.current
            finishes = job is not None and not job.interruptible
            text = (
                f"{job.title if job else 'A task'} is still running. It changes files, so it finishes "
                "(or stops at its next safe point) before ProxyHunter closes. Quit when it is done?"
                if finishes
                else "A task is still running. Stop it and quit? Results gathered so far are kept."
            )
            accept = "Quit when done" if finishes else "Stop and quit"
            if not confirm(self, "Quit ProxyHunter", text, accept=accept):
                event.ignore()
                return
            self._closing = True
            self.status_label.setText("Stopping the running task\u2026")
            self.jobs.cancel()
            QApplication.processEvents()
            if finishes:
                # Restore, backup and export are never abandoned halfway (their worker thread
                # cannot be interrupted safely); keep the window painted while they finish.
                while not self.jobs.wait(200):
                    QApplication.processEvents()
            elif not self.jobs.wait(15_000):
                log.warning("ui.shutdown_timeout")
        self._closing = True
        self.refresh_timer.stop()
        self._save_window_state()
        self.service.close()
        event.accept()

    def _save_window_state(self) -> None:
        try:
            preferences = self.service.preferences.model_copy(deep=True)
            preferences.interface.window_geometry = bytes(self.saveGeometry().toBase64().data()).decode(
                "ascii"
            )
            preferences.interface.last_page = max(0, self.nav.currentRow())
            self.store.save(preferences)
        except Exception as exc:  # never block shutdown on a preferences write
            log.warning("ui.window_state_not_saved error=%s", type(exc).__name__)

    def restore_window_state(self) -> bool:
        """Restore size, position (clamped to the current screens by Qt) and last page."""
        interface = self.service.preferences.interface
        restored = False
        if interface.window_geometry:
            restored = bool(
                self.restoreGeometry(QByteArray.fromBase64(interface.window_geometry.encode("ascii")))
            )
        if 0 <= interface.last_page < len(PAGES):
            self.nav.setCurrentRow(interface.last_page)
        return restored


def apply_appearance(app: QApplication, window: MainWindow | None, preferences: Preferences) -> None:
    theme = apply_theme(app, preferences.appearance.theme)
    if window is not None:
        window.set_theme(theme)
