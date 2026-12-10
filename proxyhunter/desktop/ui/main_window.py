"""Main window: navigation, background-job coordination and page wiring."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QCloseEvent, QDesktopServices, QGuiApplication, QIcon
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
from proxyhunter.desktop.exporter import ExportResult, default_filename
from proxyhunter.desktop.jobs import Job, JobManager, user_message
from proxyhunter.desktop.paths import AppPaths, icon_file
from proxyhunter.desktop.preferences import Preferences, PreferencesStore
from proxyhunter.desktop.scope import ScopeError, lab_scope, parse_scope
from proxyhunter.desktop.service import DesktopService, ProxyFilter, SourceProgress, ValidationPlan
from proxyhunter.desktop.ui.about import AboutPage
from proxyhunter.desktop.ui.collect import CollectPage
from proxyhunter.desktop.ui.dashboard import DashboardPage
from proxyhunter.desktop.ui.dialogs import confirm, show_error, show_info
from proxyhunter.desktop.ui.export import ExportPage
from proxyhunter.desktop.ui.proxies import ProxiesPage
from proxyhunter.desktop.ui.settings import SettingsPage
from proxyhunter.desktop.ui.theme import apply_theme
from proxyhunter.desktop.ui.validation import ValidationPage

log = logging.getLogger("proxyhunter.desktop.ui")
PAGES = ("Dashboard", "Collect", "Proxies", "Validation", "Export", "Settings", "About")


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
        for name in PAGES:
            QListWidgetItem(name, self.nav)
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
        self.statusBar().addWidget(self.status_label, 1)
        self.statusBar().addPermanentWidget(self.busy_bar)
        self.statusBar().addPermanentWidget(self.cancel_button)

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
        self.collect.start_requested.connect(self.start_collection)
        self.collect.stop_requested.connect(self.cancel_job)
        self.collect.import_requested.connect(self.import_file)
        self.collect.source_toggled.connect(self.toggle_source)
        self.proxies.filter_changed.connect(self.refresh_proxies)
        self.proxies.table.clicked.connect(lambda _index: self._show_selected_details())
        self.proxies.copy_link_requested.connect(self.copy_share_link)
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

    def _on_navigate(self, row: int) -> None:
        self.stack.setCurrentIndex(row)
        if PAGES[row] == "Validation":
            self.refresh_validation_plan()

    def set_theme(self, theme: str) -> None:
        self.theme = theme
        self.proxies.model.theme = theme
        self.proxies.model.layoutChanged.emit()

    # ----------------------------------------------------------------- refresh

    def _guard(self, action: str, function: Callable[[], Any]) -> Any:
        try:
            return function()
        except Exception as exc:
            log.error("ui.refresh_failed action=%s", action, exc_info=exc)
            self.status_label.setText(f"Could not {action}: {user_message(exc)}")
            return None

    def refresh_all(self) -> None:
        self._guard("load the dashboard", lambda: self.dashboard.update_data(self.service.dashboard()))
        self._guard("load sources", lambda: self.collect.set_sources(self.service.sources()))
        self.refresh_proxies()
        self.refresh_validation_plan()

    def _periodic_refresh(self) -> None:
        if not self.jobs.busy and self.isVisible():
            self._guard("load the dashboard", lambda: self.dashboard.update_data(self.service.dashboard()))

    def refresh_proxies(self) -> None:
        def load() -> None:
            rows, total = self.service.query(self.proxies.current_filter())
            self.proxies.set_results(rows, total)

        self._guard("load configurations", load)

    def refresh_validation_plan(self) -> None:
        if self.jobs.busy:
            return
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
        self.dashboard.set_task_status(f"{title.lower()} running" if busy else "idle")
        if busy:
            self.status_label.setText(f"{title} in progress\u2026")

    def _run(self, job: Job, on_success: Callable[[Any], None], label: str) -> None:
        def succeeded(result: Any) -> None:
            on_success(result)

        def failed(message: str) -> None:
            self.status_label.setText(f"{label} failed.")
            if not self._closing:
                show_error(self, f"{label} failed", message)

        def cancelled() -> None:
            self.status_label.setText(f"{label} cancelled. Results gathered so far were kept.")

        job.succeeded.connect(succeeded)
        job.failed.connect(failed)
        job.cancelled.connect(cancelled)
        if not self.jobs.start(job):
            show_info(self, APP_NAME, "Another task is still running. Wait for it to finish or cancel it.")

    def _after_job(self, _job: object = None) -> None:
        if not self._closing:
            self.refresh_all()

    def cancel_job(self) -> None:
        if self.jobs.busy:
            self.jobs.cancel()
            self.cancel_button.setEnabled(False)
            self.status_label.setText("Stopping\u2026")

    # -------------------------------------------------------------- collection

    def start_collection(self) -> None:
        enabled = len(self.service.settings.enabled_sources())
        if enabled == 0:
            show_error(self, "Collection", "No sources are enabled. Tick at least one source.")
            return
        self.collect.begin(enabled)
        job = Job("Collection", lambda progress: self.service.collect(on_source=progress), self)
        job.progress.connect(self._on_source_progress)

        def done(summary: CollectSummary) -> None:
            self.collect.finish("Collection finished.", summary)
            self.status_label.setText(f"Collection finished: {summary.discovered:,} configurations.")

        job.cancelled.connect(
            lambda: self.collect.finish("Collection cancelled. Nothing was stored from this run.")
        )
        job.failed.connect(lambda message: self.collect.finish(f"Collection failed: {message}"))
        self._run(job, done, "Collection")

    def _on_source_progress(self, progress: object) -> None:
        if isinstance(progress, SourceProgress):
            self.collect.source_finished(progress)

    def import_file(self) -> None:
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

        def done(summary: CollectSummary) -> None:
            self.collect.finish(f"Imported {file_path.name}.", summary)
            self.status_label.setText(f"Import finished: {summary.discovered:,} configurations.")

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

        def done(summary: TestSummary) -> None:
            self.validation.finish("Validation finished.", summary)
            self.status_label.setText(f"Validation finished: {summary.working:,} verified end-to-end.")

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
        proxy_filter = self.export_filter()
        include = fmt.contains_credentials and self.export.credentials_acknowledged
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
            "database? Exported files are not affected. This cannot be undone.",
            accept="Delete",
        ):
            return
        try:
            self.service.clear_data()
        except Exception as exc:
            log.error("ui.clear_failed", exc_info=exc)
            show_error(self, "Delete data", user_message(exc))
            return
        self.status_label.setText("Local database cleared.")
        self.refresh_all()

    # ---------------------------------------------------------------- shutdown

    def closeEvent(self, event: QCloseEvent) -> None:
        if self.jobs.busy:
            if not confirm(
                self,
                "Quit ProxyHunter",
                "A task is still running. Stop it and quit? Results gathered so far are kept.",
                accept="Stop and quit",
            ):
                event.ignore()
                return
            self._closing = True
            self.status_label.setText("Stopping the running task\u2026")
            self.jobs.cancel()
            QApplication.processEvents()
            if not self.jobs.wait(15_000):
                log.warning("ui.shutdown_timeout")
        self._closing = True
        self.refresh_timer.stop()
        self.service.close()
        event.accept()


def apply_appearance(app: QApplication, window: MainWindow | None, preferences: Preferences) -> None:
    theme = apply_theme(app, preferences.appearance.theme)
    if window is not None:
        window.set_theme(theme)
