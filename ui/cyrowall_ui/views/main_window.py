"""Main desktop shell window for CyroWall UI (Phases 02–06)."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QCloseEvent, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from cyrowall_ui.ipc.protocol import (
    OperationModeWire,
    RedactedIncidentDetailDto,
    RedactedIncidentSummaryDto,
    RedactedNotificationDto,
)
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState
from cyrowall_ui.theme.tokens import DESIGN_TOKENS, ThemeMode
from cyrowall_ui.viewmodels.alerts import (
    build_alerts_page_view_model,
    evaluate_stop_ownership_vm,
)
from cyrowall_ui.viewmodels.dashboard import build_dashboard_view_model
from cyrowall_ui.viewmodels.events import (
    EventsFilterState,
    build_events_page_view_model,
    filter_incidents,
)
from cyrowall_ui.viewmodels.protection import (
    build_notification_privacy_view_model,
    build_protection_page_view_model,
    validate_protect_root_input,
)
from cyrowall_ui.viewmodels.recovery import build_recovery_page_view_model
from cyrowall_ui.viewmodels.shell import (
    NAV_ITEMS,
    NavDestination,
    ShellViewModel,
    build_shell_view_model,
)
from cyrowall_ui.views.alerts_page import AlertsPage
from cyrowall_ui.views.dashboard_page import DashboardPage
from cyrowall_ui.views.events_page import EventsPage, ExportEventsDialog
from cyrowall_ui.views.protection_page import ProtectionPage
from cyrowall_ui.views.recovery_page import RecoveryPage
from cyrowall_ui.views.widgets import (
    NotificationBanner,
    SettingsPage,
    StatusBadge,
    make_divider,
    make_plain_label,
)
from cyrowall_ui.workers.ipc_worker import (
    ActionOutcome,
    AlertsListOutcome,
    ConfigMutationOutcome,
    IncidentDetailOutcome,
    IpcWorkerController,
    RecoveryDataOutcome,
)


class CyroWallMainWindow(QMainWindow):
    """Scalable, keyboard-accessible desktop shell for CyroWall."""

    theme_change_requested = Signal(object)

    def __init__(
        self,
        worker: IpcWorkerController,
        *,
        initial_theme: ThemeMode = ThemeMode.SYSTEM,
        initial_hide_sensitive_paths: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._worker = worker
        self._initial_theme = initial_theme
        self._hide_sensitive_paths = initial_hide_sensitive_paths
        self._current_destination = NavDestination.OVERVIEW
        self._pages: dict[NavDestination, QWidget] = {}
        self._shortcuts: list[QShortcut] = []
        self._last_view_model: ShellViewModel | None = None
        self._last_snapshot: ConnectionSnapshot = self._worker.snapshot

        # Phase 04 Alerts & Processes screen state (strictly hydrated from backend DTOs)
        self._alerts_open_only = False
        self._alerts_loaded_once = False
        self._alerts_loading = False
        self._alerts_items: tuple[RedactedIncidentSummaryDto, ...] = ()
        self._alerts_list_error_code: str | None = None
        self._alerts_list_error_message: str | None = None
        self._selected_incident_id: str | None = None
        self._detail_loading = False
        self._selected_detail: RedactedIncidentDetailDto | None = None
        self._detail_error_code: str | None = None
        self._detail_error_message: str | None = None
        self._detail_cache: dict[str, RedactedIncidentDetailDto] = {}
        self._action_in_flight_kind: str | None = None
        self._action_in_flight_incident_id: str | None = None
        self._last_action_outcome: ActionOutcome | None = None

        # Phase 05 Protection & Settings state (strictly backed by cyrowalld IPC v1)
        self._config_action_in_flight_kind: str | None = None
        self._config_action_in_flight_target: str | None = None
        self._last_config_outcome: ConfigMutationOutcome | None = None

        # Phase 06 Events History & Recovery state (strictly hydrated from backend DTOs)
        self._events_filter_state = EventsFilterState()
        self._events_loaded_once = False
        self._events_loading = False
        self._events_items: tuple[RedactedIncidentSummaryDto, ...] = ()
        self._events_error_code: str | None = None
        self._events_error_message: str | None = None
        self._events_selected_id: str | None = None
        self._events_detail_loading = False
        self._events_selected_detail: RedactedIncidentDetailDto | None = None
        self._events_detail_error_code: str | None = None
        self._events_detail_error_message: str | None = None

        self._recovery_loaded_once = False
        self._recovery_loading = False
        self._recovery_open_items: tuple[RedactedIncidentSummaryDto, ...] = ()
        self._recovery_notifications: tuple[RedactedNotificationDto, ...] = ()
        self._recovery_inc_error_code: str | None = None
        self._recovery_inc_error_message: str = ""
        self._recovery_notif_error_code: str | None = None
        self._recovery_notif_error_message: str = ""
        self._recovery_selected_id: str | None = None
        self._recovery_detail_loading = False
        self._recovery_selected_detail: RedactedIncidentDetailDto | None = None
        self._recovery_detail_error_code: str | None = None
        self._recovery_detail_error_message: str | None = None

        self.setWindowTitle("CyroWall")
        self.setMinimumSize(900, 600)
        self.resize(1120, 720)

        self._build_ui()
        self._setup_shortcuts()

        self._worker.snapshot_changed.connect(self._on_snapshot_changed)
        self._worker.alerts_list_loaded.connect(self._on_alerts_list_loaded)
        self._worker.incident_detail_loaded.connect(self._on_incident_detail_loaded)
        self._worker.action_started.connect(self._on_action_started)
        self._worker.action_finished.connect(self._on_action_finished)
        self._worker.config_mutation_started.connect(self._on_config_mutation_started)
        self._worker.config_mutation_finished.connect(self._on_config_mutation_finished)
        self._worker.recovery_data_loaded.connect(self._on_recovery_data_loaded)
        self._apply_snapshot(self._worker.snapshot)

    @property
    def current_destination(self) -> NavDestination:
        return self._current_destination

    @property
    def nav_list(self) -> QListWidget:
        return self._nav_list

    @property
    def connection_badge(self) -> StatusBadge:
        return self._connection_badge

    @property
    def mode_badge(self) -> StatusBadge:
        return self._mode_badge

    @property
    def notification_button(self) -> QPushButton:
        return self._notification_btn

    @property
    def notification_banner(self) -> NotificationBanner:
        return self._banner

    @property
    def dashboard_page(self) -> DashboardPage:
        page = self._pages[NavDestination.OVERVIEW]
        assert isinstance(page, DashboardPage)
        return page

    @property
    def alerts_page(self) -> AlertsPage:
        page = self._pages[NavDestination.ALERTS]
        assert isinstance(page, AlertsPage)
        return page

    @property
    def protection_page(self) -> ProtectionPage:
        page = self._pages[NavDestination.PROTECTION]
        assert isinstance(page, ProtectionPage)
        return page

    @property
    def events_page(self) -> EventsPage:
        page = self._pages[NavDestination.EVENTS]
        assert isinstance(page, EventsPage)
        return page

    @property
    def recovery_page(self) -> RecoveryPage:
        page = self._pages[NavDestination.RECOVERY]
        assert isinstance(page, RecoveryPage)
        return page

    @property
    def settings_page(self) -> SettingsPage:
        page = self._pages[NavDestination.SETTINGS]
        assert isinstance(page, SettingsPage)
        return page

    @property
    def hide_sensitive_paths(self) -> bool:
        return self._hide_sensitive_paths

    def page_widget(self, destination: NavDestination) -> QWidget:
        return self._pages[destination]

    def _build_ui(self) -> None:
        central = QWidget(self)
        central.setObjectName("CentralRoot")
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Top header bar: CyroWall name, daemon indicator, mode badge, notification area, refresh
        header = QFrame(central)
        header.setObjectName("TopHeaderBar")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_sm + 2,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_sm + 2,
        )
        header_layout.setSpacing(DESIGN_TOKENS.space_sm)

        brand_col = QVBoxLayout()
        brand_col.setSpacing(1)
        self._app_title_label = make_plain_label("⛨ CyroWall", object_name="AppTitleLabel")
        self._app_title_label.setAccessibleName("CyroWall")
        brand_col.addWidget(self._app_title_label)
        header_layout.addLayout(brand_col)
        header_layout.addStretch(1)

        self._connection_badge = StatusBadge(header)
        self._mode_badge = StatusBadge(header)

        self._notification_btn = QPushButton("🔔 Bildirim: —", header)
        self._notification_btn.setObjectName("StatusBadgeButton")
        self._notification_btn.setAccessibleName("Bildirim alanı")
        self._notification_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._notification_btn.clicked.connect(lambda: self.select_destination(NavDestination.ALERTS))

        self._refresh_btn = QPushButton("↻ Yenile", header)
        self._refresh_btn.setAccessibleName("Daemon durumunu yenile")
        self._refresh_btn.setToolTip("Yerel IPC v1 üzerinden durumu yenile (F5 / Ctrl+R)")
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.clicked.connect(self._on_global_refresh)

        header_layout.addWidget(self._connection_badge)
        header_layout.addWidget(self._mode_badge)
        header_layout.addWidget(self._notification_btn)
        header_layout.addWidget(self._refresh_btn)
        root_layout.addWidget(header)

        # Body: left navigation rail + right content column
        body_layout = QHBoxLayout()
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)

        rail = QFrame(central)
        rail.setObjectName("NavRailFrame")
        rail.setMinimumWidth(216)
        rail.setMaximumWidth(248)
        rail.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Expanding)
        rail_layout = QVBoxLayout(rail)
        rail_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        rail_layout.setSpacing(DESIGN_TOKENS.space_sm)

        nav_heading = make_plain_label("MENÜ", object_name="NavSectionHeading")
        rail_layout.addWidget(nav_heading)

        self._nav_list = QListWidget(rail)
        self._nav_list.setObjectName("NavList")
        self._nav_list.setAccessibleName("Ana menü navigasyonu")
        self._nav_list.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._nav_list.setSpacing(2)
        for spec in NAV_ITEMS:
            item = QListWidgetItem(f"{spec.symbol}   {spec.title}")
            item.setData(Qt.ItemDataRole.UserRole, spec.destination)
            item.setToolTip(f"{spec.title} ({spec.shortcut}) — {spec.accessible_description}")
            self._nav_list.addItem(item)
        self._nav_list.currentRowChanged.connect(self._on_nav_row_changed)
        rail_layout.addWidget(self._nav_list, stretch=1)

        rail_layout.addWidget(make_divider(rail, object_name="NavDivider"))

        rail_status_box = QVBoxLayout()
        rail_status_box.setContentsMargins(4, 6, 4, 2)
        rail_status_box.setSpacing(4)
        self._rail_conn_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._rail_sync_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        rail_status_box.addWidget(self._rail_conn_label)
        rail_status_box.addWidget(self._rail_sync_label)
        rail_layout.addLayout(rail_status_box)

        body_layout.addWidget(rail)

        # Right content area: conditional notification banner + stacked pages
        content_col = QVBoxLayout()
        content_col.setContentsMargins(0, 0, 0, 0)
        content_col.setSpacing(0)

        self._banner_wrap = QWidget(central)
        self._banner_wrap.setVisible(False)
        banner_wrap_layout = QVBoxLayout(self._banner_wrap)
        banner_wrap_layout.setContentsMargins(
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_xl,
            0,
        )
        self._banner = NotificationBanner(self._banner_wrap)
        self._banner.refresh_requested.connect(self._on_global_refresh)
        banner_wrap_layout.addWidget(self._banner)
        content_col.addWidget(self._banner_wrap)

        self._stack = QStackedWidget(central)
        for spec in NAV_ITEMS:
            if spec.destination is NavDestination.OVERVIEW:
                overview_page = DashboardPage(self._stack)
                overview_page.refresh_requested.connect(self._on_global_refresh)
                overview_page.view_all_events_requested.connect(
                    lambda: self.select_destination(NavDestination.EVENTS)
                )
                overview_page.navigate_requested.connect(self.select_destination)
                page_widget: QWidget = overview_page
            elif spec.destination is NavDestination.ALERTS:
                alerts_page = AlertsPage(self._stack)
                alerts_page.refresh_requested.connect(self._on_alerts_refresh_requested)
                alerts_page.filter_changed.connect(self._on_alerts_filter_changed)
                alerts_page.privacy_toggle_requested.connect(self._set_hide_sensitive_paths)
                alerts_page.incident_selected.connect(self._on_alert_incident_selected)
                alerts_page.resume_requested.connect(self._on_resume_requested)
                alerts_page.false_positive_requested.connect(self._on_false_positive_requested)
                page_widget = alerts_page
            elif spec.destination is NavDestination.EVENTS:
                events_page = EventsPage(self._stack)
                events_page.refresh_requested.connect(self._on_events_refresh_requested)
                events_page.filter_changed.connect(self._on_events_filter_changed)
                events_page.incident_selected.connect(self._on_events_incident_selected)
                events_page.export_requested.connect(self._on_events_export_requested)
                page_widget = events_page
            elif spec.destination is NavDestination.PROTECTION:
                protection_page = ProtectionPage(self._stack)
                protection_page.refresh_requested.connect(self._on_global_refresh)
                protection_page.mode_change_requested.connect(self._on_mode_change_requested)
                protection_page.protect_root_requested.connect(self._on_protect_root_requested)
                protection_page.unprotect_root_requested.connect(self._on_unprotect_root_requested)
                page_widget = protection_page
            elif spec.destination is NavDestination.RECOVERY:
                recovery_page = RecoveryPage(self._stack)
                recovery_page.refresh_requested.connect(self._on_recovery_refresh_requested)
                recovery_page.target_selected.connect(self._on_recovery_target_selected)
                recovery_page.recovery_resume_requested.connect(self._on_recovery_resume_requested)
                page_widget = recovery_page
            else:
                settings_page = SettingsPage(
                    self._initial_theme,
                    self._stack,
                    initial_hide_sensitive_paths=self._hide_sensitive_paths,
                )
                settings_page.theme_changed.connect(self.theme_change_requested.emit)
                settings_page.privacy_hide_paths_changed.connect(self._set_hide_sensitive_paths)
                settings_page.refresh_requested.connect(self._on_global_refresh)
                page_widget = settings_page
            self._pages[spec.destination] = page_widget
            self._stack.addWidget(page_widget)
        content_col.addWidget(self._stack, stretch=1)

        body_layout.addLayout(content_col, stretch=1)
        root_layout.addLayout(body_layout, stretch=1)

        self.setCentralWidget(central)

        self._footer_label = make_plain_label("", object_name="MutedCaption")
        self.statusBar().addPermanentWidget(self._footer_label, 1)

        self._nav_list.setCurrentRow(0)

    def _setup_shortcuts(self) -> None:
        for spec in NAV_ITEMS:
            shortcut = QShortcut(QKeySequence(spec.shortcut), self)
            shortcut.activated.connect(lambda dest=spec.destination: self.select_destination(dest))
            self._shortcuts.append(shortcut)

        for key in ("F5", "Ctrl+R"):
            refresh_sc = QShortcut(QKeySequence(key), self)
            refresh_sc.activated.connect(self._on_global_refresh)
            self._shortcuts.append(refresh_sc)

    def select_destination(self, destination: NavDestination) -> None:
        for idx, spec in enumerate(NAV_ITEMS):
            if spec.destination is destination:
                self._nav_list.setCurrentRow(idx)
                return

    def _is_connection_live(self) -> bool:
        return self._last_snapshot.state in (
            ConnectionState.CONNECTED_HEALTHY,
            ConnectionState.CONNECTED_DEGRADED,
        )

    def _clear_alerts_data(self) -> None:
        self._alerts_loaded_once = False
        self._alerts_loading = False
        self._alerts_items = ()
        self._alerts_list_error_code = None
        self._alerts_list_error_message = None
        self._selected_incident_id = None
        self._detail_loading = False
        self._selected_detail = None
        self._detail_error_code = None
        self._detail_error_message = None
        self._detail_cache.clear()

        self._events_loaded_once = False
        self._events_loading = False
        self._events_items = ()
        self._events_error_code = None
        self._events_error_message = None
        self._events_selected_id = None
        self._events_detail_loading = False
        self._events_selected_detail = None
        self._events_detail_error_code = None
        self._events_detail_error_message = None

        self._recovery_loaded_once = False
        self._recovery_loading = False
        self._recovery_open_items = ()
        self._recovery_notifications = ()
        self._recovery_inc_error_code = None
        self._recovery_inc_error_message = ""
        self._recovery_notif_error_code = None
        self._recovery_notif_error_message = ""
        self._recovery_selected_id = None
        self._recovery_detail_loading = False
        self._recovery_selected_detail = None
        self._recovery_detail_error_code = None
        self._recovery_detail_error_message = None

    def _on_global_refresh(self) -> None:
        self._worker.request_refresh()
        if self._current_destination is NavDestination.ALERTS and self._is_connection_live():
            self._fetch_alerts_list()
        elif self._current_destination is NavDestination.EVENTS and self._is_connection_live():
            self._fetch_events_list()
        elif self._current_destination is NavDestination.RECOVERY and self._is_connection_live():
            self._fetch_recovery_data()

    def _on_alerts_refresh_requested(self) -> None:
        if not self._is_connection_live():
            self._worker.request_refresh()
            return
        self._fetch_alerts_list()

    def _on_events_refresh_requested(self) -> None:
        if not self._is_connection_live():
            self._worker.request_refresh()
            return
        self._fetch_events_list()

    def _on_events_filter_changed(self, filter_state: EventsFilterState) -> None:
        self._events_filter_state = filter_state
        self._render_events_page()

    def _on_events_incident_selected(self, incident_id: str) -> None:
        if not incident_id:
            return
        self._events_selected_id = incident_id
        if not self._is_connection_live():
            self._render_events_page()
            return
        cached = self._detail_cache.get(incident_id)
        if cached is not None:
            self._events_selected_detail = cached
            self._events_detail_loading = False
            self._events_detail_error_code = None
            self._events_detail_error_message = None
            self._render_events_page()
            return
        self._events_detail_loading = True
        self._events_detail_error_code = None
        self._events_detail_error_message = None
        self._render_events_page()
        self._worker.request_incident_detail(incident_id)

    def _on_events_export_requested(self) -> None:
        if not self._last_snapshot.has_trusted_status:
            return
        filtered, _ = filter_incidents(
            self._events_items,
            self._events_filter_state,
            detail_cache=self._detail_cache,
        )
        if not filtered:
            return
        dialog = ExportEventsDialog(
            filtered,
            detail_cache=self._detail_cache,
            initial_mask_sensitive_paths=self._hide_sensitive_paths,
            parent=self,
        )
        dialog.exec()

    def _on_recovery_refresh_requested(self) -> None:
        if not self._is_connection_live():
            self._worker.request_refresh()
            return
        self._fetch_recovery_data()

    def _on_recovery_target_selected(self, incident_id: str) -> None:
        if not incident_id:
            return
        if incident_id != self._recovery_selected_id:
            self._last_action_outcome = None
        self._recovery_selected_id = incident_id
        if not self._is_connection_live():
            self._render_recovery_page()
            return
        self._recovery_detail_loading = True
        self._recovery_detail_error_code = None
        self._recovery_detail_error_message = None
        self._render_recovery_page()
        self._worker.request_incident_detail(incident_id)

    def _on_recovery_resume_requested(
        self, incident_id: str, user_confirmed: bool, confirm_ambiguous: bool
    ) -> None:
        # Defense-in-depth guard: never dispatch recovery resume on disconnected/stale/mismatched identity
        if not user_confirmed or not self._is_connection_live():
            return
        detail = self._recovery_selected_detail
        if detail is None or detail.summary.incident_id != incident_id:
            return
        if not detail.summary.is_open_suspended:
            return
        safe_actions = {a.lower() for a in detail.safe_actions}
        if "resume" not in safe_actions:
            return
        ownership = evaluate_stop_ownership_vm(detail.stop_ownership)
        if not ownership.resumable:
            return
        if ownership.requires_ambiguous_confirmation and not confirm_ambiguous:
            return
        self._worker.request_resume_process(
            incident_id,
            user_confirmed=True,
            confirm_ambiguous=confirm_ambiguous,
            open_only_filter=True,
        )

    def _on_alerts_filter_changed(self, open_only: bool) -> None:
        if self._alerts_open_only == open_only:
            return
        self._alerts_open_only = open_only
        self._last_action_outcome = None
        if self._is_connection_live():
            self._fetch_alerts_list()
        else:
            self._render_alerts_page()

    def _set_hide_sensitive_paths(self, hide: bool) -> None:
        if self._hide_sensitive_paths == hide:
            return
        self._hide_sensitive_paths = hide
        self.settings_page.set_hide_sensitive_paths(hide)
        self._render_alerts_page()
        self._render_events_page()
        self._render_recovery_page()
        self._render_settings_notification_privacy()

    def _fetch_alerts_list(self) -> None:
        self._alerts_loading = True
        self._alerts_list_error_code = None
        self._alerts_list_error_message = None
        self._render_alerts_page()
        self._worker.request_alerts_list(open_only=self._alerts_open_only)

    def _fetch_events_list(self) -> None:
        self._events_loading = True
        self._events_error_code = None
        self._events_error_message = None
        self._render_events_page()
        self._worker.request_alerts_list(open_only=False)

    def _fetch_recovery_data(self) -> None:
        self._recovery_loading = True
        self._recovery_inc_error_code = None
        self._recovery_inc_error_message = ""
        self._recovery_notif_error_code = None
        self._recovery_notif_error_message = ""
        self._render_recovery_page()
        self._worker.request_recovery_data(since_seq=0)

    def _fetch_incident_detail(self, incident_id: str) -> None:
        self._selected_incident_id = incident_id
        self._detail_loading = True
        self._detail_error_code = None
        self._detail_error_message = None
        self._render_alerts_page()
        self._worker.request_incident_detail(incident_id)

    def _on_alert_incident_selected(self, incident_id: str) -> None:
        if not incident_id:
            return
        if incident_id != self._selected_incident_id:
            self._last_action_outcome = None
        if not self._is_connection_live():
            self._selected_incident_id = incident_id
            self._render_alerts_page()
            return
        self._fetch_incident_detail(incident_id)

    def _on_resume_requested(
        self, incident_id: str, user_confirmed: bool, confirm_ambiguous: bool
    ) -> None:
        # Defense-in-depth guard: never dispatch resume on disconnected/stale/mismatched identity
        if not user_confirmed or not self._is_connection_live():
            return
        detail = self._selected_detail
        if detail is None or detail.summary.incident_id != incident_id:
            return
        if not detail.summary.is_open_suspended:
            return
        safe_actions = {a.lower() for a in detail.safe_actions}
        if "resume" not in safe_actions:
            return
        ownership = evaluate_stop_ownership_vm(detail.stop_ownership)
        if not ownership.resumable:
            return
        if ownership.requires_ambiguous_confirmation and not confirm_ambiguous:
            return
        self._worker.request_resume_process(
            incident_id,
            user_confirmed=True,
            confirm_ambiguous=confirm_ambiguous,
            open_only_filter=self._alerts_open_only,
        )

    def _on_false_positive_requested(self, incident_id: str, note: str) -> None:
        if not self._is_connection_live():
            return
        detail = self._selected_detail
        if detail is None or detail.summary.incident_id != incident_id:
            return
        safe_actions = {a.lower() for a in detail.safe_actions}
        if "false_positive" not in safe_actions:
            return
        self._worker.request_false_positive(
            incident_id,
            note=note,
            open_only_filter=self._alerts_open_only,
        )

    def _on_mode_change_requested(
        self, target_mode: str, user_confirmed: bool, suspend_risk_acknowledged: bool
    ) -> None:
        # Defense-in-depth guard: require live connection, explicit confirmation, and valid enum
        if not user_confirmed or not self._is_connection_live():
            return
        try:
            mode_enum = OperationModeWire(target_mode)
        except ValueError:
            return
        if mode_enum is OperationModeWire.SUSPEND and not suspend_risk_acknowledged:
            return
        self._worker.request_mode_change(
            mode_enum.value,
            user_confirmed=True,
            suspend_risk_acknowledged=suspend_risk_acknowledged,
        )

    def _on_protect_root_requested(self, label: str, path: str, user_confirmed: bool) -> None:
        if not user_confirmed or not self._is_connection_live():
            return
        existing = (
            self._last_snapshot.status.protected_root_labels
            if self._last_snapshot.status is not None
            else ()
        )
        valid, _ = validate_protect_root_input(label, path, existing_labels=existing)
        if not valid:
            return
        self._worker.request_protect_root(
            label.strip(),
            path.strip(),
            user_confirmed=True,
        )

    def _on_unprotect_root_requested(self, label: str, user_confirmed: bool) -> None:
        if not user_confirmed or not self._is_connection_live() or not label:
            return
        if (
            self._last_snapshot.status is None
            or label not in self._last_snapshot.status.protected_root_labels
        ):
            return
        self._worker.request_unprotect_root(label, user_confirmed=True)

    def _on_nav_row_changed(self, row: int) -> None:
        if row < 0 or row >= len(NAV_ITEMS):
            return
        destination = NAV_ITEMS[row].destination
        self._current_destination = destination
        self._stack.setCurrentWidget(self._pages[destination])
        if destination is NavDestination.ALERTS and self._is_connection_live():
            self._fetch_alerts_list()
        elif destination is NavDestination.EVENTS and self._is_connection_live():
            self._fetch_events_list()
        elif destination is NavDestination.RECOVERY and self._is_connection_live():
            self._fetch_recovery_data()

    def _on_snapshot_changed(self, snapshot: ConnectionSnapshot) -> None:
        self._apply_snapshot(snapshot)

    def _on_alerts_list_loaded(self, outcome: AlertsListOutcome) -> None:
        # Hydrate Events History whenever a full (open_only=False) list arrives
        if not outcome.open_only:
            self._events_loading = False
            self._events_loaded_once = True
            if outcome.ok:
                self._events_items = outcome.items
                self._events_error_code = None
                self._events_error_message = None
                if self._current_destination is NavDestination.EVENTS:
                    ev_ids = {item.incident_id for item in outcome.items}
                    if self._events_selected_id in ev_ids:
                        if (
                            self._events_selected_detail is None
                            or self._events_selected_detail.summary.incident_id
                            != self._events_selected_id
                        ):
                            self._on_events_incident_selected(self._events_selected_id)
                    elif outcome.items:
                        self._on_events_incident_selected(outcome.items[0].incident_id)
                    else:
                        self._events_selected_id = None
                        self._events_selected_detail = None
                        self._events_detail_loading = False
            else:
                self._events_items = ()
                self._events_error_code = outcome.error_code or "IPC_ERROR"
                self._events_error_message = outcome.error_message
            self._render_events_page()

        if outcome.open_only != self._alerts_open_only:
            return
        self._alerts_loading = False
        self._alerts_loaded_once = True
        if outcome.ok:
            self._alerts_items = outcome.items
            self._alerts_list_error_code = None
            self._alerts_list_error_message = None

            item_ids = {item.incident_id for item in outcome.items}
            if self._selected_incident_id in item_ids:
                if (
                    self._selected_detail is None
                    or self._selected_detail.summary.incident_id != self._selected_incident_id
                ):
                    self._fetch_incident_detail(self._selected_incident_id)
                    return
            elif outcome.items and self._current_destination is NavDestination.ALERTS:
                self._fetch_incident_detail(outcome.items[0].incident_id)
                return
            elif not outcome.items:
                self._selected_incident_id = None
                self._selected_detail = None
                self._detail_loading = False
        else:
            self._alerts_items = ()
            self._alerts_list_error_code = outcome.error_code or "IPC_ERROR"
            self._alerts_list_error_message = outcome.error_message
        self._render_alerts_page()

    def _on_recovery_data_loaded(self, outcome: RecoveryDataOutcome) -> None:
        self._recovery_loading = False
        self._recovery_loaded_once = True
        self._recovery_open_items = outcome.open_suspended_items
        self._recovery_notifications = outcome.notifications
        self._recovery_inc_error_code = outcome.incidents_error_code
        self._recovery_inc_error_message = outcome.incidents_error_message
        self._recovery_notif_error_code = outcome.notifications_error_code
        self._recovery_notif_error_message = outcome.notifications_error_message

        open_ids = {item.incident_id for item in outcome.open_suspended_items}
        if self._recovery_selected_id in open_ids:
            if (
                self._recovery_selected_detail is None
                or self._recovery_selected_detail.summary.incident_id != self._recovery_selected_id
            ):
                self._on_recovery_target_selected(self._recovery_selected_id)
                return
        elif outcome.open_suspended_items:
            self._on_recovery_target_selected(outcome.open_suspended_items[0].incident_id)
            return
        else:
            self._recovery_selected_id = None
            self._recovery_selected_detail = None
            self._recovery_detail_loading = False
        self._render_recovery_page()

    def _on_incident_detail_loaded(self, outcome: IncidentDetailOutcome) -> None:
        if outcome.ok and outcome.detail is not None:
            self._detail_cache[outcome.incident_id] = outcome.detail

        if outcome.incident_id == self._selected_incident_id:
            self._detail_loading = False
            if outcome.ok and outcome.detail is not None:
                self._selected_detail = outcome.detail
                self._detail_error_code = None
                self._detail_error_message = None
            else:
                self._selected_detail = None
                self._detail_error_code = outcome.error_code or "IPC_ERROR"
                self._detail_error_message = outcome.error_message
            self._render_alerts_page()

        if outcome.incident_id == self._events_selected_id:
            self._events_detail_loading = False
            if outcome.ok and outcome.detail is not None:
                self._events_selected_detail = outcome.detail
                self._events_detail_error_code = None
                self._events_detail_error_message = None
            else:
                self._events_selected_detail = None
                self._events_detail_error_code = outcome.error_code or "IPC_ERROR"
                self._events_detail_error_message = outcome.error_message
            self._render_events_page()

        if outcome.incident_id == self._recovery_selected_id:
            self._recovery_detail_loading = False
            if outcome.ok and outcome.detail is not None:
                self._recovery_selected_detail = outcome.detail
                self._recovery_detail_error_code = None
                self._recovery_detail_error_message = None
            else:
                self._recovery_selected_detail = None
                self._recovery_detail_error_code = outcome.error_code or "IPC_ERROR"
                self._recovery_detail_error_message = outcome.error_message
            self._render_recovery_page()

    def _on_action_started(self, action_kind: str, incident_id: str) -> None:
        self._action_in_flight_kind = action_kind
        self._action_in_flight_incident_id = incident_id
        self._last_action_outcome = None
        self._render_alerts_page()
        self._render_recovery_page()

    def _on_action_finished(self, outcome: ActionOutcome) -> None:
        self._action_in_flight_kind = None
        self._action_in_flight_incident_id = None
        self._last_action_outcome = outcome

        if outcome.verified_incidents is not None:
            if outcome.open_only_filter == self._alerts_open_only:
                self._alerts_items = outcome.verified_incidents
                self._alerts_loaded_once = True
                self._alerts_list_error_code = None
                self._alerts_list_error_message = None
            if outcome.open_only_filter:
                self._recovery_open_items = outcome.verified_incidents
                self._recovery_loaded_once = True
                self._recovery_inc_error_code = None
                self._recovery_inc_error_message = ""
            else:
                self._events_items = outcome.verified_incidents
                self._events_loaded_once = True
                self._events_error_code = None
                self._events_error_message = None

        if outcome.verified_detail is not None:
            self._detail_cache[outcome.incident_id] = outcome.verified_detail
            if self._selected_incident_id == outcome.incident_id:
                self._selected_detail = outcome.verified_detail
                self._detail_error_code = None
                self._detail_error_message = None
            if self._events_selected_id == outcome.incident_id:
                self._events_selected_detail = outcome.verified_detail
                self._events_detail_error_code = None
                self._events_detail_error_message = None
            if self._recovery_selected_id == outcome.incident_id:
                self._recovery_selected_detail = outcome.verified_detail
                self._recovery_detail_error_code = None
                self._recovery_detail_error_message = None

        self._render_alerts_page()
        self._render_events_page()
        self._render_recovery_page()

    def _on_config_mutation_started(self, action_kind: str, target_summary: str) -> None:
        self._config_action_in_flight_kind = action_kind
        self._config_action_in_flight_target = target_summary
        self._last_config_outcome = None
        self._render_protection_page()

    def _on_config_mutation_finished(self, outcome: ConfigMutationOutcome) -> None:
        self._config_action_in_flight_kind = None
        self._config_action_in_flight_target = None
        self._last_config_outcome = outcome
        self._render_protection_page()
        # Always reset draft mode radio to authoritative backend mode after mutation
        # (ensures rejected/failed changes visibly preserve previous settings).
        self.protection_page.sync_selection_to_backend()

    def _render_protection_page(self) -> None:
        protection_vm = build_protection_page_view_model(
            self._last_snapshot,
            action_in_flight_kind=self._config_action_in_flight_kind,
            action_in_flight_target=self._config_action_in_flight_target,
            last_outcome=self._last_config_outcome,
        )
        self.protection_page.apply_view_model(protection_vm)

    def _render_settings_notification_privacy(self) -> None:
        notif_vm = build_notification_privacy_view_model(
            self._last_snapshot,
            hide_sensitive_paths=self._hide_sensitive_paths,
        )
        self.settings_page.apply_notification_privacy(notif_vm)

    def _render_alerts_page(self) -> None:
        alerts_vm = build_alerts_page_view_model(
            self._last_snapshot,
            open_only_filter=self._alerts_open_only,
            hide_sensitive_paths=self._hide_sensitive_paths,
            list_loading=self._alerts_loading,
            list_items=self._alerts_items,
            list_error_code=self._alerts_list_error_code,
            list_error_message=self._alerts_list_error_message,
            selected_incident_id=self._selected_incident_id,
            detail_loading=self._detail_loading,
            selected_detail=self._selected_detail,
            detail_error_code=self._detail_error_code,
            detail_error_message=self._detail_error_message,
            detail_cache=self._detail_cache,
            action_in_flight_kind=self._action_in_flight_kind,
            action_in_flight_incident_id=self._action_in_flight_incident_id,
            last_action_outcome=self._last_action_outcome,
        )
        self.alerts_page.apply_view_model(alerts_vm)

    def _render_events_page(self) -> None:
        events_vm = build_events_page_view_model(
            self._last_snapshot,
            all_items=self._events_items,
            filter_state=self._events_filter_state,
            hide_sensitive_paths=self._hide_sensitive_paths,
            list_loading=self._events_loading,
            list_error_code=self._events_error_code,
            list_error_message=self._events_error_message,
            selected_incident_id=self._events_selected_id,
            detail_loading=self._events_detail_loading,
            selected_detail=self._events_selected_detail,
            detail_error_code=self._events_detail_error_code,
            detail_error_message=self._events_detail_error_message,
            detail_cache=self._detail_cache,
        )
        self.events_page.apply_view_model(events_vm)

    def _render_recovery_page(self) -> None:
        recovery_vm = build_recovery_page_view_model(
            self._last_snapshot,
            recovery_loading=self._recovery_loading,
            open_suspended_items=self._recovery_open_items,
            notifications=self._recovery_notifications,
            hide_sensitive_paths=self._hide_sensitive_paths,
            incidents_error_code=self._recovery_inc_error_code,
            incidents_error_message=self._recovery_inc_error_message,
            notifications_error_code=self._recovery_notif_error_code,
            notifications_error_message=self._recovery_notif_error_message,
            selected_target_id=self._recovery_selected_id,
            detail_loading=self._recovery_detail_loading,
            selected_detail=self._recovery_selected_detail,
            detail_error_code=self._recovery_detail_error_code,
            detail_error_message=self._recovery_detail_error_message,
            action_in_flight_kind=self._action_in_flight_kind,
            action_in_flight_incident_id=self._action_in_flight_incident_id,
            last_action_outcome=self._last_action_outcome,
        )
        self.recovery_page.apply_view_model(recovery_vm)

    def _apply_snapshot(self, snapshot: ConnectionSnapshot) -> None:
        self._last_snapshot = snapshot
        vm = build_shell_view_model(snapshot, socket_path=str(self._worker.client.socket_path))
        self._last_view_model = vm

        self._app_title_label.setText(f"⛨ {vm.top_bar.app_title}")
        self._connection_badge.apply_view_model(vm.top_bar.connection_badge)
        self._mode_badge.apply_view_model(vm.top_bar.mode_badge)

        nb = vm.top_bar.notification_badge
        self._notification_btn.setText(f"{nb.symbol} {nb.text}")
        self._notification_btn.setToolTip(nb.tooltip)
        self._notification_btn.setAccessibleDescription(nb.tooltip)
        self._notification_btn.setProperty("severity", nb.severity.value)
        style = self._notification_btn.style()
        if style is not None:
            style.unpolish(self._notification_btn)
            style.polish(self._notification_btn)

        self._banner.apply_view_model(vm.banner)
        self._banner_wrap.setVisible(vm.banner.visible)
        self._rail_conn_label.setText(vm.rail_connection_text)
        self._rail_sync_label.setText(vm.rail_sync_text)
        self._footer_label.setText(vm.footer_text)

        dashboard_vm = build_dashboard_view_model(snapshot)
        self.dashboard_page.apply_view_model(dashboard_vm)

        if not snapshot.has_trusted_status:
            self._clear_alerts_data()
        elif self._is_connection_live():
            if (
                self._current_destination is NavDestination.ALERTS
                and not self._alerts_loaded_once
                and not self._alerts_loading
            ):
                self._fetch_alerts_list()
            elif (
                self._current_destination is NavDestination.EVENTS
                and not self._events_loaded_once
                and not self._events_loading
            ):
                self._fetch_events_list()
            elif (
                self._current_destination is NavDestination.RECOVERY
                and not self._recovery_loaded_once
                and not self._recovery_loading
            ):
                self._fetch_recovery_data()

        self._render_alerts_page()
        self._render_events_page()
        self._render_protection_page()
        self._render_recovery_page()
        self._render_settings_notification_privacy()
        self.settings_page.apply_view_model(vm.pages[NavDestination.SETTINGS])
        self.settings_page.apply_diagnostics(vm.diagnostics)

    def closeEvent(self, event: QCloseEvent) -> None:
        # Cleanly cancel/stop only local UI background reads; never touch cyrowalld.
        self._worker.shutdown()
        super().closeEvent(event)
