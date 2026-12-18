"""Overview Dashboard screen and virtualized recent-events table (Phase 03).

All text widgets enforce Qt.TextFormat.PlainText and non-color-only symbols.
No blocking I/O runs on the UI thread; refreshes delegate to IpcWorkerController.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, Signal
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cyrowall_ui.state.connection import ScreenLoadState
from cyrowall_ui.theme.tokens import DESIGN_TOKENS
from cyrowall_ui.viewmodels.dashboard import (
    DashboardViewModel,
    KpiCardViewModel,
    RecentIncidentRowViewModel,
)
from cyrowall_ui.viewmodels.shell import NavDestination
from cyrowall_ui.views.widgets import (
    KeyValueGrid,
    _repolish,
    configure_scroll_area,
    make_plain_label,
)

_RECENT_EVENTS_HEADERS: tuple[str, ...] = (
    "Zaman",
    "Süreç",
    "Eylem / Güven",
    "Kök",
    "Dosya #",
    "Durum",
)


class RecentIncidentsTableModel(QAbstractTableModel):
    """Virtualized plain-text table model for up to 5 recent redacted incidents."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: tuple[RecentIncidentRowViewModel, ...] = ()

    @property
    def rows(self) -> tuple[RecentIncidentRowViewModel, ...]:
        return self._rows

    def set_rows(self, rows: tuple[RecentIncidentRowViewModel, ...]) -> None:
        if rows == self._rows:
            return
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def rowCount(
        self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()
    ) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(
        self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()
    ) -> int:
        if parent.isValid():
            return 0
        return len(_RECENT_EVENTS_HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(_RECENT_EVENTS_HEADERS)
        ):
            return _RECENT_EVENTS_HEADERS[section]
        return None

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid():
            return None
        row_idx = index.row()
        col_idx = index.column()
        if not (0 <= row_idx < len(self._rows)):
            return None
        row = self._rows[row_idx]
        values = (
            row.time_text,
            row.process_text,
            row.action_confidence_text,
            row.root_label_text,
            row.affected_files_text,
            row.status_text,
        )
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            return values[col_idx]
        if role == Qt.ItemDataRole.TextAlignmentRole and col_idx == 4:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None


class KpiCard(QFrame):
    """Accessible interactive summary card displaying symbol + primary value + secondary caption."""

    clicked = Signal()

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        action_hint: str = "",
    ) -> None:
        super().__init__(parent)
        self.setObjectName("KpiCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setMinimumHeight(106)
        self._clickable = bool(action_hint)
        if self._clickable:
            self.setProperty("clickable", "true")
            self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        layout.setSpacing(DESIGN_TOKENS.space_xs)

        top_row = QHBoxLayout()
        top_row.setSpacing(DESIGN_TOKENS.space_sm)
        self._title_label = make_plain_label("", object_name="KpiTitleLabel")
        top_row.addWidget(self._title_label, stretch=1)

        self._hint_label = make_plain_label(action_hint, object_name="KpiActionHint")
        self._hint_label.setVisible(bool(action_hint))
        top_row.addWidget(self._hint_label)
        layout.addLayout(top_row)

        self._value_label = make_plain_label("", object_name="KpiValueLabel", word_wrap=True)
        self._secondary_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)

        layout.addWidget(self._value_label)
        layout.addWidget(self._secondary_label)
        layout.addStretch(1)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if self._clickable and event.button() == Qt.MouseButton.LeftButton:
            self.clicked.emit()
            event.accept()
            return
        super().mousePressEvent(event)

    @property
    def title_text(self) -> str:
        return self._title_label.text()

    @property
    def value_text(self) -> str:
        return self._value_label.text()

    @property
    def secondary_text(self) -> str:
        return self._secondary_label.text()

    def apply_view_model(self, vm: KpiCardViewModel) -> None:
        self._title_label.setText(vm.title)
        self._value_label.setText(f"{vm.symbol} {vm.primary_value}")
        self._secondary_label.setText(vm.secondary_text)
        self.setAccessibleName(vm.title)
        self.setAccessibleDescription(vm.accessible_summary)
        self.setToolTip(vm.accessible_summary)
        self.setProperty("severity", vm.severity.value)
        _repolish(self)


class DashboardPage(QWidget):
    """Overview Dashboard displaying real daemon status, KPI cards, and recent events."""

    refresh_requested = Signal()
    view_all_events_requested = Signal()
    navigate_requested = Signal(object)  # NavDestination

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._last_vm: DashboardViewModel | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self._scroll = QScrollArea(self)
        outer.addWidget(self._scroll)

        self._content = QWidget()
        layout = QVBoxLayout(self._content)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_xl,
        )
        layout.setSpacing(DESIGN_TOKENS.space_lg)

        # Header row: heading + last updated timestamp + manual refresh button
        header_row = QHBoxLayout()
        header_row.setSpacing(DESIGN_TOKENS.space_md)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        self._heading = make_plain_label("◈ Genel Bakış", object_name="PageHeading", word_wrap=True)
        self._last_updated_label = make_plain_label(
            "Son güncelleme: Henüz senkronize edilmedi",
            object_name="MutedCaption",
            word_wrap=True,
        )
        title_col.addWidget(self._heading)
        title_col.addWidget(self._last_updated_label)
        header_row.addLayout(title_col, stretch=1)

        self._refresh_btn = QPushButton("↻ Durumu Yenile")
        self._refresh_btn.setAccessibleName("Genel bakış durumunu yenile")
        self._refresh_btn.setToolTip("Arka planda daemon durumunu ve son olayları yenile")
        self._refresh_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.clicked.connect(self.refresh_requested.emit)
        header_row.addWidget(self._refresh_btn, alignment=Qt.AlignmentFlag.AlignVCenter)
        layout.addLayout(header_row)

        # Dev-only DEMO banner (hidden in real mode)
        self._demo_banner = QFrame()
        self._demo_banner.setObjectName("DemoBanner")
        self._demo_banner.setVisible(False)
        demo_layout = QHBoxLayout(self._demo_banner)
        demo_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        self._demo_label = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        demo_layout.addWidget(self._demo_label)
        layout.addWidget(self._demo_banner)

        # Conditional state banner card (Loading / Disconnected / Error / StaleData)
        self._state_card = QFrame()
        self._state_card.setObjectName("StateCard")
        self._state_card.setVisible(False)
        state_layout = QVBoxLayout(self._state_card)
        state_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        state_layout.setSpacing(DESIGN_TOKENS.space_sm)

        self._state_heading = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._state_detail = make_plain_label("", word_wrap=True)
        self._state_retry_btn = QPushButton("Bağlantıyı Yeniden Dene")
        self._state_retry_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._state_retry_btn.clicked.connect(self.refresh_requested.emit)
        self._state_retry_btn.setVisible(False)
        state_layout.addWidget(self._state_heading)
        state_layout.addWidget(self._state_detail)
        state_layout.addWidget(self._state_retry_btn)
        layout.addWidget(self._state_card)

        # Contextual guided onboarding card when connected with 0 protected folders
        self._empty_scope_guide = QFrame()
        self._empty_scope_guide.setObjectName("QuickGuideCard")
        self._empty_scope_guide.setVisible(False)
        guide_layout = QHBoxLayout(self._empty_scope_guide)
        guide_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        guide_layout.setSpacing(DESIGN_TOKENS.space_md)
        guide_text_col = QVBoxLayout()
        guide_text_col.setSpacing(4)
        guide_text_col.addWidget(
            make_plain_label(
                "Koruma kapsamınız henüz boş",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )
        guide_text_col.addWidget(
            make_plain_label(
                "Belgelerim veya projeleriniz gibi önemli klasörleri korumaya almak için Koruma ekranından klasör ekleyebilirsiniz.",
                word_wrap=True,
            )
        )
        guide_layout.addLayout(guide_text_col, stretch=1)
        self._guide_protect_btn = QPushButton("⛨ Koruma Ayarlarına Git →")
        self._guide_protect_btn.setObjectName("PrimaryButton")
        self._guide_protect_btn.setAccessibleName("Koruma ekranına git ve klasör ekle")
        self._guide_protect_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._guide_protect_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._guide_protect_btn.clicked.connect(
            lambda: self.navigate_requested.emit(NavDestination.PROTECTION)
        )
        guide_layout.addWidget(self._guide_protect_btn, alignment=Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self._empty_scope_guide)

        # 2x2 responsive interactive KPI cards grid
        kpi_grid = QGridLayout()
        kpi_grid.setSpacing(DESIGN_TOKENS.space_md)
        self._mode_card = KpiCard(action_hint="Yönet →")
        self._health_card = KpiCard(action_hint="Tanılama →")
        self._roots_card = KpiCard(action_hint="Klasörler →")
        self._incidents_card = KpiCard(action_hint="Uyarılar →")

        self._mode_card.clicked.connect(
            lambda: self.navigate_requested.emit(NavDestination.PROTECTION)
        )
        self._health_card.clicked.connect(
            lambda: self.navigate_requested.emit(NavDestination.SETTINGS)
        )
        self._roots_card.clicked.connect(
            lambda: self.navigate_requested.emit(NavDestination.PROTECTION)
        )
        self._incidents_card.clicked.connect(
            lambda: self.navigate_requested.emit(NavDestination.ALERTS)
        )

        kpi_grid.addWidget(self._mode_card, 0, 0)
        kpi_grid.addWidget(self._health_card, 0, 1)
        kpi_grid.addWidget(self._roots_card, 1, 0)
        kpi_grid.addWidget(self._incidents_card, 1, 1)
        kpi_grid.setColumnStretch(0, 1)
        kpi_grid.setColumnStretch(1, 1)
        layout.addLayout(kpi_grid)

        # Quick Status Summary card (using non-clipping KeyValueGrid)
        summary_card = QFrame()
        summary_card.setObjectName("SurfaceCard")
        summary_outer = QVBoxLayout(summary_card)
        summary_outer.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        summary_outer.setSpacing(DESIGN_TOKENS.space_md)
        summary_outer.addWidget(make_plain_label("Hızlı Durum Özeti", object_name="SectionTitle"))

        summary_grid = KeyValueGrid(summary_card, key_min_width=165)
        self._summary_roots = make_plain_label("Bilinmiyor", word_wrap=True)
        self._summary_canary = make_plain_label("Bilinmiyor", word_wrap=True)
        self._summary_dropped = make_plain_label("Bilinmiyor", word_wrap=True)
        self._summary_agent = make_plain_label("? Bilinmiyor", word_wrap=True)
        self._summary_last_event = make_plain_label("Bilinmiyor", word_wrap=True)
        self._summary_degraded = make_plain_label("Yok", word_wrap=True)

        summary_grid.add_row("İzlenen dizinler:", self._summary_roots)
        summary_grid.add_row("Canary özeti:", self._summary_canary)
        summary_grid.add_row("Düşen olaylar:", self._summary_dropped)
        summary_grid.add_row("Bildirim ajanı:", self._summary_agent)
        summary_grid.add_row("Son olay:", self._summary_last_event)
        summary_grid.add_row("Bozulma nedenleri:", self._summary_degraded)
        summary_outer.addWidget(summary_grid)
        layout.addWidget(summary_card)

        # Recent Redacted Incidents card (<= 5 rows)
        events_card = QFrame()
        events_card.setObjectName("SurfaceCard")
        events_layout = QVBoxLayout(events_card)
        events_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        events_layout.setSpacing(DESIGN_TOKENS.space_md)

        events_header = QHBoxLayout()
        events_title = make_plain_label(
            "Son Redakte Uyarılar (en fazla 5 öğe)", object_name="SectionTitle"
        )
        self._view_all_btn = QPushButton("Tümünü Gör →")
        self._view_all_btn.setAccessibleName("Tüm olayları görüntüle")
        self._view_all_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._view_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._view_all_btn.clicked.connect(self.view_all_events_requested.emit)
        events_header.addWidget(events_title)
        events_header.addStretch(1)
        events_header.addWidget(self._view_all_btn)
        events_layout.addLayout(events_header)

        # Sub-state banner/placeholder for Recent Events
        self._events_state_frame = QFrame()
        self._events_state_frame.setObjectName("StateCard")
        ev_state_layout = QVBoxLayout(self._events_state_frame)
        ev_state_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        ev_state_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._events_state_heading = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._events_state_detail = make_plain_label("", word_wrap=True)
        self._events_retry_btn = QPushButton("Olayları Yeniden Dene")
        self._events_retry_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._events_retry_btn.clicked.connect(self.refresh_requested.emit)
        self._events_retry_btn.setVisible(False)
        ev_state_layout.addWidget(self._events_state_heading)
        ev_state_layout.addWidget(self._events_state_detail)
        ev_state_layout.addWidget(self._events_retry_btn)
        events_layout.addWidget(self._events_state_frame)

        # Virtualized QTableView for recent redacted incidents
        self._table_model = RecentIncidentsTableModel(self)
        self._events_table = QTableView()
        self._events_table.setObjectName("RecentEventsTable")
        self._events_table.setAccessibleName("Son redakte uyarılar tablosu")
        self._events_table.setModel(self._table_model)
        self._events_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._events_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._events_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._events_table.setAlternatingRowColors(True)
        self._events_table.setWordWrap(False)
        self._events_table.setShowGrid(False)
        self._events_table.verticalHeader().setVisible(False)
        self._events_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self._events_table.verticalHeader().setDefaultSectionSize(38)
        self._events_table.setMinimumHeight(210)
        self._events_table.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        h_header = self._events_table.horizontalHeader()
        h_header.setStretchLastSection(True)
        h_header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        h_header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        h_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        h_header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        events_layout.addWidget(self._events_table)

        layout.addWidget(events_card)
        layout.addStretch(1)

        configure_scroll_area(self._scroll, self._content)

    @property
    def heading_text(self) -> str:
        return self._heading.text()

    @property
    def last_updated_text(self) -> str:
        return self._last_updated_label.text()

    @property
    def demo_banner_visible(self) -> bool:
        return not self._demo_banner.isHidden()

    @property
    def demo_banner_text(self) -> str:
        return self._demo_label.text()

    @property
    def state_banner_visible(self) -> bool:
        return not self._state_card.isHidden()

    @property
    def state_heading_text(self) -> str:
        return self._state_heading.text()

    @property
    def mode_card(self) -> KpiCard:
        return self._mode_card

    @property
    def health_card(self) -> KpiCard:
        return self._health_card

    @property
    def roots_card(self) -> KpiCard:
        return self._roots_card

    @property
    def incidents_card(self) -> KpiCard:
        return self._incidents_card

    @property
    def summary_roots_text(self) -> str:
        return self._summary_roots.text()

    @property
    def summary_canary_text(self) -> str:
        return self._summary_canary.text()

    @property
    def summary_last_event_text(self) -> str:
        return self._summary_last_event.text()

    @property
    def summary_degraded_text(self) -> str:
        return self._summary_degraded.text()

    @property
    def events_table_model(self) -> RecentIncidentsTableModel:
        return self._table_model

    @property
    def events_table_visible(self) -> bool:
        return not self._events_table.isHidden()

    @property
    def events_state_heading_text(self) -> str:
        return self._events_state_heading.text()

    @property
    def view_all_button(self) -> QPushButton:
        return self._view_all_btn

    @property
    def refresh_button(self) -> QPushButton:
        return self._refresh_btn

    @property
    def current_load_state(self) -> ScreenLoadState | None:
        return self._last_vm.load_state if self._last_vm is not None else None

    def apply_view_model(self, vm: DashboardViewModel) -> None:
        self._last_vm = vm
        self._heading.setText(vm.heading)
        self._last_updated_label.setText(vm.last_updated_text)

        self._demo_banner.setVisible(vm.is_demo_mode)
        if vm.is_demo_mode:
            self._demo_label.setText(vm.demo_banner_text)

        self._state_card.setVisible(vm.state_banner_visible)
        if vm.state_banner_visible:
            self._state_heading.setText(f"{vm.state_symbol} {vm.state_heading}")
            self._state_detail.setText(vm.state_detail)
            self._state_card.setProperty("severity", vm.state_severity.value)
            _repolish(self._state_card)
            self._state_retry_btn.setVisible(vm.show_retry_action)

        self._mode_card.apply_view_model(vm.protection_mode_card)
        self._health_card.apply_view_model(vm.service_health_card)
        self._roots_card.apply_view_model(vm.protected_roots_card)
        self._incidents_card.apply_view_model(vm.incidents_card)

        qs = vm.quick_summary
        # Show friendly setup guide when connected and no protected folders are configured yet
        show_empty_guide = (
            qs.has_data
            and vm.load_state in (ScreenLoadState.READY, ScreenLoadState.EMPTY)
            and vm.protected_roots_card.primary_value.startswith("0 ")
        )
        self._empty_scope_guide.setVisible(show_empty_guide)

        self._summary_roots.setText(qs.protected_roots_summary)
        self._summary_canary.setText(qs.canary_summary)
        self._summary_dropped.setText(qs.dropped_events_summary)
        self._summary_agent.setText(qs.agent_status_summary)
        self._summary_last_event.setText(qs.last_event_summary)
        if qs.degraded_reasons:
            self._summary_degraded.setText("\n".join(f"• {r}" for r in qs.degraded_reasons))
        elif qs.has_data:
            self._summary_degraded.setText("Yok")
        else:
            self._summary_degraded.setText("Bilinmiyor")

        ev = vm.recent_events
        self._table_model.set_rows(ev.rows)
        has_rows = len(ev.rows) > 0
        self._events_table.setVisible(has_rows)

        show_ev_state = (not has_rows) or (ev.load_state is ScreenLoadState.STALE_DATA)
        self._events_state_frame.setVisible(show_ev_state)
        if show_ev_state:
            self._events_state_heading.setText(f"{ev.state_symbol} {ev.state_heading}")
            self._events_state_detail.setText(ev.state_detail)
            self._events_state_frame.setProperty("severity", ev.state_severity.value)
            _repolish(self._events_state_frame)
            self._events_retry_btn.setVisible(ev.show_retry_action)
