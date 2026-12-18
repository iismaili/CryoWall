"""Phase 06 — Events History, Filtering, Pagination & Redacted Export view.

Security & Quality invariants:
- Strictly Qt.TextFormat.PlainText for every QLabel and QPlainTextEdit (zero HTML/Markdown).
- Virtualized QAbstractTableModel + QTableView with deterministic pagination so large
  lists never freeze the UI thread.
- Detail panel shows time, strong process identity (never bare PID), source, and
  detection rationale.
- Export dialog enables sensitive-path & root-label masking by default, always scrubs
  raw `/home/`, `/root/`, `/var/lib/cyrowall/` paths, supports clipboard copy and
  user-chosen atomic QSaveFile save (zero background file writes or Python open()).
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QIODeviceBase,
    QModelIndex,
    QPersistentModelIndex,
    QSaveFile,
    Qt,
    Signal,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cyrowall_ui.ipc.protocol import RedactedIncidentDetailDto, RedactedIncidentSummaryDto
from cyrowall_ui.state.connection import ScreenLoadState
from cyrowall_ui.theme.tokens import DESIGN_TOKENS
from cyrowall_ui.viewmodels.events import (
    VALID_PAGE_SIZES,
    DateRangeFilter,
    EventDetailViewModel,
    EventRowViewModel,
    EventsFilterState,
    EventsPageViewModel,
    ExportFormat,
    SeverityFilter,
    build_redacted_export_payload,
)
from cyrowall_ui.views.widgets import (
    KeyValueGrid,
    _repolish,
    configure_scroll_area,
    make_plain_label,
)

_EVENTS_TABLE_HEADERS: tuple[str, ...] = (
    "Zaman",
    "Önem",
    "Süreç",
    "Kaynak / Güven",
    "Dosya #",
    "Tespit Özeti / Gerekçe",
)


class EventsTableModel(QAbstractTableModel):
    """Virtualized PlainText table model for paginated event history rows."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: tuple[EventRowViewModel, ...] = ()

    @property
    def rows(self) -> tuple[EventRowViewModel, ...]:
        return self._rows

    def set_rows(self, rows: tuple[EventRowViewModel, ...]) -> None:
        if rows == self._rows:
            return
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def row_at(self, row_idx: int) -> EventRowViewModel | None:
        if 0 <= row_idx < len(self._rows):
            return self._rows[row_idx]
        return None

    def row_index_for_incident(self, incident_id: str | None) -> int:
        if not incident_id:
            return -1
        for idx, row in enumerate(self._rows):
            if row.incident_id == incident_id:
                return idx
        return -1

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
        return len(_EVENTS_TABLE_HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(_EVENTS_TABLE_HEADERS)
        ):
            return _EVENTS_TABLE_HEADERS[section]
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
            row.severity_text,
            row.process_text,
            row.source_text,
            row.affected_files_text,
            row.reason_summary_text,
        )
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            return values[col_idx]
        return None


class ExportEventsDialog(QDialog):
    """Redacted events export dialog with sensitive-path masking toggle (default ON)."""

    def __init__(
        self,
        items: list[RedactedIncidentSummaryDto] | tuple[RedactedIncidentSummaryDto, ...],
        *,
        detail_cache: dict[str, RedactedIncidentDetailDto] | None = None,
        initial_mask_sensitive_paths: bool = True,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._items = tuple(items)
        self._detail_cache = dict(detail_cache or {})
        self._last_export_status = ""

        self.setWindowTitle("Olay Geçmişini Dışa Aktar (Redakte) — CyroWall")
        self.setModal(True)
        self.setMinimumSize(640, 480)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        layout.setSpacing(DESIGN_TOKENS.space_md)

        layout.addWidget(
            make_plain_label(
                "⤓ Redakte Olay Geçmişi Dışa Aktarımı",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )
        layout.addWidget(
            make_plain_label(
                f"Filtrelenmiş {len(self._items)} redakte olay kaydı dışa aktarılacak. "
                "Tam dosya yolları ve dosya içerikleri IPC v1 gereği hiçbir zaman dahil edilmez.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )

        # Controls row: Masking toggle + Format selector
        controls_row = QHBoxLayout()
        controls_row.setSpacing(DESIGN_TOKENS.space_md)

        self._mask_cb = QCheckBox(
            "Hassas dosya yollarını ve korunan kök etiketlerini maskele (önerilen)", self
        )
        self._mask_cb.setAccessibleName("Dışa aktarmada hassas dosya yollarını maskele")
        self._mask_cb.setChecked(initial_mask_sensitive_paths)
        self._mask_cb.toggled.connect(self._refresh_preview)
        controls_row.addWidget(self._mask_cb, stretch=1)

        controls_row.addWidget(make_plain_label("Biçim:"))
        self._format_combo = QComboBox(self)
        self._format_combo.setAccessibleName("Dışa aktarma biçimi")
        self._format_combo.addItem("Redakte JSON (.json)", ExportFormat.JSON)
        self._format_combo.addItem("Salt Metin (.txt)", ExportFormat.PLAIN_TEXT)
        self._format_combo.currentIndexChanged.connect(self._refresh_preview)
        controls_row.addWidget(self._format_combo)

        layout.addLayout(controls_row)

        self._preview = QPlainTextEdit(self)
        self._preview.setReadOnly(True)
        self._preview.setAccessibleName("Dışa aktarma önizlemesi")
        layout.addWidget(self._preview, stretch=1)

        self._status_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        layout.addWidget(self._status_label)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(DESIGN_TOKENS.space_sm)

        self._copy_btn = QPushButton("📋 Panoya Kopyala", self)
        self._copy_btn.setAccessibleName("Redakte dışa aktarmayı panoya kopyala")
        self._copy_btn.clicked.connect(self._on_copy_clicked)

        self._save_btn = QPushButton("💾 Dosyaya Kaydet…", self)
        self._save_btn.setAccessibleName("Redakte dışa aktarmayı dosyaya kaydet")
        self._save_btn.clicked.connect(self._on_save_clicked)

        self._close_btn = QPushButton("Kapat", self)
        self._close_btn.clicked.connect(self.accept)

        btn_row.addWidget(self._copy_btn)
        btn_row.addWidget(self._save_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self._close_btn)
        layout.addLayout(btn_row)

        self._refresh_preview()

    @property
    def mask_checkbox(self) -> QCheckBox:
        return self._mask_cb

    @property
    def format_combo(self) -> QComboBox:
        return self._format_combo

    @property
    def preview_text(self) -> str:
        return self._preview.toPlainText()

    @property
    def status_text(self) -> str:
        return self._status_label.text()

    def current_format(self) -> ExportFormat:
        data = self._format_combo.currentData()
        return data if isinstance(data, ExportFormat) else ExportFormat.JSON

    def current_payload(self) -> str:
        return build_redacted_export_payload(
            self._items,
            detail_cache=self._detail_cache,
            mask_sensitive_paths=self._mask_cb.isChecked(),
            export_format=self.current_format(),
        )

    def _refresh_preview(self) -> None:
        self._preview.setPlainText(self.current_payload())

    def _on_copy_clicked(self) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(self.current_payload())
            self._status_label.setText(
                "✓ Redakte dışa aktarma panoya kopyalandı (hassas maskeleme: "
                + ("AÇIK)." if self._mask_cb.isChecked() else "KAPALI — ham yollar yine temizlendi).")
            )

    def save_to_path(self, target_path: str) -> bool:
        """Atomically writes redacted export payload to a user-selected path via QSaveFile."""
        if not target_path:
            return False
        payload = self.current_payload()
        save_file = QSaveFile(target_path)
        if not save_file.open(
            QIODeviceBase.OpenModeFlag.WriteOnly | QIODeviceBase.OpenModeFlag.Text
        ):
            self._status_label.setText(
                f"✕ Dosya açılamadı (disk alanı veya izin hatası: {save_file.errorString()})"
            )
            return False
        encoded = payload.encode("utf-8")
        written = save_file.write(encoded)
        if written != len(encoded) or not save_file.commit():
            save_file.cancelWriting()
            self._status_label.setText(
                f"✕ Dosya yazılamadı (disk alanı yetersiz veya G/Ç hatası: {save_file.errorString()})"
            )
            return False
        self._status_label.setText("✓ Redakte olay raporu seçilen dosyaya güvenli biçimde kaydedildi.")
        return True

    def _on_save_clicked(self) -> None:
        fmt = self.current_format()
        default_name = (
            "cyrowall-events-redacted.json"
            if fmt is ExportFormat.JSON
            else "cyrowall-events-redacted.txt"
        )
        file_filter = (
            "JSON Dosyaları (*.json)" if fmt is ExportFormat.JSON else "Metin Dosyaları (*.txt)"
        )
        chosen, _ = QFileDialog.getSaveFileName(
            self,
            "Redakte Olay Geçmişini Kaydet",
            default_name,
            file_filter,
        )
        if chosen:
            self.save_to_path(chosen)


class EventsPage(QWidget):
    """Events History screen with date/severity filters, pagination, detail & redacted export."""

    refresh_requested = Signal()
    filter_changed = Signal(object)  # EventsFilterState
    incident_selected = Signal(str)
    export_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._last_vm: EventsPageViewModel | None = None
        self._syncing_controls = False
        self._syncing_selection = False

        root = QVBoxLayout(self)
        root.setContentsMargins(
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
        )
        root.setSpacing(DESIGN_TOKENS.space_md)

        # Header row
        header_row = QHBoxLayout()
        header_row.setSpacing(DESIGN_TOKENS.space_md)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self._heading = make_plain_label(
            "≡ Olaylar — Geçmiş ve Dışa Aktarma",
            object_name="PageHeading",
            word_wrap=True,
        )
        self._last_updated_label = make_plain_label(
            "Son güncelleme: Henüz senkronize edilmedi",
            object_name="MutedCaption",
            word_wrap=True,
        )
        title_col.addWidget(self._heading)
        title_col.addWidget(self._last_updated_label)
        header_row.addLayout(title_col, stretch=1)

        self._export_btn = QPushButton("⤓ Dışa Aktar (Redakte)", self)
        self._export_btn.setAccessibleName("Olay geçmişini maskeleme seçeneğiyle dışa aktar")
        self._export_btn.setEnabled(False)
        self._export_btn.clicked.connect(self.export_requested.emit)
        header_row.addWidget(self._export_btn)

        self._refresh_btn = QPushButton("↻ Yenile", self)
        self._refresh_btn.setAccessibleName("Olay geçmişini yenile")
        self._refresh_btn.clicked.connect(self.refresh_requested.emit)
        header_row.addWidget(self._refresh_btn)

        root.addLayout(header_row)

        # Dev-only DEMO banner
        self._demo_banner = QFrame(self)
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
        root.addWidget(self._demo_banner)

        # Disk-space shortage / partial-error warning banner
        self._telemetry_card = QFrame(self)
        self._telemetry_card.setObjectName("StateCard")
        self._telemetry_card.setVisible(False)
        tc_layout = QVBoxLayout(self._telemetry_card)
        tc_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        tc_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._telemetry_title = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._telemetry_detail = make_plain_label("", word_wrap=True)
        tc_layout.addWidget(self._telemetry_title)
        tc_layout.addWidget(self._telemetry_detail)
        root.addWidget(self._telemetry_card)

        # Filter bar card (Two-row spacious layout: Search + Reset on top, dropdowns cleanly below)
        filter_card = QFrame(self)
        filter_card.setObjectName("SurfaceCard")
        filter_outer = QVBoxLayout(filter_card)
        filter_outer.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        filter_outer.setSpacing(DESIGN_TOKENS.space_sm)

        search_row = QHBoxLayout()
        search_row.setSpacing(DESIGN_TOKENS.space_sm)
        self._search_input = QLineEdit(filter_card)
        self._search_input.setAccessibleName("Olay metin arama")
        self._search_input.setPlaceholderText("🔍 Süreç, olay ID veya eylem ara (salt-metin)…")
        self._search_input.textChanged.connect(self._on_filter_control_changed)
        search_row.addWidget(self._search_input, stretch=1)

        self._reset_filter_btn = QPushButton("Filtreleri Sıfırla", filter_card)
        self._reset_filter_btn.setAccessibleName("Olay filtrelerini sıfırla")
        self._reset_filter_btn.clicked.connect(self._on_reset_filters)
        search_row.addWidget(self._reset_filter_btn)
        filter_outer.addLayout(search_row)

        row1 = QHBoxLayout()
        row1.setSpacing(DESIGN_TOKENS.space_sm)

        row1.addWidget(make_plain_label("Tarih:", object_name="FieldKeyLabel"))
        self._date_combo = QComboBox(filter_card)
        self._date_combo.setAccessibleName("Tarih aralığı filtresi")
        self._date_combo.setMinimumWidth(160)
        self._date_combo.addItem("Tüm tarihler", DateRangeFilter.ALL)
        self._date_combo.addItem("Son 1 saat", DateRangeFilter.LAST_1H)
        self._date_combo.addItem("Son 24 saat", DateRangeFilter.LAST_24H)
        self._date_combo.addItem("Son 7 gün", DateRangeFilter.LAST_7D)
        self._date_combo.addItem("Özel aralık (YYYY-AA-GG)", DateRangeFilter.CUSTOM)
        self._date_combo.currentIndexChanged.connect(self._on_filter_control_changed)
        row1.addWidget(self._date_combo)

        row1.addSpacing(DESIGN_TOKENS.space_xs)
        row1.addWidget(make_plain_label("Önem:", object_name="FieldKeyLabel"))
        self._severity_combo = QComboBox(filter_card)
        self._severity_combo.setAccessibleName("Önem derecesi filtresi")
        self._severity_combo.setMinimumWidth(150)
        self._severity_combo.addItem("Tümü", SeverityFilter.ALL)
        self._severity_combo.addItem("⛔ Kritik / Askıda", SeverityFilter.CRITICAL_SUSPENDED)
        self._severity_combo.addItem("⚠ Yüksek", SeverityFilter.HIGH)
        self._severity_combo.addItem("⚑ Orta", SeverityFilter.MEDIUM)
        self._severity_combo.addItem("◉ Düşük / Bilgi", SeverityFilter.LOW)
        self._severity_combo.currentIndexChanged.connect(self._on_filter_control_changed)
        row1.addWidget(self._severity_combo)

        row1.addSpacing(DESIGN_TOKENS.space_xs)
        row1.addWidget(make_plain_label("Kök:", object_name="FieldKeyLabel"))
        self._root_combo = QComboBox(filter_card)
        self._root_combo.setAccessibleName("Korunan kök filtresi")
        self._root_combo.setMinimumWidth(140)
        self._root_combo.addItem("Tüm kökler", "")
        self._root_combo.currentIndexChanged.connect(self._on_filter_control_changed)
        row1.addWidget(self._root_combo)
        row1.addStretch(1)

        filter_outer.addLayout(row1)

        # Custom date inputs row (visible only when DateRangeFilter.CUSTOM is selected)
        self._custom_date_widget = QWidget(filter_card)
        custom_row = QHBoxLayout(self._custom_date_widget)
        custom_row.setContentsMargins(0, 0, 0, 0)
        custom_row.setSpacing(DESIGN_TOKENS.space_sm)
        custom_row.addWidget(make_plain_label("Başlangıç (YYYY-AA-GG):"))
        self._start_date_input = QLineEdit(self._custom_date_widget)
        self._start_date_input.setAccessibleName("Özel başlangıç tarihi")
        self._start_date_input.setPlaceholderText("2026-12-01")
        self._start_date_input.setMaximumWidth(140)
        self._start_date_input.textChanged.connect(self._on_filter_control_changed)
        custom_row.addWidget(self._start_date_input)

        custom_row.addWidget(make_plain_label("Bitiş (YYYY-AA-GG):"))
        self._end_date_input = QLineEdit(self._custom_date_widget)
        self._end_date_input.setAccessibleName("Özel bitiş tarihi")
        self._end_date_input.setPlaceholderText("2026-12-31")
        self._end_date_input.setMaximumWidth(140)
        self._end_date_input.textChanged.connect(self._on_filter_control_changed)
        custom_row.addWidget(self._end_date_input)
        custom_row.addStretch(1)
        self._custom_date_widget.setVisible(False)
        filter_outer.addWidget(self._custom_date_widget)

        self._filter_error_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._filter_error_label.setVisible(False)
        filter_outer.addWidget(self._filter_error_label)

        root.addWidget(filter_card)

        # Main splitter: Left = Paginated virtualized table, Right = Event Detail
        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setChildrenCollapsible(False)

        left_pane = QFrame(splitter)
        left_pane.setObjectName("SurfaceCard")
        left_layout = QVBoxLayout(left_pane)
        left_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        left_layout.setSpacing(DESIGN_TOKENS.space_sm)

        tbl_header = QVBoxLayout()
        tbl_header.setSpacing(2)
        tbl_header.addWidget(make_plain_label("Olay Geçmişi Tablosu (Redakte)", object_name="SectionTitle"))
        self._privacy_badge_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        tbl_header.addWidget(self._privacy_badge_label)
        left_layout.addLayout(tbl_header)

        self._list_state_card = QFrame(left_pane)
        self._list_state_card.setObjectName("StateCard")
        lsc_layout = QVBoxLayout(self._list_state_card)
        lsc_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        lsc_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._list_state_heading = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._list_state_detail = make_plain_label("", word_wrap=True)
        self._list_retry_btn = QPushButton("Tekrar Dene", self._list_state_card)
        self._list_retry_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._list_retry_btn.clicked.connect(self.refresh_requested.emit)
        self._list_retry_btn.setVisible(False)
        lsc_layout.addWidget(self._list_state_heading)
        lsc_layout.addWidget(self._list_state_detail)
        lsc_layout.addWidget(self._list_retry_btn)
        left_layout.addWidget(self._list_state_card)

        self._table_model = EventsTableModel(self)
        self._table = QTableView(left_pane)
        self._table.setObjectName("EventsTable")
        self._table.setAccessibleName("Redakte olay geçmişi tablosu")
        self._table.setModel(self._table_model)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setAlternatingRowColors(True)
        self._table.setWordWrap(False)
        self._table.setShowGrid(False)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self._table.verticalHeader().setDefaultSectionSize(38)
        self._table.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        hh = self._table.horizontalHeader()
        hh.setStretchLastSection(True)
        hh.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        hh.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)

        sel_model = self._table.selectionModel()
        if sel_model is not None:
            sel_model.currentRowChanged.connect(self._on_table_row_changed)
        left_layout.addWidget(self._table, stretch=1)

        # Pagination bar
        pager_row = QHBoxLayout()
        pager_row.setSpacing(DESIGN_TOKENS.space_xs)
        pager_row.addWidget(make_plain_label("Boyut:", object_name="MutedCaption"))
        self._page_size_combo = QComboBox(left_pane)
        self._page_size_combo.setAccessibleName("Sayfa başına olay sayısı")
        for sz in VALID_PAGE_SIZES:
            self._page_size_combo.addItem(str(sz), sz)
        self._page_size_combo.setCurrentIndex(VALID_PAGE_SIZES.index(10))
        self._page_size_combo.currentIndexChanged.connect(self._on_page_size_changed)
        pager_row.addWidget(self._page_size_combo)

        pager_row.addStretch(1)
        self._page_info_label = make_plain_label("Sayfa 0 / 0 (0 kayıt)", object_name="MutedCaption")
        pager_row.addWidget(self._page_info_label)

        self._prev_btn = QPushButton("← Önceki", left_pane)
        self._prev_btn.setAccessibleName("Önceki olay sayfası")
        self._prev_btn.setEnabled(False)
        self._prev_btn.clicked.connect(self._on_prev_page)
        pager_row.addWidget(self._prev_btn)

        self._next_btn = QPushButton("Sonraki →", left_pane)
        self._next_btn.setAccessibleName("Sonraki olay sayfası")
        self._next_btn.setEnabled(False)
        self._next_btn.clicked.connect(self._on_next_page)
        pager_row.addWidget(self._next_btn)

        left_layout.addLayout(pager_row)

        # Right pane: Event detail (wraps cleanly with zero horizontal clipping)
        right_scroll = QScrollArea(splitter)
        right_scroll.setMinimumWidth(330)
        right_container = QWidget()
        right_layout = QVBoxLayout(right_container)
        right_layout.setContentsMargins(2, 0, 4, 0)
        right_layout.setSpacing(DESIGN_TOKENS.space_md)

        self._detail_state_card = QFrame(right_container)
        self._detail_state_card.setObjectName("StateCard")
        dsc_layout = QVBoxLayout(self._detail_state_card)
        dsc_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        dsc_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._detail_state_heading = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._detail_state_detail = make_plain_label("", word_wrap=True)
        dsc_layout.addWidget(self._detail_state_heading)
        dsc_layout.addWidget(self._detail_state_detail)
        right_layout.addWidget(self._detail_state_card)

        self._detail_body = QWidget(right_container)
        body_layout = QVBoxLayout(self._detail_body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(DESIGN_TOKENS.space_md)

        # Card 1: Zaman ve Kaynak
        time_src_card = QFrame(self._detail_body)
        time_src_card.setObjectName("SurfaceCard")
        ts_outer = QVBoxLayout(time_src_card)
        ts_outer.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        ts_outer.setSpacing(DESIGN_TOKENS.space_sm)
        ts_outer.addWidget(make_plain_label("Zaman ve Kaynak", object_name="SectionTitle"))

        ts_grid = KeyValueGrid(time_src_card, key_min_width=136)
        self._d_incident_id = make_plain_label("—", word_wrap=True)
        self._d_time = make_plain_label("—", word_wrap=True)
        self._d_root = make_plain_label("—", word_wrap=True)
        self._d_confidence = make_plain_label("—", word_wrap=True)
        self._d_files = make_plain_label("—", word_wrap=True)
        self._d_privacy = make_plain_label("", object_name="MutedCaption", word_wrap=True)

        ts_grid.add_row("Olay ID:", self._d_incident_id)
        ts_grid.add_row("Zaman:", self._d_time)
        ts_grid.add_row("Kaynak (Kök):", self._d_root)
        ts_grid.add_row("Atıf güveni:", self._d_confidence)
        ts_grid.add_row("Etkilenen dosya #:", self._d_files)
        ts_outer.addWidget(ts_grid)
        ts_outer.addWidget(self._d_privacy)
        body_layout.addWidget(time_src_card)

        # Card 2: Güçlü Süreç Kimliği
        proc_card = QFrame(self._detail_body)
        proc_card.setObjectName("SurfaceCard")
        p_outer = QVBoxLayout(proc_card)
        p_outer.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        p_outer.setSpacing(DESIGN_TOKENS.space_sm)
        p_outer.addWidget(make_plain_label("Güçlü Süreç Kimliği", object_name="SectionTitle"))

        p_grid = KeyValueGrid(proc_card, key_min_width=136)
        self._d_proc_comm = make_plain_label("—", word_wrap=True)
        self._d_exe_base = make_plain_label("—", word_wrap=True)
        self._d_ownership = make_plain_label("—", word_wrap=True)
        self._d_evidence = make_plain_label("—", word_wrap=True)

        p_grid.add_row("Süreç (comm):", self._d_proc_comm)
        p_grid.add_row("Çalıştırılabilir:", self._d_exe_base)
        p_grid.add_row("Durdurma sahipliği:", self._d_ownership)
        p_grid.add_row("Kimlik kanıtları:", self._d_evidence)
        p_outer.addWidget(p_grid)
        p_outer.addWidget(
            make_plain_label(
                "PID tek başına süreç kimliği değildir; backend pidfd, start_time ve yürütülebilir parmak izini doğrular.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )
        body_layout.addWidget(proc_card)

        # Card 3: Tespit Gerekçesi
        rationale_card = QFrame(self._detail_body)
        rationale_card.setObjectName("SurfaceCard")
        r_outer = QVBoxLayout(rationale_card)
        r_outer.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        r_outer.setSpacing(DESIGN_TOKENS.space_sm)
        r_outer.addWidget(make_plain_label("Tespit Gerekçesi", object_name="SectionTitle"))

        r_grid = KeyValueGrid(rationale_card, key_min_width=136)
        self._d_action = make_plain_label("—", word_wrap=True)
        self._d_risk = make_plain_label("—", word_wrap=True)
        self._d_evasion = make_plain_label("—", word_wrap=True)
        self._d_reasons = make_plain_label("—", word_wrap=True)

        r_grid.add_row("Eylem:", self._d_action)
        r_grid.add_row("Risk düzeyi:", self._d_risk)
        r_grid.add_row("Kaçış (self-SIGCONT):", self._d_evasion)
        r_grid.add_row("Gerekçeler:", self._d_reasons)
        r_outer.addWidget(r_grid)
        body_layout.addWidget(rationale_card)

        right_layout.addWidget(self._detail_body)
        right_layout.addStretch(1)
        configure_scroll_area(right_scroll, right_container, disable_horizontal=True)

        splitter.addWidget(left_pane)
        splitter.addWidget(right_scroll)
        splitter.setStretchFactor(0, 6)
        splitter.setStretchFactor(1, 5)
        splitter.setSizes([470, 410])
        root.addWidget(splitter, stretch=1)

    @property
    def heading_text(self) -> str:
        return self._heading.text()

    @property
    def table_model(self) -> EventsTableModel:
        return self._table_model

    @property
    def table_view(self) -> QTableView:
        return self._table

    @property
    def date_combo(self) -> QComboBox:
        return self._date_combo

    @property
    def severity_combo(self) -> QComboBox:
        return self._severity_combo

    @property
    def root_combo(self) -> QComboBox:
        return self._root_combo

    @property
    def search_input(self) -> QLineEdit:
        return self._search_input

    @property
    def start_date_input(self) -> QLineEdit:
        return self._start_date_input

    @property
    def end_date_input(self) -> QLineEdit:
        return self._end_date_input

    @property
    def page_size_combo(self) -> QComboBox:
        return self._page_size_combo

    @property
    def prev_page_button(self) -> QPushButton:
        return self._prev_btn

    @property
    def next_page_button(self) -> QPushButton:
        return self._next_btn

    @property
    def page_info_text(self) -> str:
        return self._page_info_label.text()

    @property
    def export_button(self) -> QPushButton:
        return self._export_btn

    @property
    def telemetry_warning_visible(self) -> bool:
        return not self._telemetry_card.isHidden()

    @property
    def telemetry_warning_title(self) -> str:
        return self._telemetry_title.text()

    @property
    def list_state_heading_text(self) -> str:
        return self._list_state_heading.text()

    @property
    def detail_visible(self) -> bool:
        return not self._detail_body.isHidden()

    @property
    def detail_time_text(self) -> str:
        return self._d_time.text()

    @property
    def detail_process_text(self) -> str:
        return self._d_proc_comm.text()

    @property
    def detail_root_text(self) -> str:
        return self._d_root.text()

    @property
    def detail_reasons_text(self) -> str:
        return self._d_reasons.text()

    @property
    def detail_evidence_text(self) -> str:
        return self._d_evidence.text()

    def _current_filter_state(self, *, page_index: int | None = None) -> EventsFilterState:
        date_val = self._date_combo.currentData()
        sev_val = self._severity_combo.currentData()
        root_val = self._root_combo.currentData()
        size_val = self._page_size_combo.currentData()
        cur_page = (
            page_index
            if page_index is not None
            else (self._last_vm.page_index if self._last_vm is not None else 0)
        )
        return EventsFilterState(
            date_range=date_val if isinstance(date_val, DateRangeFilter) else DateRangeFilter.ALL,
            custom_start_date=self._start_date_input.text().strip(),
            custom_end_date=self._end_date_input.text().strip(),
            severity=sev_val if isinstance(sev_val, SeverityFilter) else SeverityFilter.ALL,
            root_label=str(root_val or ""),
            search_query=self._search_input.text(),
            page_size=int(size_val) if isinstance(size_val, int) else 10,
            page_index=max(0, cur_page),
        )

    def _on_filter_control_changed(self) -> None:
        if self._syncing_controls:
            return
        date_val = self._date_combo.currentData()
        self._custom_date_widget.setVisible(date_val is DateRangeFilter.CUSTOM)
        self.filter_changed.emit(self._current_filter_state(page_index=0))

    def _on_page_size_changed(self) -> None:
        if self._syncing_controls:
            return
        self.filter_changed.emit(self._current_filter_state(page_index=0))

    def _on_prev_page(self) -> None:
        if self._last_vm is None or not self._last_vm.can_prev_page:
            return
        self.filter_changed.emit(self._current_filter_state(page_index=self._last_vm.page_index - 1))

    def _on_next_page(self) -> None:
        if self._last_vm is None or not self._last_vm.can_next_page:
            return
        self.filter_changed.emit(self._current_filter_state(page_index=self._last_vm.page_index + 1))

    def _on_reset_filters(self) -> None:
        self._syncing_controls = True
        try:
            self._date_combo.setCurrentIndex(0)
            self._severity_combo.setCurrentIndex(0)
            self._root_combo.setCurrentIndex(0)
            self._search_input.clear()
            self._start_date_input.clear()
            self._end_date_input.clear()
            self._custom_date_widget.setVisible(False)
        finally:
            self._syncing_controls = False
        self.filter_changed.emit(
            EventsFilterState(page_size=self._current_filter_state().page_size, page_index=0)
        )

    def _on_table_row_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if self._syncing_selection or not current.isValid():
            return
        row = self._table_model.row_at(current.row())
        if row is not None:
            self.incident_selected.emit(row.incident_id)

    def apply_view_model(self, vm: EventsPageViewModel) -> None:
        self._last_vm = vm
        self._heading.setText(vm.heading)
        self._last_updated_label.setText(vm.last_updated_text)
        self._privacy_badge_label.setText(vm.privacy_badge_text)
        self._export_btn.setEnabled(vm.can_export)

        self._demo_banner.setVisible(vm.is_demo_mode and bool(vm.demo_banner_text))
        self._demo_label.setText(vm.demo_banner_text)

        # Telemetry warning card (disk space shortage / partial error)
        tw = vm.telemetry_warning
        self._telemetry_card.setVisible(tw.visible)
        if tw.visible:
            self._telemetry_title.setText(tw.title)
            self._telemetry_detail.setText(tw.detail)
            self._telemetry_card.setProperty("severity", tw.severity.value)
            _repolish(self._telemetry_card)

        # Sync root combo options without resetting user choice unnecessarily
        self._syncing_controls = True
        try:
            existing_roots = [
                str(self._root_combo.itemData(i) or "") for i in range(self._root_combo.count())
            ]
            desired_roots = [""] + list(vm.available_root_labels)
            if existing_roots != desired_roots:
                self._root_combo.clear()
                self._root_combo.addItem("Tüm kökler", "")
                for lbl in vm.available_root_labels:
                    display_lbl = "[Gizli — gizlilik ayarı]" if vm.hide_sensitive_paths else lbl
                    self._root_combo.addItem(display_lbl, lbl)
            root_idx = self._root_combo.findData(vm.filter_state.root_label)
            self._root_combo.setCurrentIndex(root_idx if root_idx >= 0 else 0)

            date_idx = self._date_combo.findData(vm.filter_state.date_range)
            if date_idx >= 0:
                self._date_combo.setCurrentIndex(date_idx)
            self._custom_date_widget.setVisible(
                vm.filter_state.date_range is DateRangeFilter.CUSTOM
            )

            sev_idx = self._severity_combo.findData(vm.filter_state.severity)
            if sev_idx >= 0:
                self._severity_combo.setCurrentIndex(sev_idx)

            ps_idx = self._page_size_combo.findData(vm.page_size)
            if ps_idx >= 0:
                self._page_size_combo.setCurrentIndex(ps_idx)
        finally:
            self._syncing_controls = False

        self._filter_error_label.setVisible(bool(vm.filter_validation_error))
        self._filter_error_label.setText(
            f"⚠ {vm.filter_validation_error}" if vm.filter_validation_error else ""
        )

        # List state card & table visibility
        self._list_state_heading.setText(f"{vm.list_state_symbol} {vm.list_state_heading}")
        self._list_state_detail.setText(vm.list_state_detail)
        self._list_state_card.setProperty("severity", vm.list_state_severity.value)
        _repolish(self._list_state_card)
        self._list_retry_btn.setVisible(vm.show_retry_action)

        self._syncing_selection = True
        try:
            self._table_model.set_rows(vm.rows)
            show_table = len(vm.rows) > 0 and vm.list_load_state in (
                ScreenLoadState.READY,
                ScreenLoadState.STALE_DATA,
            )
            self._table.setVisible(show_table)
            # Only display the state card when table is hidden or data is stale
            self._list_state_card.setVisible(
                (not show_table) or (vm.list_load_state is ScreenLoadState.STALE_DATA)
            )
            if show_table and vm.selected_incident_id:
                row_idx = self._table_model.row_index_for_incident(vm.selected_incident_id)
                if row_idx >= 0:
                    self._table.selectRow(row_idx)
        finally:
            self._syncing_selection = False

        # Pagination controls
        self._page_info_label.setText(vm.page_info_text)
        self._prev_btn.setEnabled(vm.can_prev_page)
        self._next_btn.setEnabled(vm.can_next_page)

        # Detail panel
        self._apply_detail(vm.detail)

    def _apply_detail(self, d: EventDetailViewModel) -> None:
        self._detail_state_heading.setText(f"{d.state_symbol} {d.state_heading}")
        self._detail_state_detail.setText(d.state_detail)
        self._detail_state_card.setProperty("severity", d.state_severity.value)
        _repolish(self._detail_state_card)

        show_body = (
            d.load_state in (ScreenLoadState.READY, ScreenLoadState.STALE_DATA)
            and bool(d.incident_id)
        )
        self._detail_body.setVisible(show_body)
        self._detail_state_card.setVisible(
            (not show_body) or (d.load_state is ScreenLoadState.STALE_DATA)
        )
        if not show_body:
            return

        self._d_incident_id.setText(d.incident_id)
        self._d_time.setText(d.time_text)
        self._d_root.setText(d.root_text)
        self._d_confidence.setText(d.confidence_text)
        self._d_files.setText(d.affected_files_text)
        self._d_privacy.setText(d.privacy_notice)

        self._d_proc_comm.setText(d.process_comm_text)
        self._d_exe_base.setText(d.exe_basename_text)
        self._d_ownership.setText(d.stop_ownership_text)
        self._d_evidence.setText(
            "\n".join(f"• {e}" for e in d.identity_evidence)
            if d.identity_evidence
            else "Ek atıf kanıtı bildirilmedi."
        )

        self._d_action.setText(d.action_text)
        self._d_risk.setText(f"{d.risk_symbol} {d.risk_text}")
        self._d_evasion.setText(d.evasion_count_text)
        self._d_reasons.setText(
            "\n".join(f"• {r}" for r in d.reasons)
            if d.reasons
            else "Backend ek tespit gerekçesi bildirmedi."
        )
