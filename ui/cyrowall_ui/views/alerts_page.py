"""Phase 04 — Alerts & Suspended Processes screen and explicit confirmation dialogs.

Security & Quality invariants:
- Strictly Qt.TextFormat.PlainText for every QLabel and QPlainTextEdit (zero HTML/Markdown).
- Virtualized QAbstractTableModel + QTableView for alert rows (bounded IPC v1 <= 16).
- Shows ONLY actions explicitly supported by backend `safe_actions` (`resume`, `false_positive`).
- Rejects stale/exited/unowned/identity-mismatched resume attempts before IPC dispatch.
- Requires explicit target+consequence confirmation dialog (and double confirmation for
  `ambiguous` stop ownership) before privileged mutations.
- Never issues OS signals, kill, or shell commands from the GUI.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cyrowall_ui.ipc.protocol import MAX_IPC_NOTE_BYTES
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ScreenLoadState
from cyrowall_ui.theme.tokens import DESIGN_TOKENS
from cyrowall_ui.viewmodels.alerts import (
    ActionFeedbackViewModel,
    AlertDetailViewModel,
    AlertRowViewModel,
    AlertsPageViewModel,
)
from cyrowall_ui.views.widgets import (
    KeyValueGrid,
    _repolish,
    configure_scroll_area,
    make_plain_label,
)

_ALERTS_TABLE_HEADERS: tuple[str, ...] = (
    "Zaman",
    "Önem / Durum",
    "Süreç",
    "Kök",
    "Tespit Özeti / Gerekçe",
)


class AlertsTableModel(QAbstractTableModel):
    """Virtualized PlainText table model for redacted alerts/incidents."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: tuple[AlertRowViewModel, ...] = ()

    @property
    def rows(self) -> tuple[AlertRowViewModel, ...]:
        return self._rows

    def set_rows(self, rows: tuple[AlertRowViewModel, ...]) -> None:
        if rows == self._rows:
            return
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def row_at(self, row_idx: int) -> AlertRowViewModel | None:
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
        return len(_ALERTS_TABLE_HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(_ALERTS_TABLE_HEADERS)
        ):
            return _ALERTS_TABLE_HEADERS[section]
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
            row.root_text,
            row.reason_summary_text,
        )
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            return values[col_idx]
        return None


class ResumeConfirmationDialog(QDialog):
    """Explicit target + consequence confirmation dialog before `request_resume` (polkit)."""

    def __init__(
        self,
        detail: AlertDetailViewModel,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._detail = detail
        self._requires_ambiguous = detail.requires_ambiguous_confirmation

        self.setWindowTitle("Süreci Devam Ettirme Onayı — CyroWall")
        self.setModal(True)
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        layout.setSpacing(DESIGN_TOKENS.space_md)

        heading = make_plain_label(
            "⚠ Kritik Eylem: Askıdaki Süreci Devam Ettir (SIGCONT / polkit)",
            object_name="SectionTitle",
            word_wrap=True,
        )
        layout.addWidget(heading)

        # Target summary card
        target_card = QFrame(self)
        target_card.setObjectName("SurfaceCard")
        target_wrap = QVBoxLayout(target_card)
        target_wrap.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        form = KeyValueGrid(target_card, key_min_width=145)

        ownership_text = (
            f"{detail.ownership.symbol} {detail.ownership.label}"
            if detail.ownership is not None
            else "Bilinmiyor"
        )
        form.add_row("Olay ID:", make_plain_label(detail.incident_id, word_wrap=True))
        form.add_row("Süreç:", make_plain_label(detail.process_comm_text, word_wrap=True))
        form.add_row(
            "Çalıştırılabilir:",
            make_plain_label(detail.exe_basename_text, word_wrap=True),
        )
        form.add_row(
            "Risk / Güven:",
            make_plain_label(f"{detail.risk_text} • {detail.confidence_text}", word_wrap=True),
        )
        form.add_row("Durdurma sahipliği:", make_plain_label(ownership_text, word_wrap=True))
        target_wrap.addWidget(form)
        layout.addWidget(target_card)

        # Consequence warning
        consequence = make_plain_label(
            "Olası Sonuç: Onayladığınızda cyrowalld, süreç kimliğini (pidfd / start_time / yürütülebilir "
            "parmak izi) yeniden doğruladıktan sonra sürece SIGCONT gönderir. Süreç zararlıysa korunan "
            "dosyalarda değişiklik yapmaya devam edebilir. İşlem polkit yetkilendirmesi "
            "(org.cyrowall.resume-process) gerektirir ve IncidentJournal denetim günlüğüne kaydedilir.",
            word_wrap=True,
        )
        layout.addWidget(consequence)

        # Mandatory primary confirmation
        self._confirm_cb = QCheckBox(
            "Hedef süreci ve olası sonucu inceledim; devam ettirilmesini açıkça onaylıyorum."
        )
        self._confirm_cb.setAccessibleName("Süreci devam ettirme ana onayı")
        self._confirm_cb.toggled.connect(self._update_confirm_state)
        layout.addWidget(self._confirm_cb)

        # Mandatory secondary confirmation when ownership is ambiguous
        self._ambiguous_frame = QFrame(self)
        self._ambiguous_frame.setObjectName("StateCard")
        self._ambiguous_frame.setProperty("severity", "warning")
        amb_layout = QVBoxLayout(self._ambiguous_frame)
        amb_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        amb_layout.setSpacing(DESIGN_TOKENS.space_xs)
        amb_warn = make_plain_label(
            "⚠ Belirsiz Durdurma Sahipliği (ambiguous): Süreç CyroWall öncesinde başka bir araç "
            "veya hata ayıklayıcı tarafından durdurulmuş olabilir. Devam etmek için ek çift onay zorunludur.",
            word_wrap=True,
        )
        self._ambiguous_cb = QCheckBox(
            "Belirsiz durdurma sahipliği riskini kabul ediyorum ve çift onay veriyorum (confirm_ambiguous=true)."
        )
        self._ambiguous_cb.setAccessibleName("Belirsiz sahiplik çift onayı")
        self._ambiguous_cb.toggled.connect(self._update_confirm_state)
        amb_layout.addWidget(amb_warn)
        amb_layout.addWidget(self._ambiguous_cb)
        self._ambiguous_frame.setVisible(self._requires_ambiguous)
        layout.addWidget(self._ambiguous_frame)

        # Action buttons
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._cancel_btn = QPushButton("Vazgeç")
        self._cancel_btn.clicked.connect(self.reject)
        self._confirm_btn = QPushButton("Süreci Devam Ettir (polkit)")
        self._confirm_btn.setEnabled(False)
        self._confirm_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._confirm_btn)
        layout.addLayout(btn_row)

    @property
    def user_confirmed(self) -> bool:
        return self._confirm_cb.isChecked()

    @property
    def confirm_ambiguous(self) -> bool:
        return self._requires_ambiguous and self._ambiguous_cb.isChecked()

    @property
    def primary_checkbox(self) -> QCheckBox:
        return self._confirm_cb

    @property
    def ambiguous_checkbox(self) -> QCheckBox:
        return self._ambiguous_cb

    @property
    def confirm_button(self) -> QPushButton:
        return self._confirm_btn

    def _update_confirm_state(self) -> None:
        ready = self._confirm_cb.isChecked() and (
            (not self._requires_ambiguous) or self._ambiguous_cb.isChecked()
        )
        self._confirm_btn.setEnabled(ready)


class FalsePositiveDialog(QDialog):
    """Explicit confirmation + bounded PlainText note dialog before `report_false_positive`."""

    def __init__(
        self,
        detail: AlertDetailViewModel,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._detail = detail

        self.setWindowTitle("Yanlış Pozitif Bildirimi — CyroWall")
        self.setModal(True)
        self.setMinimumWidth(500)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        layout.setSpacing(DESIGN_TOKENS.space_md)

        heading = make_plain_label(
            "⚑ Yanlış Pozitif Bildir (polkit / Denetim Kaydı)",
            object_name="SectionTitle",
            word_wrap=True,
        )
        layout.addWidget(heading)

        target_info = make_plain_label(
            f"Hedef Olay: {detail.incident_id} • Süreç: {detail.process_comm_text} "
            f"({detail.exe_basename_text})",
            word_wrap=True,
        )
        layout.addWidget(target_info)

        consequence = make_plain_label(
            "Olası Sonuç: Bu olay backend denetim günlüğüne (IncidentJournal) 'onaylı yanlış pozitif' "
            "olarak kaydedilir. Askıdaki süreç otomatik olarak devam ettirilmez ve otomatik allowlist "
            "kuralı eklenmez. İşlem polkit yetkilendirmesi (org.cyrowall.review-incident) gerektirir.",
            word_wrap=True,
        )
        layout.addWidget(consequence)

        note_label = make_plain_label(
            "İsteğe bağlı inceleme notu (en fazla 256 bayt; hassas dosya yolu veya kişisel veri yazmayın):",
            word_wrap=True,
        )
        layout.addWidget(note_label)

        self._note_edit = QPlainTextEdit(self)
        self._note_edit.setObjectName("PlainNoteInput")
        self._note_edit.setAccessibleName("Yanlış pozitif inceleme notu")
        self._note_edit.setPlaceholderText("Örn: Bilinen yedekleme aracı arşivi")
        self._note_edit.setMaximumHeight(90)
        self._note_edit.textChanged.connect(self._update_submit_state)
        layout.addWidget(self._note_edit)

        self._bytes_label = make_plain_label(
            f"0 / {MAX_IPC_NOTE_BYTES} bayt", object_name="MutedCaption"
        )
        layout.addWidget(self._bytes_label)

        self._confirm_cb = QCheckBox(
            "Bu olayın backend denetim günlüğüne yanlış pozitif olarak kaydedilmesini onaylıyorum."
        )
        self._confirm_cb.setAccessibleName("Yanlış pozitif gönderim onayı")
        self._confirm_cb.toggled.connect(self._update_submit_state)
        layout.addWidget(self._confirm_cb)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._cancel_btn = QPushButton("Vazgeç")
        self._cancel_btn.clicked.connect(self.reject)
        self._submit_btn = QPushButton("Yanlış Pozitif Bildir (polkit)")
        self._submit_btn.setEnabled(False)
        self._submit_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._submit_btn)
        layout.addLayout(btn_row)

    @property
    def note_edit(self) -> QPlainTextEdit:
        return self._note_edit

    @property
    def confirm_checkbox(self) -> QCheckBox:
        return self._confirm_cb

    @property
    def submit_button(self) -> QPushButton:
        return self._submit_btn

    def sanitized_note(self) -> str:
        """Returns control-char-free PlainText note validated to <= MAX_IPC_NOTE_BYTES."""
        raw = self._note_edit.toPlainText()
        return sanitize_plain_text(raw, max_chars=MAX_IPC_NOTE_BYTES)

    def _note_utf8_len(self) -> int:
        return len(self.sanitized_note().encode("utf-8"))

    def _update_submit_state(self) -> None:
        byte_len = self._note_utf8_len()
        over = byte_len > MAX_IPC_NOTE_BYTES
        suffix = " (sınır aşıldı!)" if over else ""
        self._bytes_label.setText(f"{byte_len} / {MAX_IPC_NOTE_BYTES} bayt{suffix}")
        self._submit_btn.setEnabled(self._confirm_cb.isChecked() and not over)


class AlertsPage(QWidget):
    """Alerts & Suspended Processes screen (Phase 04)."""

    refresh_requested = Signal()
    filter_changed = Signal(bool)
    privacy_toggle_requested = Signal(bool)
    incident_selected = Signal(str)
    resume_requested = Signal(str, bool, bool)
    false_positive_requested = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._last_vm: AlertsPageViewModel | None = None
        self._syncing_selection = False
        self._syncing_controls = False

        root = QVBoxLayout(self)
        root.setContentsMargins(
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
        )
        root.setSpacing(DESIGN_TOKENS.space_md)

        # Header row (clean full-width title + refresh button)
        header_row = QHBoxLayout()
        header_row.setSpacing(DESIGN_TOKENS.space_md)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        self._heading = make_plain_label(
            "⚑ Uyarılar ve Askıya Alınan Süreçler",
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

        self._refresh_btn = QPushButton("↻ Listeyi Yenile", self)
        self._refresh_btn.setAccessibleName("Uyarı listesini yenile")
        self._refresh_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.clicked.connect(self.refresh_requested.emit)
        header_row.addWidget(self._refresh_btn, alignment=Qt.AlignmentFlag.AlignVCenter)
        root.addLayout(header_row)

        # Dedicated filter & privacy toolbar card (spacious, never crowds heading)
        toolbar_card = QFrame(self)
        toolbar_card.setObjectName("SurfaceCard")
        toolbar_row = QHBoxLayout(toolbar_card)
        toolbar_row.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        toolbar_row.setSpacing(DESIGN_TOKENS.space_md)

        self._filter_combo = QComboBox(toolbar_card)
        self._filter_combo.setAccessibleName("Uyarı listesi filtresi")
        self._filter_combo.setMinimumWidth(220)
        self._filter_combo.addItem("Filtre: Tümü", False)
        self._filter_combo.addItem("Filtre: Yalnızca Açık Askıda", True)
        self._filter_combo.currentIndexChanged.connect(self._on_filter_combo_changed)
        toolbar_row.addWidget(self._filter_combo)

        self._privacy_cb = QCheckBox("Gizlilik: Kök etiketlerini gizle", toolbar_card)
        self._privacy_cb.setAccessibleName("Hassas yol ve kök etiketi gizliliği")
        self._privacy_cb.setChecked(True)
        self._privacy_cb.toggled.connect(self._on_privacy_toggled)
        toolbar_row.addWidget(self._privacy_cb)
        toolbar_row.addStretch(1)
        root.addWidget(toolbar_card)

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

        # Action feedback strip (only backend-verified outcomes / errors / in-progress)
        self._feedback_card = QFrame(self)
        self._feedback_card.setObjectName("StateCard")
        self._feedback_card.setVisible(False)
        fb_layout = QVBoxLayout(self._feedback_card)
        fb_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        fb_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._feedback_title = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._feedback_detail = make_plain_label("", word_wrap=True)
        self._feedback_audit = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        fb_layout.addWidget(self._feedback_title)
        fb_layout.addWidget(self._feedback_detail)
        fb_layout.addWidget(self._feedback_audit)
        root.addWidget(self._feedback_card)

        # Main split view: left = alert list table, right = selected incident detail & actions
        splitter = QSplitter(Qt.Orientation.Horizontal, self)
        splitter.setChildrenCollapsible(False)

        # Left pane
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

        list_header_col = QVBoxLayout()
        list_header_col.setSpacing(2)
        list_header_col.addWidget(make_plain_label("Olay Listesi (Redakte)", object_name="SectionTitle"))
        self._privacy_badge_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        list_header_col.addWidget(self._privacy_badge_label)
        left_layout.addLayout(list_header_col)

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

        self._table_model = AlertsTableModel(self)
        self._table = QTableView(left_pane)
        self._table.setObjectName("AlertsTable")
        self._table.setAccessibleName("Uyarılar ve askıya alınan süreçler tablosu")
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

        h_header = self._table.horizontalHeader()
        h_header.setStretchLastSection(True)
        h_header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        h_header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        h_header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        h_header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)

        sel_model = self._table.selectionModel()
        if sel_model is not None:
            sel_model.currentRowChanged.connect(self._on_table_row_changed)
        left_layout.addWidget(self._table, stretch=1)

        # Right pane (scrollable incident detail, wraps cleanly with zero horizontal clipping)
        right_scroll = QScrollArea(splitter)
        right_scroll.setMinimumWidth(340)
        right_container = QWidget()
        right_layout = QVBoxLayout(right_container)
        right_layout.setContentsMargins(2, 0, 4, 0)
        right_layout.setSpacing(DESIGN_TOKENS.space_md)

        # Detail state card (Loading / Empty / Error / Disconnected / StaleData)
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

        # Detail body container (hidden when no valid detail loaded)
        self._detail_body = QWidget(right_container)
        body_layout = QVBoxLayout(self._detail_body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(DESIGN_TOKENS.space_md)

        # Card 1: Incident Summary & Risk
        summary_card = QFrame(self._detail_body)
        summary_card.setObjectName("SurfaceCard")
        s_outer = QVBoxLayout(summary_card)
        s_outer.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        s_outer.setSpacing(DESIGN_TOKENS.space_sm)
        s_outer.addWidget(make_plain_label("Seçili Olay Özeti (Redakte)", object_name="SectionTitle"))

        s_grid = KeyValueGrid(summary_card, key_min_width=136)
        self._d_incident_id = make_plain_label("—", word_wrap=True)
        self._d_time = make_plain_label("—", word_wrap=True)
        self._d_status = make_plain_label("—", word_wrap=True)
        self._d_risk = make_plain_label("—", word_wrap=True)
        self._d_root = make_plain_label("—", word_wrap=True)
        self._d_files = make_plain_label("—", word_wrap=True)
        self._d_evasion = make_plain_label("—", word_wrap=True)
        self._d_privacy_note = make_plain_label("", object_name="MutedCaption", word_wrap=True)

        s_grid.add_row("Olay ID:", self._d_incident_id)
        s_grid.add_row("Zaman:", self._d_time)
        s_grid.add_row("Durum / Eylem:", self._d_status)
        s_grid.add_row("Risk:", self._d_risk)
        s_grid.add_row("Korunan kök:", self._d_root)
        s_grid.add_row("Etkilenen dosya #:", self._d_files)
        s_grid.add_row("Kaçış (self-SIGCONT):", self._d_evasion)
        s_outer.addWidget(s_grid)
        s_outer.addWidget(self._d_privacy_note)
        body_layout.addWidget(summary_card)

        # Card 2: Strong Process Identity & Stop Ownership
        id_card = QFrame(self._detail_body)
        id_card.setObjectName("SurfaceCard")
        id_outer = QVBoxLayout(id_card)
        id_outer.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        id_outer.setSpacing(DESIGN_TOKENS.space_sm)
        id_outer.addWidget(
            make_plain_label("Güçlü Süreç Kimliği ve Atıf Doğrulaması", object_name="SectionTitle", word_wrap=True)
        )

        id_grid = KeyValueGrid(id_card, key_min_width=136)
        self._d_proc_comm = make_plain_label("—", word_wrap=True)
        self._d_exe_base = make_plain_label("—", word_wrap=True)
        self._d_confidence = make_plain_label("—", word_wrap=True)
        self._d_ownership = make_plain_label("—", word_wrap=True)
        self._d_identity_evidence = make_plain_label("—", word_wrap=True)
        self._d_identity_note = make_plain_label(
            "PID tek başına süreç kimliği değildir; backend pidfd, start_time ve ikili parmak izi doğrulaması kullanır.",
            object_name="MutedCaption",
            word_wrap=True,
        )

        id_grid.add_row("Süreç (comm):", self._d_proc_comm)
        id_grid.add_row("Çalıştırılabilir:", self._d_exe_base)
        id_grid.add_row("Atıf güveni:", self._d_confidence)
        id_grid.add_row("Durdurma sahipliği:", self._d_ownership)
        id_grid.add_row("Atıf kanıtları:", self._d_identity_evidence)
        id_outer.addWidget(id_grid)
        id_outer.addWidget(self._d_identity_note)
        body_layout.addWidget(id_card)

        # Card 3: Behavioral Signals (reasons)
        sig_card = QFrame(self._detail_body)
        sig_card.setObjectName("SurfaceCard")
        sig_layout = QVBoxLayout(sig_card)
        sig_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        sig_layout.setSpacing(DESIGN_TOKENS.space_xs)
        sig_layout.addWidget(
            make_plain_label("Davranış Sinyalleri ve Tespit Gerekçeleri", object_name="SectionTitle")
        )
        self._d_signals = make_plain_label("—", word_wrap=True)
        sig_layout.addWidget(self._d_signals)
        body_layout.addWidget(sig_card)

        # Card 4: Backend-Supported Controlled Actions
        act_card = QFrame(self._detail_body)
        act_card.setObjectName("SurfaceCard")
        act_layout = QVBoxLayout(act_card)
        act_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        act_layout.setSpacing(DESIGN_TOKENS.space_sm)
        act_layout.addWidget(
            make_plain_label("Kontrollü Backend Eylemleri (IPC v1 + polkit)", object_name="SectionTitle")
        )

        self._d_resume_block_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._d_resume_block_label.setVisible(False)
        act_layout.addWidget(self._d_resume_block_label)

        btn_col = QVBoxLayout()
        btn_col.setSpacing(DESIGN_TOKENS.space_sm)

        self._resume_btn = QPushButton("▶ Süreci Devam Ettir (polkit + Onay)", act_card)
        self._resume_btn.setObjectName("PrimaryButton")
        self._resume_btn.setAccessibleName("Askıdaki süreci devam ettir")
        self._resume_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._resume_btn.setVisible(False)
        self._resume_btn.setEnabled(False)
        self._resume_btn.clicked.connect(self._on_resume_clicked)

        self._fp_btn = QPushButton("⚑ Yanlış Pozitif Bildir (polkit)", act_card)
        self._fp_btn.setAccessibleName("Yanlış pozitif bildir")
        self._fp_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._fp_btn.setVisible(False)
        self._fp_btn.setEnabled(False)
        self._fp_btn.clicked.connect(self._on_false_positive_clicked)

        btn_col.addWidget(self._resume_btn)
        btn_col.addWidget(self._fp_btn)
        act_layout.addLayout(btn_col)

        self._d_allowlist_hint = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._d_allowlist_hint.setVisible(False)
        act_layout.addWidget(self._d_allowlist_hint)

        act_layout.addWidget(
            make_plain_label(
                "Yalnızca backend API'sinin bu olay için bildirdiği eylemler sunulur. "
                "GUI doğrudan sinyal, kill veya shell komutu çalıştırmaz.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )
        body_layout.addWidget(act_card)

        right_layout.addWidget(self._detail_body)
        right_layout.addStretch(1)
        configure_scroll_area(right_scroll, right_container, disable_horizontal=True)

        splitter.addWidget(left_pane)
        splitter.addWidget(right_scroll)
        splitter.setStretchFactor(0, 5)
        splitter.setStretchFactor(1, 5)
        splitter.setSizes([440, 440])
        root.addWidget(splitter, stretch=1)

    @property
    def heading_text(self) -> str:
        return self._heading.text()

    @property
    def filter_combo(self) -> QComboBox:
        return self._filter_combo

    @property
    def privacy_checkbox(self) -> QCheckBox:
        return self._privacy_cb

    @property
    def refresh_button(self) -> QPushButton:
        return self._refresh_btn

    @property
    def table_model(self) -> AlertsTableModel:
        return self._table_model

    @property
    def table_view(self) -> QTableView:
        return self._table

    @property
    def table_visible(self) -> bool:
        return not self._table.isHidden()

    @property
    def list_state_heading_text(self) -> str:
        return self._list_state_heading.text()

    @property
    def detail_visible(self) -> bool:
        return not self._detail_body.isHidden()

    @property
    def detail_state_heading_text(self) -> str:
        return self._detail_state_heading.text()

    @property
    def detail_incident_id_text(self) -> str:
        return self._d_incident_id.text()

    @property
    def detail_root_text(self) -> str:
        return self._d_root.text()

    @property
    def detail_ownership_text(self) -> str:
        return self._d_ownership.text()

    @property
    def detail_signals_text(self) -> str:
        return self._d_signals.text()

    @property
    def detail_identity_evidence_text(self) -> str:
        return self._d_identity_evidence.text()

    @property
    def detail_resume_block_text(self) -> str:
        return self._d_resume_block_label.text()

    @property
    def detail_allowlist_hint_text(self) -> str:
        return self._d_allowlist_hint.text()

    @property
    def resume_button(self) -> QPushButton:
        return self._resume_btn

    @property
    def false_positive_button(self) -> QPushButton:
        return self._fp_btn

    @property
    def feedback_visible(self) -> bool:
        return not self._feedback_card.isHidden()

    @property
    def feedback_title_text(self) -> str:
        return self._feedback_title.text()

    @property
    def feedback_detail_text(self) -> str:
        return self._feedback_detail.text()

    @property
    def feedback_audit_text(self) -> str:
        return self._feedback_audit.text()

    @property
    def current_list_load_state(self) -> ScreenLoadState | None:
        return self._last_vm.list_load_state if self._last_vm is not None else None

    @property
    def current_detail_load_state(self) -> ScreenLoadState | None:
        return self._last_vm.detail.load_state if self._last_vm is not None else None

    def select_row(self, row_index: int) -> None:
        """Programmatically selects a table row (also triggers incident_selected)."""
        if 0 <= row_index < self._table_model.rowCount():
            self._table.selectRow(row_index)

    def _on_filter_combo_changed(self, index: int) -> None:
        if self._syncing_controls:
            return
        open_only = bool(self._filter_combo.itemData(index))
        self.filter_changed.emit(open_only)

    def _on_privacy_toggled(self, checked: bool) -> None:
        if self._syncing_controls:
            return
        self.privacy_toggle_requested.emit(checked)

    def _on_table_row_changed(
        self,
        current: QModelIndex,
        _previous: QModelIndex,
    ) -> None:
        if self._syncing_selection or not current.isValid():
            return
        row = self._table_model.row_at(current.row())
        if row is not None:
            self.incident_selected.emit(row.incident_id)

    def _on_resume_clicked(self) -> None:
        if self._last_vm is None:
            return
        detail = self._last_vm.detail
        if not detail.can_execute_resume or not detail.incident_id:
            return
        dlg = ResumeConfirmationDialog(detail, self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.user_confirmed:
            if detail.requires_ambiguous_confirmation and not dlg.confirm_ambiguous:
                return
            self.resume_requested.emit(
                detail.incident_id,
                True,
                dlg.confirm_ambiguous,
            )

    def _on_false_positive_clicked(self) -> None:
        if self._last_vm is None:
            return
        detail = self._last_vm.detail
        if not detail.can_execute_false_positive or not detail.incident_id:
            return
        dlg = FalsePositiveDialog(detail, self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            self.false_positive_requested.emit(detail.incident_id, dlg.sanitized_note())

    def _apply_feedback(self, fb: ActionFeedbackViewModel) -> None:
        self._feedback_card.setVisible(fb.visible)
        if not fb.visible:
            return
        self._feedback_title.setText(f"{fb.symbol} {fb.title}")
        self._feedback_detail.setText(fb.detail)
        self._feedback_audit.setText(fb.audit_note)
        self._feedback_card.setProperty("severity", fb.severity.value)
        _repolish(self._feedback_card)

    def apply_view_model(self, vm: AlertsPageViewModel) -> None:
        self._last_vm = vm
        self._heading.setText(vm.heading)
        self._last_updated_label.setText(vm.last_updated_text)
        self._privacy_badge_label.setText(vm.privacy_badge_text)

        self._syncing_controls = True
        try:
            target_idx = 1 if vm.open_only_filter else 0
            if self._filter_combo.currentIndex() != target_idx:
                self._filter_combo.setCurrentIndex(target_idx)
            if self._privacy_cb.isChecked() != vm.hide_sensitive_paths:
                self._privacy_cb.setChecked(vm.hide_sensitive_paths)
        finally:
            self._syncing_controls = False

        self._demo_banner.setVisible(vm.is_demo_mode)
        if vm.is_demo_mode:
            self._demo_label.setText(vm.demo_banner_text)

        self._apply_feedback(vm.action_feedback)

        # Update virtualized alert list
        self._syncing_selection = True
        try:
            self._table_model.set_rows(vm.rows)
            has_rows = len(vm.rows) > 0
            self._table.setVisible(has_rows)
            if has_rows and vm.selected_incident_id:
                idx = self._table_model.row_index_for_incident(vm.selected_incident_id)
                if idx >= 0:
                    self._table.selectRow(idx)
            elif not has_rows:
                self._table.clearSelection()
        finally:
            self._syncing_selection = False

        show_list_state = (not vm.rows) or (
            vm.list_load_state in (ScreenLoadState.STALE_DATA, ScreenLoadState.ERROR)
        )
        self._list_state_card.setVisible(show_list_state)
        if show_list_state:
            self._list_state_heading.setText(f"{vm.list_state_symbol} {vm.list_state_heading}")
            self._list_state_detail.setText(vm.list_state_detail)
            self._list_state_card.setProperty("severity", vm.list_state_severity.value)
            _repolish(self._list_state_card)
            self._list_retry_btn.setVisible(vm.show_retry_action)

        # Update detail panel
        d = vm.detail
        has_detail = d.load_state in (ScreenLoadState.READY, ScreenLoadState.STALE_DATA) and bool(
            d.incident_id
        )
        show_detail_state = (not has_detail) or (d.load_state is ScreenLoadState.STALE_DATA)
        self._detail_state_card.setVisible(show_detail_state)
        if show_detail_state:
            self._detail_state_heading.setText(f"{d.state_symbol} {d.state_heading}")
            self._detail_state_detail.setText(d.state_detail)
            self._detail_state_card.setProperty("severity", d.state_severity.value)
            _repolish(self._detail_state_card)

        self._detail_body.setVisible(has_detail)
        if not has_detail:
            self._resume_btn.setVisible(False)
            self._resume_btn.setEnabled(False)
            self._fp_btn.setVisible(False)
            self._fp_btn.setEnabled(False)
            return

        self._d_incident_id.setText(d.incident_id)
        self._d_time.setText(d.time_text)
        self._d_status.setText(f"{d.status_symbol} {d.status_text} ({d.action_text})")
        self._d_risk.setText(f"{d.risk_symbol} {d.risk_text}")
        self._d_root.setText(d.root_text)
        self._d_files.setText(d.affected_files_text)
        self._d_evasion.setText(d.evasion_count_text)
        self._d_privacy_note.setText(d.privacy_notice)

        self._d_proc_comm.setText(d.process_comm_text)
        self._d_exe_base.setText(d.exe_basename_text)
        self._d_confidence.setText(d.confidence_text)
        if d.ownership is not None:
            self._d_ownership.setText(f"{d.ownership.symbol} {d.ownership.label}")
        else:
            self._d_ownership.setText("Bilinmiyor")

        if d.identity_evidence:
            self._d_identity_evidence.setText("\n".join(f"• {e}" for e in d.identity_evidence))
        else:
            self._d_identity_evidence.setText("Backend ek atıf kanıtı bildirmedi.")

        if d.behavioral_signals:
            self._d_signals.setText("\n".join(f"• {s}" for s in d.behavioral_signals))
        else:
            self._d_signals.setText("Backend ek davranış sinyali bildirmedi.")

        # Action visibility strictly governed by backend `safe_actions`
        self._resume_btn.setVisible(d.show_resume_action)
        self._resume_btn.setEnabled(d.can_execute_resume)
        if d.requires_ambiguous_confirmation:
            self._resume_btn.setText("▶ Süreci Devam Ettir (Çift Onay + polkit)")
        else:
            self._resume_btn.setText("▶ Süreci Devam Ettir (polkit + Onay)")

        if d.resume_blocked_reason:
            self._d_resume_block_label.setText(f"⚠ {d.resume_blocked_reason}")
            self._d_resume_block_label.setVisible(True)
        else:
            self._d_resume_block_label.setText("")
            self._d_resume_block_label.setVisible(False)

        self._fp_btn.setVisible(d.show_false_positive_action)
        self._fp_btn.setEnabled(d.can_execute_false_positive)
        if d.false_positive_blocked_reason:
            self._fp_btn.setToolTip(d.false_positive_blocked_reason)
        else:
            self._fp_btn.setToolTip(
                "Backend denetim günlüğüne (IncidentJournal) yanlış pozitif kaydı gönder (polkit)"
            )

        if d.allowlist_hint_text:
            self._d_allowlist_hint.setText(f"ℹ {d.allowlist_hint_text}")
            self._d_allowlist_hint.setVisible(True)
        else:
            self._d_allowlist_hint.setText("")
            self._d_allowlist_hint.setVisible(False)
