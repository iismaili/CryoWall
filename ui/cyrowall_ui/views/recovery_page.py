"""Phase 06 — Recovery & Snapshots screen and Pre-Recovery Impact Confirmation Dialog.

Security & Quality invariants:
- Strictly Qt.TextFormat.PlainText for every QLabel (zero HTML/Markdown).
- Snapshot list/notices come ONLY from backend IPC v1 (`poll_notifications` `snapshot_notice`);
  the GUI never reads local snapshot directories and never assumes snapshots exist or are intact.
- ZERO fake snapshot restore buttons: backend `MVP_AUTO_RESTORE_DISABLED = true` and IPC v1
  has no snapshot restore endpoint.
- Always displays canonical "Snapshot is NOT a backup" disclaimer.
- Verified process recovery (`request_resume`) is offered ONLY when backend `safe_actions`
  includes `"resume"`, ownership is `cyrowall_owned`/`ambiguous`, and connection is live;
  gated by `RecoveryConfirmationDialog` detailing affected targets and irreversible effects.
- Explicitly renders disk-space shortage, partial errors, stale data, and disconnected states,
  plus copy-only (never shell-executed) CLI recovery commands.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QDialog,
    QFrame,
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
from cyrowall_ui.viewmodels.recovery import (
    CliRecoveryCommandViewModel,
    RecoveryImpactSummaryViewModel,
    RecoveryPageViewModel,
    RecoveryTargetRowViewModel,
    SnapshotNoticeRowViewModel,
)
from cyrowall_ui.views.widgets import (
    KeyValueGrid,
    _repolish,
    configure_scroll_area,
    make_plain_label,
)

_TARGET_HEADERS: tuple[str, ...] = (
    "Zaman",
    "Olay ID",
    "Süreç",
    "Korunan Kök",
    "Dosya #",
    "Güven",
)

_SNAPSHOT_NOTICE_HEADERS: tuple[str, ...] = (
    "Zaman",
    "Önem",
    "Olay ID",
    "Kök",
    "Backend Snapshot Bildirimi",
)


class RecoveryTargetsTableModel(QAbstractTableModel):
    """Virtualized PlainText table model for backend open-suspended recovery targets."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: tuple[RecoveryTargetRowViewModel, ...] = ()

    @property
    def rows(self) -> tuple[RecoveryTargetRowViewModel, ...]:
        return self._rows

    def set_rows(self, rows: tuple[RecoveryTargetRowViewModel, ...]) -> None:
        if rows == self._rows:
            return
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def row_at(self, idx: int) -> RecoveryTargetRowViewModel | None:
        if 0 <= idx < len(self._rows):
            return self._rows[idx]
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
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(
        self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()
    ) -> int:
        return 0 if parent.isValid() else len(_TARGET_HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(_TARGET_HEADERS)
        ):
            return _TARGET_HEADERS[section]
        return None

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self._rows)):
            return None
        row = self._rows[index.row()]
        values = (
            row.time_text,
            row.incident_id,
            row.process_text,
            row.root_text,
            row.affected_files_text,
            row.confidence_text,
        )
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            return values[index.column()]
        return None


class SnapshotNoticesTableModel(QAbstractTableModel):
    """Virtualized PlainText table model for backend-only IPC v1 snapshot notices."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: tuple[SnapshotNoticeRowViewModel, ...] = ()

    @property
    def rows(self) -> tuple[SnapshotNoticeRowViewModel, ...]:
        return self._rows

    def set_rows(self, rows: tuple[SnapshotNoticeRowViewModel, ...]) -> None:
        if rows == self._rows:
            return
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def rowCount(
        self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()
    ) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(
        self, parent: QModelIndex | QPersistentModelIndex = QModelIndex()
    ) -> int:
        return 0 if parent.isValid() else len(_SNAPSHOT_NOTICE_HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(_SNAPSHOT_NOTICE_HEADERS)
        ):
            return _SNAPSHOT_NOTICE_HEADERS[section]
        return None

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid() or not (0 <= index.row() < len(self._rows)):
            return None
        row = self._rows[index.row()]
        values = (
            row.time_text,
            row.urgency_text,
            row.incident_id_text,
            row.root_text,
            row.summary_text,
        )
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            return values[index.column()]
        return None


class RecoveryConfirmationDialog(QDialog):
    """Pre-recovery dialog explaining affected targets, irreversible effects, and backend audit."""

    def __init__(
        self,
        impact: RecoveryImpactSummaryViewModel,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._impact = impact
        self._requires_ambiguous = impact.requires_ambiguous_confirmation

        self.setWindowTitle("Kurtarma Onayı — Etki ve Geri Döndürülemezlik — CyroWall")
        self.setModal(True)
        self.setMinimumWidth(560)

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
                "⚠ Kurtarma Öncesi Onay — Doğrulanmış Backend Süreç Kurtarma (polkit)",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )

        # Affected targets summary card
        target_card = QFrame(self)
        target_card.setObjectName("SurfaceCard")
        t_outer = QVBoxLayout(target_card)
        t_outer.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        t_outer.setSpacing(DESIGN_TOKENS.space_sm)
        t_outer.addWidget(make_plain_label("Etkilenecek Hedefler", object_name="SectionTitle"))
        form = KeyValueGrid(target_card, key_min_width=145)
        form.add_row("Olay ID:", make_plain_label(impact.incident_id, word_wrap=True))
        form.add_row("Süreç:", make_plain_label(impact.process_comm_text, word_wrap=True))
        form.add_row(
            "Çalıştırılabilir:",
            make_plain_label(impact.exe_basename_text, word_wrap=True),
        )
        form.add_row("Korunan kök:", make_plain_label(impact.root_text, word_wrap=True))
        form.add_row(
            "Etkilenen dosya #:",
            make_plain_label(impact.affected_files_text, word_wrap=True),
        )
        form.add_row(
            "Durdurma sahipliği:",
            make_plain_label(impact.ownership_text, word_wrap=True),
        )
        t_outer.addWidget(form)
        t_outer.addWidget(make_plain_label(impact.affected_targets_summary, word_wrap=True))
        layout.addWidget(target_card)

        # Irreversible effects card
        effects_card = QFrame(self)
        effects_card.setObjectName("StateCard")
        effects_card.setProperty("severity", "warning")
        eff_layout = QVBoxLayout(effects_card)
        eff_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        eff_layout.setSpacing(DESIGN_TOKENS.space_xs)
        eff_layout.addWidget(
            make_plain_label("Geri Döndürülemez Etkiler", object_name="SectionTitle", word_wrap=True)
        )
        self._effects_label = make_plain_label(
            "\n".join(f"• {e}" for e in impact.irreversible_effects),
            word_wrap=True,
        )
        eff_layout.addWidget(self._effects_label)
        eff_layout.addWidget(
            make_plain_label(impact.backend_audit_assurance, object_name="MutedCaption", word_wrap=True)
        )
        layout.addWidget(effects_card)

        # Mandatory primary confirmation
        self._confirm_cb = QCheckBox(
            "Etkilenecek hedefleri ve geri döndürülemez etkileri okudum; doğrulanmış backend "
            "kurtarma akışını (request_resume + polkit) onaylıyorum."
        )
        self._confirm_cb.setAccessibleName("Kurtarma ana onayı")
        self._confirm_cb.toggled.connect(self._update_confirm_state)
        layout.addWidget(self._confirm_cb)

        # Mandatory secondary confirmation if ownership is ambiguous
        self._ambiguous_frame = QFrame(self)
        self._ambiguous_frame.setObjectName("StateCard")
        self._ambiguous_frame.setProperty("severity", "danger")
        amb_layout = QVBoxLayout(self._ambiguous_frame)
        amb_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        amb_layout.setSpacing(DESIGN_TOKENS.space_xs)
        amb_layout.addWidget(
            make_plain_label(
                "⚠ Belirsiz Durdurma Sahipliği (ambiguous): Ek çift onay zorunludur.",
                word_wrap=True,
            )
        )
        self._ambiguous_cb = QCheckBox(
            "Belirsiz durdurma sahipliği riskini kabul ediyorum ve çift onay veriyorum (confirm_ambiguous=true)."
        )
        self._ambiguous_cb.setAccessibleName("Belirsiz sahiplik kurtarma çift onayı")
        self._ambiguous_cb.toggled.connect(self._update_confirm_state)
        amb_layout.addWidget(self._ambiguous_cb)
        self._ambiguous_frame.setVisible(self._requires_ambiguous)
        layout.addWidget(self._ambiguous_frame)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._cancel_btn = QPushButton("Vazgeç", self)
        self._cancel_btn.clicked.connect(self.reject)
        self._confirm_btn = QPushButton("Kurtarmayı Başlat (Backend + polkit)", self)
        self._confirm_btn.setEnabled(False)
        self._confirm_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._confirm_btn)
        layout.addLayout(btn_row)

    @property
    def effects_text(self) -> str:
        return self._effects_label.text()

    @property
    def primary_checkbox(self) -> QCheckBox:
        return self._confirm_cb

    @property
    def ambiguous_checkbox(self) -> QCheckBox:
        return self._ambiguous_cb

    @property
    def confirm_button(self) -> QPushButton:
        return self._confirm_btn

    @property
    def user_confirmed(self) -> bool:
        return self._confirm_cb.isChecked()

    @property
    def confirm_ambiguous(self) -> bool:
        return self._requires_ambiguous and self._ambiguous_cb.isChecked()

    def _update_confirm_state(self) -> None:
        ready = self._confirm_cb.isChecked() and (
            (not self._requires_ambiguous) or self._ambiguous_cb.isChecked()
        )
        self._confirm_btn.setEnabled(ready)


class RecoveryPage(QWidget):
    """Recovery & Snapshots screen (Phase 06)."""

    refresh_requested = Signal()
    target_selected = Signal(str)
    recovery_resume_requested = Signal(str, bool, bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._last_vm: RecoveryPageViewModel | None = None
        self._syncing_selection = False
        self._cli_rows_rendered_key: tuple[tuple[str, str], ...] = ()

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        scroll = QScrollArea(self)
        container = QWidget()
        root = QVBoxLayout(container)
        root.setContentsMargins(
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_xl,
        )
        root.setSpacing(DESIGN_TOKENS.space_lg)

        # Header row
        header_row = QHBoxLayout()
        header_row.setSpacing(DESIGN_TOKENS.space_md)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        self._heading = make_plain_label(
            "↺ Kurtarma ve Snapshot Durumu",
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

        self._refresh_btn = QPushButton("↻ Durumu Yenile", self)
        self._refresh_btn.setAccessibleName("Kurtarma ve snapshot durumunu yenile")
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

        # Condition alerts container (disk space shortage, partial error, disconnected, restart recovery)
        self._alerts_container = QWidget(container)
        self._alerts_layout = QVBoxLayout(self._alerts_container)
        self._alerts_layout.setContentsMargins(0, 0, 0, 0)
        self._alerts_layout.setSpacing(DESIGN_TOKENS.space_sm)
        self._alerts_container.setVisible(False)
        root.addWidget(self._alerts_container)

        # Backend-verified action feedback card
        self._feedback_card = QFrame(container)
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

        # Section 1: Verified Backend Process Recovery (request_resume)
        proc_rec_card = QFrame(container)
        proc_rec_card.setObjectName("SurfaceCard")
        pr_layout = QVBoxLayout(proc_rec_card)
        pr_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        pr_layout.setSpacing(DESIGN_TOKENS.space_sm)
        pr_layout.addWidget(
            make_plain_label(
                "1. Askıdaki Süreç Kurtarma (Doğrulanmış Backend IPC v1 + polkit)",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )

        self._state_card = QFrame(proc_rec_card)
        self._state_card.setObjectName("StateCard")
        sc_layout = QVBoxLayout(self._state_card)
        sc_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        sc_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._state_heading = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._state_detail = make_plain_label("", word_wrap=True)
        self._retry_btn = QPushButton("Tekrar Dene", self._state_card)
        self._retry_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._retry_btn.clicked.connect(self.refresh_requested.emit)
        self._retry_btn.setVisible(False)
        sc_layout.addWidget(self._state_heading)
        sc_layout.addWidget(self._state_detail)
        sc_layout.addWidget(self._retry_btn)
        pr_layout.addWidget(self._state_card)

        self._targets_model = RecoveryTargetsTableModel(self)
        self._targets_table = QTableView(proc_rec_card)
        self._targets_table.setObjectName("RecoveryTargetsTable")
        self._targets_table.setAccessibleName("Askıdaki kurtarma hedefleri tablosu")
        self._targets_table.setModel(self._targets_model)
        self._targets_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._targets_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._targets_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._targets_table.setAlternatingRowColors(True)
        self._targets_table.setShowGrid(False)
        self._targets_table.verticalHeader().setVisible(False)
        self._targets_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self._targets_table.verticalHeader().setDefaultSectionSize(38)
        self._targets_table.setMinimumHeight(140)
        self._targets_table.setMaximumHeight(220)
        self._targets_table.horizontalHeader().setStretchLastSection(True)
        self._targets_table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self._targets_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        sel_model = self._targets_table.selectionModel()
        if sel_model is not None:
            sel_model.currentRowChanged.connect(self._on_target_row_changed)
        pr_layout.addWidget(self._targets_table)

        # Impact & recovery action box (only shown when a target detail is loaded)
        self._impact_box = QFrame(proc_rec_card)
        self._impact_box.setObjectName("StateCard")
        self._impact_box.setVisible(False)
        imp_layout = QVBoxLayout(self._impact_box)
        imp_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        imp_layout.setSpacing(DESIGN_TOKENS.space_xs)
        imp_layout.addWidget(
            make_plain_label(
                "Kurtarma Öncesi Etki ve Geri Döndürülemezlik Özeti",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )
        self._impact_targets_label = make_plain_label("", word_wrap=True)
        self._impact_effects_label = make_plain_label("", word_wrap=True)
        self._impact_audit_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._resume_block_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._resume_block_label.setVisible(False)

        self._resume_btn = QPushButton("▶ Süreci Kurtar / Devam Ettir (Backend + polkit)", self._impact_box)
        self._resume_btn.setObjectName("PrimaryButton")
        self._resume_btn.setAccessibleName("Seçili askıdaki süreci backend doğrulamasıyla kurtar")
        self._resume_btn.setVisible(False)
        self._resume_btn.setEnabled(False)
        self._resume_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._resume_btn.clicked.connect(self._on_resume_clicked)

        imp_layout.addWidget(self._impact_targets_label)
        imp_layout.addWidget(self._impact_effects_label)
        imp_layout.addWidget(self._impact_audit_label)
        imp_layout.addWidget(self._resume_block_label)
        imp_layout.addWidget(self._resume_btn)
        pr_layout.addWidget(self._impact_box)

        root.addWidget(proc_rec_card)

        # Section 2: Snapshot Status (Backend-only + Not-a-Backup Disclaimer + ZERO fake restore button)
        snap_card = QFrame(container)
        snap_card.setObjectName("SurfaceCard")
        sn_layout = QVBoxLayout(snap_card)
        sn_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        sn_layout.setSpacing(DESIGN_TOKENS.space_sm)
        sn_layout.addWidget(
            make_plain_label(
                "2. Btrfs Anlık Görüntü (Snapshot) Bildirimleri — Yalnızca Backend",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )

        # Prominent canonical Not-a-Backup disclaimer card
        disclaimer_card = QFrame(snap_card)
        disclaimer_card.setObjectName("StateCard")
        disclaimer_card.setProperty("severity", "warning")
        disc_layout = QVBoxLayout(disclaimer_card)
        disc_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        disc_layout.setSpacing(DESIGN_TOKENS.space_xs)
        disc_layout.addWidget(
            make_plain_label("⚠ Önemli Uyarı: Snapshot Bir Yedek Değildir", object_name="SectionTitle", word_wrap=True)
        )
        self._disclaimer_label = make_plain_label("", word_wrap=True)
        self._integrity_label = make_plain_label("", word_wrap=True)
        self._nested_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._no_auto_restore_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        disc_layout.addWidget(self._disclaimer_label)
        disc_layout.addWidget(self._integrity_label)
        disc_layout.addWidget(self._nested_label)
        disc_layout.addWidget(self._no_auto_restore_label)
        sn_layout.addWidget(disclaimer_card)

        self._snapshot_heading_label = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._snapshot_detail_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        sn_layout.addWidget(self._snapshot_heading_label)
        sn_layout.addWidget(self._snapshot_detail_label)

        self._snapshot_model = SnapshotNoticesTableModel(self)
        self._snapshot_table = QTableView(snap_card)
        self._snapshot_table.setObjectName("SnapshotNoticesTable")
        self._snapshot_table.setAccessibleName("Backend snapshot bildirimleri tablosu")
        self._snapshot_table.setModel(self._snapshot_model)
        self._snapshot_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._snapshot_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._snapshot_table.setAlternatingRowColors(True)
        self._snapshot_table.setShowGrid(False)
        self._snapshot_table.verticalHeader().setVisible(False)
        self._snapshot_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self._snapshot_table.verticalHeader().setDefaultSectionSize(38)
        self._snapshot_table.setMinimumHeight(120)
        self._snapshot_table.setMaximumHeight(200)
        self._snapshot_table.horizontalHeader().setStretchLastSection(True)
        self._snapshot_table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self._snapshot_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self._snapshot_table.setVisible(False)
        sn_layout.addWidget(self._snapshot_table)

        root.addWidget(snap_card)

        # Section 3: Read-only copyable CLI recovery guide (never executes shell commands)
        cli_card = QFrame(container)
        cli_card.setObjectName("SurfaceCard")
        self._cli_layout = QVBoxLayout(cli_card)
        self._cli_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        self._cli_layout.setSpacing(DESIGN_TOKENS.space_sm)
        self._cli_layout.addWidget(
            make_plain_label(
                "3. Doğrulanmış CLI Kurtarma ve Raporlama Rehberi (Salt-Metin — Shell Çalıştırmaz)",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )
        self._cli_copy_status = make_plain_label(
            "GUI doğrudan shell komutu, dosya geri yükleme veya root işlemi çalıştırmaz; "
            "aşağıdaki komutları terminale kopyalayabilirsiniz.",
            object_name="MutedCaption",
            word_wrap=True,
        )
        self._cli_layout.addWidget(self._cli_copy_status)

        self._cli_items_host = QWidget(cli_card)
        self._cli_items_layout = QVBoxLayout(self._cli_items_host)
        self._cli_items_layout.setContentsMargins(0, 0, 0, 0)
        self._cli_items_layout.setSpacing(DESIGN_TOKENS.space_sm)
        self._cli_layout.addWidget(self._cli_items_host)

        root.addWidget(cli_card)
        root.addStretch(1)

        configure_scroll_area(scroll, container)
        outer.addWidget(scroll)

    @property
    def heading_text(self) -> str:
        return self._heading.text()

    @property
    def state_heading_text(self) -> str:
        return self._state_heading.text()

    @property
    def targets_model(self) -> RecoveryTargetsTableModel:
        return self._targets_model

    @property
    def targets_table(self) -> QTableView:
        return self._targets_table

    @property
    def snapshot_notices_model(self) -> SnapshotNoticesTableModel:
        return self._snapshot_model

    @property
    def snapshot_heading_text(self) -> str:
        return self._snapshot_heading_label.text()

    @property
    def disclaimer_text(self) -> str:
        return self._disclaimer_label.text()

    @property
    def resume_button(self) -> QPushButton:
        return self._resume_btn

    @property
    def impact_box_visible(self) -> bool:
        return not self._impact_box.isHidden()

    @property
    def feedback_visible(self) -> bool:
        return not self._feedback_card.isHidden()

    @property
    def feedback_title_text(self) -> str:
        return self._feedback_title.text()

    @property
    def condition_alerts_count(self) -> int:
        return self._alerts_layout.count()

    def _clear_layout(self, layout: QVBoxLayout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

    def _on_target_row_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if self._syncing_selection or not current.isValid():
            return
        row = self._targets_model.row_at(current.row())
        if row is not None:
            self.target_selected.emit(row.incident_id)

    def _on_resume_clicked(self) -> None:
        if self._last_vm is None:
            return
        detail = self._last_vm.selected_detail
        impact = self._last_vm.impact_summary
        if impact is None or not detail.can_execute_resume:
            return
        dialog = RecoveryConfirmationDialog(impact, self)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.user_confirmed:
            self.recovery_resume_requested.emit(
                impact.incident_id,
                True,
                dialog.confirm_ambiguous,
            )

    def _copy_cli_command(self, cmd: str) -> None:
        cb = QApplication.clipboard()
        if cb is not None:
            cb.setText(cmd)
            self._cli_copy_status.setText(f"✓ Komut panoya kopyalandı: {cmd}")

    def _render_cli_commands(self, commands: tuple[CliRecoveryCommandViewModel, ...]) -> None:
        key = tuple((c.title, c.command) for c in commands)
        if key == self._cli_rows_rendered_key:
            return
        self._cli_rows_rendered_key = key
        self._clear_layout(self._cli_items_layout)

        last_cat = ""
        for item in commands:
            if item.category != last_cat:
                last_cat = item.category
                self._cli_items_layout.addWidget(
                    make_plain_label(item.category, object_name="SectionTitle", word_wrap=True)
                )
            row_frame = QFrame(self._cli_items_host)
            row_frame.setObjectName("CliCommandCard")
            r_layout = QHBoxLayout(row_frame)
            r_layout.setContentsMargins(
                DESIGN_TOKENS.space_md,
                DESIGN_TOKENS.space_sm,
                DESIGN_TOKENS.space_md,
                DESIGN_TOKENS.space_sm,
            )
            r_layout.setSpacing(DESIGN_TOKENS.space_md)

            txt_col = QVBoxLayout()
            txt_col.setSpacing(4)
            txt_col.addWidget(make_plain_label(item.title, object_name="SectionTitle", word_wrap=True))
            cmd_lbl = make_plain_label(item.command, object_name="CodeTextLabel", word_wrap=True)
            cmd_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            txt_col.addWidget(cmd_lbl)
            txt_col.addWidget(make_plain_label(item.note, object_name="MutedCaption", word_wrap=True))
            r_layout.addLayout(txt_col, stretch=1)

            copy_btn = QPushButton("📋 Kopyala", row_frame)
            copy_btn.setAccessibleName(f"Komutu kopyala: {item.title}")
            copy_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
            copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            copy_btn.clicked.connect(lambda _checked=False, c=item.command: self._copy_cli_command(c))
            r_layout.addWidget(copy_btn, alignment=Qt.AlignmentFlag.AlignVCenter)
            self._cli_items_layout.addWidget(row_frame)

    def apply_view_model(self, vm: RecoveryPageViewModel) -> None:
        self._last_vm = vm
        self._heading.setText(vm.heading)
        self._last_updated_label.setText(vm.last_updated_text)

        self._demo_banner.setVisible(vm.is_demo_mode and bool(vm.demo_banner_text))
        self._demo_label.setText(vm.demo_banner_text)

        # Render condition alerts (disk space, partial error, disconnected, stale, restart recovery)
        self._clear_layout(self._alerts_layout)
        for alert in vm.condition_alerts:
            card = QFrame(self._alerts_container)
            card.setObjectName("StateCard")
            card.setProperty("severity", alert.severity.value)
            c_layout = QVBoxLayout(card)
            c_layout.setContentsMargins(
                DESIGN_TOKENS.space_md,
                DESIGN_TOKENS.space_sm,
                DESIGN_TOKENS.space_md,
                DESIGN_TOKENS.space_sm,
            )
            c_layout.setSpacing(DESIGN_TOKENS.space_xs)
            c_layout.addWidget(
                make_plain_label(f"{alert.symbol} {alert.title}", object_name="SectionTitle", word_wrap=True)
            )
            c_layout.addWidget(make_plain_label(alert.detail, word_wrap=True))
            self._alerts_layout.addWidget(card)
        self._alerts_container.setVisible(len(vm.condition_alerts) > 0)

        # Action feedback
        fb = vm.action_feedback
        self._feedback_card.setVisible(fb.visible)
        if fb.visible:
            self._feedback_title.setText(f"{fb.symbol} {fb.title}")
            self._feedback_detail.setText(fb.detail)
            self._feedback_audit.setText(fb.audit_note)
            self._feedback_card.setProperty("severity", fb.severity.value)
            _repolish(self._feedback_card)

        # Process recovery state & targets table
        self._state_heading.setText(f"{vm.state_symbol} {vm.state_heading}")
        self._state_detail.setText(vm.state_detail)
        self._state_card.setProperty("severity", vm.state_severity.value)
        _repolish(self._state_card)
        self._retry_btn.setVisible(vm.show_retry_action)

        self._syncing_selection = True
        try:
            self._targets_model.set_rows(vm.recovery_targets)
            show_targets = len(vm.recovery_targets) > 0 and vm.load_state in (
                ScreenLoadState.READY,
                ScreenLoadState.STALE_DATA,
            )
            self._targets_table.setVisible(show_targets)
            if show_targets and vm.selected_target_id:
                row_idx = self._targets_model.row_index_for_incident(vm.selected_target_id)
                if row_idx >= 0:
                    self._targets_table.selectRow(row_idx)
        finally:
            self._syncing_selection = False

        # Impact summary & verified resume button (only if backend supports it)
        impact = vm.impact_summary
        detail = vm.selected_detail
        show_impact = impact is not None and show_targets
        self._impact_box.setVisible(show_impact)
        if show_impact and impact is not None:
            self._impact_targets_label.setText(f"Etkilenecek hedef: {impact.affected_targets_summary}")
            self._impact_effects_label.setText(
                "\n".join(f"• {e}" for e in impact.irreversible_effects)
            )
            self._impact_audit_label.setText(impact.backend_audit_assurance)

            self._resume_btn.setVisible(detail.show_resume_action)
            self._resume_btn.setEnabled(detail.can_execute_resume)
            self._resume_block_label.setVisible(bool(detail.resume_blocked_reason))
            self._resume_block_label.setText(detail.resume_blocked_reason)
        else:
            self._resume_btn.setVisible(False)
            self._resume_btn.setEnabled(False)

        # Snapshot section (backend-only notices + canonical disclaimers; NEVER shows fake restore button)
        self._disclaimer_label.setText(vm.snapshot_not_a_backup_disclaimer)
        self._integrity_label.setText(vm.snapshot_integrity_warning)
        self._nested_label.setText(vm.nested_subvolume_warning)
        self._no_auto_restore_label.setText(vm.no_auto_restore_note)

        self._snapshot_heading_label.setText(vm.snapshot_heading)
        self._snapshot_detail_label.setText(vm.snapshot_detail)
        self._snapshot_model.set_rows(vm.snapshot_notices)
        self._snapshot_table.setVisible(len(vm.snapshot_notices) > 0)

        # CLI guide
        self._render_cli_commands(vm.cli_commands)
