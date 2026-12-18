"""Phase 05 — Protection Mode, Monitored Directories & Read-Only Canary screen + dialogs.

Security & Quality invariants:
- Strictly Qt.TextFormat.PlainText for every QLabel (zero HTML/Markdown).
- Single config authority is `cyrowalld` via IPC v1; GUI creates NO second config file.
- Displays exact real backend modes (`OFF`, `OBSERVE`, `ALERT_ONLY`, `SUSPEND`).
- Every mutation (`request_mode_change`, `protect_root`, `unprotect_root`) requires an
  explicit pre-save change summary + confirmation dialog (and risk acknowledgment for
  `SUSPEND`) before dispatching IPC.
- Canary status is strictly read-only; GUI never creates or deletes canary files.
- Never performs blocking disk I/O or shell execution on the UI thread.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, Qt, Signal
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from cyrowall_ui.ipc.protocol import (
    MAX_IPC_LABEL_BYTES,
    MAX_IPC_PATH_BYTES,
    OperationModeWire,
)
from cyrowall_ui.state.connection import ScreenLoadState
from cyrowall_ui.theme.tokens import DESIGN_TOKENS
from cyrowall_ui.viewmodels.protection import (
    MODE_OPTIONS,
    ChangeSummaryViewModel,
    ProtectedRootRowViewModel,
    ProtectionPageViewModel,
    build_mode_change_summary,
    build_protect_root_summary,
    build_unprotect_root_summary,
    validate_protect_root_input,
)
from cyrowall_ui.viewmodels.shell import StatusSeverity
from cyrowall_ui.views.widgets import (
    KeyValueGrid,
    _repolish,
    configure_scroll_area,
    make_plain_label,
)

_ROOTS_TABLE_HEADERS: tuple[str, ...] = (
    "Korunan Kök Etiketi (Redakte)",
    "İzleme Durumu",
)


class ProtectedRootsTableModel(QAbstractTableModel):
    """Virtualized PlainText read-only table model for backend-reported protected root labels."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: tuple[ProtectedRootRowViewModel, ...] = ()

    @property
    def rows(self) -> tuple[ProtectedRootRowViewModel, ...]:
        return self._rows

    def set_rows(self, rows: tuple[ProtectedRootRowViewModel, ...]) -> None:
        if rows == self._rows:
            return
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def row_at(self, row_idx: int) -> ProtectedRootRowViewModel | None:
        if 0 <= row_idx < len(self._rows):
            return self._rows[row_idx]
        return None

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
        return len(_ROOTS_TABLE_HEADERS)

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if (
            orientation == Qt.Orientation.Horizontal
            and role == Qt.ItemDataRole.DisplayRole
            and 0 <= section < len(_ROOTS_TABLE_HEADERS)
        ):
            return _ROOTS_TABLE_HEADERS[section]
        return None

    def data(
        self,
        index: QModelIndex | QPersistentModelIndex,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        if not index.isValid():
            return None
        row = self.row_at(index.row())
        if row is None:
            return None
        col = index.column()
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            if col == 0:
                return row.label
            if col == 1:
                return f"{row.status_symbol} {row.status_text}"
        if role == Qt.ItemDataRole.ToolTipRole:
            return (
                f"Kök etiketi: {row.label} — "
                "Tam dosya yolu IPC v1 sınırı gereği GUI'ye gönderilmez."
            )
        return None


class ModeChangeConfirmationDialog(QDialog):
    """Pre-save change summary & explicit confirmation dialog for `request_mode_change`."""

    def __init__(
        self,
        summary: ChangeSummaryViewModel,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._summary = summary
        self.setWindowTitle(summary.title)
        self.setModal(True)
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        layout.setSpacing(DESIGN_TOKENS.space_md)

        layout.addWidget(make_plain_label(summary.title, object_name="SectionTitle", word_wrap=True))

        # Pre-save change summary box
        summary_card = QFrame(self)
        summary_card.setObjectName("SurfaceCard")
        summary_layout = QVBoxLayout(summary_card)
        summary_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        summary_layout.setSpacing(DESIGN_TOKENS.space_xs)
        summary_layout.addWidget(make_plain_label("Değişiklik Özeti", object_name="SectionTitle"))
        self._summary_label = make_plain_label(
            "\n".join(f"• {line}" for line in summary.summary_lines),
            word_wrap=True,
        )
        summary_layout.addWidget(self._summary_label)
        summary_layout.addWidget(
            make_plain_label(
                f"Gerekli yetki (polkit): {summary.polkit_action_id}",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )
        layout.addWidget(summary_card)

        # Risk & consequence box
        risk_card = QFrame(self)
        risk_card.setObjectName("StateCard")
        risk_card.setProperty(
            "severity",
            StatusSeverity.DANGER.value
            if summary.blocked_reason or summary.requires_suspend_risk_ack
            else StatusSeverity.WARNING.value,
        )
        _repolish(risk_card)
        risk_layout = QVBoxLayout(risk_card)
        risk_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        risk_layout.setSpacing(DESIGN_TOKENS.space_xs)
        risk_layout.addWidget(
            make_plain_label("⚠ Etki ve Risk Açıklaması", object_name="SectionTitle", word_wrap=True)
        )
        self._risk_label = make_plain_label(
            "\n".join(f"• {line}" for line in summary.risk_lines),
            word_wrap=True,
        )
        risk_layout.addWidget(self._risk_label)
        if summary.blocked_reason:
            self._blocked_label = make_plain_label(
                f"✕ Engellendi: {summary.blocked_reason}",
                word_wrap=True,
            )
            risk_layout.addWidget(self._blocked_label)
        else:
            self._blocked_label = make_plain_label("", word_wrap=True)
            self._blocked_label.setVisible(False)
            risk_layout.addWidget(self._blocked_label)
        layout.addWidget(risk_card)

        layout.addWidget(
            make_plain_label(summary.audit_note, object_name="MutedCaption", word_wrap=True)
        )

        # Explicit checkboxes
        self._primary_checkbox = QCheckBox(
            "Yukarıdaki değişiklik özetini okudum; çalışma modunun değiştirilmesini onaylıyorum."
        )
        self._primary_checkbox.setAccessibleName("Mod değişikliği birincil onayı")
        self._primary_checkbox.toggled.connect(self._update_confirm_enabled)
        layout.addWidget(self._primary_checkbox)

        self._suspend_risk_checkbox = QCheckBox(
            "SUSPEND modunda yanlış pozitif nedeniyle süreç askıya alınabileceğini ve "
            "kurtarma adımlarını anladım."
        )
        self._suspend_risk_checkbox.setAccessibleName("SUSPEND risk onayı")
        self._suspend_risk_checkbox.setVisible(summary.requires_suspend_risk_ack)
        self._suspend_risk_checkbox.toggled.connect(self._update_confirm_enabled)
        layout.addWidget(self._suspend_risk_checkbox)

        if summary.blocked_reason:
            self._primary_checkbox.setEnabled(False)
            self._suspend_risk_checkbox.setEnabled(False)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._cancel_btn = QPushButton("İptal")
        self._cancel_btn.clicked.connect(self.reject)
        self._confirm_btn = QPushButton(summary.action_label)
        self._confirm_btn.setEnabled(False)
        self._confirm_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._confirm_btn)
        layout.addLayout(btn_row)

    @property
    def primary_checkbox(self) -> QCheckBox:
        return self._primary_checkbox

    @property
    def suspend_risk_checkbox(self) -> QCheckBox:
        return self._suspend_risk_checkbox

    @property
    def confirm_button(self) -> QPushButton:
        return self._confirm_btn

    @property
    def summary_text(self) -> str:
        return self._summary_label.text()

    @property
    def risk_text(self) -> str:
        return self._risk_label.text()

    @property
    def user_confirmed(self) -> bool:
        return self._primary_checkbox.isChecked() and self._summary.blocked_reason is None

    @property
    def suspend_risk_acknowledged(self) -> bool:
        if not self._summary.requires_suspend_risk_ack:
            return False
        return self._suspend_risk_checkbox.isChecked()

    def _update_confirm_enabled(self) -> None:
        if self._summary.blocked_reason is not None:
            self._confirm_btn.setEnabled(False)
            return
        ready = self._primary_checkbox.isChecked()
        if self._summary.requires_suspend_risk_ack:
            ready = ready and self._suspend_risk_checkbox.isChecked()
        self._confirm_btn.setEnabled(ready)


class ProtectRootDialog(QDialog):
    """Input validation, live pre-save change summary, and explicit confirmation for `protect_root`."""

    def __init__(
        self,
        *,
        existing_labels: tuple[str, ...],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._existing_labels = existing_labels
        self.setWindowTitle("Korunan Klasör Ekle (polkit)")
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
            make_plain_label("Korunan Klasör Ekle", object_name="SectionTitle", word_wrap=True)
        )
        layout.addWidget(
            make_plain_label(
                "Yalnızca kendi kullanıcınıza ait yerel dizinler eklenebilir. "
                "Kök dizin '/', sistem dizinleri ve sembolik bağlantılar (symlink) reddedilir.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )

        form_card = QFrame(self)
        form_card.setObjectName("SurfaceCard")
        form_wrap = QVBoxLayout(form_card)
        form_wrap.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_md,
        )
        form = KeyValueGrid(form_card, key_min_width=155)

        self._label_edit = QLineEdit(form_card)
        self._label_edit.setMaxLength(MAX_IPC_LABEL_BYTES)
        self._label_edit.setPlaceholderText("Örn: Documents, Projects")
        self._label_edit.setAccessibleName("Korunan kök etiketi")
        self._label_edit.textChanged.connect(self._on_input_changed)
        form.add_row("Kök etiketi (redakte):", self._label_edit, center_vertically=True)

        path_row = QHBoxLayout()
        path_row.setSpacing(DESIGN_TOKENS.space_sm)
        self._path_edit = QLineEdit(form_card)
        self._path_edit.setMaxLength(MAX_IPC_PATH_BYTES)
        self._path_edit.setPlaceholderText("Örn: /home/kullanici/Belgeler")
        self._path_edit.setAccessibleName("Korunan klasör mutlak yolu")
        self._path_edit.textChanged.connect(self._on_input_changed)
        self._browse_btn = QPushButton("Klasör Seç…", form_card)
        self._browse_btn.setAccessibleName("Yerel klasör seçici aç")
        self._browse_btn.clicked.connect(self._on_browse_clicked)
        path_row.addWidget(self._path_edit, stretch=1)
        path_row.addWidget(self._browse_btn)
        form.add_row("Klasör yolu:", path_row, center_vertically=True)
        form_wrap.addWidget(form)
        layout.addWidget(form_card)

        # Validation status box
        self._validation_card = QFrame(self)
        self._validation_card.setObjectName("StateCard")
        val_layout = QVBoxLayout(self._validation_card)
        val_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        self._validation_label = make_plain_label("", word_wrap=True)
        val_layout.addWidget(self._validation_label)
        layout.addWidget(self._validation_card)

        # Pre-save change summary box
        summary_card = QFrame(self)
        summary_card.setObjectName("SurfaceCard")
        summary_layout = QVBoxLayout(summary_card)
        summary_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        summary_layout.setSpacing(DESIGN_TOKENS.space_xs)
        summary_layout.addWidget(make_plain_label("Kaydetme Öncesi Değişiklik Özeti", object_name="SectionTitle"))
        self._summary_label = make_plain_label("", word_wrap=True)
        self._audit_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        summary_layout.addWidget(self._summary_label)
        summary_layout.addWidget(self._audit_label)
        layout.addWidget(summary_card)

        self._confirm_checkbox = QCheckBox(
            "Değişiklik özetini doğruladım; bu klasörü cyrowalld koruma kapsamına eklemeyi onaylıyorum."
        )
        self._confirm_checkbox.setAccessibleName("Korunan klasör ekleme onayı")
        self._confirm_checkbox.toggled.connect(self._update_state)
        layout.addWidget(self._confirm_checkbox)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._cancel_btn = QPushButton("İptal")
        self._cancel_btn.clicked.connect(self.reject)
        self._confirm_btn = QPushButton("Klasörü Korumaya Ekle (polkit)")
        self._confirm_btn.setEnabled(False)
        self._confirm_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._confirm_btn)
        layout.addLayout(btn_row)

        self._valid = False
        self._update_state()

    @property
    def label_edit(self) -> QLineEdit:
        return self._label_edit

    @property
    def path_edit(self) -> QLineEdit:
        return self._path_edit

    @property
    def confirm_checkbox(self) -> QCheckBox:
        return self._confirm_checkbox

    @property
    def confirm_button(self) -> QPushButton:
        return self._confirm_btn

    @property
    def validation_text(self) -> str:
        return self._validation_label.text()

    @property
    def summary_text(self) -> str:
        return self._summary_label.text()

    @property
    def root_label(self) -> str:
        return self._label_edit.text().strip()

    @property
    def root_path(self) -> str:
        return self._path_edit.text().strip()

    @property
    def user_confirmed(self) -> bool:
        return self._valid and self._confirm_checkbox.isChecked()

    def _on_browse_clicked(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self,
            "Korunacak Yerel Klasörü Seçin",
            self._path_edit.text().strip() or "",
        )
        if chosen:
            self._path_edit.setText(chosen)
            if not self._label_edit.text().strip():
                base = chosen.rstrip("/").rsplit("/", 1)[-1]
                if base and len(base.encode("utf-8")) <= MAX_IPC_LABEL_BYTES:
                    self._label_edit.setText(base)

    def _on_input_changed(self) -> None:
        self._update_state()

    def _update_state(self) -> None:
        valid, message = validate_protect_root_input(
            self._label_edit.text(),
            self._path_edit.text(),
            existing_labels=self._existing_labels,
        )
        self._valid = valid
        prefix = "✓ " if valid else "✕ "
        self._validation_label.setText(f"{prefix}{message}")
        self._validation_card.setProperty(
            "severity",
            StatusSeverity.HEALTHY.value if valid else StatusSeverity.DANGER.value,
        )
        _repolish(self._validation_card)

        if valid:
            summary = build_protect_root_summary(
                label=self._label_edit.text(),
                path=self._path_edit.text(),
            )
            self._summary_label.setText(
                "\n".join(f"• {line}" for line in summary.summary_lines)
                + f"\n• Gerekli yetki (polkit): {summary.polkit_action_id}"
            )
            self._audit_label.setText(summary.audit_note)
        else:
            self._summary_label.setText(
                "• Geçerli bir kök etiketi ve mutlak klasör yolu girildiğinde değişiklik özeti burada gösterilir."
            )
            self._audit_label.setText("")

        self._confirm_checkbox.setEnabled(valid)
        if not valid and self._confirm_checkbox.isChecked():
            self._confirm_checkbox.setChecked(False)
        self._confirm_btn.setEnabled(valid and self._confirm_checkbox.isChecked())


class UnprotectRootConfirmationDialog(QDialog):
    """Pre-save change summary & explicit confirmation dialog for `unprotect_root`."""

    def __init__(
        self,
        summary: ChangeSummaryViewModel,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(summary.title)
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

        layout.addWidget(make_plain_label(summary.title, object_name="SectionTitle", word_wrap=True))

        summary_card = QFrame(self)
        summary_card.setObjectName("SurfaceCard")
        s_layout = QVBoxLayout(summary_card)
        s_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        s_layout.setSpacing(DESIGN_TOKENS.space_xs)
        s_layout.addWidget(make_plain_label("Değişiklik Özeti", object_name="SectionTitle"))
        self._summary_label = make_plain_label(
            "\n".join(f"• {line}" for line in summary.summary_lines)
            + f"\n• Gerekli yetki (polkit): {summary.polkit_action_id}",
            word_wrap=True,
        )
        s_layout.addWidget(self._summary_label)
        layout.addWidget(summary_card)

        risk_card = QFrame(self)
        risk_card.setObjectName("StateCard")
        risk_card.setProperty("severity", StatusSeverity.WARNING.value)
        _repolish(risk_card)
        r_layout = QVBoxLayout(risk_card)
        r_layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        self._risk_label = make_plain_label(
            "\n".join(f"• {line}" for line in summary.risk_lines),
            word_wrap=True,
        )
        r_layout.addWidget(self._risk_label)
        layout.addWidget(risk_card)

        layout.addWidget(
            make_plain_label(summary.audit_note, object_name="MutedCaption", word_wrap=True)
        )

        self._confirm_checkbox = QCheckBox(
            "Değişiklik özetini okudum; bu klasörün koruma kapsamından çıkarılmasını onaylıyorum."
        )
        self._confirm_checkbox.setAccessibleName("Korunan klasör kaldırma onayı")
        self._confirm_checkbox.toggled.connect(self._on_confirm_toggled)
        layout.addWidget(self._confirm_checkbox)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        self._cancel_btn = QPushButton("İptal")
        self._cancel_btn.clicked.connect(self.reject)
        self._confirm_btn = QPushButton(summary.action_label)
        self._confirm_btn.setEnabled(False)
        self._confirm_btn.clicked.connect(self.accept)
        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._confirm_btn)
        layout.addLayout(btn_row)

    @property
    def confirm_checkbox(self) -> QCheckBox:
        return self._confirm_checkbox

    @property
    def confirm_button(self) -> QPushButton:
        return self._confirm_btn

    @property
    def summary_text(self) -> str:
        return self._summary_label.text()

    @property
    def risk_text(self) -> str:
        return self._risk_label.text()

    @property
    def user_confirmed(self) -> bool:
        return self._confirm_checkbox.isChecked()

    def _on_confirm_toggled(self, checked: bool) -> None:
        self._confirm_btn.setEnabled(checked)


class ModeOptionCard(QFrame):
    """Clickable, spacious option card wrapping a protection mode radio button and description."""

    def __init__(
        self,
        radio: QRadioButton,
        description_text: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("ModeOptionCard")
        self._radio = radio
        self.setCursor(Qt.CursorShape.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm + 2,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm + 2,
        )
        layout.setSpacing(4)

        radio.setObjectName("ModeRadio")
        layout.addWidget(radio)

        desc_wrap = QHBoxLayout()
        desc_wrap.setContentsMargins(24, 0, 0, 0)
        desc = make_plain_label(description_text, object_name="MutedCaption", word_wrap=True)
        desc_wrap.addWidget(desc)
        layout.addLayout(desc_wrap)

    def set_selected(self, selected: bool) -> None:
        self.setProperty("selected", "true" if selected else "false")
        _repolish(self)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._radio.isEnabled():
            self._radio.setChecked(True)
            event.accept()
            return
        super().mousePressEvent(event)


class ProtectionPage(QWidget):
    """Phase 05 Protection Mode, Monitored Directories, and Read-Only Canary screen."""

    refresh_requested = Signal()
    mode_change_requested = Signal(str, bool, bool)
    protect_root_requested = Signal(str, str, bool)
    unprotect_root_requested = Signal(str, bool)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vm: ProtectionPageViewModel | None = None
        self._last_backend_mode: OperationModeWire | None = None
        self._selected_draft_mode: OperationModeWire | None = None
        self._syncing_radios = False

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

        # Page header
        header_row = QHBoxLayout()
        header_row.setSpacing(DESIGN_TOKENS.space_md)
        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        self._heading = make_plain_label("⛨ Koruma", object_name="PageHeading", word_wrap=True)
        self._subtitle = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        title_col.addWidget(self._heading)
        title_col.addWidget(self._subtitle)
        header_row.addLayout(title_col, stretch=1)

        self._refresh_btn = QPushButton("↻ Durumu Yenile")
        self._refresh_btn.setAccessibleName("Koruma durumunu yenile")
        self._refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._refresh_btn.clicked.connect(self.refresh_requested.emit)
        header_row.addWidget(self._refresh_btn, alignment=Qt.AlignmentFlag.AlignVCenter)
        layout.addLayout(header_row)

        # Connection / stale / degraded state card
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
        state_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._state_title = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._state_detail = make_plain_label("", word_wrap=True)
        self._retry_btn = QPushButton("Bağlantıyı Yeniden Dene")
        self._retry_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._retry_btn.clicked.connect(self.refresh_requested.emit)
        state_layout.addWidget(self._state_title)
        state_layout.addWidget(self._state_detail)
        state_layout.addWidget(self._retry_btn)
        layout.addWidget(self._state_card)

        # Backend action feedback card (verified success or error preserving previous settings)
        self._feedback_card = QFrame()
        self._feedback_card.setObjectName("StateCard")
        self._feedback_card.setVisible(False)
        fb_layout = QVBoxLayout(self._feedback_card)
        fb_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        fb_layout.setSpacing(DESIGN_TOKENS.space_xs)
        self._feedback_title = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._feedback_detail = make_plain_label("", word_wrap=True)
        fb_layout.addWidget(self._feedback_title)
        fb_layout.addWidget(self._feedback_detail)
        layout.addWidget(self._feedback_card)

        # Section 1: Protection Mode (backend authoritative)
        mode_card = QFrame()
        mode_card.setObjectName("SurfaceCard")
        mode_layout = QVBoxLayout(mode_card)
        mode_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        mode_layout.setSpacing(DESIGN_TOKENS.space_sm)

        mode_top = QHBoxLayout()
        mode_top.addWidget(
            make_plain_label("1. Çalışma Modu (polkit: org.cyrowall.change-mode)", object_name="SectionTitle")
        )
        mode_top.addStretch(1)
        self._current_mode_badge = make_plain_label("? Bilinmiyor", object_name="StatusBadge")
        mode_top.addWidget(self._current_mode_badge)
        mode_layout.addLayout(mode_top)

        self._mode_group = QButtonGroup(self)
        self._mode_group.setExclusive(True)
        self._mode_radios: dict[OperationModeWire, QRadioButton] = {}
        self._mode_cards: dict[OperationModeWire, ModeOptionCard] = {}
        for opt in MODE_OPTIONS:
            radio = QRadioButton(f"{opt.symbol}  {opt.title}")
            radio.setAccessibleName(opt.title)
            radio.toggled.connect(
                lambda checked, m=opt.mode: self._on_mode_radio_toggled(m, checked)
            )
            self._mode_group.addButton(radio)
            self._mode_radios[opt.mode] = radio
            card = ModeOptionCard(radio, f"{opt.description}\n{opt.risk_note}", mode_card)
            self._mode_cards[opt.mode] = card
            mode_layout.addWidget(card)

        mode_btn_row = QHBoxLayout()
        mode_btn_row.setContentsMargins(0, DESIGN_TOKENS.space_xs, 0, 0)
        self._mode_lock_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        mode_btn_row.addWidget(self._mode_lock_label, stretch=1)
        self._apply_mode_btn = QPushButton("Değişiklik Özeti ve Uygula (polkit)")
        self._apply_mode_btn.setObjectName("PrimaryButton")
        self._apply_mode_btn.setAccessibleName("Seçilen koruma modunu özetle ve uygula")
        self._apply_mode_btn.setEnabled(False)
        self._apply_mode_btn.clicked.connect(self._on_apply_mode_clicked)
        mode_btn_row.addWidget(self._apply_mode_btn)
        mode_layout.addLayout(mode_btn_row)
        layout.addWidget(mode_card)

        # Section 2: Monitored Directories (read-only list + backend-validated add/remove)
        roots_card = QFrame()
        roots_card.setObjectName("SurfaceCard")
        roots_layout = QVBoxLayout(roots_card)
        roots_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        roots_layout.setSpacing(DESIGN_TOKENS.space_sm)

        roots_header = QHBoxLayout()
        roots_header.addWidget(
            make_plain_label(
                "2. İzlenen Dizinler / Korunan Klasörler (polkit: org.cyrowall.manage-scope)",
                object_name="SectionTitle",
                word_wrap=True,
            ),
            stretch=1,
        )
        self._roots_count_label = make_plain_label("0 klasör", object_name="MutedCaption")
        roots_header.addWidget(self._roots_count_label)
        roots_layout.addLayout(roots_header)

        roots_layout.addWidget(
            make_plain_label(
                "Salt-okunur backend listesi: Yalnızca redakte kök etiketleri gösterilir; "
                "ekleme ve kaldırma yalnızca cyrowalld doğrulaması ve polkit yetkisiyle yapılır.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )

        self._roots_model = ProtectedRootsTableModel(self)
        self._roots_table = QTableView(roots_card)
        self._roots_table.setModel(self._roots_model)
        self._roots_table.setAccessibleName("Korunan klasörler tablosu")
        self._roots_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._roots_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._roots_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._roots_table.setAlternatingRowColors(True)
        self._roots_table.setShowGrid(False)
        self._roots_table.verticalHeader().setVisible(False)
        self._roots_table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self._roots_table.verticalHeader().setDefaultSectionSize(38)
        self._roots_table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self._roots_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self._roots_table.horizontalHeader().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self._roots_table.setMinimumHeight(140)
        self._roots_table.setMaximumHeight(240)
        self._roots_table.selectionModel().selectionChanged.connect(
            self._on_root_selection_changed
        )
        roots_layout.addWidget(self._roots_table)

        self._roots_empty_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        roots_layout.addWidget(self._roots_empty_label)

        roots_btn_row = QHBoxLayout()
        roots_btn_row.setSpacing(DESIGN_TOKENS.space_sm)
        self._add_root_btn = QPushButton("+ Klasör Ekle (polkit)")
        self._add_root_btn.setObjectName("PrimaryButton")
        self._add_root_btn.setAccessibleName("Yeni korunan klasör ekle")
        self._add_root_btn.setEnabled(False)
        self._add_root_btn.clicked.connect(self._on_add_root_clicked)

        self._remove_root_btn = QPushButton("Seçili Klasörü Kaldır (polkit)")
        self._remove_root_btn.setAccessibleName("Seçili korunan klasörü kaldır")
        self._remove_root_btn.setEnabled(False)
        self._remove_root_btn.clicked.connect(self._on_remove_root_clicked)

        roots_btn_row.addWidget(self._add_root_btn)
        roots_btn_row.addWidget(self._remove_root_btn)
        roots_btn_row.addStretch(1)
        roots_layout.addLayout(roots_btn_row)
        layout.addWidget(roots_card)

        # Section 3: Canary Status (strictly read-only; GUI never creates/deletes canaries)
        canary_card = QFrame()
        canary_card.setObjectName("SurfaceCard")
        canary_layout = QVBoxLayout(canary_card)
        canary_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        canary_layout.setSpacing(DESIGN_TOKENS.space_xs)

        canary_top = QHBoxLayout()
        canary_top.addWidget(
            make_plain_label("3. Canary Durumu (Salt-Okunur)", object_name="SectionTitle")
        )
        canary_top.addStretch(1)
        self._canary_badge = make_plain_label("? Bilinmiyor", object_name="StatusBadge")
        canary_top.addWidget(self._canary_badge)
        canary_layout.addLayout(canary_top)

        self._canary_policy_label = make_plain_label("", word_wrap=True)
        self._canary_cli_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        canary_layout.addWidget(self._canary_policy_label)
        canary_layout.addWidget(self._canary_cli_label)
        layout.addWidget(canary_card)

        # Section 4: Config single authority & CLI scope (read-only)
        cli_card = QFrame()
        cli_card.setObjectName("SurfaceCard")
        cli_layout = QVBoxLayout(cli_card)
        cli_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        cli_layout.setSpacing(DESIGN_TOKENS.space_xs)
        cli_layout.addWidget(
            make_plain_label(
                "4. Konfigürasyon Otoritesi, Audit ve CLI Kapsamı (Salt-Okunur)",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )
        self._cli_notes_label = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        cli_layout.addWidget(self._cli_notes_label)
        layout.addWidget(cli_card)

        layout.addStretch(1)
        configure_scroll_area(self._scroll, self._content)

    # Read-only properties for tests and parent window coordination
    @property
    def heading_text(self) -> str:
        return self._heading.text()

    @property
    def current_load_state(self) -> ScreenLoadState:
        return self._vm.load_state if self._vm is not None else ScreenLoadState.LOADING

    @property
    def current_mode_text(self) -> str:
        return self._current_mode_badge.text()

    @property
    def mode_radio_buttons(self) -> dict[OperationModeWire, QRadioButton]:
        return self._mode_radios

    @property
    def selected_draft_mode(self) -> OperationModeWire | None:
        return self._selected_draft_mode

    @property
    def apply_mode_button(self) -> QPushButton:
        return self._apply_mode_btn

    @property
    def roots_table_model(self) -> ProtectedRootsTableModel:
        return self._roots_model

    @property
    def roots_table_view(self) -> QTableView:
        return self._roots_table

    @property
    def add_root_button(self) -> QPushButton:
        return self._add_root_btn

    @property
    def remove_root_button(self) -> QPushButton:
        return self._remove_root_btn

    @property
    def canary_status_text(self) -> str:
        return self._canary_badge.text()

    @property
    def canary_policy_text(self) -> str:
        return self._canary_policy_label.text()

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
    def state_banner_visible(self) -> bool:
        return not self._state_card.isHidden()

    @property
    def state_banner_title_text(self) -> str:
        return self._state_title.text()

    def selected_root_label(self) -> str | None:
        sel = self._roots_table.selectionModel()
        if sel is None:
            return None
        indexes = sel.selectedRows()
        if not indexes:
            return None
        row = self._roots_model.row_at(indexes[0].row())
        return row.label if row is not None else None

    def sync_selection_to_backend(self) -> None:
        """Resets draft mode radio selection strictly to backend's authoritative mode."""
        target = self._vm.current_mode if self._vm is not None else None
        self._set_radio_selection(target)
        self._update_action_buttons()

    def _refresh_mode_card_styles(self, selected: OperationModeWire | None) -> None:
        for m, card in self._mode_cards.items():
            card.set_selected(selected is not None and m is selected)

    def _set_radio_selection(self, mode: OperationModeWire | None) -> None:
        self._syncing_radios = True
        try:
            self._mode_group.setExclusive(False)
            for m, radio in self._mode_radios.items():
                radio.setChecked(mode is not None and m is mode)
            self._mode_group.setExclusive(True)
            self._selected_draft_mode = mode
            self._refresh_mode_card_styles(mode)
        finally:
            self._syncing_radios = False

    def _on_mode_radio_toggled(self, mode: OperationModeWire, checked: bool) -> None:
        if self._syncing_radios or not checked:
            return
        self._selected_draft_mode = mode
        self._refresh_mode_card_styles(mode)
        self._update_action_buttons()

    def _on_root_selection_changed(self) -> None:
        self._update_action_buttons()

    def _update_action_buttons(self) -> None:
        vm = self._vm
        if vm is None or not vm.mutations_enabled or vm.current_mode is None:
            self._apply_mode_btn.setEnabled(False)
            self._add_root_btn.setEnabled(False)
            self._remove_root_btn.setEnabled(False)
            return

        draft_changed = (
            self._selected_draft_mode is not None
            and self._selected_draft_mode is not vm.current_mode
        )
        self._apply_mode_btn.setEnabled(draft_changed)
        self._add_root_btn.setEnabled(True)
        self._remove_root_btn.setEnabled(self.selected_root_label() is not None)

    def _on_apply_mode_clicked(self) -> None:
        vm = self._vm
        if (
            vm is None
            or not vm.mutations_enabled
            or vm.current_mode is None
            or self._selected_draft_mode is None
            or self._selected_draft_mode is vm.current_mode
        ):
            return
        summary = build_mode_change_summary(
            current_mode=vm.current_mode,
            target_mode=self._selected_draft_mode,
            protected_roots_count=vm.protected_roots_count,
            open_suspended_count=vm.open_suspended_count,
        )
        dlg = ModeChangeConfirmationDialog(summary, self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.user_confirmed:
            self.mode_change_requested.emit(
                self._selected_draft_mode.value,
                True,
                dlg.suspend_risk_acknowledged,
            )

    def _on_add_root_clicked(self) -> None:
        vm = self._vm
        if vm is None or not vm.mutations_enabled:
            return
        existing = tuple(r.label for r in vm.roots)
        dlg = ProtectRootDialog(existing_labels=existing, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.user_confirmed:
            self.protect_root_requested.emit(dlg.root_label, dlg.root_path, True)

    def _on_remove_root_clicked(self) -> None:
        vm = self._vm
        if vm is None or not vm.mutations_enabled or vm.current_mode is None:
            return
        label = self.selected_root_label()
        if not label:
            return
        summary = build_unprotect_root_summary(
            label=label,
            current_mode=vm.current_mode,
            protected_roots_count=vm.protected_roots_count,
        )
        dlg = UnprotectRootConfirmationDialog(summary, self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.user_confirmed:
            self.unprotect_root_requested.emit(label, True)

    def apply_view_model(self, vm: ProtectionPageViewModel) -> None:
        prev_backend_mode = self._last_backend_mode
        self._vm = vm

        self._heading.setText(vm.heading)
        self._subtitle.setText(vm.subtitle)

        # State banner
        self._state_card.setVisible(vm.state_banner_visible)
        if vm.state_banner_visible:
            self._state_title.setText(f"{vm.state_banner_symbol} {vm.state_banner_title}")
            self._state_detail.setText(vm.state_banner_detail)
            self._state_card.setProperty("severity", vm.state_banner_severity.value)
            _repolish(self._state_card)
            self._retry_btn.setVisible(vm.show_retry_action)

        # Feedback card
        self._feedback_card.setVisible(vm.feedback.visible)
        if vm.feedback.visible:
            self._feedback_title.setText(f"{vm.feedback.symbol} {vm.feedback.title}")
            self._feedback_detail.setText(vm.feedback.detail)
            self._feedback_card.setProperty("severity", vm.feedback.severity.value)
            _repolish(self._feedback_card)

        # Mode card
        self._current_mode_badge.setText(f"{vm.current_mode_symbol} {vm.current_mode_text}")
        self._current_mode_badge.setProperty("severity", vm.current_mode_severity.value)
        _repolish(self._current_mode_badge)

        for radio in self._mode_radios.values():
            radio.setEnabled(vm.mutations_enabled)

        # Sync radio selection whenever backend mode changes, disconnects, or first loads.
        if vm.current_mode is None:
            self._set_radio_selection(None)
        elif prev_backend_mode is None or prev_backend_mode is not vm.current_mode:
            self._set_radio_selection(vm.current_mode)
        self._last_backend_mode = vm.current_mode

        lock_text = vm.action_in_flight_text if vm.action_in_flight else vm.mutation_lock_reason
        self._mode_lock_label.setText(lock_text)

        # Protected roots table (read-only labels)
        prev_selected = self.selected_root_label()
        self._roots_model.set_rows(vm.roots)
        has_roots = len(vm.roots) > 0
        self._roots_table.setVisible(has_roots)
        self._roots_empty_label.setVisible(not has_roots)
        self._roots_empty_label.setText(vm.roots_empty_text)
        if vm.current_mode is None:
            self._roots_count_label.setText("Bilinmiyor")
        else:
            self._roots_count_label.setText(f"{vm.protected_roots_count} klasör")
        if has_roots and prev_selected is not None:
            for idx, r in enumerate(vm.roots):
                if r.label == prev_selected:
                    self._roots_table.selectRow(idx)
                    break

        # Canary read-only card
        self._canary_badge.setText(f"{vm.canary.symbol} {vm.canary.count_text}")
        self._canary_badge.setProperty("severity", vm.canary.severity.value)
        _repolish(self._canary_badge)
        self._canary_policy_label.setText(vm.canary.policy_note)
        self._canary_cli_label.setText(vm.canary.cli_hint)

        # CLI scope & single authority notes
        self._cli_notes_label.setText("\n".join(f"• {note}" for note in vm.cli_scope_notes))

        self._update_action_buttons()
