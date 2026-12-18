"""Accessible, PlainText-only reusable Qt 6 widgets for the CyroWall App Shell."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from cyrowall_ui.state.connection import ScreenLoadState
from cyrowall_ui.theme.tokens import DESIGN_TOKENS, ThemeMode
from cyrowall_ui.viewmodels.protection import NotificationPrivacyViewModel
from cyrowall_ui.viewmodels.shell import (
    BadgeViewModel,
    BannerViewModel,
    DiagnosticsViewModel,
    PlaceholderPageViewModel,
)


def make_plain_label(
    text: str = "",
    *,
    object_name: str | None = None,
    word_wrap: bool = False,
) -> QLabel:
    """Creates a QLabel locked to Qt.TextFormat.PlainText to prevent HTML/Markdown injection."""
    label = QLabel()
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(word_wrap)
    if word_wrap:
        label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
        label.setMinimumWidth(0)
        label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
    if object_name:
        label.setObjectName(object_name)
    label.setText(text)
    return label


def configure_scroll_area(
    scroll: QScrollArea,
    content: QWidget,
    *,
    disable_horizontal: bool = False,
) -> None:
    """Applies consistent dark/light background and resize behavior to scroll containers."""
    content.setObjectName("ScrollContent")
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    if disable_horizontal:
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    scroll.setWidget(content)


def make_divider(parent: QWidget | None = None, *, object_name: str = "SectionDivider") -> QFrame:
    """Creates a subtle 1px horizontal divider styled by the active theme."""
    line = QFrame(parent)
    line.setObjectName(object_name)
    line.setFrameShape(QFrame.Shape.HLine)
    line.setFrameShadow(QFrame.Shadow.Plain)
    return line


class KeyValueGrid(QWidget):
    """Non-clipping two-column key/value grid replacing QFormLayout for wrapped PlainText labels.

    Qt 6's QFormLayout frequently miscomputes heightForWidth on dynamically updated
    wrapped QLabels inside QScrollAreas, causing vertical text clipping. QGridLayout
    with explicit column stretches and Minimum vertical policy recalculates cleanly.
    """

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        key_min_width: int = 156,
        horizontal_spacing: int | None = None,
        vertical_spacing: int | None = None,
    ) -> None:
        super().__init__(parent)
        self._key_min_width = key_min_width
        self._row = 0
        self._grid = QGridLayout(self)
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(
            DESIGN_TOKENS.space_lg if horizontal_spacing is None else horizontal_spacing
        )
        self._grid.setVerticalSpacing(
            DESIGN_TOKENS.space_sm if vertical_spacing is None else vertical_spacing
        )
        self._grid.setColumnStretch(0, 0)
        self._grid.setColumnStretch(1, 1)

    def add_row(
        self,
        key_text: str,
        value: QWidget | QLayout,
        *,
        center_vertically: bool = False,
    ) -> None:
        key_label = make_plain_label(key_text, object_name="FieldKeyLabel")
        key_label.setFixedWidth(self._key_min_width)
        key_label.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Minimum)
        key_align = (
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
            if center_vertically
            else Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop
        )
        key_label.setAlignment(key_align)
        self._grid.addWidget(key_label, self._row, 0, key_align)

        if isinstance(value, QLayout):
            self._grid.addLayout(value, self._row, 1)
        else:
            if isinstance(value, QLabel) and not value.objectName():
                value.setObjectName("FieldValueLabel")
            if isinstance(value, QLabel) and value.wordWrap():
                value.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Minimum)
                value.setMinimumWidth(0)
                value.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
                self._grid.addWidget(value, self._row, 1)
            elif center_vertically:
                self._grid.addWidget(value, self._row, 1, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            else:
                self._grid.addWidget(value, self._row, 1, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self._row += 1

    def add_full_row(self, widget: QWidget) -> None:
        self._grid.addWidget(widget, self._row, 0, 1, 2)
        self._row += 1


def _repolish(widget: QWidget) -> None:
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)


class StatusBadge(QLabel):
    """Non-color-only status pill displaying both symbol and plain text label."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("StatusBadge")
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)

    def apply_view_model(self, vm: BadgeViewModel) -> None:
        self.setText(f"{vm.symbol} {vm.text}")
        self.setToolTip(vm.tooltip)
        self.setAccessibleName(vm.text)
        self.setAccessibleDescription(vm.tooltip)
        self.setProperty("severity", vm.severity.value)
        _repolish(self)


class NotificationBanner(QFrame):
    """Conditional top notification strip for connection/stale/degraded/recovery notices."""

    refresh_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("NotificationBanner")
        self.setVisible(False)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_sm,
        )
        layout.setSpacing(DESIGN_TOKENS.space_md)

        text_col = QVBoxLayout()
        text_col.setSpacing(3)
        self._title_label = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._detail_label = make_plain_label("", word_wrap=True)
        text_col.addWidget(self._title_label)
        text_col.addWidget(self._detail_label)
        layout.addLayout(text_col, stretch=1)

        self._action_btn = QPushButton("↻ Yenile")
        self._action_btn.setAccessibleName("Daemon bağlantısını yenile")
        self._action_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._action_btn.clicked.connect(self.refresh_requested.emit)
        layout.addWidget(self._action_btn, alignment=Qt.AlignmentFlag.AlignVCenter)

    @property
    def title_text(self) -> str:
        return self._title_label.text()

    @property
    def detail_text(self) -> str:
        return self._detail_label.text()

    def apply_view_model(self, vm: BannerViewModel) -> None:
        self.setVisible(vm.visible)
        if not vm.visible:
            return
        self._title_label.setText(f"{vm.symbol} {vm.title}")
        self._detail_label.setText(vm.detail)
        self.setProperty("severity", vm.severity.value)
        _repolish(self)


class PlaceholderPage(QWidget):
    """Consistent, scalable base scrollable page for shell sections."""

    refresh_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self._scroll = QScrollArea(self)
        outer.addWidget(self._scroll)

        self._content = QWidget()
        self._content_layout = QVBoxLayout(self._content)
        self._content_layout.setContentsMargins(
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_xl,
            DESIGN_TOKENS.space_lg,
        )
        self._content_layout.setSpacing(DESIGN_TOKENS.space_lg)

        header_col = QVBoxLayout()
        header_col.setSpacing(4)
        self._heading = make_plain_label("", object_name="PageHeading", word_wrap=True)
        self._phase_caption = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        header_col.addWidget(self._heading)
        header_col.addWidget(self._phase_caption)
        self._content_layout.addLayout(header_col)

        # Connection / empty / loading / error state card
        self._state_card = QFrame()
        self._state_card.setObjectName("StateCard")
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
        self._retry_btn = QPushButton("Bağlantıyı Yeniden Dene")
        self._retry_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._retry_btn.clicked.connect(self.refresh_requested.emit)
        self._retry_btn.setVisible(False)

        state_layout.addWidget(self._state_heading)
        state_layout.addWidget(self._state_detail)
        state_layout.addWidget(self._retry_btn)
        self._content_layout.addWidget(self._state_card)

        # Planned scope card (hidden by concrete pages like SettingsPage)
        self._scope_card = QFrame()
        self._scope_card.setObjectName("SurfaceCard")
        scope_layout = QVBoxLayout(self._scope_card)
        scope_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        scope_layout.setSpacing(DESIGN_TOKENS.space_sm)

        self._scope_title = make_plain_label("Planlanan Kapsam", object_name="SectionTitle")
        self._scope_list_label = make_plain_label("", word_wrap=True)
        scope_layout.addWidget(self._scope_title)
        scope_layout.addWidget(self._scope_list_label)
        self._content_layout.addWidget(self._scope_card)

        self._extra_container = QVBoxLayout()
        self._extra_container.setSpacing(DESIGN_TOKENS.space_lg)
        self._content_layout.addLayout(self._extra_container)
        self._content_layout.addStretch(1)

        configure_scroll_area(self._scroll, self._content)

    @property
    def heading_text(self) -> str:
        return self._heading.text()

    @property
    def state_heading_text(self) -> str:
        return self._state_heading.text()

    @property
    def state_detail_text(self) -> str:
        return self._state_detail.text()

    def apply_view_model(self, vm: PlaceholderPageViewModel) -> None:
        self._heading.setText(f"{vm.symbol} {vm.title}")
        self._phase_caption.setText(vm.phase_note)
        self._state_heading.setText(f"{vm.state_symbol} {vm.state_heading}")
        self._state_detail.setText(vm.state_detail)
        self._state_card.setProperty("severity", vm.state_severity.value)
        _repolish(self._state_card)
        self._retry_btn.setVisible(vm.show_retry_action)
        bullets = "\n".join(f"• {item}" for item in vm.planned_capabilities)
        self._scope_list_label.setText(bullets)


class SettingsPage(PlaceholderPage):
    """Ayarlar page with local appearance, privacy preference, and read-only IPC diagnostics."""

    theme_changed = Signal(object)
    privacy_hide_paths_changed = Signal(bool)

    def __init__(
        self,
        initial_theme: ThemeMode,
        parent: QWidget | None = None,
        *,
        initial_hide_sensitive_paths: bool = True,
    ) -> None:
        super().__init__(parent)
        self._syncing_privacy = False
        # Settings is a live, finished page: hide developer roadmap placeholder card.
        self._scope_card.setVisible(False)

        # Card 1: Local appearance & privacy (purely UI-local, zero daemon/config writes)
        appearance_card = QFrame()
        appearance_card.setObjectName("SurfaceCard")
        app_layout = QVBoxLayout(appearance_card)
        app_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        app_layout.setSpacing(DESIGN_TOKENS.space_md)
        app_layout.addWidget(make_plain_label("Görünüm ve Gizlilik (Yerel)", object_name="SectionTitle"))

        app_grid = KeyValueGrid(appearance_card, key_min_width=165)

        self._theme_combo = QComboBox()
        self._theme_combo.setAccessibleName("Uygulama teması")
        self._theme_combo.setMinimumWidth(240)
        self._theme_combo.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._theme_combo.addItem("Sistem varsayılanı", ThemeMode.SYSTEM)
        self._theme_combo.addItem("Açık görünüm", ThemeMode.LIGHT)
        self._theme_combo.addItem("Koyu görünüm", ThemeMode.DARK)
        idx = self._theme_combo.findData(initial_theme)
        if idx >= 0:
            self._theme_combo.setCurrentIndex(idx)
        self._theme_combo.currentIndexChanged.connect(self._on_theme_selected)
        app_grid.add_row("Tema:", self._theme_combo, center_vertically=True)

        self._privacy_hide_paths_cb = QCheckBox(
            "Hassas yol ve korunan kök etiketlerini uyarı ekranında gizle (Önerilen)"
        )
        self._privacy_hide_paths_cb.setAccessibleName("Hassas yol ve kök etiketi gizliliği ayarı")
        self._privacy_hide_paths_cb.setChecked(initial_hide_sensitive_paths)
        self._privacy_hide_paths_cb.toggled.connect(self._on_privacy_toggled)
        app_grid.add_row("Gizlilik:", self._privacy_hide_paths_cb, center_vertically=True)

        app_layout.addWidget(app_grid)
        app_layout.addWidget(
            make_plain_label(
                "Not: Tam dosya yolları IPC v1 sınırı gereği GUI'ye hiçbir zaman gönderilmez.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )
        self._extra_container.addWidget(appearance_card)

        # Card 2: Notification & privacy status (connected to real backend status/API)
        notif_card = QFrame()
        notif_card.setObjectName("SurfaceCard")
        notif_layout = QVBoxLayout(notif_card)
        notif_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        notif_layout.setSpacing(DESIGN_TOKENS.space_md)
        notif_layout.addWidget(
            make_plain_label(
                "Bildirim ve Gizlilik Politikası",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )

        notif_grid = KeyValueGrid(notif_card, key_min_width=165)
        self._notif_agent_status = make_plain_label("? Bilinmiyor", object_name="StatusBadge")
        self._notif_agent_status.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        self._notif_agent_detail = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._notif_critical_policy = make_plain_label("", word_wrap=True)
        self._notif_redaction = make_plain_label("", word_wrap=True)
        self._notif_privacy_summary = make_plain_label("", word_wrap=True)
        self._notif_config_authority = make_plain_label("", object_name="MutedCaption", word_wrap=True)

        notif_grid.add_row("Oturum ajanı:", self._notif_agent_status, center_vertically=True)
        notif_grid.add_row("Ajan detayı:", self._notif_agent_detail)
        notif_grid.add_row("Kritik uyarılar:", self._notif_critical_policy)
        notif_grid.add_row("Backend redaksiyonu:", self._notif_redaction)
        notif_grid.add_row("Yerel maskeleme:", self._notif_privacy_summary)
        notif_grid.add_row("Config otoritesi:", self._notif_config_authority)
        notif_layout.addWidget(notif_grid)
        self._extra_container.addWidget(notif_card)

        # Card 3: Connection diagnostics (read-only)
        diag_card = QFrame()
        diag_card.setObjectName("SurfaceCard")
        diag_layout = QVBoxLayout(diag_card)
        diag_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_lg,
        )
        diag_layout.setSpacing(DESIGN_TOKENS.space_md)

        diag_header = QHBoxLayout()
        diag_header.addWidget(
            make_plain_label("Bağlantı ve Tanılama (Salt-Okunur)", object_name="SectionTitle")
        )
        diag_header.addStretch(1)
        test_btn = QPushButton("↻ Bağlantıyı Test Et / Yenile")
        test_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        test_btn.clicked.connect(self.refresh_requested.emit)
        diag_header.addWidget(test_btn)
        diag_layout.addLayout(diag_header)

        diag_grid = KeyValueGrid(diag_card, key_min_width=165)
        self._diag_socket = make_plain_label("", object_name="CodeTextLabel", word_wrap=True)
        self._diag_proto = make_plain_label("", word_wrap=True)
        self._diag_conn = make_plain_label("", word_wrap=True)
        self._diag_sync = make_plain_label("", word_wrap=True)
        self._diag_err = make_plain_label("", word_wrap=True)
        self._diag_agent = make_plain_label("", word_wrap=True)
        self._diag_priv = make_plain_label("", word_wrap=True)

        diag_grid.add_row("Soket yolu:", self._diag_socket)
        diag_grid.add_row("Protokol:", self._diag_proto)
        diag_grid.add_row("Bağlantı:", self._diag_conn)
        diag_grid.add_row("Son senkronizasyon:", self._diag_sync)
        diag_grid.add_row("Son hata kodu:", self._diag_err)
        diag_grid.add_row("Bildirim ajanı:", self._diag_agent)
        diag_grid.add_row("Güvenlik sınırı:", self._diag_priv)
        diag_layout.addWidget(diag_grid)

        self._extra_container.addWidget(diag_card)

    def apply_view_model(self, vm: PlaceholderPageViewModel) -> None:
        super().apply_view_model(vm)
        self._phase_caption.setText(
            "Görünüm tercihleri, bildirim gizliliği ve yerel cyrowalld bağlantı tanılama."
        )
        self._scope_card.setVisible(False)
        # Only surface the state alert banner when there is an active connection/loading issue.
        show_issue_banner = vm.load_state in (
            ScreenLoadState.LOADING,
            ScreenLoadState.DISCONNECTED,
            ScreenLoadState.ERROR,
            ScreenLoadState.STALE_DATA,
        )
        self._state_card.setVisible(show_issue_banner)

    @property
    def theme_combo(self) -> QComboBox:
        return self._theme_combo

    @property
    def privacy_hide_paths_checkbox(self) -> QCheckBox:
        return self._privacy_hide_paths_cb

    @property
    def notification_agent_status_text(self) -> str:
        return self._notif_agent_status.text()

    @property
    def privacy_summary_text(self) -> str:
        return self._notif_privacy_summary.text()

    @property
    def redaction_summary_text(self) -> str:
        return self._notif_redaction.text()

    def set_hide_sensitive_paths(self, hide: bool) -> None:
        self._syncing_privacy = True
        try:
            if self._privacy_hide_paths_cb.isChecked() != hide:
                self._privacy_hide_paths_cb.setChecked(hide)
        finally:
            self._syncing_privacy = False

    def _on_theme_selected(self, index: int) -> None:
        mode = self._theme_combo.itemData(index)
        if isinstance(mode, ThemeMode):
            self.theme_changed.emit(mode)

    def _on_privacy_toggled(self, checked: bool) -> None:
        if self._syncing_privacy:
            return
        self.privacy_hide_paths_changed.emit(checked)

    def apply_notification_privacy(self, vm: NotificationPrivacyViewModel) -> None:
        self._notif_agent_status.setText(f"{vm.agent_symbol} {vm.agent_status_text}")
        self._notif_agent_status.setProperty("severity", vm.agent_severity.value)
        _repolish(self._notif_agent_status)
        self._notif_agent_detail.setText(vm.agent_detail)
        self._notif_critical_policy.setText(vm.critical_alert_policy)
        self._notif_redaction.setText(vm.redaction_summary)
        self._notif_privacy_summary.setText(vm.privacy_mask_summary)
        self._notif_config_authority.setText(vm.config_authority_note)

    def apply_diagnostics(self, vm: DiagnosticsViewModel) -> None:
        self._diag_socket.setText(vm.socket_path)
        self._diag_proto.setText(vm.protocol_version)
        self._diag_conn.setText(vm.connection_label)
        self._diag_sync.setText(vm.last_sync_label)
        self._diag_err.setText(vm.last_error_code)
        self._diag_agent.setText(vm.agent_status_label)
        self._diag_priv.setText(vm.privilege_note)
