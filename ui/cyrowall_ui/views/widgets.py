"""Accessible, PlainText-only reusable Qt 6 widgets for the CyroWall App Shell."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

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
    if object_name:
        label.setObjectName(object_name)
    label.setText(text)
    return label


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
        text_col.setSpacing(2)
        self._title_label = make_plain_label("", object_name="SectionTitle", word_wrap=True)
        self._detail_label = make_plain_label("", word_wrap=True)
        text_col.addWidget(self._title_label)
        text_col.addWidget(self._detail_label)
        layout.addLayout(text_col, stretch=1)

        self._action_btn = QPushButton("Yenile")
        self._action_btn.setAccessibleName("Daemon bağlantısını yenile")
        self._action_btn.clicked.connect(self.refresh_requested.emit)
        layout.addWidget(self._action_btn)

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
    """Consistent, scalable placeholder/empty-state page for Phase 02 shell sections."""

    refresh_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self._scroll = QScrollArea(self)
        self._scroll.setWidgetResizable(True)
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

        self._heading = make_plain_label("", object_name="PageHeading", word_wrap=True)
        self._phase_caption = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._content_layout.addWidget(self._heading)
        self._content_layout.addWidget(self._phase_caption)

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

        # Planned scope card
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
        self._extra_container.setSpacing(DESIGN_TOKENS.space_md)
        self._content_layout.addLayout(self._extra_container)
        self._content_layout.addStretch(1)

        self._scroll.setWidget(self._content)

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
    """Ayarlar page adding safe local appearance, privacy preference, and read-only IPC diagnostics."""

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

        # Local appearance card (purely UI-local, zero daemon/config writes)
        appearance_card = QFrame()
        appearance_card.setObjectName("SurfaceCard")
        app_layout = QFormLayout(appearance_card)
        app_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        app_layout.setSpacing(DESIGN_TOKENS.space_sm)

        appearance_title = make_plain_label("Görünüm (Yerel)", object_name="SectionTitle")
        app_layout.addRow(appearance_title)

        self._theme_combo = QComboBox()
        self._theme_combo.setAccessibleName("Uygulama teması")
        self._theme_combo.addItem("Sistem varsayılanı", ThemeMode.SYSTEM)
        self._theme_combo.addItem("Açık görünüm", ThemeMode.LIGHT)
        self._theme_combo.addItem("Koyu görünüm", ThemeMode.DARK)
        idx = self._theme_combo.findData(initial_theme)
        if idx >= 0:
            self._theme_combo.setCurrentIndex(idx)
        self._theme_combo.currentIndexChanged.connect(self._on_theme_selected)
        app_layout.addRow(make_plain_label("Tema:"), self._theme_combo)

        self._privacy_hide_paths_cb = QCheckBox(
            "Hassas yol ve korunan kök etiketlerini uyarı ekranında gizle (Önerilen)"
        )
        self._privacy_hide_paths_cb.setAccessibleName("Hassas yol ve kök etiketi gizliliği ayarı")
        self._privacy_hide_paths_cb.setChecked(initial_hide_sensitive_paths)
        self._privacy_hide_paths_cb.toggled.connect(self._on_privacy_toggled)
        app_layout.addRow(make_plain_label("Gizlilik:"), self._privacy_hide_paths_cb)
        app_layout.addRow(
            make_plain_label(
                "Not: Tam dosya yolları IPC v1 sınırı gereği GUI'ye hiçbir zaman gönderilmez.",
                object_name="MutedCaption",
                word_wrap=True,
            )
        )
        self._extra_container.addWidget(appearance_card)

        # Notification & privacy status card (connected to real backend status/API)
        notif_card = QFrame()
        notif_card.setObjectName("SurfaceCard")
        notif_layout = QFormLayout(notif_card)
        notif_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        notif_layout.setSpacing(DESIGN_TOKENS.space_sm)
        notif_layout.addRow(
            make_plain_label(
                "Bildirim ve Gizlilik Politikası (Backend API + Yerel)",
                object_name="SectionTitle",
                word_wrap=True,
            )
        )
        self._notif_agent_status = make_plain_label("? Bilinmiyor", object_name="StatusBadge")
        self._notif_agent_detail = make_plain_label("", object_name="MutedCaption", word_wrap=True)
        self._notif_critical_policy = make_plain_label("", word_wrap=True)
        self._notif_redaction = make_plain_label("", word_wrap=True)
        self._notif_privacy_summary = make_plain_label("", word_wrap=True)
        self._notif_config_authority = make_plain_label("", object_name="MutedCaption", word_wrap=True)

        notif_layout.addRow(make_plain_label("Oturum ajanı:"), self._notif_agent_status)
        notif_layout.addRow(make_plain_label("Ajan detayı:"), self._notif_agent_detail)
        notif_layout.addRow(make_plain_label("Kritik uyarılar:"), self._notif_critical_policy)
        notif_layout.addRow(make_plain_label("Backend redaksiyonu:"), self._notif_redaction)
        notif_layout.addRow(make_plain_label("Yerel maskeleme:"), self._notif_privacy_summary)
        notif_layout.addRow(make_plain_label("Config otoritesi:"), self._notif_config_authority)
        self._extra_container.addWidget(notif_card)

        # Connection diagnostics card (read-only)
        diag_card = QFrame()
        diag_card.setObjectName("SurfaceCard")
        diag_layout = QFormLayout(diag_card)
        diag_layout.setContentsMargins(
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
            DESIGN_TOKENS.space_lg,
            DESIGN_TOKENS.space_md,
        )
        diag_layout.setSpacing(DESIGN_TOKENS.space_sm)

        diag_layout.addRow(make_plain_label("Bağlantı ve Tanılama (Salt-Okunur)", object_name="SectionTitle"))
        self._diag_socket = make_plain_label("", word_wrap=True)
        self._diag_proto = make_plain_label("", word_wrap=True)
        self._diag_conn = make_plain_label("", word_wrap=True)
        self._diag_sync = make_plain_label("", word_wrap=True)
        self._diag_err = make_plain_label("", word_wrap=True)
        self._diag_agent = make_plain_label("", word_wrap=True)
        self._diag_priv = make_plain_label("", word_wrap=True)

        diag_layout.addRow(make_plain_label("Soket yolu:"), self._diag_socket)
        diag_layout.addRow(make_plain_label("Protokol:"), self._diag_proto)
        diag_layout.addRow(make_plain_label("Bağlantı:"), self._diag_conn)
        diag_layout.addRow(make_plain_label("Son senkronizasyon:"), self._diag_sync)
        diag_layout.addRow(make_plain_label("Son hata kodu:"), self._diag_err)
        diag_layout.addRow(make_plain_label("Bildirim ajanı:"), self._diag_agent)
        diag_layout.addRow(make_plain_label("Güvenlik sınırı:"), self._diag_priv)

        test_btn = QPushButton("Bağlantıyı Test Et / Yenile")
        test_btn.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)
        test_btn.clicked.connect(self.refresh_requested.emit)
        diag_layout.addRow(test_btn)

        self._extra_container.addWidget(diag_card)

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
