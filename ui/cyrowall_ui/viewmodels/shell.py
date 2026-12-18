"""Presentation View-Models for the CyroWall App Shell (Phase 02).

All user-facing text is strictly plain text (sanitized) and every status carries
both an explicit symbol and text label (never color alone).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from cyrowall_ui.ipc.protocol import OperationModeWire
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState, ScreenLoadState


class StatusSeverity(Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    WARNING = "warning"
    DANGER = "danger"
    NEUTRAL = "neutral"


class NavDestination(Enum):
    OVERVIEW = "overview"
    ALERTS = "alerts"
    EVENTS = "events"
    PROTECTION = "protection"
    RECOVERY = "recovery"
    SETTINGS = "settings"


@dataclass(frozen=True)
class NavItemSpec:
    destination: NavDestination
    title: str
    symbol: str
    shortcut: str
    accessible_description: str
    phase_note: str
    planned_capabilities: tuple[str, ...]


NAV_ITEMS: tuple[NavItemSpec, ...] = (
    NavItemSpec(
        destination=NavDestination.OVERVIEW,
        title="Genel Bakış",
        symbol="◈",
        shortcut="Ctrl+1",
        accessible_description="Sistem koruma durumu, servis sağlığı ve son uyarı özeti",
        phase_note="Faz 03 — Canlı genel bakış paneli, servis sağlığı ve son redakte olaylar aktif.",
        planned_capabilities=(
            "Koruma modu, servis sağlığı ve eBPF/canary özet kartları",
            "Düşen olay sayaçları ve cyrowall-agent bağlantı bilgisi",
            "Son redakte uyarılar önizlemesi ve tek tıkla detay geçişi",
        ),
    ),
    NavItemSpec(
        destination=NavDestination.ALERTS,
        title="Uyarılar",
        symbol="⚑",
        shortcut="Ctrl+2",
        accessible_description="Aktif uyarılar ve askıya alınan süreçlerin güvenli incelemesi",
        phase_note="Faz 04 — Uyarılar, güçlü süreç kimliği ve backend doğrulamalı kontrollü eylemler aktif.",
        planned_capabilities=(
            "Yalnızca açık askıda süreçler ve tüm uyarılar için filtreleme",
            "Redakte süreç kimliği, risk puanı, nedenler ve atıf kanıtı paneli",
            "Açık onaylı ve polkit korumalı süreci devam ettirme / yanlış pozitif bildirimi",
        ),
    ),
    NavItemSpec(
        destination=NavDestination.EVENTS,
        title="Olaylar",
        symbol="≡",
        shortcut="Ctrl+3",
        accessible_description="Redakte olay geçmişi, tarih/önem filtreleme, sayfalama ve güvenli dışa aktarma",
        phase_note="Faz 06 — Tarih/önem filtreli, sayfalanmış olay geçmişi ve maskeli dışa aktarma aktif.",
        planned_capabilities=(
            "Sanallaştırılmış tablo görünümü ve istemci sayfalama (büyük listelerde kilitlenmez)",
            "Tarih aralığı, önem seviyesi, kök etiketi ve salt-metin arama filtreleri",
            "Hassas dosya yollarını maskeleme seçenekli redakte JSON / salt-metin dışa aktarma",
        ),
    ),
    NavItemSpec(
        destination=NavDestination.PROTECTION,
        title="Koruma",
        symbol="⛨",
        shortcut="Ctrl+4",
        accessible_description="Çalışma modu ve korunan klasör kapsamı yönetimi",
        phase_note="Faz 05 — Koruma modu, izlenen dizinler ve salt-okunur canary görünümü aktif.",
        planned_capabilities=(
            "OFF / OBSERVE / ALERT_ONLY / SUSPEND mod seçimi (değişiklik özeti + açık onay + polkit)",
            "Korunan klasör ekleme ve kaldırma (backend validasyonu, sistem dizinleri engelli)",
            "Salt-okunur canary durumu ve backend PolicyChangeAudit kaydı",
        ),
    ),
    NavItemSpec(
        destination=NavDestination.RECOVERY,
        title="Kurtarma",
        symbol="↺",
        shortcut="Ctrl+5",
        accessible_description="Backend doğrulamalı süreç kurtarma, salt-okunur snapshot bildirimleri ve CLI rehberi",
        phase_note="Faz 06 — Doğrulanmış süreç kurtarma, yedek uyarılı snapshot görünümü ve acil CLI rehberi aktif.",
        planned_capabilities=(
            "Etki ve geri döndürülemezlik onaylı, backend + polkit doğrulamalı süreç kurtarma",
            "Yalnızca backend'den gelen snapshot bildirimleri ve yedek değildir uyarısı (sahte düğme yok)",
            "Disk alanı yetersizliği, kısmi hata ve bağlantı kesilmesi durumları + kopyalanabilir CLI rehberi",
        ),
    ),
    NavItemSpec(
        destination=NavDestination.SETTINGS,
        title="Ayarlar",
        symbol="⚙",
        shortcut="Ctrl+6",
        accessible_description="Görünüm, bildirim/gizlilik durumu ve yerel IPC bağlantı tanılama",
        phase_note="Faz 05 — Bildirim ajanı, redaksiyon/gizlilik politikası, yerel görünüm ve IPC tanılama aktif.",
        planned_capabilities=(
            "Açık / koyu / sistem görünüm tercihi ve yerel hassas etiket maskeleme (ikinci config yok)",
            "cyrowall-agent oturum bildirim ajanı ve backend zorunlu redaksiyon durumu",
            "Yerel Unix soket bağlantı durumu, protokol sürümü (v1) ve son hata kodu",
        ),
    ),
)

_MODE_LABELS: dict[OperationModeWire, tuple[str, str, StatusSeverity]] = {
    OperationModeWire.OFF: ("○", "Mod: OFF (Kapalı)", StatusSeverity.WARNING),
    OperationModeWire.OBSERVE: ("◉", "Mod: OBSERVE (Gözlem)", StatusSeverity.NEUTRAL),
    OperationModeWire.ALERT_ONLY: ("◈", "Mod: ALERT_ONLY (Uyarı)", StatusSeverity.HEALTHY),
    OperationModeWire.SUSPEND: ("⛨", "Mod: SUSPEND (Askıya Al)", StatusSeverity.HEALTHY),
}


@dataclass(frozen=True)
class BadgeViewModel:
    symbol: str
    text: str
    severity: StatusSeverity
    tooltip: str


@dataclass(frozen=True)
class BannerViewModel:
    visible: bool
    symbol: str
    title: str
    detail: str
    severity: StatusSeverity


@dataclass(frozen=True)
class TopBarViewModel:
    app_title: str
    connection_badge: BadgeViewModel
    mode_badge: BadgeViewModel
    notification_badge: BadgeViewModel


@dataclass(frozen=True)
class DiagnosticsViewModel:
    socket_path: str
    protocol_version: str
    connection_label: str
    last_sync_label: str
    last_error_code: str
    agent_status_label: str
    privilege_note: str


@dataclass(frozen=True)
class PlaceholderPageViewModel:
    destination: NavDestination
    title: str
    symbol: str
    load_state: ScreenLoadState
    state_symbol: str
    state_heading: str
    state_detail: str
    state_severity: StatusSeverity
    phase_note: str
    planned_capabilities: tuple[str, ...]
    show_retry_action: bool


@dataclass(frozen=True)
class ShellViewModel:
    top_bar: TopBarViewModel
    banner: BannerViewModel
    rail_connection_text: str
    rail_sync_text: str
    footer_text: str
    diagnostics: DiagnosticsViewModel
    pages: dict[NavDestination, PlaceholderPageViewModel]


def _format_wall_time(wall_epoch: float | None) -> str:
    if wall_epoch is None:
        return "Henüz senkronize edilmedi"
    return datetime.fromtimestamp(wall_epoch).strftime("%H:%M:%S")


def _build_connection_badge(snapshot: ConnectionSnapshot) -> BadgeViewModel:
    if snapshot.is_demo_mode:
        return BadgeViewModel(
            symbol="⚠",
            text="DEMO MODU (Geliştirme)",
            severity=StatusSeverity.WARNING,
            tooltip="Geliştirme amaçlı demo verisi gösteriliyor — gerçek cyrowalld bağlı değil",
        )
    state = snapshot.state
    if state is ConnectionState.CONNECTING:
        return BadgeViewModel(
            symbol="◌",
            text="Bağlanıyor…",
            severity=StatusSeverity.NEUTRAL,
            tooltip="cyrowalld yerel IPC soketine bağlanılıyor",
        )
    if state is ConnectionState.CONNECTED_HEALTHY:
        return BadgeViewModel(
            symbol="✓",
            text="Daemon: Sağlıklı",
            severity=StatusSeverity.HEALTHY,
            tooltip="cyrowalld servisi bağlı ve sağlıklı",
        )
    if state is ConnectionState.CONNECTED_DEGRADED:
        return BadgeViewModel(
            symbol="⚠",
            text="Daemon: Bozulmuş",
            severity=StatusSeverity.DEGRADED,
            tooltip="cyrowalld bağlı ancak bozulmuş/kurtarma uyarısı bildiriyor",
        )
    if state is ConnectionState.STALE_DATA:
        return BadgeViewModel(
            symbol="◷",
            text="Bayat Veri",
            severity=StatusSeverity.WARNING,
            tooltip="Son yoklama başarısız oldu; kısa süreliğine son bilinen durum gösteriliyor",
        )
    if state is ConnectionState.UNAUTHORIZED:
        return BadgeViewModel(
            symbol="⛔",
            text="Yetki Yok",
            severity=StatusSeverity.DANGER,
            tooltip="IPC soketine erişim izni yok; koruma durumu bilinmiyor",
        )
    return BadgeViewModel(
        symbol="✕",
        text="Bağlantı Yok",
        severity=StatusSeverity.DANGER,
        tooltip="cyrowalld servisine erişilemiyor; koruma durumu bilinmiyor",
    )


def _build_mode_badge(snapshot: ConnectionSnapshot) -> BadgeViewModel:
    if not snapshot.has_trusted_status or snapshot.status is None:
        return BadgeViewModel(
            symbol="?",
            text="Mod: Bilinmiyor",
            severity=StatusSeverity.NEUTRAL,
            tooltip="Servis doğrulaması olmadan koruma modu tahmin edilmez",
        )
    symbol, label, severity = _MODE_LABELS[snapshot.status.mode]
    if snapshot.state is ConnectionState.STALE_DATA:
        return BadgeViewModel(
            symbol="◷",
            text=f"{label} (bayat)",
            severity=StatusSeverity.WARNING,
            tooltip="Son bilinen mod; güncel bağlantı doğrulanamadı",
        )
    return BadgeViewModel(
        symbol=symbol,
        text=label,
        severity=severity,
        tooltip="cyrowalld tarafından bildirilen etkin koruma modu",
    )


def _build_notification_badge(snapshot: ConnectionSnapshot) -> BadgeViewModel:
    if not snapshot.has_trusted_status or snapshot.status is None:
        return BadgeViewModel(
            symbol="🔔",
            text="Bildirim: —",
            severity=StatusSeverity.NEUTRAL,
            tooltip="Bağlantı kurulduğunda açık uyarı/askıda sayacı gösterilir",
        )
    status = snapshot.status
    suspended = status.open_suspended_count
    unresolved = status.unresolved_incidents_count
    if suspended > 0:
        return BadgeViewModel(
            symbol="⏸",
            text=f"Askıda: {suspended}",
            severity=StatusSeverity.DANGER,
            tooltip=f"{suspended} askıda süreç, {unresolved} çözülmemiş olay",
        )
    if unresolved > 0:
        return BadgeViewModel(
            symbol="⚑",
            text=f"Uyarı: {unresolved}",
            severity=StatusSeverity.WARNING,
            tooltip=f"{unresolved} çözülmemiş olay var",
        )
    return BadgeViewModel(
        symbol="✓",
        text="Bildirim: 0",
        severity=StatusSeverity.HEALTHY,
        tooltip="Açık askıda süreç veya çözülmemiş uyarı yok",
    )


def _build_banner(snapshot: ConnectionSnapshot) -> BannerViewModel:
    if snapshot.is_demo_mode:
        return BannerViewModel(
            visible=True,
            symbol="⚠",
            title="DEMO MODU AKTİF — Gerçek daemon verisi DEĞİLDİR",
            detail="Yalnızca geliştirme/önizleme amaçlı örnek veri kullanılıyor; üretim koruması yansıtılmaz.",
            severity=StatusSeverity.WARNING,
        )
    state = snapshot.state
    if state is ConnectionState.DISCONNECTED:
        code = sanitize_plain_text(snapshot.last_error_code or "DISCONNECTED", 32)
        return BannerViewModel(
            visible=True,
            symbol="✕",
            title="Bağlantı yok — Koruma durumu bilinmiyor",
            detail=(
                f"cyrowalld servisine erişilemiyor (kod: {code}). "
                f"{snapshot.next_retry_seconds} sn sonra yeniden denenecek veya Yenile'ye basın."
            ),
            severity=StatusSeverity.DANGER,
        )
    if state is ConnectionState.UNAUTHORIZED:
        code = sanitize_plain_text(snapshot.last_error_code or "EACCES", 32)
        return BannerViewModel(
            visible=True,
            symbol="⛔",
            title="IPC soket erişim izni reddedildi — Koruma durumu bilinmiyor",
            detail=f"Yerel soket doğrulaması veya erişim izni başarısız (kod: {code}).",
            severity=StatusSeverity.DANGER,
        )
    if state is ConnectionState.STALE_DATA:
        ts = _format_wall_time(snapshot.last_sync_wall_epoch)
        return BannerViewModel(
            visible=True,
            symbol="◷",
            title=f"Bayat veri — Son güncelleme: {ts}",
            detail=(
                "Son durum yoklaması başarısız oldu. Yeniden bağlanma sürüyor; "
                "ardışık hata olursa durum 'Bilinmiyor' olarak işaretlenecek."
            ),
            severity=StatusSeverity.WARNING,
        )
    if state is ConnectionState.CONNECTED_DEGRADED and snapshot.status is not None:
        status = snapshot.status
        if status.restart_recovery_pending:
            return BannerViewModel(
                visible=True,
                symbol="⚠",
                title="Daemon yeniden başladı — Kurtarma kontrolü bekleniyor",
                detail=(
                    "Önceki oturumdan kalan askıdaki süreçler için Kurtarma / Uyarılar "
                    "bölümünü inceleyin."
                ),
                severity=StatusSeverity.DEGRADED,
            )
        reasons = ", ".join(sanitize_plain_text(r, 96) for r in status.degraded_reasons[:3])
        detail = reasons if reasons else "Servis bozulmuş veya kısıtlı modda çalışıyor."
        return BannerViewModel(
            visible=True,
            symbol="⚠",
            title="Servis bozulmuş durumda (Degraded)",
            detail=detail,
            severity=StatusSeverity.DEGRADED,
        )
    if (
        state is ConnectionState.CONNECTED_HEALTHY
        and snapshot.status is not None
        and snapshot.status.open_suspended_count > 0
    ):
        count = snapshot.status.open_suspended_count
        return BannerViewModel(
            visible=True,
            symbol="⏸",
            title=f"{count} askıya alınmış süreç inceleme bekliyor",
            detail="Uyarılar bölümünden süreç kimliğini doğrulayarak inceleyebilirsiniz.",
            severity=StatusSeverity.WARNING,
        )
    return BannerViewModel(
        visible=False,
        symbol="",
        title="",
        detail="",
        severity=StatusSeverity.NEUTRAL,
    )


def _page_state_summary(
    spec: NavItemSpec, snapshot: ConnectionSnapshot
) -> tuple[ScreenLoadState, str, str, str, StatusSeverity, bool]:
    state = snapshot.state
    if state is ConnectionState.CONNECTING:
        return (
            ScreenLoadState.LOADING,
            "◌",
            "Servis bağlantısı kuruluyor…",
            "cyrowalld yerel IPC v1 soketinden ilk durum yanıtı bekleniyor. Koruma durumu henüz bilinmiyor.",
            StatusSeverity.NEUTRAL,
            False,
        )
    if state is ConnectionState.UNAUTHORIZED:
        code = sanitize_plain_text(snapshot.last_error_code or "EACCES", 32)
        return (
            ScreenLoadState.ERROR,
            "⛔",
            "Erişim izni yok — Durum bilinmiyor",
            f"Yerel IPC soketi yetki/güvenlik denetiminden geçemedi (kod: {code}).",
            StatusSeverity.DANGER,
            True,
        )
    if state is ConnectionState.DISCONNECTED:
        code = sanitize_plain_text(snapshot.last_error_code or "DISCONNECTED", 32)
        return (
            ScreenLoadState.DISCONNECTED,
            "✕",
            "Bağlantı yok — Koruma durumu bilinmiyor",
            (
                f"cyrowalld servisi şu anda erişilemiyor (kod: {code}). "
                "Servis durumunu tahmin etmiyoruz; CLI komutları GUI olmadan da çalışmaya devam eder."
            ),
            StatusSeverity.DANGER,
            True,
        )
    if state is ConnectionState.STALE_DATA:
        ts = _format_wall_time(snapshot.last_sync_wall_epoch)
        return (
            ScreenLoadState.STALE_DATA,
            "◷",
            f"Bayat veri (son senkronizasyon: {ts})",
            "Son okuma başarısız oldu. Kısa süre içinde bağlantı geri gelmezse durum 'Bağlantı yok' olacak.",
            StatusSeverity.WARNING,
            True,
        )
    # Connected (healthy or degraded): consistent empty/placeholder state for Phase 02 shell
    if snapshot.status is not None and spec.destination is NavDestination.OVERVIEW:
        st = snapshot.status
        return (
            ScreenLoadState.EMPTY,
            "◈",
            "Canlı bağlantı hazır — Özet kartları Faz 03'te eklenecek",
            (
                f"Bağlı durum doğrulandı: Mod={st.mode.value}, "
                f"Korunan kök={st.protected_roots_count}, "
                f"Askıda süreç={st.open_suspended_count}, "
                f"Çözülmemiş olay={st.unresolved_incidents_count}."
            ),
            StatusSeverity.HEALTHY if state is ConnectionState.CONNECTED_HEALTHY else StatusSeverity.DEGRADED,
            False,
        )
    return (
        ScreenLoadState.EMPTY,
        spec.symbol,
        f"{spec.title} görünümü hazırlanıyor",
        "Bu bölümün veri ve etkileşim bileşenleri ilgili roadmap fazında eklenecek.",
        StatusSeverity.NEUTRAL,
        False,
    )


def build_shell_view_model(snapshot: ConnectionSnapshot, *, socket_path: str) -> ShellViewModel:
    """Converts immutable ConnectionSnapshot into strictly PlainText ShellViewModel."""
    conn_badge = _build_connection_badge(snapshot)
    mode_badge = _build_mode_badge(snapshot)
    notif_badge = _build_notification_badge(snapshot)
    banner = _build_banner(snapshot)
    last_sync_text = _format_wall_time(snapshot.last_sync_wall_epoch)

    if snapshot.has_trusted_status and snapshot.status is not None:
        agent_label = "Bağlı" if snapshot.status.agent_connected else "Bağlı değil"
    else:
        agent_label = "Bilinmiyor"

    diagnostics = DiagnosticsViewModel(
        socket_path=sanitize_plain_text(socket_path, 128),
        protocol_version="IPC v1 (<= 4096 B, AF_UNIX)",
        connection_label=f"{conn_badge.symbol} {conn_badge.text}",
        last_sync_label=last_sync_text,
        last_error_code=sanitize_plain_text(snapshot.last_error_code or "Yok", 32),
        agent_status_label=agent_label,
        privilege_note="Ayrıcalıksız istemci (root değil, shell komutu yok; mutasyonlar polkit ile).",
    )

    pages: dict[NavDestination, PlaceholderPageViewModel] = {}
    for spec in NAV_ITEMS:
        load_state, s_sym, s_head, s_det, s_sev, show_retry = _page_state_summary(spec, snapshot)
        pages[spec.destination] = PlaceholderPageViewModel(
            destination=spec.destination,
            title=spec.title,
            symbol=spec.symbol,
            load_state=load_state,
            state_symbol=s_sym,
            state_heading=sanitize_plain_text(s_head, 160),
            state_detail=sanitize_plain_text(s_det, 256),
            state_severity=s_sev,
            phase_note=spec.phase_note,
            planned_capabilities=spec.planned_capabilities,
            show_retry_action=show_retry,
        )

    return ShellViewModel(
        top_bar=TopBarViewModel(
            app_title="CyroWall",
            connection_badge=conn_badge,
            mode_badge=mode_badge,
            notification_badge=notif_badge,
        ),
        banner=banner,
        rail_connection_text=f"{conn_badge.symbol} {conn_badge.text}",
        rail_sync_text=f"Son güncelleme: {last_sync_text}",
        footer_text="Ayrıcalıksız masaüstü istemcisi • Pencereyi kapatmak cyrowalld korumasını durdurmaz",
        diagnostics=diagnostics,
        pages=pages,
    )
