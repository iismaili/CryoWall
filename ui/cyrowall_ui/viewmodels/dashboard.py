"""Presentation View-Model for the CyroWall Overview Dashboard (Phase 03).

Enforces UI_SPEC.md §5.2 and UI Quality/Security rules:
- All strings are sanitized PlainText (zero HTML/Markdown).
- Never fabricates or guesses protection mode/counts when Disconnected, Connecting, or Unauthorized.
- Explicitly separates Loading, Empty, Error, Disconnected, StaleData, and Ready states.
- Shows protected roots / canary / event metrics strictly from verified daemon DTOs.
- Marks dev-only demo mode with an unmissable DEMO warning banner.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from cyrowall_ui.ipc.protocol import (
    AttributionConfidence,
    OperationModeWire,
    RedactedIncidentSummaryDto,
    ServiceHealth,
)
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState, ScreenLoadState
from cyrowall_ui.viewmodels.shell import StatusSeverity

_MODE_DETAILS: dict[OperationModeWire, tuple[str, str, str, StatusSeverity]] = {
    OperationModeWire.OFF: (
        "○",
        "OFF",
        "İzleme ve koruma kapalı",
        StatusSeverity.WARNING,
    ),
    OperationModeWire.OBSERVE: (
        "◉",
        "OBSERVE",
        "Yalnızca pasif gözlem (müdahale yok)",
        StatusSeverity.NEUTRAL,
    ),
    OperationModeWire.ALERT_ONLY: (
        "◈",
        "ALERT_ONLY",
        "Tespit + bildirim (süreç durdurma yok)",
        StatusSeverity.HEALTHY,
    ),
    OperationModeWire.SUSPEND: (
        "⛨",
        "SUSPEND",
        "Yüksek riskte süreci askıya al",
        StatusSeverity.HEALTHY,
    ),
}

_HEALTH_DETAILS: dict[ServiceHealth, tuple[str, str, StatusSeverity]] = {
    ServiceHealth.HEALTHY: ("✓", "Sağlıklı (healthy)", StatusSeverity.HEALTHY),
    ServiceHealth.DEGRADED: ("⚠", "Bozulmuş (degraded)", StatusSeverity.DEGRADED),
    ServiceHealth.OBSERVE_FALLBACK: (
        "◉",
        "Gözlem Yedeği (observe_fallback)",
        StatusSeverity.WARNING,
    ),
}

_CONFIDENCE_LABELS: dict[AttributionConfidence, str] = {
    AttributionConfidence.HIGH: "Yüksek güven",
    AttributionConfidence.MEDIUM: "Orta güven",
    AttributionConfidence.LOW: "Düşük güven",
    AttributionConfidence.UNKNOWN: "Belirsiz güven",
}


@dataclass(frozen=True)
class KpiCardViewModel:
    title: str
    symbol: str
    primary_value: str
    secondary_text: str
    severity: StatusSeverity
    accessible_summary: str


@dataclass(frozen=True)
class QuickSummaryViewModel:
    has_data: bool
    protected_roots_summary: str
    canary_summary: str
    dropped_events_summary: str
    agent_status_summary: str
    last_event_summary: str
    degraded_reasons: tuple[str, ...]


@dataclass(frozen=True)
class RecentIncidentRowViewModel:
    incident_id: str
    time_text: str
    process_text: str
    action_confidence_text: str
    root_label_text: str
    affected_files_text: str
    status_text: str
    is_open_suspended: bool


@dataclass(frozen=True)
class RecentEventsViewModel:
    load_state: ScreenLoadState
    state_symbol: str
    state_heading: str
    state_detail: str
    state_severity: StatusSeverity
    show_retry_action: bool
    rows: tuple[RecentIncidentRowViewModel, ...]


@dataclass(frozen=True)
class DashboardViewModel:
    heading: str
    load_state: ScreenLoadState
    is_demo_mode: bool
    demo_banner_text: str
    last_updated_text: str
    state_banner_visible: bool
    state_symbol: str
    state_heading: str
    state_detail: str
    state_severity: StatusSeverity
    show_retry_action: bool
    protection_mode_card: KpiCardViewModel
    service_health_card: KpiCardViewModel
    protected_roots_card: KpiCardViewModel
    incidents_card: KpiCardViewModel
    quick_summary: QuickSummaryViewModel
    recent_events: RecentEventsViewModel


def _format_sync_time(wall_epoch: float | None, *, is_stale: bool = False) -> str:
    if wall_epoch is None:
        return "Son güncelleme: Henüz senkronize edilmedi"
    ts = datetime.fromtimestamp(wall_epoch).strftime("%H:%M:%S")
    if is_stale:
        return f"Son güncelleme: {ts} (bayat veri)"
    return f"Son güncelleme: {ts}"


def _format_event_wall_ms(wall_time_ms: int) -> str:
    if wall_time_ms <= 0:
        return "Bilinmiyor"
    try:
        return datetime.fromtimestamp(wall_time_ms / 1000.0).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "Bilinmiyor"


def _build_recent_row(item: RedactedIncidentSummaryDto) -> RecentIncidentRowViewModel:
    proc = sanitize_plain_text(item.process_comm_sanitized, 64) or "(bilinmeyen süreç)"
    action = sanitize_plain_text(item.action, 32) or "Bilinmiyor"
    conf = _CONFIDENCE_LABELS.get(item.confidence, "Belirsiz güven")
    root_lbl = sanitize_plain_text(item.protected_root_label, 64) or "—"
    status_text = "⏸ Askıda" if item.is_open_suspended else "● Kayıtlı / Uyarı"
    return RecentIncidentRowViewModel(
        incident_id=sanitize_plain_text(item.incident_id, 64),
        time_text=_format_event_wall_ms(item.wall_time_ms),
        process_text=proc,
        action_confidence_text=f"{action} • {conf}",
        root_label_text=root_lbl,
        affected_files_text=str(item.affected_file_count),
        status_text=status_text,
        is_open_suspended=item.is_open_suspended,
    )


def _unknown_kpi_cards(
    *, state: ConnectionState, error_code: str | None
) -> tuple[KpiCardViewModel, KpiCardViewModel, KpiCardViewModel, KpiCardViewModel]:
    if state is ConnectionState.CONNECTING:
        sev = StatusSeverity.NEUTRAL
        health_sym, health_val, health_sub = "◌", "Bağlanıyor…", "cyrowalld yanıtı bekleniyor"
        mode_sub = "Servis bağlantısı kuruluyor; mod henüz bilinmiyor"
    elif state is ConnectionState.UNAUTHORIZED:
        sev = StatusSeverity.DANGER
        code = sanitize_plain_text(error_code or "EACCES", 32)
        health_sym, health_val, health_sub = "⛔", "Erişim Yok", f"Soket yetki hatası ({code})"
        mode_sub = "Yetki doğrulaması olmadan koruma modu tahmin edilmez"
    else:
        sev = StatusSeverity.DANGER
        code = sanitize_plain_text(error_code or "DISCONNECTED", 32)
        health_sym, health_val, health_sub = "✕", "Bağlantı Yok", f"Servis erişilemiyor ({code})"
        mode_sub = "Bağlantı yokken koruma modu tahmin edilmez"

    mode_card = KpiCardViewModel(
        title="KORUMA MODU",
        symbol="?",
        primary_value="Bilinmiyor",
        secondary_text=mode_sub,
        severity=sev,
        accessible_summary=f"Koruma modu: Bilinmiyor. {mode_sub}",
    )
    health_card = KpiCardViewModel(
        title="SERVİS SAĞLIĞI",
        symbol=health_sym,
        primary_value=health_val,
        secondary_text=health_sub,
        severity=sev,
        accessible_summary=f"Servis sağlığı: {health_val}. {health_sub}",
    )
    roots_card = KpiCardViewModel(
        title="KORUNAN KÖKLER",
        symbol="—",
        primary_value="Bilinmiyor",
        secondary_text="Servis bağlı değil; izlenen dizin/canary bilgisi yok",
        severity=StatusSeverity.NEUTRAL,
        accessible_summary="Korunan kökler: Bilinmiyor",
    )
    incidents_card = KpiCardViewModel(
        title="AÇIK ASKIDA & OLAYLAR",
        symbol="—",
        primary_value="Bilinmiyor",
        secondary_text="Son olay zamanı ve sayaçlar doğrulanamadı",
        severity=StatusSeverity.NEUTRAL,
        accessible_summary="Açık askıda ve olaylar: Bilinmiyor",
    )
    return mode_card, health_card, roots_card, incidents_card


def build_dashboard_view_model(snapshot: ConnectionSnapshot) -> DashboardViewModel:
    """Converts an immutable ConnectionSnapshot into a PlainText DashboardViewModel."""
    state = snapshot.state
    is_stale = state is ConnectionState.STALE_DATA
    last_updated_text = _format_sync_time(snapshot.last_sync_wall_epoch, is_stale=is_stale)
    demo_banner = (
        "⚠ DEMO MODU — Geliştirme amaçlı örnek veriler gösteriliyor; gerçek cyrowalld durumu DEĞİLDİR."
        if snapshot.is_demo_mode
        else ""
    )

    # Disconnected / Connecting / Unauthorized: NEVER display stale or guessed protection values
    if not snapshot.has_trusted_status or snapshot.status is None:
        mode_card, health_card, roots_card, incidents_card = _unknown_kpi_cards(
            state=state, error_code=snapshot.last_error_code
        )
        code = sanitize_plain_text(snapshot.last_error_code or "", 32)
        if state is ConnectionState.CONNECTING:
            load_state = ScreenLoadState.LOADING
            s_sym = "◌"
            s_head = "Daemon bağlantısı kuruluyor…"
            s_det = "cyrowalld yerel IPC v1 soketinden ilk durum ve son olaylar sorgulanıyor."
            s_sev = StatusSeverity.NEUTRAL
            show_retry = False
            ev_heading = "Son olaylar yükleniyor…"
            ev_detail = "Servis yanıt verdiğinde son redakte olaylar listelenecek."
        elif state is ConnectionState.UNAUTHORIZED:
            load_state = ScreenLoadState.ERROR
            s_sym = "⛔"
            s_head = "Erişim izni yok — Koruma durumu bilinmiyor"
            s_det = (
                f"Yerel IPC soketi yetki/güvenlik denetiminden geçemedi (kod: {code or 'EACCES'}). "
                "Eski veri güncel koruma durumu olarak gösterilmez."
            )
            s_sev = StatusSeverity.DANGER
            show_retry = True
            ev_heading = "Olay listesi erişilemiyor"
            ev_detail = f"Yetki hatası nedeniyle redakte olaylar okunamadı (kod: {code or 'EACCES'})."
        else:
            load_state = ScreenLoadState.DISCONNECTED
            s_sym = "✕"
            s_head = "Bağlantı yok — Koruma durumu bilinmiyor"
            s_det = (
                f"cyrowalld servisine erişilemiyor (kod: {code or 'DISCONNECTED'}). "
                f"{snapshot.next_retry_seconds} sn sonra yeniden denenecek veya Durumu Yenile'ye basın."
            )
            s_sev = StatusSeverity.DANGER
            show_retry = True
            ev_heading = "Bağlantı yok — Olay listesi doğrulanamadı"
            ev_detail = "Servis yeniden bağlandığında son redakte olaylar yüklenecek."

        quick_summary = QuickSummaryViewModel(
            has_data=False,
            protected_roots_summary="Bilinmiyor (servis bağlantısı yok)",
            canary_summary="Bilinmiyor (servis bağlantısı yok)",
            dropped_events_summary="Bilinmiyor",
            agent_status_summary="? Bilinmiyor",
            last_event_summary="Bilinmiyor",
            degraded_reasons=(),
        )
        recent_events = RecentEventsViewModel(
            load_state=load_state,
            state_symbol=s_sym,
            state_heading=ev_heading,
            state_detail=ev_detail,
            state_severity=s_sev,
            show_retry_action=show_retry,
            rows=(),
        )
        return DashboardViewModel(
            heading="◈ Genel Bakış",
            load_state=load_state,
            is_demo_mode=snapshot.is_demo_mode,
            demo_banner_text=demo_banner,
            last_updated_text=last_updated_text,
            state_banner_visible=True,
            state_symbol=s_sym,
            state_heading=s_head,
            state_detail=s_det,
            state_severity=s_sev,
            show_retry_action=show_retry,
            protection_mode_card=mode_card,
            service_health_card=health_card,
            protected_roots_card=roots_card,
            incidents_card=incidents_card,
            quick_summary=quick_summary,
            recent_events=recent_events,
        )

    # Connected (Healthy / Degraded) or brief StaleData (<= 15s, explicitly marked stale)
    status = snapshot.status
    rows = tuple(_build_recent_row(item) for item in snapshot.recent_incidents[:5])
    latest_wall_ms = (
        max(item.wall_time_ms for item in snapshot.recent_incidents)
        if snapshot.recent_incidents
        else None
    )
    latest_event_str = (
        _format_event_wall_ms(latest_wall_ms) if latest_wall_ms is not None else "Olay kaydı yok"
    )

    # 1. Protection Mode KPI card (real backend enum)
    m_sym, m_enum, m_desc, m_sev = _MODE_DETAILS[status.mode]
    if is_stale:
        mode_card = KpiCardViewModel(
            title="KORUMA MODU",
            symbol="◷",
            primary_value=f"{m_enum} (bayat)",
            secondary_text="Son bilinen mod — güncel bağlantı doğrulanamadı",
            severity=StatusSeverity.WARNING,
            accessible_summary=f"Koruma modu: {m_enum} (bayat veri)",
        )
    else:
        mode_card = KpiCardViewModel(
            title="KORUMA MODU",
            symbol=m_sym,
            primary_value=m_enum,
            secondary_text=m_desc,
            severity=m_sev,
            accessible_summary=f"Koruma modu: {m_enum}. {m_desc}",
        )

    # 2. Service Health KPI card
    h_sym, h_label, h_sev = _HEALTH_DETAILS[status.health]
    ebpf_part = "eBPF: Aktif" if status.ebpf_active else "eBPF: Pasif"
    extra_flags: list[str] = [ebpf_part]
    if status.privilege_degraded:
        extra_flags.append("Yetki kısıtlı")
        if h_sev is StatusSeverity.HEALTHY:
            h_sev = StatusSeverity.DEGRADED
    if status.restart_recovery_pending:
        extra_flags.append("Kurtarma bekliyor")
        if h_sev is StatusSeverity.HEALTHY:
            h_sev = StatusSeverity.DEGRADED
    health_secondary = " • ".join(extra_flags)
    if is_stale:
        health_card = KpiCardViewModel(
            title="SERVİS SAĞLIĞI",
            symbol="◷",
            primary_value=f"{h_label} (bayat)",
            secondary_text=f"{health_secondary} • Yeniden bağlanılıyor",
            severity=StatusSeverity.WARNING,
            accessible_summary=f"Servis sağlığı: {h_label} (bayat veri)",
        )
    else:
        health_card = KpiCardViewModel(
            title="SERVİS SAĞLIĞI",
            symbol=h_sym,
            primary_value=h_label,
            secondary_text=health_secondary,
            severity=h_sev,
            accessible_summary=f"Servis sağlığı: {h_label}. {health_secondary}",
        )

    # 3. Protected Roots & Canaries KPI card (only from backend DTO)
    roots_count = status.protected_roots_count
    canaries_count = status.active_canaries_count
    roots_sev = (
        StatusSeverity.WARNING
        if is_stale or roots_count == 0
        else StatusSeverity.HEALTHY
    )
    roots_primary = (
        f"{roots_count} klasör (bayat)" if is_stale else f"{roots_count} klasör"
    )
    canary_sub = f"Canary: {canaries_count} aktif"
    if roots_count == 0:
        canary_sub = f"Korunan klasör yok • {canary_sub}"
    roots_card = KpiCardViewModel(
        title="KORUNAN KÖKLER",
        symbol="◷" if is_stale else ("⛨" if roots_count > 0 else "○"),
        primary_value=roots_primary,
        secondary_text=canary_sub,
        severity=roots_sev,
        accessible_summary=f"Korunan kökler: {roots_primary}. {canary_sub}",
    )

    # 4. Open Suspended & Incidents KPI card
    suspended = status.open_suspended_count
    unresolved = status.unresolved_incidents_count
    if is_stale:
        inc_sev = StatusSeverity.WARNING
        inc_sym = "◷"
        inc_primary = f"{suspended} süreç (bayat)"
    elif suspended > 0:
        inc_sev = StatusSeverity.DANGER
        inc_sym = "⏸"
        inc_primary = f"{suspended} askıda süreç"
    elif unresolved > 0:
        inc_sev = StatusSeverity.WARNING
        inc_sym = "⚑"
        inc_primary = "0 askıda süreç"
    else:
        inc_sev = StatusSeverity.HEALTHY
        inc_sym = "✓"
        inc_primary = "0 askıda süreç"
    inc_secondary = f"Çözülmemiş: {unresolved} • Son olay: {latest_event_str}"
    incidents_card = KpiCardViewModel(
        title="AÇIK ASKIDA & OLAYLAR",
        symbol=inc_sym,
        primary_value=inc_primary,
        secondary_text=inc_secondary,
        severity=inc_sev,
        accessible_summary=f"Açık askıda ve olaylar: {inc_primary}. {inc_secondary}",
    )

    # Quick Status Summary
    if status.protected_root_labels:
        labels_clean = ", ".join(
            sanitize_plain_text(lbl, 64) for lbl in status.protected_root_labels
        )
        roots_summary = f"{roots_count} klasör ({labels_clean})"
    elif roots_count > 0:
        roots_summary = f"{roots_count} klasör"
    else:
        roots_summary = "0 klasör (koruma kapsamı boş)"

    canary_summary = f"{canaries_count} aktif canary"
    dropped_summary = (
        f"{status.dropped_events_total} "
        f"(kernel_overflow: {status.kernel_overflow_total}, "
        f"userspace_drop: {status.userspace_dropped_total}, "
        f"timeout: {status.permission_timeouts_total}, "
        f"ebpf_drop: {status.ebpf_dropped_total})"
    )
    agent_summary = "✓ Bağlı" if status.agent_connected else "○ Bağlı değil"
    if snapshot.incidents_error_code:
        last_event_summary = (
            f"Olay listesi okunamadı (kod: {sanitize_plain_text(snapshot.incidents_error_code, 32)})"
        )
    elif latest_wall_ms is not None:
        last_event_summary = (
            f"{latest_event_str} (son {len(rows)} kayıt listelendi, çözülmemiş: {unresolved})"
        )
    else:
        last_event_summary = f"Olay kaydı yok (çözülmemiş: {unresolved})"

    degraded_reasons = tuple(
        sanitize_plain_text(reason, 128) for reason in status.degraded_reasons if reason
    )
    quick_summary = QuickSummaryViewModel(
        has_data=True,
        protected_roots_summary=roots_summary,
        canary_summary=canary_summary,
        dropped_events_summary=dropped_summary,
        agent_status_summary=agent_summary,
        last_event_summary=last_event_summary,
        degraded_reasons=degraded_reasons,
    )

    # Recent Events section state (distinct Error / StaleData / Empty / Ready)
    if snapshot.incidents_error_code:
        err_code = sanitize_plain_text(snapshot.incidents_error_code, 32)
        recent_events = RecentEventsViewModel(
            load_state=ScreenLoadState.ERROR,
            state_symbol="⚠",
            state_heading=f"Son olaylar alınamadı (kod: {err_code})",
            state_detail=(
                "Servis durumu doğrulandı ancak redakte olay listesi sorgusu başarısız oldu. "
                "Yenile düğmesi ile tekrar deneyebilirsiniz."
            ),
            state_severity=StatusSeverity.WARNING,
            show_retry_action=True,
            rows=(),
        )
    elif is_stale:
        recent_events = RecentEventsViewModel(
            load_state=ScreenLoadState.STALE_DATA,
            state_symbol="◷",
            state_heading="Bayat olay listesi — güncel bağlantı doğrulanamadı",
            state_detail=(
                "Kısa süreli bağlantı kesintisi nedeniyle son bilinen kayıtlar gösteriliyor."
                if rows
                else "Son senkronizasyonda kayıtlı olay yoktu; yeniden bağlanma sürüyor."
            ),
            state_severity=StatusSeverity.WARNING,
            show_retry_action=True,
            rows=rows,
        )
    elif not rows:
        recent_events = RecentEventsViewModel(
            load_state=ScreenLoadState.EMPTY,
            state_symbol="✓",
            state_heading="Henüz redakte olay kaydı yok",
            state_detail="CyroWall şu ana kadar bu kullanıcı kapsamı için olay kaydetmedi.",
            state_severity=StatusSeverity.HEALTHY,
            show_retry_action=False,
            rows=(),
        )
    else:
        recent_events = RecentEventsViewModel(
            load_state=ScreenLoadState.READY,
            state_symbol="◈",
            state_heading=f"Son {len(rows)} redakte olay",
            state_detail="Yalnızca redakte edilmiş özet alanlar gösterilir; tam dosya yolları gizlidir.",
            state_severity=StatusSeverity.NEUTRAL,
            show_retry_action=False,
            rows=rows,
        )

    # Overall dashboard state banner
    if is_stale:
        overall_state = ScreenLoadState.STALE_DATA
        banner_visible = True
        b_sym = "◷"
        b_head = f"Bayat veri — {last_updated_text}"
        b_det = (
            "Son yoklama başarısız oldu. Kısa süre içinde bağlantı geri gelmezse "
            "tüm kartlar 'Bilinmiyor' durumuna dönecektir."
        )
        b_sev = StatusSeverity.WARNING
        b_retry = True
    elif snapshot.incidents_error_code:
        overall_state = ScreenLoadState.ERROR
        banner_visible = False
        b_sym, b_head, b_det, b_sev, b_retry = "", "", "", StatusSeverity.NEUTRAL, False
    elif not rows:
        overall_state = ScreenLoadState.EMPTY
        banner_visible = False
        b_sym, b_head, b_det, b_sev, b_retry = "", "", "", StatusSeverity.NEUTRAL, False
    else:
        overall_state = ScreenLoadState.READY
        banner_visible = False
        b_sym, b_head, b_det, b_sev, b_retry = "", "", "", StatusSeverity.NEUTRAL, False

    return DashboardViewModel(
        heading="◈ Genel Bakış",
        load_state=overall_state,
        is_demo_mode=snapshot.is_demo_mode,
        demo_banner_text=demo_banner,
        last_updated_text=last_updated_text,
        state_banner_visible=banner_visible,
        state_symbol=b_sym,
        state_heading=b_head,
        state_detail=b_det,
        state_severity=b_sev,
        show_retry_action=b_retry,
        protection_mode_card=mode_card,
        service_health_card=health_card,
        protected_roots_card=roots_card,
        incidents_card=incidents_card,
        quick_summary=quick_summary,
        recent_events=recent_events,
    )
