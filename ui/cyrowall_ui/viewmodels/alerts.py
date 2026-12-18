"""Presentation View-Models for Phase 04 — Alerts & Suspended Processes.

Enforces UI_SPEC.md §5.3, UI Quality Rules, and UI Security Rules:
- All strings are sanitized PlainText (zero HTML/Markdown).
- Process identity is NEVER reduced to bare PID; surfaces backend strong-identity
  fields (`incident_id`, `exe_basename`, `confidence`, `stop_ownership`,
  `attribution_evidence` including `pidfd_verified` and `exe_sha256_prefix`).
- Sensitive path display is bound to local privacy setting (`hide_sensitive_paths`),
  and raw filesystem paths (`/home/`, `/root/`, `/var/lib/cyrowall/`) are always scrubbed.
- Actions are shown ONLY when supported by backend IPC v1 `safe_actions`
  (`resume`, `false_positive`); unsupported actions (quarantine / direct allowlist)
  are never fabricated.
- Stale, exited, unowned, or identity-mismatched processes (`identity_mismatch`,
  `not_cyrowall_owned`, `process_exited`, `not_stopped`, unknown) are strictly blocked.
- Success feedback is never shown unless BOTH backend `Ack` AND post-action
  backend re-verification succeed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from cyrowall_ui.ipc.protocol import (
    AttributionConfidence,
    RedactedIncidentDetailDto,
    RedactedIncidentSummaryDto,
)
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState, ScreenLoadState
from cyrowall_ui.viewmodels.shell import StatusSeverity
from cyrowall_ui.workers.ipc_worker import ActionOutcome

_SENSITIVE_PATH_RE = re.compile(r"(?:/(?:home|root|var/lib/cyrowall)/[^\s,;)'\"]*)")

_CONFIDENCE_LABELS: dict[AttributionConfidence, str] = {
    AttributionConfidence.HIGH: "Yüksek güven",
    AttributionConfidence.MEDIUM: "Orta güven",
    AttributionConfidence.LOW: "Düşük güven",
    AttributionConfidence.UNKNOWN: "Belirsiz güven",
}

_RISK_LEVEL_MAP: dict[str, tuple[str, str, StatusSeverity]] = {
    "critical": ("⛔", "Kritik (Critical)", StatusSeverity.DANGER),
    "high": ("⚠", "Yüksek (High)", StatusSeverity.DANGER),
    "medium": ("⚑", "Orta (Medium)", StatusSeverity.WARNING),
    "low": ("◉", "Düşük (Low)", StatusSeverity.NEUTRAL),
    "info": ("○", "Bilgi (Info)", StatusSeverity.NEUTRAL),
}


@dataclass(frozen=True)
class OwnershipAssessmentViewModel:
    raw_token: str
    symbol: str
    label: str
    severity: StatusSeverity
    resumable: bool
    requires_ambiguous_confirmation: bool
    block_reason: str


@dataclass(frozen=True)
class AlertRowViewModel:
    incident_id: str
    time_text: str
    severity_text: str
    severity: StatusSeverity
    process_text: str
    root_text: str
    affected_files_text: str
    reason_summary_text: str
    is_open_suspended: bool


@dataclass(frozen=True)
class AlertDetailViewModel:
    load_state: ScreenLoadState
    state_symbol: str
    state_heading: str
    state_detail: str
    state_severity: StatusSeverity
    incident_id: str
    time_text: str
    action_text: str
    status_symbol: str
    status_text: str
    status_severity: StatusSeverity
    is_open_suspended: bool
    process_comm_text: str
    exe_basename_text: str
    root_text: str
    privacy_notice: str
    risk_symbol: str
    risk_text: str
    risk_severity: StatusSeverity
    confidence_text: str
    affected_files_text: str
    evasion_count_text: str
    ownership: OwnershipAssessmentViewModel | None
    behavioral_signals: tuple[str, ...]
    identity_evidence: tuple[str, ...]
    safe_actions: tuple[str, ...]
    allowlist_hint_text: str
    show_resume_action: bool
    can_execute_resume: bool
    requires_ambiguous_confirmation: bool
    resume_blocked_reason: str
    show_false_positive_action: bool
    can_execute_false_positive: bool
    false_positive_blocked_reason: str


@dataclass(frozen=True)
class ActionFeedbackViewModel:
    visible: bool
    in_progress: bool
    symbol: str
    title: str
    detail: str
    audit_note: str
    severity: StatusSeverity


@dataclass(frozen=True)
class AlertsPageViewModel:
    heading: str
    list_load_state: ScreenLoadState
    list_state_symbol: str
    list_state_heading: str
    list_state_detail: str
    list_state_severity: StatusSeverity
    show_retry_action: bool
    open_only_filter: bool
    hide_sensitive_paths: bool
    privacy_badge_text: str
    is_demo_mode: bool
    demo_banner_text: str
    last_updated_text: str
    rows: tuple[AlertRowViewModel, ...]
    selected_incident_id: str | None
    detail: AlertDetailViewModel
    action_feedback: ActionFeedbackViewModel


def scrub_sensitive_text(value: str, max_chars: int = 256) -> str:
    """Sanitizes untrusted backend text and redacts any raw sensitive path patterns."""
    cleaned = sanitize_plain_text(value, max_chars=max_chars)
    if not cleaned:
        return ""
    return _SENSITIVE_PATH_RE.sub("[redakte-yol]", cleaned)


def _format_wall_ms(wall_time_ms: int) -> str:
    if wall_time_ms <= 0:
        return "Bilinmiyor"
    try:
        return datetime.fromtimestamp(wall_time_ms / 1000.0).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "Bilinmiyor"


def _format_sync_time(wall_epoch: float | None, *, is_stale: bool = False) -> str:
    if wall_epoch is None:
        return "Son güncelleme: Henüz senkronize edilmedi"
    ts = datetime.fromtimestamp(wall_epoch).strftime("%H:%M:%S")
    if is_stale:
        return f"Son güncelleme: {ts} (bayat veri)"
    return f"Son güncelleme: {ts}"


def _format_root_label(root_label: str, *, hide_sensitive_paths: bool) -> str:
    if hide_sensitive_paths:
        return "[Gizli — gizlilik ayarı]"
    cleaned = scrub_sensitive_text(root_label, max_chars=64)
    return cleaned or "—"


def evaluate_stop_ownership_vm(raw_ownership: str) -> OwnershipAssessmentViewModel:
    """Maps backend `stop_ownership` token to fail-closed resume eligibility."""
    token = sanitize_plain_text(raw_ownership, 48).strip()
    norm = token.lower()

    if norm == "cyrowall_owned":
        return OwnershipAssessmentViewModel(
            raw_token=token,
            symbol="✓",
            label="CyroWall tarafından askıya alındı (cyrowall_owned)",
            severity=StatusSeverity.HEALTHY,
            resumable=True,
            requires_ambiguous_confirmation=False,
            block_reason="",
        )
    if norm == "ambiguous":
        return OwnershipAssessmentViewModel(
            raw_token=token,
            symbol="⚠",
            label="Belirsiz durdurma sahipliği (ambiguous — çift onay gerekir)",
            severity=StatusSeverity.WARNING,
            resumable=True,
            requires_ambiguous_confirmation=True,
            block_reason="",
        )
    if norm == "identity_mismatch":
        return OwnershipAssessmentViewModel(
            raw_token=token,
            symbol="✕",
            label="Süreç kimliği uyuşmazlığı / PID yeniden kullanımı (identity_mismatch)",
            severity=StatusSeverity.DANGER,
            resumable=False,
            requires_ambiguous_confirmation=False,
            block_reason=(
                "Eski veya çakışan süreç kimliği tespit edildi (PID reuse / start_time / pidfd "
                "uyuşmazlığı). Güvenlik nedeniyle devam ettirme engellendi."
            ),
        )
    if norm == "not_cyrowall_owned":
        return OwnershipAssessmentViewModel(
            raw_token=token,
            symbol="⛔",
            label="CyroWall sahipliğinde değil (not_cyrowall_owned)",
            severity=StatusSeverity.DANGER,
            resumable=False,
            requires_ambiguous_confirmation=False,
            block_reason=(
                "Süreç CyroWall tarafından durdurulmamış; yetkisiz müdahaleyi önlemek için "
                "devam ettirme engellendi."
            ),
        )
    if norm == "process_exited":
        return OwnershipAssessmentViewModel(
            raw_token=token,
            symbol="○",
            label="Süreç sonlanmış (process_exited)",
            severity=StatusSeverity.NEUTRAL,
            resumable=False,
            requires_ambiguous_confirmation=False,
            block_reason="Hedef süreç artık çalışmıyor; devam ettirme yapılamaz.",
        )
    if norm == "not_stopped":
        return OwnershipAssessmentViewModel(
            raw_token=token,
            symbol="○",
            label="Süreç askıda değil (not_stopped)",
            severity=StatusSeverity.NEUTRAL,
            resumable=False,
            requires_ambiguous_confirmation=False,
            block_reason="Süreç şu anda askıda değil; devam ettirme gerekmiyor.",
        )
    safe_tok = token or "unknown"
    return OwnershipAssessmentViewModel(
        raw_token=safe_tok,
        symbol="✕",
        label=f"Doğrulanamayan sahiplik ({safe_tok})",
        severity=StatusSeverity.DANGER,
        resumable=False,
        requires_ambiguous_confirmation=False,
        block_reason=(
            f"Backend süreç sahipliği doğrulanamadı ({safe_tok}); fail-closed kuralı gereği "
            "devam ettirme engellendi."
        ),
    )


def _row_severity(item: RedactedIncidentSummaryDto) -> tuple[str, StatusSeverity]:
    if item.is_open_suspended:
        return "⏸ Yüksek • Askıda", StatusSeverity.DANGER
    action_up = sanitize_plain_text(item.action, 32).upper()
    if "SUSPEND" in action_up or item.confidence is AttributionConfidence.HIGH:
        return f"⚠ Yüksek • {action_up or 'UYARI'}", StatusSeverity.WARNING
    if item.confidence is AttributionConfidence.MEDIUM:
        return f"⚑ Orta • {action_up or 'UYARI'}", StatusSeverity.WARNING
    return f"◉ Düşük • {action_up or 'BİLGİ'}", StatusSeverity.NEUTRAL


def _build_alert_row(
    item: RedactedIncidentSummaryDto,
    *,
    hide_sensitive_paths: bool,
    cached_detail: RedactedIncidentDetailDto | None = None,
) -> AlertRowViewModel:
    sev_text, sev = _row_severity(item)
    proc = scrub_sensitive_text(item.process_comm_sanitized, 64) or "(bilinmeyen süreç)"
    root_text = _format_root_label(
        item.protected_root_label, hide_sensitive_paths=hide_sensitive_paths
    )
    conf_label = _CONFIDENCE_LABELS.get(item.confidence, "Belirsiz güven")
    action_clean = scrub_sensitive_text(item.action, 32) or "Bilinmiyor"

    if cached_detail is not None and cached_detail.reasons:
        first_reason = scrub_sensitive_text(cached_detail.reasons[0], 110)
        extra_count = len(cached_detail.reasons) - 1
        reason_text = f"{first_reason} (+{extra_count})" if extra_count > 0 else first_reason
    else:
        reason_text = f"{action_clean} • {conf_label} ({item.affected_file_count} etkilenen dosya)"

    return AlertRowViewModel(
        incident_id=sanitize_plain_text(item.incident_id, 64),
        time_text=_format_wall_ms(item.wall_time_ms),
        severity_text=sev_text,
        severity=sev,
        process_text=proc,
        root_text=root_text,
        affected_files_text=str(item.affected_file_count),
        reason_summary_text=reason_text,
        is_open_suspended=item.is_open_suspended,
    )


def _empty_detail_vm(
    *,
    load_state: ScreenLoadState,
    symbol: str,
    heading: str,
    detail: str,
    severity: StatusSeverity,
) -> AlertDetailViewModel:
    return AlertDetailViewModel(
        load_state=load_state,
        state_symbol=symbol,
        state_heading=heading,
        state_detail=detail,
        state_severity=severity,
        incident_id="",
        time_text="—",
        action_text="—",
        status_symbol="—",
        status_text="—",
        status_severity=StatusSeverity.NEUTRAL,
        is_open_suspended=False,
        process_comm_text="—",
        exe_basename_text="—",
        root_text="—",
        privacy_notice="",
        risk_symbol="—",
        risk_text="—",
        risk_severity=StatusSeverity.NEUTRAL,
        confidence_text="—",
        affected_files_text="—",
        evasion_count_text="—",
        ownership=None,
        behavioral_signals=(),
        identity_evidence=(),
        safe_actions=(),
        allowlist_hint_text="",
        show_resume_action=False,
        can_execute_resume=False,
        requires_ambiguous_confirmation=False,
        resume_blocked_reason="",
        show_false_positive_action=False,
        can_execute_false_positive=False,
        false_positive_blocked_reason="",
    )


def build_action_feedback_vm(
    *,
    action_in_flight_kind: str | None,
    action_in_flight_incident_id: str | None,
    last_action_outcome: ActionOutcome | None,
) -> ActionFeedbackViewModel:
    """Builds strictly backend-verified feedback for privileged alert actions."""
    if action_in_flight_kind is not None:
        inc = sanitize_plain_text(action_in_flight_incident_id or "", 64)
        verb = (
            "Süreci devam ettirme (request_resume)"
            if action_in_flight_kind == "resume"
            else "Yanlış pozitif bildirimi (report_false_positive)"
        )
        return ActionFeedbackViewModel(
            visible=True,
            in_progress=True,
            symbol="◌",
            title=f"{verb} işleniyor — {inc}",
            detail=(
                "Polkit yetkilendirmesi ve backend işlem sonucu bekleniyor. "
                "Kritik mutasyonlar asla otomatik yeniden denenmez."
            ),
            audit_note="Backend doğrulaması tamamlanmadan başarı bildirimi gösterilmez.",
            severity=StatusSeverity.NEUTRAL,
        )

    if last_action_outcome is None:
        return ActionFeedbackViewModel(
            visible=False,
            in_progress=False,
            symbol="",
            title="",
            detail="",
            audit_note="",
            severity=StatusSeverity.NEUTRAL,
        )

    inc = sanitize_plain_text(last_action_outcome.incident_id, 64)
    code = sanitize_plain_text(last_action_outcome.error_code or "", 32)
    verb_label = (
        "Süreci devam ettirme"
        if last_action_outcome.action_kind == "resume"
        else "Yanlış pozitif bildirimi"
    )

    if last_action_outcome.ok and last_action_outcome.ack_received and last_action_outcome.verified:
        ack_clean = scrub_sensitive_text(last_action_outcome.ack_message, 220)
        return ActionFeedbackViewModel(
            visible=True,
            in_progress=False,
            symbol="✓",
            title=f"{verb_label} backend tarafından doğrulandı ({inc})",
            detail=ack_clean or "Backend isteği kabul etti ve güncel durum tekrar doğrulandı.",
            audit_note=(
                "Denetim kaydı: İşlem backend IncidentJournal denetim günlüğüne işlendi ve "
                "sonrası durum/olay sorgusuyla doğrulandı."
            ),
            severity=StatusSeverity.HEALTHY,
        )

    if last_action_outcome.ack_received and not last_action_outcome.verified:
        ack_clean = scrub_sensitive_text(last_action_outcome.ack_message, 180)
        return ActionFeedbackViewModel(
            visible=True,
            in_progress=False,
            symbol="⚠",
            title=f"{verb_label} yanıtlandı ancak backend yeniden sorgusu tamamlanamadı ({code or 'VERIFY_FAILED'})",
            detail=(
                f"Backend yanıtı: {ack_clean}. "
                "Gerçek güncel durum tekrar doğrulanamadığı için başarı onaylanmadı; lütfen Yenile'ye basın."
            ),
            audit_note="Durum doğrulaması için manuel yenileme önerilir.",
            severity=StatusSeverity.WARNING,
        )

    # Action rejected or failed
    if code == "CYROWALL-E5001":
        title = f"Eylem reddedildi — Süreç kimliği doğrulanamadı ({code})"
        detail = (
            "PID reuse, start_time veya pidfd kimlik uyuşmazlığı / geçersiz sahiplik nedeniyle "
            "backend müdahaleyi iptal etti. "
            f"({scrub_sensitive_text(last_action_outcome.error_message, 180)})"
        )
    elif code == "CYROWALL-E3001" or last_action_outcome.unauthorized:
        title = f"Yetkilendirme reddedildi ({code or 'CYROWALL-E3001'})"
        detail = (
            "Polkit yetkilendirmesi reddedildi veya bu olaya erişim izniniz yok. "
            "Önceki durum korundu; otomatik yeniden deneme yapılmadı."
        )
    elif code == "TIMEOUT":
        title = "Zaman aşımı — İşlem sonucu doğrulanamadı (TIMEOUT)"
        detail = (
            "Polkit/backend yanıt süresi doldu. İşlem otomatik olarak tekrarlanmadı; "
            "gerçek durumu görmek için listeyi yenileyin."
        )
    else:
        title = f"{verb_label} başarısız oldu ({code or 'IPC_ERROR'})"
        detail = scrub_sensitive_text(last_action_outcome.error_message, 200) or (
            "Backend isteği reddetti; otomatik yeniden deneme yapılmadı."
        )

    audit_note = (
        "İşlem sonrası güncel backend durumu yeniden sorgulandı."
        if last_action_outcome.verified_status is not None
        else "Güncel durum yeniden sorgulanamadı; bağlantıyı kontrol edin."
    )
    return ActionFeedbackViewModel(
        visible=True,
        in_progress=False,
        symbol="✕",
        title=title,
        detail=detail,
        audit_note=audit_note,
        severity=StatusSeverity.DANGER,
    )


def build_alerts_page_view_model(
    snapshot: ConnectionSnapshot,
    *,
    open_only_filter: bool,
    hide_sensitive_paths: bool,
    list_loading: bool,
    list_items: tuple[RedactedIncidentSummaryDto, ...],
    list_error_code: str | None,
    list_error_message: str | None,
    selected_incident_id: str | None,
    detail_loading: bool,
    selected_detail: RedactedIncidentDetailDto | None,
    detail_error_code: str | None,
    detail_error_message: str | None,
    detail_cache: dict[str, RedactedIncidentDetailDto] | None = None,
    action_in_flight_kind: str | None = None,
    action_in_flight_incident_id: str | None = None,
    last_action_outcome: ActionOutcome | None = None,
) -> AlertsPageViewModel:
    """Converts immutable connection + alerts DTOs into a PlainText AlertsPageViewModel."""
    state = snapshot.state
    is_stale = state is ConnectionState.STALE_DATA
    is_live = state in (
        ConnectionState.CONNECTED_HEALTHY,
        ConnectionState.CONNECTED_DEGRADED,
    )
    last_updated_text = _format_sync_time(snapshot.last_sync_wall_epoch, is_stale=is_stale)
    demo_banner = (
        "⚠ DEMO MODU — Geliştirme amaçlı örnek uyarı verileri gösteriliyor; gerçek cyrowalld DEĞİLDİR."
        if snapshot.is_demo_mode
        else ""
    )
    privacy_badge = (
        "🔒 Gizlilik: Kök etiketleri ve yollar gizli"
        if hide_sensitive_paths
        else "👁 Kök etiketleri görünür (tam yollar IPC v1'de her zaman gizli)"
    )
    feedback_vm = build_action_feedback_vm(
        action_in_flight_kind=action_in_flight_kind,
        action_in_flight_incident_id=action_in_flight_incident_id,
        last_action_outcome=last_action_outcome,
    )

    # Disconnected / Connecting / Unauthorized: NEVER show stale alerts or permit actions
    if not snapshot.has_trusted_status or snapshot.status is None:
        code = sanitize_plain_text(snapshot.last_error_code or "", 32)
        if state is ConnectionState.CONNECTING:
            l_state = ScreenLoadState.LOADING
            l_sym, l_head = "◌", "Servis bağlantısı kuruluyor…"
            l_det = "cyrowalld yerel IPC v1 üzerinden redakte uyarılar sorgulanıyor."
            l_sev, retry = StatusSeverity.NEUTRAL, False
        elif state is ConnectionState.UNAUTHORIZED:
            l_state = ScreenLoadState.ERROR
            l_sym, l_head = "⛔", f"Erişim izni yok ({code or 'EACCES'})"
            l_det = "Yerel IPC soket doğrulaması başarısız; uyarı listesi ve süreç eylemleri kilitli."
            l_sev, retry = StatusSeverity.DANGER, True
        else:
            l_state = ScreenLoadState.DISCONNECTED
            l_sym, l_head = "✕", f"Bağlantı yok — Uyarı durumu bilinmiyor ({code or 'DISCONNECTED'})"
            l_det = (
                "cyrowalld servisine erişilemiyor. Eski uyarılar güncel koruma durumu olarak "
                "gösterilmez ve tüm kritik eylemler kapalıdır."
            )
            l_sev, retry = StatusSeverity.DANGER, True

        detail_vm = _empty_detail_vm(
            load_state=l_state,
            symbol=l_sym,
            heading="Olay detayı kullanılamıyor",
            detail="Servis bağlantısı kurulduğunda seçili olayın süreç kimliği ve sinyalleri gösterilir.",
            severity=l_sev,
        )
        return AlertsPageViewModel(
            heading="⚑ Uyarılar ve Askıya Alınan Süreçler",
            list_load_state=l_state,
            list_state_symbol=l_sym,
            list_state_heading=l_head,
            list_state_detail=l_det,
            list_state_severity=l_sev,
            show_retry_action=retry,
            open_only_filter=open_only_filter,
            hide_sensitive_paths=hide_sensitive_paths,
            privacy_badge_text=privacy_badge,
            is_demo_mode=snapshot.is_demo_mode,
            demo_banner_text=demo_banner,
            last_updated_text=last_updated_text,
            rows=(),
            selected_incident_id=None,
            detail=detail_vm,
            action_feedback=feedback_vm,
        )

    cache = detail_cache or {}
    rows = tuple(
        _build_alert_row(
            item,
            hide_sensitive_paths=hide_sensitive_paths,
            cached_detail=cache.get(item.incident_id),
        )
        for item in list_items
    )

    # Determine list load state
    if list_error_code:
        err_c = sanitize_plain_text(list_error_code, 32)
        err_m = scrub_sensitive_text(list_error_message or "", 160)
        l_state = ScreenLoadState.ERROR
        l_sym = "⚠"
        l_head = f"Uyarı listesi alınamadı (kod: {err_c})"
        l_det = err_m or "Backend uyarı sorgusu başarısız oldu. Yenile düğmesini deneyin."
        l_sev = StatusSeverity.DANGER
        retry = True
    elif list_loading and not rows:
        l_state = ScreenLoadState.LOADING
        l_sym = "◌"
        l_head = "Uyarılar yükleniyor…"
        l_det = "Backend redakte olay listesi arka planda sorgulanıyor."
        l_sev = StatusSeverity.NEUTRAL
        retry = False
    elif is_stale:
        l_state = ScreenLoadState.STALE_DATA
        l_sym = "◷"
        l_head = f"Bayat uyarı listesi — {last_updated_text}"
        l_det = (
            "Güncel bağlantı doğrulanamadı; eylemler güvenlik gereği kilitlendi. "
            "Kısa süre içinde bağlantı dönmezse liste temizlenecektir."
        )
        l_sev = StatusSeverity.WARNING
        retry = True
    elif not rows:
        l_state = ScreenLoadState.EMPTY
        l_sym = "✓"
        if open_only_filter:
            l_head = "Açık askıda süreç yok"
            l_det = "Şu anda CyroWall tarafından askıya alınmış bekleyen bir süreç bulunmuyor."
        else:
            l_head = "Kayıtlı uyarı yok"
            l_det = "Bu kullanıcı kapsamı için redakte edilmiş uyarı veya olay kaydı bulunmuyor."
        l_sev = StatusSeverity.HEALTHY
        retry = False
    else:
        l_state = ScreenLoadState.READY
        l_sym = "⚑"
        l_head = f"{len(rows)} redakte olay listelendi (IPC v1 sınırı: en fazla 16)"
        l_det = "Bir satır seçerek güçlü süreç kimliğini, davranış sinyallerini ve izinli eylemleri inceleyin."
        l_sev = StatusSeverity.NEUTRAL
        retry = False

    # Build detail view-model
    if not selected_incident_id:
        detail_vm = _empty_detail_vm(
            load_state=ScreenLoadState.EMPTY,
            symbol="◈",
            heading="İncelemek için bir uyarı seçin",
            detail=(
                "Soldaki listeden bir olay seçildiğinde backend'den redakte davranış sinyalleri, "
                "güçlü süreç kimliği (pidfd/exe/sahiplik) ve yalnızca backend'in desteklediği eylemler yüklenir."
            ),
            severity=StatusSeverity.NEUTRAL,
        )
    elif detail_error_code:
        err_c = sanitize_plain_text(detail_error_code, 32)
        err_m = scrub_sensitive_text(detail_error_message or "", 180)
        detail_vm = _empty_detail_vm(
            load_state=ScreenLoadState.ERROR,
            symbol="⚠",
            heading=f"Olay detayı alınamadı ({err_c})",
            detail=err_m or "Seçili olay backend'den doğrulanamadı.",
            severity=StatusSeverity.DANGER,
        )
    elif detail_loading and (
        selected_detail is None or selected_detail.summary.incident_id != selected_incident_id
    ):
        detail_vm = _empty_detail_vm(
            load_state=ScreenLoadState.LOADING,
            symbol="◌",
            heading=f"Olay detayı yükleniyor ({sanitize_plain_text(selected_incident_id, 64)})…",
            detail="Güçlü süreç kimliği ve davranış sinyalleri backend'den okunuyor.",
            severity=StatusSeverity.NEUTRAL,
        )
    elif selected_detail is not None and selected_detail.summary.incident_id == selected_incident_id:
        d = selected_detail
        s = d.summary
        ownership_vm = evaluate_stop_ownership_vm(d.stop_ownership)
        risk_key = sanitize_plain_text(d.risk_level, 32).strip().lower()
        r_sym, r_label, r_sev = _RISK_LEVEL_MAP.get(
            risk_key,
            ("⚑", sanitize_plain_text(d.risk_level, 32) or "Bilinmiyor", StatusSeverity.WARNING),
        )
        risk_text = f"{r_label} (Puan: {d.risk_score})"
        conf_text = _CONFIDENCE_LABELS.get(s.confidence, "Belirsiz güven")
        proc_comm = scrub_sensitive_text(s.process_comm_sanitized, 64) or "(bilinmeyen süreç)"
        exe_base = (
            scrub_sensitive_text(d.exe_basename, 64)
            if d.exe_basename
            else "(backend bildirmedi)"
        )
        root_text = _format_root_label(
            s.protected_root_label, hide_sensitive_paths=hide_sensitive_paths
        )
        if hide_sensitive_paths:
            privacy_notice = (
                "Gizlilik ayarı etkin: Kök etiketi maskelendi. Tam dosya yolları IPC v1 sınırı "
                "gereği GUI'ye asla gönderilmez."
            )
        else:
            privacy_notice = (
                "Kök etiketi (redakte) gösteriliyor. Tam hassas dosya yolları GUI'de gösterilmez; "
                "gerekirse CLI: cyrowallctl incident show <id> --sensitive"
            )

        signals = tuple(scrub_sensitive_text(r, 128) for r in d.reasons if r)
        evidence = tuple(scrub_sensitive_text(e, 128) for e in d.attribution_evidence if e)
        safe_actions = tuple(sanitize_plain_text(a, 32).lower() for a in d.safe_actions if a)

        # Actions ONLY if explicitly listed in backend `safe_actions`
        show_resume = ("resume" in safe_actions) and s.is_open_suspended
        show_fp = "false_positive" in safe_actions

        action_busy = action_in_flight_kind is not None
        resume_blocked_reason = ""
        if show_resume:
            if not is_live:
                resume_blocked_reason = (
                    "Bağlantı güncel değil (bayat/kopuk); süreç devam ettirme güvenlik gereği kilitli."
                )
            elif action_busy:
                resume_blocked_reason = "Başka bir ayrıcalıklı işlem sürerken yeni eylem başlatılamaz."
            elif not ownership_vm.resumable:
                resume_blocked_reason = ownership_vm.block_reason
        elif s.is_open_suspended and "resume" not in safe_actions:
            resume_blocked_reason = "Backend bu olay için 'resume' eylemini etkinleştirmedi."

        can_resume = show_resume and is_live and (not action_busy) and ownership_vm.resumable

        fp_blocked_reason = ""
        if show_fp:
            if not is_live:
                fp_blocked_reason = "Bağlantı güncel değil; yanlış pozitif bildirimi kilitli."
            elif action_busy:
                fp_blocked_reason = "Devam eden işlem tamamlanana kadar bekleyin."
        can_fp = show_fp and is_live and (not action_busy)

        allowlist_hint = (
            f"Allowlist adayı uygun (salt-okunur bilgi — CLI: cyrowallctl allowlist propose {sanitize_plain_text(s.incident_id, 64)})"
            if d.allowlist_suggestion_eligible
            else ""
        )

        detail_load_state = ScreenLoadState.STALE_DATA if is_stale else ScreenLoadState.READY
        detail_vm = AlertDetailViewModel(
            load_state=detail_load_state,
            state_symbol="◷" if is_stale else "◈",
            state_heading=(
                "Bayat olay detayı — eylemler kilitli"
                if is_stale
                else f"Olay {sanitize_plain_text(s.incident_id, 64)}"
            ),
            state_detail=(
                "Bağlantı yeniden doğrulanana kadar müdahale eylemleri devre dışıdır."
                if is_stale
                else "Backend redakte görünümü ve güçlü süreç kimliği doğrulama özetidir."
            ),
            state_severity=StatusSeverity.WARNING if is_stale else StatusSeverity.NEUTRAL,
            incident_id=sanitize_plain_text(s.incident_id, 64),
            time_text=_format_wall_ms(s.wall_time_ms),
            action_text=scrub_sensitive_text(s.action, 32) or "Bilinmiyor",
            status_symbol="⏸" if s.is_open_suspended else "●",
            status_text="Açık Askıda (Suspended)" if s.is_open_suspended else "Kayıtlı / Askıda Değil",
            status_severity=StatusSeverity.DANGER if s.is_open_suspended else StatusSeverity.NEUTRAL,
            is_open_suspended=s.is_open_suspended,
            process_comm_text=proc_comm,
            exe_basename_text=exe_base,
            root_text=root_text,
            privacy_notice=privacy_notice,
            risk_symbol=r_sym,
            risk_text=risk_text,
            risk_severity=r_sev,
            confidence_text=conf_text,
            affected_files_text=str(s.affected_file_count),
            evasion_count_text=str(d.evasion_count),
            ownership=ownership_vm,
            behavioral_signals=signals,
            identity_evidence=evidence,
            safe_actions=safe_actions,
            allowlist_hint_text=allowlist_hint,
            show_resume_action=show_resume,
            can_execute_resume=can_resume,
            requires_ambiguous_confirmation=ownership_vm.requires_ambiguous_confirmation,
            resume_blocked_reason=resume_blocked_reason,
            show_false_positive_action=show_fp,
            can_execute_false_positive=can_fp,
            false_positive_blocked_reason=fp_blocked_reason,
        )
    else:
        detail_vm = _empty_detail_vm(
            load_state=ScreenLoadState.EMPTY,
            symbol="◈",
            heading="Olay detayı bekleniyor",
            detail="Seçili olayın ayrıntılarını görmek için listeden tekrar seçin veya yenileyin.",
            severity=StatusSeverity.NEUTRAL,
        )

    return AlertsPageViewModel(
        heading="⚑ Uyarılar ve Askıya Alınan Süreçler",
        list_load_state=l_state,
        list_state_symbol=l_sym,
        list_state_heading=l_head,
        list_state_detail=l_det,
        list_state_severity=l_sev,
        show_retry_action=retry,
        open_only_filter=open_only_filter,
        hide_sensitive_paths=hide_sensitive_paths,
        privacy_badge_text=privacy_badge,
        is_demo_mode=snapshot.is_demo_mode,
        demo_banner_text=demo_banner,
        last_updated_text=last_updated_text,
        rows=rows,
        selected_incident_id=selected_incident_id,
        detail=detail_vm,
        action_feedback=feedback_vm,
    )
