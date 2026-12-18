"""Presentation View-Models for Phase 06 — Recovery & Snapshots.

Enforces UI_SPEC.md §5.5, ADR-006, UI Quality Rules, and UI Security Rules:
- All strings are sanitized PlainText (zero HTML/Markdown).
- Snapshot notices come STRICTLY from backend IPC v1 (`poll_notifications`
  `snapshot_notice`); the GUI NEVER scans local snapshot directories or disk
  catalogs and NEVER assumes snapshots exist or are intact.
- Backend `MVP_AUTO_RESTORE_DISABLED = true` and IPC v1 has NO snapshot restore
  endpoint -> ZERO fake snapshot restore buttons are rendered.
- Prominent canonical "Snapshot is NOT a backup" disclaimer is always displayed.
- The ONLY live backend recovery mutation (`request_resume` for open suspended
  processes / `restart_recovery_pending`) is offered ONLY when backend
  `safe_actions` includes `"resume"`, ownership is `cyrowall_owned`/`ambiguous`,
  and connection is live — preceded by an explicit impact & irreversibility
  explanation and executed strictly via backend polkit + IncidentJournal audit.
- Explicitly surfaces disk-space shortage, partial errors, stale data, and
  disconnected states (with copy-only daemonless CLI emergency commands).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from cyrowall_ui.ipc.protocol import (
    AttributionConfidence,
    NotificationKindWire,
    NotificationUrgencyWire,
    RedactedIncidentDetailDto,
    RedactedIncidentSummaryDto,
    RedactedNotificationDto,
)
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState, ScreenLoadState
from cyrowall_ui.viewmodels.alerts import (
    ActionFeedbackViewModel,
    AlertDetailViewModel,
    build_action_feedback_vm,
    build_alerts_page_view_model,
    scrub_sensitive_text,
)
from cyrowall_ui.viewmodels.shell import StatusSeverity
from cyrowall_ui.workers.ipc_worker import ActionOutcome

SNAPSHOT_NOT_A_BACKUP_DISCLAIMER_TR = (
    "Snapshot bir yedek (backup) değildir: Btrfs anlık görüntüleri canlı dosyalarla aynı "
    "depolama havuzunu ve diski paylaşır; sıfır veri kaybı garanti etmez ve disk/donanım "
    "arızasına karşı koruma sağlamaz. Harici ve çevrimdışı yedeklerin yerini tutmaz."
)

POST_INCIDENT_SNAPSHOT_WARNING_TR = (
    "Olay sırasında veya sonrasında alınan anlık görüntüler şifrelenmiş, kırpılmış ya da "
    "yarı yazılmış dosyalar içerebilir. GUI snapshot varlığını veya sağlamlığını asla varsaymaz."
)

NESTED_SUBVOLUME_WARNING_TR = (
    "Btrfs anlık görüntüleri iç içe alt birimleri (nested subvolumes) kapsamaz; bunlar boş "
    "dizin olarak görünür ve ayrı yapılandırılmalıdır."
)

MVP_NO_AUTO_RESTORE_NOTE_TR = (
    "Backend MVP tasarımında otomatik dosya geri yükleme kapalıdır (MVP_AUTO_RESTORE_DISABLED) "
    "ve IPC v1 üzerinden snapshot geri yükleme çağrısı yoktur. Sahte kurtarma düğmesi gösterilmez; "
    "dosya kurtarma planı yalnızca doğrulanmış `cyrowallctl snapshot` CLI akışıyla yapılır."
)

_DISK_SPACE_TOKENS: tuple[str, ...] = (
    "cyrowall-e5004",
    "disk_space",
    "low_space",
    "insufficient_space",
    "enospc",
    "no space",
    "disk_full",
    "disk full",
    "space_low",
)

_CONFIDENCE_LABELS: dict[AttributionConfidence, str] = {
    AttributionConfidence.HIGH: "Yüksek güven",
    AttributionConfidence.MEDIUM: "Orta güven",
    AttributionConfidence.LOW: "Düşük güven",
    AttributionConfidence.UNKNOWN: "Belirsiz güven",
}

_URGENCY_MAP: dict[NotificationUrgencyWire, tuple[str, str, StatusSeverity]] = {
    NotificationUrgencyWire.CRITICAL: ("⛔", "Kritik", StatusSeverity.DANGER),
    NotificationUrgencyWire.NORMAL: ("⚠", "Uyarı / Bilgi", StatusSeverity.WARNING),
    NotificationUrgencyWire.LOW: ("◉", "Düşük", StatusSeverity.NEUTRAL),
}


@dataclass(frozen=True)
class RecoveryAlertItemViewModel:
    kind: str  # "disk_space" | "partial_error" | "disconnected" | "stale" | "restart_recovery"
    symbol: str
    title: str
    detail: str
    severity: StatusSeverity


@dataclass(frozen=True)
class RecoveryTargetRowViewModel:
    incident_id: str
    time_text: str
    process_text: str
    root_text: str
    affected_files_text: str
    confidence_text: str
    action_text: str


@dataclass(frozen=True)
class SnapshotNoticeRowViewModel:
    seq: int
    time_text: str
    urgency_text: str
    severity: StatusSeverity
    incident_id_text: str
    root_text: str
    summary_text: str
    is_disk_space_warning: bool


@dataclass(frozen=True)
class RecoveryImpactSummaryViewModel:
    incident_id: str
    process_comm_text: str
    exe_basename_text: str
    root_text: str
    affected_files_text: str
    ownership_text: str
    requires_ambiguous_confirmation: bool
    affected_targets_summary: str
    irreversible_effects: tuple[str, ...]
    backend_audit_assurance: str


@dataclass(frozen=True)
class CliRecoveryCommandViewModel:
    category: str
    title: str
    command: str
    note: str


@dataclass(frozen=True)
class RecoveryPageViewModel:
    heading: str
    load_state: ScreenLoadState
    state_symbol: str
    state_heading: str
    state_detail: str
    state_severity: StatusSeverity
    show_retry_action: bool
    is_demo_mode: bool
    demo_banner_text: str
    last_updated_text: str
    hide_sensitive_paths: bool
    restart_recovery_pending: bool
    open_suspended_count: int | None
    has_disk_space_warning: bool
    has_partial_error: bool
    condition_alerts: tuple[RecoveryAlertItemViewModel, ...]
    recovery_targets: tuple[RecoveryTargetRowViewModel, ...]
    selected_target_id: str | None
    selected_detail: AlertDetailViewModel
    impact_summary: RecoveryImpactSummaryViewModel | None
    action_feedback: ActionFeedbackViewModel
    snapshot_load_state: ScreenLoadState
    snapshot_heading: str
    snapshot_detail: str
    snapshot_notices: tuple[SnapshotNoticeRowViewModel, ...]
    snapshot_not_a_backup_disclaimer: str
    snapshot_integrity_warning: str
    nested_subvolume_warning: str
    no_auto_restore_note: str
    show_snapshot_restore_button: bool
    cli_commands: tuple[CliRecoveryCommandViewModel, ...]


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


def _contains_disk_space_signal(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in _DISK_SPACE_TOKENS)


def build_recovery_impact_summary(
    detail: AlertDetailViewModel,
) -> RecoveryImpactSummaryViewModel | None:
    """Builds mandatory pre-recovery impact & irreversibility disclosure for verified resume."""
    if not detail.incident_id or detail.ownership is None:
        return None
    ownership_text = f"{detail.ownership.symbol} {detail.ownership.label}"
    affected_targets = (
        f"Olay {detail.incident_id} kapsamında askıda bekleyen '{detail.process_comm_text}' "
        f"(çalıştırılabilir: {detail.exe_basename_text}) süreci ve ilişkili korunan kök "
        f"({detail.root_text}; bildirilen etkilenen dosya sayısı: {detail.affected_files_text})."
    )
    irreversible_effects = (
        "Geri döndürülemez etki 1: cyrowalld sürece SIGCONT ilettiğinde süreç kaldığı yerden "
        "çalışmaya devam eder; süreç zararlıysa dosya yazma, silme veya şifreleme işlemleri geri alınamayabilir.",
        "Geri döndürülemez etki 2: Btrfs anlık görüntüsü bulunsa dahi snapshot bir yedek değildir "
        "ve şifrelenmiş/yarım yazılmış verilerin kayıpsız geri yüklenmesini garanti etmez.",
        "Geri döndürülemez etki 3: Süreç kurtarma işlemi yalnızca doğrulanmış süreç kimliği "
        "(pidfd / start_time / yürütülebilir parmak izi) eşleşirse uygulanır; dosya kurtarması yapmaz.",
    )
    audit_assurance = (
        "Yetki ve denetim: Kurtarmayı GUI'nin kendisi yapmaz; doğrulanmış cyrowalld IPC v1 "
        "`request_resume` akışını çağırır. İşlem polkit (org.cyrowall.resume-process) ile "
        "yetkilendirilir, backend kimlik doğrulamasından geçer ve IncidentJournal denetim günlüğüne işlenir."
    )
    return RecoveryImpactSummaryViewModel(
        incident_id=detail.incident_id,
        process_comm_text=detail.process_comm_text,
        exe_basename_text=detail.exe_basename_text,
        root_text=detail.root_text,
        affected_files_text=detail.affected_files_text,
        ownership_text=ownership_text,
        requires_ambiguous_confirmation=detail.requires_ambiguous_confirmation,
        affected_targets_summary=affected_targets,
        irreversible_effects=irreversible_effects,
        backend_audit_assurance=audit_assurance,
    )


def _build_cli_recovery_commands(
    selected_incident_id: str | None,
) -> tuple[CliRecoveryCommandViewModel, ...]:
    inc_placeholder = sanitize_plain_text(selected_incident_id or "<olay-id>", 64) or "<olay-id>"
    return (
        CliRecoveryCommandViewModel(
            category="Daemon Kapalıyken Acil Süreç Kurtarma (Root CLI)",
            title="Askıdaki süreçleri daemon olmadan incele",
            command="sudo cyrowallctl emergency-status",
            note="cyrowalld çalışmıyorken IncidentJournal üzerinden askıdaki süreçleri doğrular.",
        ),
        CliRecoveryCommandViewModel(
            category="Daemon Kapalıyken Acil Süreç Kurtarma (Root CLI)",
            title="Doğrulanmış daemon dışı süreç devam ettirme",
            command=f"sudo cyrowallctl emergency-resume --incident-id {inc_placeholder} --confirm",
            note="Güçlü süreç kimliği (pidfd/start_time/exe) eşleşmeden sinyal göndermez ve audit yazar.",
        ),
        CliRecoveryCommandViewModel(
            category="Btrfs Salt-Okunur Snapshot Kılavuzlu Kurtarma (CLI — 2 Aşamalı)",
            title="1. Backend kataloğundaki snapshot'ları redakte listele",
            command="cyrowallctl snapshot list",
            note="GUI snapshot varlığını veya sağlamlığını varsaymaz; gerçek listeyi CLI ile doğrulayın.",
        ),
        CliRecoveryCommandViewModel(
            category="Btrfs Salt-Okunur Snapshot Kılavuzlu Kurtarma (CLI — 2 Aşamalı)",
            title="2. Olay zaman çizelgesiyle snapshot korelasyonu yap",
            command=f"cyrowallctl snapshot correlate --incident-id {inc_placeholder}",
            note="Olay öncesi temiz adaylar ile olay sonrası bozulmuş olabilecek kopyaları ayırır.",
        ),
        CliRecoveryCommandViewModel(
            category="Btrfs Salt-Okunur Snapshot Kılavuzlu Kurtarma (CLI — 2 Aşamalı)",
            title="3. Salt-okunur inceleme ve doğrulama belirteci üret",
            command="cyrowallctl snapshot inspect <snapshot-id>",
            note="Geri yükleme planından önce salt-okunur doğrulama token'ı (30 dk geçerli) üretir.",
        ),
        CliRecoveryCommandViewModel(
            category="Btrfs Salt-Okunur Snapshot Kılavuzlu Kurtarma (CLI — 2 Aşamalı)",
            title="4. Rollback adımlı kılavuzlu kurtarma planı oluştur (otomatik geri yükleme yok)",
            command="cyrowallctl snapshot restore-plan <snapshot-id> --inspection-token <token> --confirm",
            note="MVP otomatik dosya geri yüklemez; canlı durumu koruyan rollback planlı manuel adımlar üretir.",
        ),
        CliRecoveryCommandViewModel(
            category="Redakte Tanı ve Olay Raporu (CLI)",
            title="Kişisel verisiz (PII-free) tanı raporu dışa aktar",
            command="cyrowallctl export-report --output cyrowall-report.json",
            note="Tam dosya yolları ve içerikler olmadan denetim/hata raporu üretir.",
        ),
    )


def build_recovery_page_view_model(
    snapshot: ConnectionSnapshot,
    *,
    recovery_loading: bool,
    open_suspended_items: tuple[RedactedIncidentSummaryDto, ...],
    notifications: tuple[RedactedNotificationDto, ...],
    hide_sensitive_paths: bool,
    incidents_error_code: str | None = None,
    incidents_error_message: str = "",
    notifications_error_code: str | None = None,
    notifications_error_message: str = "",
    selected_target_id: str | None = None,
    detail_loading: bool = False,
    selected_detail: RedactedIncidentDetailDto | None = None,
    detail_error_code: str | None = None,
    detail_error_message: str | None = None,
    action_in_flight_kind: str | None = None,
    action_in_flight_incident_id: str | None = None,
    last_action_outcome: ActionOutcome | None = None,
) -> RecoveryPageViewModel:
    """Converts immutable connection + backend recovery DTOs into a PlainText RecoveryPageViewModel."""
    state = snapshot.state
    is_stale = state is ConnectionState.STALE_DATA
    last_updated_text = _format_sync_time(snapshot.last_sync_wall_epoch, is_stale=is_stale)
    demo_banner = (
        "⚠ DEMO MODU — Geliştirme amaçlı örnek kurtarma/snapshot bildirimleri gösteriliyor; gerçek cyrowalld DEĞİLDİR."
        if snapshot.is_demo_mode
        else ""
    )
    feedback_vm = build_action_feedback_vm(
        action_in_flight_kind=action_in_flight_kind,
        action_in_flight_incident_id=action_in_flight_incident_id,
        last_action_outcome=last_action_outcome,
    )
    cli_commands = _build_cli_recovery_commands(selected_target_id)

    # Disconnected / Connecting / Unauthorized
    if not snapshot.has_trusted_status or snapshot.status is None:
        code = sanitize_plain_text(snapshot.last_error_code or "", 32)
        condition_alerts: list[RecoveryAlertItemViewModel] = []
        if state is ConnectionState.CONNECTING:
            l_state = ScreenLoadState.LOADING
            l_sym, l_head = "◌", "Servis bağlantısı kuruluyor…"
            l_det = "cyrowalld yerel IPC v1 üzerinden kurtarma ve bildirim durumu sorgulanıyor."
            l_sev, retry = StatusSeverity.NEUTRAL, False
        elif state is ConnectionState.UNAUTHORIZED:
            l_state = ScreenLoadState.ERROR
            l_sym, l_head = "⛔", f"Erişim izni yok — Kurtarma durumu bilinmiyor ({code or 'EACCES'})"
            l_det = "Yerel IPC soketine erişim reddedildi; etkileşimli kurtarma eylemleri kilitlidir."
            l_sev, retry = StatusSeverity.DANGER, True
            condition_alerts.append(
                RecoveryAlertItemViewModel(
                    kind="disconnected",
                    symbol="⛔",
                    title=f"IPC yetkilendirme hatası ({code or 'EACCES'})",
                    detail="Yetkili erişim olmadan askıdaki süreç veya snapshot durumu tahmin edilmez.",
                    severity=StatusSeverity.DANGER,
                )
            )
        else:
            l_state = ScreenLoadState.DISCONNECTED
            l_sym, l_head = "✕", f"Bağlantı yok — Kurtarma ve snapshot durumu bilinmiyor ({code or 'DISCONNECTED'})"
            l_det = (
                "cyrowalld servisine erişilemiyor. Etkileşimli kurtarma kilitlidir; "
                "daemon kapalıyken askıdaki süreçler için aşağıdaki daemon dışı root CLI "
                "(`sudo cyrowallctl emergency-status`) rehberini kullanın."
            )
            l_sev, retry = StatusSeverity.DANGER, True
            condition_alerts.append(
                RecoveryAlertItemViewModel(
                    kind="disconnected",
                    symbol="✕",
                    title=f"Bağlantı kesildi ({code or 'DISCONNECTED'})",
                    detail=(
                        "cyrowalld yanıt vermiyor. Snapshot varlığı/sağlamlığı varsayılmaz; "
                        "acil süreç kurtarma için `sudo cyrowallctl emergency-status` komutunu kullanın."
                    ),
                    severity=StatusSeverity.DANGER,
                )
            )

        alerts_vm = build_alerts_page_view_model(
            snapshot,
            open_only_filter=True,
            hide_sensitive_paths=hide_sensitive_paths,
            list_loading=False,
            list_items=(),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id=None,
            detail_loading=False,
            selected_detail=None,
            detail_error_code=None,
            detail_error_message=None,
        )

        return RecoveryPageViewModel(
            heading="↺ Kurtarma ve Snapshot Durumu",
            load_state=l_state,
            state_symbol=l_sym,
            state_heading=l_head,
            state_detail=l_det,
            state_severity=l_sev,
            show_retry_action=retry,
            is_demo_mode=snapshot.is_demo_mode,
            demo_banner_text=demo_banner,
            last_updated_text=last_updated_text,
            hide_sensitive_paths=hide_sensitive_paths,
            restart_recovery_pending=False,
            open_suspended_count=None,
            has_disk_space_warning=False,
            has_partial_error=False,
            condition_alerts=tuple(condition_alerts),
            recovery_targets=(),
            selected_target_id=None,
            selected_detail=alerts_vm.detail,
            impact_summary=None,
            action_feedback=feedback_vm,
            snapshot_load_state=l_state,
            snapshot_heading="Snapshot durumu bilinmiyor (bağlantı yok)",
            snapshot_detail=(
                "GUI yerel diski taramaz ve bağlantı yokken snapshot varlığını veya sağlamlığını varsaymaz."
            ),
            snapshot_notices=(),
            snapshot_not_a_backup_disclaimer=SNAPSHOT_NOT_A_BACKUP_DISCLAIMER_TR,
            snapshot_integrity_warning=POST_INCIDENT_SNAPSHOT_WARNING_TR,
            nested_subvolume_warning=NESTED_SUBVOLUME_WARNING_TR,
            no_auto_restore_note=MVP_NO_AUTO_RESTORE_NOTE_TR,
            show_snapshot_restore_button=False,
            cli_commands=cli_commands,
        )

    status = snapshot.status
    condition_alerts = []
    has_disk_space = False
    has_partial_error = False

    # Inspect status degraded reasons + notifications + query errors for disk space & partial errors
    disk_details: list[str] = []
    partial_details: list[str] = []

    for reason in status.degraded_reasons:
        clean_r = scrub_sensitive_text(reason, 128)
        if _contains_disk_space_signal(clean_r):
            has_disk_space = True
            disk_details.append(clean_r)
        elif clean_r:
            has_partial_error = True
            partial_details.append(clean_r)

    if status.dropped_events_total > 0 or status.kernel_overflow_total > 0:
        has_partial_error = True
        partial_details.append(
            f"Olay kuyruğu kaybı (düşen={status.dropped_events_total}, taşma={status.kernel_overflow_total})"
        )

    snapshot_notice_rows: list[SnapshotNoticeRowViewModel] = []
    for notif in notifications:
        if notif.kind is not NotificationKindWire.SNAPSHOT_NOTICE:
            continue
        reasons_joined = " • ".join(scrub_sensitive_text(r, 128) for r in notif.reasons if r)
        summary = reasons_joined or "Backend snapshot bildirimi (detay için CLI: cyrowallctl snapshot list)"
        is_disk_n = _contains_disk_space_signal(summary)
        if is_disk_n:
            has_disk_space = True
            disk_details.append(summary)
        u_sym, u_lbl, u_sev = _URGENCY_MAP.get(
            notif.urgency, ("◉", "Bilgi", StatusSeverity.NEUTRAL)
        )
        snapshot_notice_rows.append(
            SnapshotNoticeRowViewModel(
                seq=notif.seq,
                time_text=_format_wall_ms(notif.wall_time_ms),
                urgency_text=f"{u_sym} {u_lbl}",
                severity=StatusSeverity.DANGER if is_disk_n else u_sev,
                incident_id_text=sanitize_plain_text(notif.incident_id or "—", 64),
                root_text=_format_root_label(
                    notif.protected_root_label, hide_sensitive_paths=hide_sensitive_paths
                ),
                summary_text=summary,
                is_disk_space_warning=is_disk_n,
            )
        )

    if incidents_error_code:
        has_partial_error = True
        err_text = f"{incidents_error_code} {incidents_error_message}"
        if _contains_disk_space_signal(err_text):
            has_disk_space = True
            disk_details.append(scrub_sensitive_text(incidents_error_message, 140))
        partial_details.append(
            f"Askıdaki süreç listesi alınamadı ({sanitize_plain_text(incidents_error_code, 32)})"
        )
    if notifications_error_code:
        has_partial_error = True
        err_text = f"{notifications_error_code} {notifications_error_message}"
        if _contains_disk_space_signal(err_text):
            has_disk_space = True
            disk_details.append(scrub_sensitive_text(notifications_error_message, 140))
        partial_details.append(
            f"Backend bildirim akışı alınamadı ({sanitize_plain_text(notifications_error_code, 32)})"
        )
    if detail_error_code:
        has_partial_error = True
        partial_details.append(
            f"Seçili olay detayı alınamadı ({sanitize_plain_text(detail_error_code, 32)})"
        )

    if is_stale:
        condition_alerts.append(
            RecoveryAlertItemViewModel(
                kind="stale",
                symbol="◷",
                title=f"Bayat veri — {last_updated_text}",
                detail=(
                    "Son yoklama başarısız oldu; tüm etkileşimli kurtarma işlemleri güvenlik gereği kilitlidir."
                ),
                severity=StatusSeverity.WARNING,
            )
        )

    if status.restart_recovery_pending:
        condition_alerts.append(
            RecoveryAlertItemViewModel(
                kind="restart_recovery",
                symbol="⚠",
                title="Daemon yeniden başladı — Kurtarma incelemesi bekleniyor",
                detail=(
                    "Önceki oturumdan kalan askıdaki süreçler veya günlük bütünlük uyarısı tespit edildi. "
                    "Hedefleri inceleyip yalnızca güvendiğiniz süreçleri backend doğrulamasıyla devam ettirin."
                ),
                severity=StatusSeverity.DEGRADED,
            )
        )

    if has_disk_space:
        condition_alerts.append(
            RecoveryAlertItemViewModel(
                kind="disk_space",
                symbol="⛔",
                title="Disk alanı yetersizliği tespit edildi (snapshot / günlük uyarısı)",
                detail=(
                    "Yetersiz boş alan nedeniyle yeni Btrfs snapshot'ları atlanmış veya kısmi yazım "
                    "oluşmuş olabilir. Snapshot varlığı ve sağlamlığı varsayılmaz. "
                    + (" | ".join(disk_details[:2]) if disk_details else "")
                ),
                severity=StatusSeverity.DANGER,
            )
        )

    if has_partial_error:
        condition_alerts.append(
            RecoveryAlertItemViewModel(
                kind="partial_error",
                symbol="⚠",
                title="Kısmi hata — Kurtarma verilerinin bir bölümü eksik olabilir",
                detail=" | ".join(partial_details[:3]) or "Bazı backend sorguları başarısız oldu.",
                severity=StatusSeverity.WARNING,
            )
        )

    # Reuse unified Phase 04 Alerts Detail VM for fail-closed strong process identity & resume gating
    alerts_vm = build_alerts_page_view_model(
        snapshot,
        open_only_filter=True,
        hide_sensitive_paths=hide_sensitive_paths,
        list_loading=recovery_loading,
        list_items=open_suspended_items,
        list_error_code=incidents_error_code,
        list_error_message=incidents_error_message,
        selected_incident_id=selected_target_id,
        detail_loading=detail_loading,
        selected_detail=selected_detail,
        detail_error_code=detail_error_code,
        detail_error_message=detail_error_message,
        action_in_flight_kind=action_in_flight_kind,
        action_in_flight_incident_id=action_in_flight_incident_id,
        last_action_outcome=last_action_outcome,
    )

    recovery_targets = tuple(
        RecoveryTargetRowViewModel(
            incident_id=sanitize_plain_text(item.incident_id, 64),
            time_text=_format_wall_ms(item.wall_time_ms),
            process_text=scrub_sensitive_text(item.process_comm_sanitized, 64) or "(bilinmeyen süreç)",
            root_text=_format_root_label(
                item.protected_root_label, hide_sensitive_paths=hide_sensitive_paths
            ),
            affected_files_text=str(item.affected_file_count),
            confidence_text=_CONFIDENCE_LABELS.get(item.confidence, "Belirsiz güven"),
            action_text=scrub_sensitive_text(item.action, 32) or "SUSPEND",
        )
        for item in open_suspended_items
    )

    impact_summary = (
        build_recovery_impact_summary(alerts_vm.detail)
        if alerts_vm.detail.load_state in (ScreenLoadState.READY, ScreenLoadState.STALE_DATA)
        and alerts_vm.detail.incident_id
        else None
    )

    # Overall recovery state
    if incidents_error_code and not recovery_targets:
        l_state = ScreenLoadState.ERROR
        l_sym = "⚠"
        l_head = f"Kurtarma hedefleri alınamadı ({sanitize_plain_text(incidents_error_code, 32)})"
        l_det = scrub_sensitive_text(incidents_error_message, 180) or "Backend sorgusu başarısız oldu."
        l_sev, retry = StatusSeverity.DANGER, True
    elif recovery_loading and not recovery_targets and not snapshot_notice_rows:
        l_state = ScreenLoadState.LOADING
        l_sym = "◌"
        l_head = "Kurtarma ve backend snapshot bildirimleri yükleniyor…"
        l_det = "Açık askıda süreçler ve IPC v1 bildirimleri arka planda sorgulanıyor."
        l_sev, retry = StatusSeverity.NEUTRAL, False
    elif is_stale:
        l_state = ScreenLoadState.STALE_DATA
        l_sym = "◷"
        l_head = f"Bayat kurtarma görünümü — {last_updated_text}"
        l_det = "Bağlantı yeniden doğrulanana kadar tüm kurtarma eylemleri kilitlidir."
        l_sev, retry = StatusSeverity.WARNING, True
    elif recovery_targets:
        l_state = ScreenLoadState.READY
        l_sym = "⏸"
        l_head = f"{len(recovery_targets)} askıda süreç kurtarma incelemesi bekliyor"
        l_det = (
            "Bir hedef seçerek etkilenecek kapsamı, güçlü süreç kimliğini ve geri döndürülemez "
            "etkileri inceledikten sonra yalnızca backend doğrulamalı kurtarmayı çağırabilirsiniz."
        )
        l_sev, retry = StatusSeverity.WARNING, False
    else:
        l_state = ScreenLoadState.EMPTY
        l_sym = "✓"
        l_head = "Bekleyen askıda süreç kurtarması yok"
        l_det = (
            "Şu anda backend tarafından bildirilen açık askıda süreç bulunmuyor. "
            "Snapshot ve daemon dışı acil kurtarma rehberi aşağıda salt-okunur sunulmuştur."
        )
        l_sev, retry = StatusSeverity.HEALTHY, False

    # Snapshot section state (STRICTLY backend-only; never assumes existence or integrity)
    if notifications_error_code:
        snap_state = ScreenLoadState.ERROR
        snap_heading = f"Backend snapshot bildirimleri alınamadı ({sanitize_plain_text(notifications_error_code, 32)})"
        snap_detail = (
            "IPC v1 bildirim sorgusu başarısız oldu; snapshot varlığı veya sağlamlığı varsayılmaz. "
            "Katalog doğrulaması için `cyrowallctl snapshot list` komutunu kullanın."
        )
    elif snapshot_notice_rows:
        snap_state = ScreenLoadState.STALE_DATA if is_stale else ScreenLoadState.READY
        snap_heading = f"{len(snapshot_notice_rows)} backend snapshot bildirimi alındı (IPC v1)"
        snap_detail = (
            "Yalnızca cyrowalld tarafından iletilen redakte bildirimler listelenir; "
            "tam katalog ve salt-okunur doğrulama için `cyrowallctl snapshot list` kullanın."
        )
    else:
        snap_state = ScreenLoadState.EMPTY
        snap_heading = "Backend'den snapshot kataloğu / bildirimi bildirilmedi"
        snap_detail = (
            "IPC v1 protokolü tam Btrfs snapshot kataloğunu doğrudan sunmaz ve GUI yerel diski "
            "taramaz. Snapshot varlığı, güncelliği veya sağlamlığı varsayılmaz; kontrol için "
            "`cyrowallctl snapshot list` komutunu kullanın."
        )

    return RecoveryPageViewModel(
        heading="↺ Kurtarma ve Snapshot Durumu",
        load_state=l_state,
        state_symbol=l_sym,
        state_heading=l_head,
        state_detail=l_det,
        state_severity=l_sev,
        show_retry_action=retry,
        is_demo_mode=snapshot.is_demo_mode,
        demo_banner_text=demo_banner,
        last_updated_text=last_updated_text,
        hide_sensitive_paths=hide_sensitive_paths,
        restart_recovery_pending=status.restart_recovery_pending,
        open_suspended_count=status.open_suspended_count,
        has_disk_space_warning=has_disk_space,
        has_partial_error=has_partial_error,
        condition_alerts=tuple(condition_alerts),
        recovery_targets=recovery_targets,
        selected_target_id=selected_target_id,
        selected_detail=alerts_vm.detail,
        impact_summary=impact_summary,
        action_feedback=feedback_vm,
        snapshot_load_state=snap_state,
        snapshot_heading=snap_heading,
        snapshot_detail=snap_detail,
        snapshot_notices=tuple(snapshot_notice_rows),
        snapshot_not_a_backup_disclaimer=SNAPSHOT_NOT_A_BACKUP_DISCLAIMER_TR,
        snapshot_integrity_warning=POST_INCIDENT_SNAPSHOT_WARNING_TR,
        nested_subvolume_warning=NESTED_SUBVOLUME_WARNING_TR,
        no_auto_restore_note=MVP_NO_AUTO_RESTORE_NOTE_TR,
        show_snapshot_restore_button=False,
        cli_commands=cli_commands,
    )
