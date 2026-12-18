"""Presentation View-Models for Phase 06 — Events History & Redacted Export.

Enforces UI_SPEC.md §5.5, UI Quality Rules, and UI Security Rules:
- All strings are sanitized PlainText (zero HTML/Markdown).
- Supports date-range, severity, root-label, and PlainText search filters plus
  deterministic client-side pagination over bounded/virtualized data (non-blocking
  even for thousands of records).
- Detail view shows time, strong process identity (never bare PID), source
  (protected root + attribution confidence), and detection rationale.
- Export supports explicit sensitive-path masking (enabled by default) and ALWAYS
  scrubs raw `/home/`, `/root/`, and `/var/lib/cyrowall/` paths.
- Explicitly surfaces disk-space shortage, partial errors, stale data, and
  disconnected states without guessing protection status.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum

from cyrowall_ui.ipc.protocol import (
    AttributionConfidence,
    RedactedIncidentDetailDto,
    RedactedIncidentSummaryDto,
    StatusDto,
)
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState, ScreenLoadState
from cyrowall_ui.viewmodels.alerts import (
    evaluate_stop_ownership_vm,
    scrub_sensitive_text,
)
from cyrowall_ui.viewmodels.shell import StatusSeverity

VALID_PAGE_SIZES: tuple[int, ...] = (5, 10, 16, 25, 50)
DEFAULT_PAGE_SIZE = 10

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

_PARTIAL_ERROR_TOKENS: tuple[str, ...] = (
    "cyrowall-e4001",
    "cyrowall-e5002",
    "cyrowall-e5003",
    "journal_integrity_error",
    "queue_overflow",
    "degraded",
    "partial",
)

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

_UNIX_PATH_SEGMENT_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")


class DateRangeFilter(Enum):
    ALL = "all"
    LAST_1H = "last_1h"
    LAST_24H = "last_24h"
    LAST_7D = "last_7d"
    CUSTOM = "custom"


class SeverityFilter(Enum):
    ALL = "all"
    CRITICAL_SUSPENDED = "critical_suspended"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ExportFormat(Enum):
    JSON = "json"
    PLAIN_TEXT = "plain_text"


@dataclass(frozen=True)
class EventsFilterState:
    date_range: DateRangeFilter = DateRangeFilter.ALL
    custom_start_date: str = ""
    custom_end_date: str = ""
    severity: SeverityFilter = SeverityFilter.ALL
    root_label: str = ""
    search_query: str = ""
    page_size: int = DEFAULT_PAGE_SIZE
    page_index: int = 0


@dataclass(frozen=True)
class EventRowViewModel:
    incident_id: str
    wall_time_ms: int
    time_text: str
    severity_bucket: SeverityFilter
    severity_text: str
    severity: StatusSeverity
    process_text: str
    source_text: str
    affected_files_text: str
    action_text: str
    reason_summary_text: str
    is_open_suspended: bool


@dataclass(frozen=True)
class EventDetailViewModel:
    load_state: ScreenLoadState
    state_symbol: str
    state_heading: str
    state_detail: str
    state_severity: StatusSeverity
    incident_id: str
    time_text: str
    process_comm_text: str
    exe_basename_text: str
    stop_ownership_text: str
    identity_evidence: tuple[str, ...]
    root_text: str
    confidence_text: str
    affected_files_text: str
    privacy_notice: str
    action_text: str
    risk_symbol: str
    risk_text: str
    risk_severity: StatusSeverity
    evasion_count_text: str
    reasons: tuple[str, ...]
    safe_actions: tuple[str, ...]


@dataclass(frozen=True)
class EventsTelemetryWarningViewModel:
    visible: bool
    has_disk_space_warning: bool
    has_partial_error: bool
    symbol: str
    title: str
    detail: str
    severity: StatusSeverity


@dataclass(frozen=True)
class EventsPageViewModel:
    heading: str
    list_load_state: ScreenLoadState
    list_state_symbol: str
    list_state_heading: str
    list_state_detail: str
    list_state_severity: StatusSeverity
    show_retry_action: bool
    is_demo_mode: bool
    demo_banner_text: str
    last_updated_text: str
    hide_sensitive_paths: bool
    privacy_badge_text: str
    available_root_labels: tuple[str, ...]
    filter_state: EventsFilterState
    filter_validation_error: str
    total_backend_count: int
    filtered_count: int
    page_index: int
    total_pages: int
    page_size: int
    page_info_text: str
    can_prev_page: bool
    can_next_page: bool
    can_export: bool
    telemetry_warning: EventsTelemetryWarningViewModel
    rows: tuple[EventRowViewModel, ...]
    selected_incident_id: str | None
    detail: EventDetailViewModel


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


def classify_incident_severity(
    item: RedactedIncidentSummaryDto,
    cached_detail: RedactedIncidentDetailDto | None = None,
) -> tuple[SeverityFilter, str, StatusSeverity]:
    """Classifies an incident into a deterministic severity bucket with symbol+text."""
    if item.is_open_suspended:
        return SeverityFilter.CRITICAL_SUSPENDED, "⛔ Kritik • Askıda", StatusSeverity.DANGER
    if cached_detail is not None:
        rk = sanitize_plain_text(cached_detail.risk_level, 32).strip().lower()
        if rk == "critical":
            return SeverityFilter.CRITICAL_SUSPENDED, "⛔ Kritik", StatusSeverity.DANGER
        if rk == "high":
            return SeverityFilter.HIGH, "⚠ Yüksek", StatusSeverity.DANGER
        if rk == "medium":
            return SeverityFilter.MEDIUM, "⚑ Orta", StatusSeverity.WARNING
        if rk in ("low", "info"):
            return SeverityFilter.LOW, "◉ Düşük", StatusSeverity.NEUTRAL

    action_up = sanitize_plain_text(item.action, 32).upper()
    if "SUSPEND" in action_up or "EVASION" in action_up or item.confidence is AttributionConfidence.HIGH:
        return SeverityFilter.HIGH, f"⚠ Yüksek • {action_up or 'UYARI'}", StatusSeverity.DANGER
    if item.confidence is AttributionConfidence.MEDIUM:
        return SeverityFilter.MEDIUM, f"⚑ Orta • {action_up or 'UYARI'}", StatusSeverity.WARNING
    return SeverityFilter.LOW, f"◉ Düşük • {action_up or 'BİLGİ'}", StatusSeverity.NEUTRAL


def _parse_custom_date_bounds(
    start_str: str, end_str: str
) -> tuple[int | None, int | None, str]:
    """Parses optional YYYY-MM-DD bounds to local epoch milliseconds."""
    start_ms: int | None = None
    end_ms: int | None = None
    s_clean = start_str.strip()
    e_clean = end_str.strip()
    if s_clean:
        try:
            dt = datetime.strptime(s_clean, "%Y-%m-%d")
            start_ms = int(dt.timestamp() * 1000)
        except ValueError:
            return None, None, "Başlangıç tarihi YYYY-AA-GG biçiminde olmalıdır (örn. 2026-12-01)."
    if e_clean:
        try:
            dt = datetime.strptime(e_clean, "%Y-%m-%d").replace(
                hour=23, minute=59, second=59, microsecond=999000
            )
            end_ms = int(dt.timestamp() * 1000)
        except ValueError:
            return None, None, "Bitiş tarihi YYYY-AA-GG biçiminde olmalıdır (örn. 2026-12-31)."
    if start_ms is not None and end_ms is not None and start_ms > end_ms:
        return None, None, "Başlangıç tarihi bitiş tarihinden sonra olamaz."
    return start_ms, end_ms, ""


def filter_incidents(
    items: tuple[RedactedIncidentSummaryDto, ...],
    filter_state: EventsFilterState,
    *,
    detail_cache: dict[str, RedactedIncidentDetailDto] | None = None,
    now_wall_ms: int | None = None,
) -> tuple[list[RedactedIncidentSummaryDto], str]:
    """Filters backend incidents by date range, severity, root label, and PlainText search."""
    cache = detail_cache or {}
    now_ms = (
        int(now_wall_ms)
        if now_wall_ms is not None
        else int(datetime.now(timezone.utc).timestamp() * 1000)
    )

    min_ms: int | None = None
    max_ms: int | None = None
    validation_err = ""
    if filter_state.date_range is DateRangeFilter.LAST_1H:
        min_ms = now_ms - 3_600_000
    elif filter_state.date_range is DateRangeFilter.LAST_24H:
        min_ms = now_ms - 86_400_000
    elif filter_state.date_range is DateRangeFilter.LAST_7D:
        min_ms = now_ms - 7 * 86_400_000
    elif filter_state.date_range is DateRangeFilter.CUSTOM:
        min_ms, max_ms, validation_err = _parse_custom_date_bounds(
            filter_state.custom_start_date, filter_state.custom_end_date
        )

    root_filter = sanitize_plain_text(filter_state.root_label, 64).strip()
    query = sanitize_plain_text(filter_state.search_query, 128).strip().lower()

    matched: list[RedactedIncidentSummaryDto] = []
    for item in items:
        if min_ms is not None and item.wall_time_ms < min_ms:
            continue
        if max_ms is not None and item.wall_time_ms > max_ms:
            continue

        bucket, _, _ = classify_incident_severity(item, cache.get(item.incident_id))
        if filter_state.severity is not SeverityFilter.ALL and bucket is not filter_state.severity:
            continue

        if root_filter and item.protected_root_label != root_filter:
            continue

        if query:
            cached = cache.get(item.incident_id)
            haystack_parts = [
                item.incident_id,
                item.process_comm_sanitized,
                item.protected_root_label,
                item.action,
            ]
            if cached is not None:
                haystack_parts.extend(cached.reasons)
                if cached.exe_basename:
                    haystack_parts.append(cached.exe_basename)
            haystack = " ".join(haystack_parts).lower()
            if query not in haystack:
                continue

        matched.append(item)

    return matched, validation_err


def detect_disk_space_and_partial_warnings(
    status: StatusDto | None,
    *,
    list_error_code: str | None = None,
    list_error_message: str | None = None,
    detail_error_code: str | None = None,
    detail_error_message: str | None = None,
) -> EventsTelemetryWarningViewModel:
    """Detects backend disk-space shortage or partial telemetry/query errors."""
    signals: list[str] = []
    disk_warning = False
    partial_error = False

    def _scan_text(text: str) -> None:
        nonlocal disk_warning, partial_error
        low = text.lower()
        if any(tok in low for tok in _DISK_SPACE_TOKENS):
            disk_warning = True
        if any(tok in low for tok in _PARTIAL_ERROR_TOKENS):
            partial_error = True

    if status is not None:
        for reason in status.degraded_reasons:
            clean_r = scrub_sensitive_text(reason, 128)
            _scan_text(clean_r)
            if clean_r:
                signals.append(clean_r)
        if status.dropped_events_total > 0 or status.kernel_overflow_total > 0:
            partial_error = True
            signals.append(
                f"Olay kaybı bildirildi (düşen={status.dropped_events_total}, "
                f"çekirdek taşması={status.kernel_overflow_total})"
            )
        if status.userspace_dropped_total > 0:
            partial_error = True
            signals.append(f"Kullanıcı alanı kuyruk kaybı={status.userspace_dropped_total}")

    if list_error_code:
        partial_error = True
        _scan_text(f"{list_error_code} {list_error_message or ''}")
        signals.append(
            f"Olay listesi kısmi hatası ({sanitize_plain_text(list_error_code, 32)})"
        )
    if detail_error_code:
        partial_error = True
        _scan_text(f"{detail_error_code} {detail_error_message or ''}")
        signals.append(
            f"Olay detayı kısmi hatası ({sanitize_plain_text(detail_error_code, 32)})"
        )

    if not disk_warning and not partial_error:
        return EventsTelemetryWarningViewModel(
            visible=False,
            has_disk_space_warning=False,
            has_partial_error=False,
            symbol="",
            title="",
            detail="",
            severity=StatusSeverity.NEUTRAL,
        )

    if disk_warning:
        title = "⚠ Disk alanı yetersizliği / depolama uyarısı tespit edildi"
        detail = (
            "Backend yetersiz disk alanı veya snapshot/günlük yazma uyarısı bildirdi. "
            "Kayıtlar eksik olabilir ve snapshot oluşumu duraklatılmış olabilir. "
            + (" | ".join(signals[:3]) if signals else "")
        )
        return EventsTelemetryWarningViewModel(
            visible=True,
            has_disk_space_warning=True,
            has_partial_error=partial_error,
            symbol="⚠",
            title=title,
            detail=scrub_sensitive_text(detail, 320),
            severity=StatusSeverity.DANGER,
        )

    title = "⚠ Kısmi hata / eksik olay geçmişi uyarısı"
    detail = " | ".join(signals[:3]) if signals else "Bazı olay kayıtları okunamadı veya kuyruk taştı."
    return EventsTelemetryWarningViewModel(
        visible=True,
        has_disk_space_warning=False,
        has_partial_error=True,
        symbol="⚠",
        title=title,
        detail=scrub_sensitive_text(detail, 320),
        severity=StatusSeverity.WARNING,
    )


def _build_event_row(
    item: RedactedIncidentSummaryDto,
    *,
    hide_sensitive_paths: bool,
    cached_detail: RedactedIncidentDetailDto | None = None,
) -> EventRowViewModel:
    bucket, sev_text, sev = classify_incident_severity(item, cached_detail)
    proc = scrub_sensitive_text(item.process_comm_sanitized, 64) or "(bilinmeyen süreç)"
    root_text = _format_root_label(
        item.protected_root_label, hide_sensitive_paths=hide_sensitive_paths
    )
    conf_label = _CONFIDENCE_LABELS.get(item.confidence, "Belirsiz güven")
    source_text = f"{root_text} • {conf_label}"
    action_clean = scrub_sensitive_text(item.action, 32) or "Bilinmiyor"

    if cached_detail is not None and cached_detail.reasons:
        first_reason = scrub_sensitive_text(cached_detail.reasons[0], 110)
        extra = len(cached_detail.reasons) - 1
        reason_text = f"{first_reason} (+{extra})" if extra > 0 else first_reason
    else:
        reason_text = f"{action_clean} • {item.affected_file_count} etkilenen dosya"

    return EventRowViewModel(
        incident_id=sanitize_plain_text(item.incident_id, 64),
        wall_time_ms=item.wall_time_ms,
        time_text=_format_wall_ms(item.wall_time_ms),
        severity_bucket=bucket,
        severity_text=sev_text,
        severity=sev,
        process_text=proc,
        source_text=source_text,
        affected_files_text=str(item.affected_file_count),
        action_text=action_clean,
        reason_summary_text=reason_text,
        is_open_suspended=item.is_open_suspended,
    )


def _empty_event_detail(
    *,
    load_state: ScreenLoadState,
    symbol: str,
    heading: str,
    detail: str,
    severity: StatusSeverity,
) -> EventDetailViewModel:
    return EventDetailViewModel(
        load_state=load_state,
        state_symbol=symbol,
        state_heading=heading,
        state_detail=detail,
        state_severity=severity,
        incident_id="",
        time_text="—",
        process_comm_text="—",
        exe_basename_text="—",
        stop_ownership_text="—",
        identity_evidence=(),
        root_text="—",
        confidence_text="—",
        affected_files_text="—",
        privacy_notice="",
        action_text="—",
        risk_symbol="—",
        risk_text="—",
        risk_severity=StatusSeverity.NEUTRAL,
        evasion_count_text="—",
        reasons=(),
        safe_actions=(),
    )


def build_events_page_view_model(
    snapshot: ConnectionSnapshot,
    *,
    all_items: tuple[RedactedIncidentSummaryDto, ...],
    filter_state: EventsFilterState,
    hide_sensitive_paths: bool,
    list_loading: bool,
    list_error_code: str | None = None,
    list_error_message: str | None = None,
    selected_incident_id: str | None = None,
    detail_loading: bool = False,
    selected_detail: RedactedIncidentDetailDto | None = None,
    detail_error_code: str | None = None,
    detail_error_message: str | None = None,
    detail_cache: dict[str, RedactedIncidentDetailDto] | None = None,
    now_wall_ms: int | None = None,
) -> EventsPageViewModel:
    """Builds a paginated, filtered, strictly PlainText EventsPageViewModel."""
    state = snapshot.state
    is_stale = state is ConnectionState.STALE_DATA
    last_updated_text = _format_sync_time(snapshot.last_sync_wall_epoch, is_stale=is_stale)
    demo_banner = (
        "⚠ DEMO MODU — Geliştirme amaçlı örnek olay geçmişi gösteriliyor; gerçek cyrowalld DEĞİLDİR."
        if snapshot.is_demo_mode
        else ""
    )
    privacy_badge = (
        "🔒 Kök etiketleri maskeli (tam yollar IPC v1'de asla gönderilmez)"
        if hide_sensitive_paths
        else "👁 Redakte kök etiketleri görünür (tam yollar IPC v1'de asla gönderilmez)"
    )

    safe_page_size = (
        filter_state.page_size if filter_state.page_size in VALID_PAGE_SIZES else DEFAULT_PAGE_SIZE
    )

    if not snapshot.has_trusted_status or snapshot.status is None:
        code = sanitize_plain_text(snapshot.last_error_code or "", 32)
        if state is ConnectionState.CONNECTING:
            l_state = ScreenLoadState.LOADING
            l_sym, l_head = "◌", "Servis bağlantısı kuruluyor…"
            l_det = "cyrowalld yerel IPC v1 üzerinden olay geçmişi sorgulanıyor."
            l_sev, retry = StatusSeverity.NEUTRAL, False
        elif state is ConnectionState.UNAUTHORIZED:
            l_state = ScreenLoadState.ERROR
            l_sym, l_head = "⛔", f"Erişim izni yok ({code or 'EACCES'})"
            l_det = "Yerel IPC soket yetki doğrulaması başarısız; olay geçmişi görüntülenemiyor."
            l_sev, retry = StatusSeverity.DANGER, True
        else:
            l_state = ScreenLoadState.DISCONNECTED
            l_sym, l_head = "✕", f"Bağlantı yok — Olay geçmişi durumu bilinmiyor ({code or 'DISCONNECTED'})"
            l_det = (
                "cyrowalld servisine erişilemiyor. Eski kayıtlar güncel gibi gösterilmez; "
                "bağlantı kurulduğunda olay geçmişi backend'den yeniden yüklenir."
            )
            l_sev, retry = StatusSeverity.DANGER, True

        return EventsPageViewModel(
            heading="≡ Olaylar — Geçmiş ve Dışa Aktarma",
            list_load_state=l_state,
            list_state_symbol=l_sym,
            list_state_heading=l_head,
            list_state_detail=l_det,
            list_state_severity=l_sev,
            show_retry_action=retry,
            is_demo_mode=snapshot.is_demo_mode,
            demo_banner_text=demo_banner,
            last_updated_text=last_updated_text,
            hide_sensitive_paths=hide_sensitive_paths,
            privacy_badge_text=privacy_badge,
            available_root_labels=(),
            filter_state=filter_state,
            filter_validation_error="",
            total_backend_count=0,
            filtered_count=0,
            page_index=0,
            total_pages=1,
            page_size=safe_page_size,
            page_info_text="Sayfa 0 / 0 (0 kayıt)",
            can_prev_page=False,
            can_next_page=False,
            can_export=False,
            telemetry_warning=EventsTelemetryWarningViewModel(
                visible=False,
                has_disk_space_warning=False,
                has_partial_error=False,
                symbol="",
                title="",
                detail="",
                severity=StatusSeverity.NEUTRAL,
            ),
            rows=(),
            selected_incident_id=None,
            detail=_empty_event_detail(
                load_state=l_state,
                symbol=l_sym,
                heading="Olay detayı kullanılamıyor",
                detail="Bağlantı kurulduğunda seçili olayın zamanı, süreç kimliği, kaynağı ve tespit gerekçesi gösterilir.",
                severity=l_sev,
            ),
        )

    cache = detail_cache or {}
    available_roots = tuple(sorted({item.protected_root_label for item in all_items if item.protected_root_label}))
    filtered_items, validation_err = filter_incidents(
        all_items, filter_state, detail_cache=cache, now_wall_ms=now_wall_ms
    )

    total_filtered = len(filtered_items)
    total_pages = max(1, math.ceil(total_filtered / safe_page_size))
    clamped_page = max(0, min(filter_state.page_index, total_pages - 1))
    start_idx = clamped_page * safe_page_size
    end_idx = start_idx + safe_page_size
    page_slice = filtered_items[start_idx:end_idx]

    rows = tuple(
        _build_event_row(
            item,
            hide_sensitive_paths=hide_sensitive_paths,
            cached_detail=cache.get(item.incident_id),
        )
        for item in page_slice
    )

    telemetry_warning = detect_disk_space_and_partial_warnings(
        snapshot.status,
        list_error_code=list_error_code,
        list_error_message=list_error_message,
        detail_error_code=detail_error_code,
        detail_error_message=detail_error_message,
    )

    if list_error_code and not all_items:
        err_c = sanitize_plain_text(list_error_code, 32)
        err_m = scrub_sensitive_text(list_error_message or "", 180)
        l_state = ScreenLoadState.ERROR
        l_sym = "⚠"
        l_head = f"Olay geçmişi alınamadı (kod: {err_c})"
        l_det = err_m or "Backend olay sorgusu başarısız oldu; Yenile düğmesini deneyin."
        l_sev = StatusSeverity.DANGER
        retry = True
    elif list_loading and not all_items:
        l_state = ScreenLoadState.LOADING
        l_sym = "◌"
        l_head = "Olay geçmişi yükleniyor…"
        l_det = "Backend redakte olay listesi arka planda sorgulanıyor."
        l_sev = StatusSeverity.NEUTRAL
        retry = False
    elif is_stale:
        l_state = ScreenLoadState.STALE_DATA
        l_sym = "◷"
        l_head = f"Bayat olay geçmişi — {last_updated_text}"
        l_det = (
            "Son doğrulama başarısız oldu; bağlantı dönmezse liste temizlenecektir."
        )
        l_sev = StatusSeverity.WARNING
        retry = True
    elif not all_items:
        l_state = ScreenLoadState.EMPTY
        l_sym = "✓"
        l_head = "Kayıtlı güvenlik olayı yok"
        l_det = (
            "Backend bu kullanıcı kapsamı için redakte olay döndürmedi. "
            "Daha eski arşiv kayıtları için CLI: cyrowallctl events"
        )
        l_sev = StatusSeverity.HEALTHY
        retry = False
    elif not rows:
        l_state = ScreenLoadState.EMPTY
        l_sym = "◈"
        l_head = "Seçili filtrelere uyan olay bulunamadı"
        l_det = (
            f"Backend'den alınan {len(all_items)} kayıttan hiçbiri mevcut tarih/önem/arama filtresiyle "
            "eşleşmiyor. Filtreleri sıfırlamayı deneyin."
        )
        l_sev = StatusSeverity.NEUTRAL
        retry = False
    else:
        l_state = ScreenLoadState.READY
        l_sym = "≡"
        l_head = (
            f"{total_filtered} olay eşleşti (toplam {len(all_items)} yüklenen kayıt • "
            "IPC v1 çerçeve tavanı: <= 16/sorgu)"
        )
        l_det = "Bir satır seçerek zaman, güçlü süreç kimliği, kaynak ve tespit gerekçesini inceleyin."
        l_sev = StatusSeverity.NEUTRAL
        retry = False

    if total_filtered == 0:
        page_info_text = "Sayfa 0 / 0 (0 kayıt)"
    else:
        page_info_text = (
            f"Sayfa {clamped_page + 1} / {total_pages} "
            f"({start_idx + 1}–{min(end_idx, total_filtered)} / {total_filtered} kayıt)"
        )

    # Detail VM
    if not selected_incident_id:
        detail_vm = _empty_event_detail(
            load_state=ScreenLoadState.EMPTY,
            symbol="◈",
            heading="Detay için bir olay seçin",
            detail=(
                "Tablodan bir olay seçildiğinde zaman, güçlü süreç kimliği (comm, exe, "
                "pidfd/atıf kanıtları, durdurma sahipliği), kaynak ve tespit gerekçesi gösterilir."
            ),
            severity=StatusSeverity.NEUTRAL,
        )
    elif detail_error_code:
        err_c = sanitize_plain_text(detail_error_code, 32)
        err_m = scrub_sensitive_text(detail_error_message or "", 180)
        detail_vm = _empty_event_detail(
            load_state=ScreenLoadState.ERROR,
            symbol="⚠",
            heading=f"Olay detayı alınamadı ({err_c})",
            detail=err_m or "Seçili olayın ayrıntıları backend'den okunamadı.",
            severity=StatusSeverity.DANGER,
        )
    elif detail_loading and (
        selected_detail is None or selected_detail.summary.incident_id != selected_incident_id
    ):
        detail_vm = _empty_event_detail(
            load_state=ScreenLoadState.LOADING,
            symbol="◌",
            heading=f"Olay detayı yükleniyor ({sanitize_plain_text(selected_incident_id, 64)})…",
            detail="Güçlü süreç kimliği, kaynak ve tespit gerekçeleri backend'den okunuyor.",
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
        root_text = _format_root_label(
            s.protected_root_label, hide_sensitive_paths=hide_sensitive_paths
        )
        privacy_notice = (
            "Gizlilik ayarı etkin: Kök etiketi maskelendi; tam dosya yolları IPC v1 gereği aktarılmaz."
            if hide_sensitive_paths
            else "Backend redakte kök etiketi gösteriliyor; tam dosya yolları IPC v1 gereği aktarılmaz."
        )
        detail_vm = EventDetailViewModel(
            load_state=ScreenLoadState.STALE_DATA if is_stale else ScreenLoadState.READY,
            state_symbol="◷" if is_stale else "◈",
            state_heading=(
                f"Bayat olay detayı ({sanitize_plain_text(s.incident_id, 64)})"
                if is_stale
                else f"Olay Detayı — {sanitize_plain_text(s.incident_id, 64)}"
            ),
            state_detail="Zaman, güçlü süreç kimliği, korunan kaynak ve tespit gerekçeleri.",
            state_severity=StatusSeverity.WARNING if is_stale else StatusSeverity.NEUTRAL,
            incident_id=sanitize_plain_text(s.incident_id, 64),
            time_text=_format_wall_ms(s.wall_time_ms),
            process_comm_text=scrub_sensitive_text(s.process_comm_sanitized, 64) or "(bilinmeyen süreç)",
            exe_basename_text=(
                scrub_sensitive_text(d.exe_basename, 64)
                if d.exe_basename
                else "(backend bildirmedi)"
            ),
            stop_ownership_text=f"{ownership_vm.symbol} {ownership_vm.label}",
            identity_evidence=tuple(scrub_sensitive_text(e, 128) for e in d.attribution_evidence if e),
            root_text=root_text,
            confidence_text=_CONFIDENCE_LABELS.get(s.confidence, "Belirsiz güven"),
            affected_files_text=str(s.affected_file_count),
            privacy_notice=privacy_notice,
            action_text=scrub_sensitive_text(s.action, 32) or "Bilinmiyor",
            risk_symbol=r_sym,
            risk_text=f"{r_label} (Puan: {d.risk_score})",
            risk_severity=r_sev,
            evasion_count_text=str(d.evasion_count),
            reasons=tuple(scrub_sensitive_text(r, 128) for r in d.reasons if r),
            safe_actions=tuple(sanitize_plain_text(a, 32).lower() for a in d.safe_actions if a),
        )
    else:
        detail_vm = _empty_event_detail(
            load_state=ScreenLoadState.EMPTY,
            symbol="◈",
            heading="Olay detayı bekleniyor",
            detail="Ayrıntıları görmek için bir satır seçin veya yenileyin.",
            severity=StatusSeverity.NEUTRAL,
        )

    effective_filter = EventsFilterState(
        date_range=filter_state.date_range,
        custom_start_date=filter_state.custom_start_date,
        custom_end_date=filter_state.custom_end_date,
        severity=filter_state.severity,
        root_label=filter_state.root_label,
        search_query=filter_state.search_query,
        page_size=safe_page_size,
        page_index=clamped_page,
    )

    return EventsPageViewModel(
        heading="≡ Olaylar — Geçmiş ve Dışa Aktarma",
        list_load_state=l_state,
        list_state_symbol=l_sym,
        list_state_heading=l_head,
        list_state_detail=l_det,
        list_state_severity=l_sev,
        show_retry_action=retry,
        is_demo_mode=snapshot.is_demo_mode,
        demo_banner_text=demo_banner,
        last_updated_text=last_updated_text,
        hide_sensitive_paths=hide_sensitive_paths,
        privacy_badge_text=privacy_badge,
        available_root_labels=available_roots,
        filter_state=effective_filter,
        filter_validation_error=validation_err,
        total_backend_count=len(all_items),
        filtered_count=total_filtered,
        page_index=clamped_page,
        total_pages=total_pages,
        page_size=safe_page_size,
        page_info_text=page_info_text,
        can_prev_page=total_filtered > 0 and clamped_page > 0,
        can_next_page=total_filtered > 0 and clamped_page < total_pages - 1,
        can_export=total_filtered > 0 and snapshot.has_trusted_status,
        telemetry_warning=telemetry_warning,
        rows=rows,
        selected_incident_id=selected_incident_id,
        detail=detail_vm,
    )


def _mask_export_string(value: str, *, mask_sensitive_paths: bool) -> str:
    """Scrubs raw sensitive paths unconditionally and masks any path-like segments when enabled."""
    cleaned = scrub_sensitive_text(value, max_chars=256)
    if mask_sensitive_paths:
        cleaned = _UNIX_PATH_SEGMENT_RE.sub("[maskeli-yol]", cleaned)
    return cleaned


def build_redacted_export_payload(
    items: tuple[RedactedIncidentSummaryDto, ...] | list[RedactedIncidentSummaryDto],
    *,
    detail_cache: dict[str, RedactedIncidentDetailDto] | None = None,
    mask_sensitive_paths: bool = True,
    export_format: ExportFormat = ExportFormat.JSON,
    exported_at_iso: str | None = None,
) -> str:
    """Builds a PII-safe redacted export string (JSON or PlainText) with path masking option.

    Even when `mask_sensitive_paths=False`, raw `/home/`, `/root/`, and `/var/lib/cyrowall/`
    paths are ALWAYS scrubbed (defense-in-depth matching IPC v1 redaction invariants).
    """
    cache = detail_cache or {}
    ts_iso = exported_at_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    records: list[dict[str, object]] = []
    for item in items:
        detail = cache.get(item.incident_id)
        root_out = (
            "[maskeli-kök]"
            if mask_sensitive_paths
            else _mask_export_string(item.protected_root_label, mask_sensitive_paths=False)
        )
        reasons_out = (
            [_mask_export_string(r, mask_sensitive_paths=mask_sensitive_paths) for r in detail.reasons]
            if detail is not None
            else []
        )
        evidence_out = (
            [
                _mask_export_string(e, mask_sensitive_paths=mask_sensitive_paths)
                for e in detail.attribution_evidence
            ]
            if detail is not None
            else []
        )
        rec: dict[str, object] = {
            "incident_id": sanitize_plain_text(item.incident_id, 64),
            "timestamp": _format_wall_ms(item.wall_time_ms),
            "wall_time_ms": item.wall_time_ms,
            "action": _mask_export_string(item.action, mask_sensitive_paths=mask_sensitive_paths),
            "is_open_suspended": bool(item.is_open_suspended),
            "process_comm_sanitized": _mask_export_string(
                item.process_comm_sanitized, mask_sensitive_paths=mask_sensitive_paths
            ),
            "exe_basename": (
                _mask_export_string(detail.exe_basename, mask_sensitive_paths=mask_sensitive_paths)
                if detail is not None and detail.exe_basename
                else None
            ),
            "stop_ownership": (
                sanitize_plain_text(detail.stop_ownership, 48) if detail is not None else "unknown"
            ),
            "source_root_label": root_out,
            "attribution_confidence": item.confidence.value,
            "affected_file_count": item.affected_file_count,
            "risk_level": (
                sanitize_plain_text(detail.risk_level, 32) if detail is not None else "unknown"
            ),
            "risk_score": detail.risk_score if detail is not None else None,
            "reasons": reasons_out,
            "attribution_evidence": evidence_out,
        }
        records.append(rec)

    if export_format is ExportFormat.JSON:
        doc = {
            "schema": "cyrowall-ui-redacted-events-export-v1",
            "exported_at_utc": ts_iso,
            "sensitive_paths_masked": bool(mask_sensitive_paths),
            "record_count": len(records),
            "note": (
                "IPC v1 redakte görünümünden dışa aktarılmıştır; dosya içeriği ve ham "
                "kullanıcı dosya yolları içermez."
            ),
            "events": records,
        }
        return json.dumps(doc, ensure_ascii=False, indent=2)

    lines: list[str] = [
        "CyroWall Redakte Olay Geçmişi Dışa Aktarımı (IPC v1)",
        f"Dışa aktarma zamanı (UTC): {ts_iso}",
        f"Hassas yol / kök etiketi maskeleme: {'AÇIK' if mask_sensitive_paths else 'KAPALI (yalnızca backend redakte etiketleri)'}",
        f"Kayıt sayısı: {len(records)}",
        "-" * 72,
    ]
    for rec in records:
        lines.append(
            f"[{rec['timestamp']}] ID={rec['incident_id']} | Eylem={rec['action']} | "
            f"Süreç={rec['process_comm_sanitized']} | Kaynak={rec['source_root_label']} | "
            f"Güven={rec['attribution_confidence']} | Dosya#={rec['affected_file_count']}"
        )
        if rec["exe_basename"]:
            lines.append(
                f"  Kimlik: exe={rec['exe_basename']} | sahiplik={rec['stop_ownership']}"
            )
        reasons_list = rec["reasons"]
        if isinstance(reasons_list, list) and reasons_list:
            lines.append("  Gerekçe: " + "; ".join(str(r) for r in reasons_list))
    return "\n".join(lines) + "\n"
