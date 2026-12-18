"""Presentation View-Models and pure validators for Phase 05 — Protection & Settings.

Security & Quality invariants:
- Single config authority is `cyrowalld` (IPC v1); GUI never reads/writes a second config file.
- Displays exact real backend modes (`OFF`, `OBSERVE`, `ALERT_ONLY`, `SUSPEND`).
- Never guesses mode, protected roots, canary count, or agent status when disconnected.
- Zero blocking disk I/O in validation helpers (pure string/schema checks on UI thread;
  symlink/ownership/persistence checks run in worker/backend).
- Every user-facing string is strictly plain text (sanitized).
"""

from __future__ import annotations

from dataclasses import dataclass

from cyrowall_ui.ipc.protocol import (
    MAX_IPC_LABEL_BYTES,
    MAX_IPC_PATH_BYTES,
    MAX_IPC_ROOT_LABELS,
    OperationModeWire,
)
from cyrowall_ui.security import sanitize_plain_text
from cyrowall_ui.state.connection import ConnectionSnapshot, ConnectionState, ScreenLoadState
from cyrowall_ui.viewmodels.shell import StatusSeverity
from cyrowall_ui.workers.ipc_worker import ConfigMutationOutcome

FORBIDDEN_SYSTEM_ROOTS: frozenset[str] = frozenset(
    {
        "/",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/boot",
        "/etc",
        "/usr",
        "/var",
    }
)

POLKIT_ACTION_CHANGE_MODE = "org.cyrowall.change-mode"
POLKIT_ACTION_MANAGE_SCOPE = "org.cyrowall.manage-scope"


@dataclass(frozen=True)
class ModeOptionViewModel:
    mode: OperationModeWire
    code: str
    symbol: str
    title: str
    description: str
    risk_note: str
    requires_risk_ack: bool


MODE_OPTIONS: tuple[ModeOptionViewModel, ...] = (
    ModeOptionViewModel(
        mode=OperationModeWire.OFF,
        code="OFF",
        symbol="○",
        title="OFF — Koruma Kapalı",
        description="Dosya izleme ve otomatik müdahale devre dışı bırakılır.",
        risk_note=(
            "Uyarı: OFF moduna geçmek açık askıdaki süreçleri otomatik olarak devam ettirmez "
            "(SR-REC-03); askıdaki süreçler manuel inceleme gerektirir."
        ),
        requires_risk_ack=False,
    ),
    ModeOptionViewModel(
        mode=OperationModeWire.OBSERVE,
        code="OBSERVE",
        symbol="◉",
        title="OBSERVE — Pasif Gözlem",
        description="Yalnızca pasif telemetri ve gözlem yapılır; kullanıcı müdahalesi veya durdurma yoktur.",
        risk_note="Bloklama yapmaz; yüksek riskli şüpheli etkinlikte süreç durdurulmaz.",
        requires_risk_ack=False,
    ),
    ModeOptionViewModel(
        mode=OperationModeWire.ALERT_ONLY,
        code="ALERT_ONLY",
        symbol="◈",
        title="ALERT_ONLY — Yalnızca Uyarı (Varsayılan)",
        description="Şüpheli fidye yazılımı örüntülerini tespit eder ve redakte uyarı üretir; süreçleri durdurmaz.",
        risk_note="Güvenli varsayılan moddur; süreçlere sinyal göndermez ve izin kapısı (permission gating) kapalıdır.",
        requires_risk_ack=False,
    ),
    ModeOptionViewModel(
        mode=OperationModeWire.SUSPEND,
        code="SUSPEND",
        symbol="⛨",
        title="SUSPEND — Yüksek Riskte Süreci Askıya Al",
        description=(
            "Yüksek güven/risk eşiğinde şüpheli süreci geri alınabilir biçimde askıya alır "
            "(en az bir korunan klasör ve açık risk onayı gerektirir)."
        ),
        risk_note=(
            "RİSK: Yanlış pozitif durumunda meşru bir süreç geçici olarak askıya alınabilir. "
            "Kurtarma: Uyarılar ekranı, `cyrowallctl resume <id> --confirm` veya "
            "`sudo cyrowallctl emergency-resume --incident-id <id> --confirm`."
        ),
        requires_risk_ack=True,
    ),
)

_MODE_BY_ENUM: dict[OperationModeWire, ModeOptionViewModel] = {
    opt.mode: opt for opt in MODE_OPTIONS
}


@dataclass(frozen=True)
class ProtectedRootRowViewModel:
    label: str
    status_symbol: str
    status_text: str
    can_remove: bool


@dataclass(frozen=True)
class CanaryStatusViewModel:
    symbol: str
    count_text: str
    severity: StatusSeverity
    policy_note: str
    cli_hint: str


@dataclass(frozen=True)
class ChangeSummaryViewModel:
    title: str
    action_label: str
    polkit_action_id: str
    summary_lines: tuple[str, ...]
    risk_lines: tuple[str, ...]
    audit_note: str
    requires_suspend_risk_ack: bool = False
    blocked_reason: str | None = None


@dataclass(frozen=True)
class ConfigMutationFeedbackViewModel:
    visible: bool
    symbol: str
    title: str
    detail: str
    severity: StatusSeverity


@dataclass(frozen=True)
class NotificationPrivacyViewModel:
    agent_symbol: str
    agent_status_text: str
    agent_severity: StatusSeverity
    agent_detail: str
    redaction_summary: str
    critical_alert_policy: str
    privacy_mask_summary: str
    config_authority_note: str


@dataclass(frozen=True)
class ProtectionPageViewModel:
    heading: str
    subtitle: str
    load_state: ScreenLoadState
    state_banner_visible: bool
    state_banner_symbol: str
    state_banner_title: str
    state_banner_detail: str
    state_banner_severity: StatusSeverity
    show_retry_action: bool
    current_mode: OperationModeWire | None
    current_mode_symbol: str
    current_mode_text: str
    current_mode_severity: StatusSeverity
    open_suspended_count: int
    protected_roots_count: int
    roots: tuple[ProtectedRootRowViewModel, ...]
    roots_empty_text: str
    canary: CanaryStatusViewModel
    mutations_enabled: bool
    mutation_lock_reason: str
    action_in_flight: bool
    action_in_flight_text: str
    feedback: ConfigMutationFeedbackViewModel
    cli_scope_notes: tuple[str, ...]


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\x1b" for ch in value)


def validate_protect_root_input(
    label: str,
    path: str,
    *,
    existing_labels: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Pure client-side pre-validation matching Rust `CyroWallConfig::validate()` and IPC v1 rules.

    Performs zero disk I/O so it is safe to run on the UI thread; authoritative symlink,
    directory-type, ownership (`SR-MULTI-01`), and atomic persistence checks are enforced
    by `cyrowalld` (with an additional off-UI-thread symlink guard in `LocalIpcClient`).
    """
    clean_label = label.strip()
    if not clean_label:
        return False, "Kök etiketi boş olamaz (ör. Documents)."
    if len(clean_label.encode("utf-8")) > MAX_IPC_LABEL_BYTES:
        return False, f"Kök etiketi en fazla {MAX_IPC_LABEL_BYTES} bayt olabilir."
    if "/" in clean_label or "\\" in clean_label or _has_control_chars(clean_label):
        return (
            False,
            "Kök etiketi '/', '\\' veya kontrol karakterleri içeremez.",
        )
    if clean_label in existing_labels:
        return False, f"'{clean_label}' etiketi zaten korunan klasörler arasında kayıtlı."
    if len(existing_labels) >= MAX_IPC_ROOT_LABELS:
        return (
            False,
            f"Korunan klasör sınırı ({MAX_IPC_ROOT_LABELS}) dolu; önce mevcut bir kökü kaldırın.",
        )

    clean_path = path.strip()
    if not clean_path:
        return False, "Klasör yolu boş olamaz."
    if len(clean_path.encode("utf-8")) > MAX_IPC_PATH_BYTES:
        return False, f"Klasör yolu en fazla {MAX_IPC_PATH_BYTES} bayt olabilir."
    if "\x00" in clean_path or _has_control_chars(clean_path):
        return False, "Klasör yolu geçersiz kontrol karakteri içeriyor."
    if not clean_path.startswith("/"):
        return False, "Klasör yolu mutlak bir yol olmalıdır (ör. /home/kullanici/Belgeler)."
    segments = clean_path.split("/")
    if any(seg == ".." for seg in segments):
        return False, "Klasör yolu '..' üst dizin geçişi içeremez."

    normalized = clean_path.rstrip("/") or "/"
    if normalized == "/":
        return False, "Kök dosya sistemi '/' güvenlik gereği izlenemez (CYROWALL-E1003)."
    if normalized in FORBIDDEN_SYSTEM_ROOTS:
        return (
            False,
            f"Sistem dizini '{normalized}' kullanıcı koruma kökü olarak eklenemez (CYROWALL-E1003).",
        )
    return True, "Ön doğrulama geçerli. Nihai dizin/symlink/sahiplik ve yetki doğrulaması cyrowalld tarafından yapılır."


def build_mode_change_summary(
    *,
    current_mode: OperationModeWire,
    target_mode: OperationModeWire,
    protected_roots_count: int,
    open_suspended_count: int,
) -> ChangeSummaryViewModel:
    """Builds a transparent pre-save change summary and risk disclosure for mode changes."""
    target_opt = _MODE_BY_ENUM[target_mode]
    summary_lines = [
        f"Önceki çalışma modu: {current_mode.value}",
        f"Yeni çalışma modu: {target_mode.value} ({target_opt.title})",
        f"Etkin korunan klasör sayısı: {protected_roots_count}",
        "Konfigürasyon otoritesi: cyrowalld (IPC v1 -> atomik config güncellemesi; CLI ile tutarlı)",
    ]
    risk_lines = [target_opt.risk_note]
    blocked_reason: str | None = None

    if current_mode is OperationModeWire.SUSPEND and target_mode is not OperationModeWire.SUSPEND:
        risk_lines.append(
            "Not: SUSPEND modundan çıkıldığında opsiyonel izin kapısı (permission_gating) backend tarafından kapatılır."
        )
    if target_mode is OperationModeWire.OFF and open_suspended_count > 0:
        risk_lines.append(
            f"Kritik: Şu anda {open_suspended_count} açık askıda süreç var. OFF moduna geçmek bu süreçleri "
            "otomatik olarak devam ettirmez; Uyarılar veya CLI ile manuel inceleme gerekir."
        )
    if target_mode is OperationModeWire.SUSPEND and protected_roots_count == 0:
        blocked_reason = (
            "SUSPEND modu en az bir korunan klasör olmadan etkinleştirilemez (CYROWALL-E1003). "
            "Önce 'Korunan Klasörler' bölümünden en az bir dizin ekleyin."
        )

    return ChangeSummaryViewModel(
        title="Mod Değişikliği Özeti ve Onayı",
        action_label=f"Modu {target_mode.value} Olarak Uygula (polkit)",
        polkit_action_id=POLKIT_ACTION_CHANGE_MODE,
        summary_lines=tuple(summary_lines),
        risk_lines=tuple(risk_lines),
        audit_note=(
            "Bu değişiklik backend incident/audit günlüğüne hash-zincirli "
            "`PolicyChangeAudit (action=change_mode)` kaydı olarak işlenir."
        ),
        requires_suspend_risk_ack=(target_mode is OperationModeWire.SUSPEND),
        blocked_reason=blocked_reason,
    )


def build_protect_root_summary(*, label: str, path: str) -> ChangeSummaryViewModel:
    """Builds a pre-save change summary for adding a protected directory root."""
    safe_label = sanitize_plain_text(label.strip(), 64)
    safe_path = sanitize_plain_text(path.strip(), 256)
    return ChangeSummaryViewModel(
        title="Korunan Klasör Ekleme Özeti ve Onayı",
        action_label="Klasörü Korumaya Ekle (polkit)",
        polkit_action_id=POLKIT_ACTION_MANAGE_SCOPE,
        summary_lines=(
            f"Eklenecek kök etiketi (redakte görünüm): {safe_label}",
            f"Hedef yerel dizin (yalnızca IPC isteğinde iletilir, loglanmaz): {safe_path}",
            "Doğrulama: cyrowalld symlink olmadığını, gerçek dizin olduğunu ve UID sahipliğini (SR-MULTI-01) doğrular.",
            "Canary: Canary dosyaları gerekiyorsa yalnızca cyrowalld tarafından yönetilir; GUI dosya oluşturmaz.",
        ),
        risk_lines=(
            "Yalnızca kendi kullanıcınıza ait yerel dizinler eklenebilir; sistem dizinleri ve '/' reddedilir.",
            "Ekleme başarısız olursa mevcut korunan klasör listesi değiştirilmeden korunur.",
        ),
        audit_note=(
            "Bu işlem backend audit günlüğüne `PolicyChangeAudit (action=protect_root)` "
            "olarak kaydedilir; yerel GUI loglarına dosya yolu yazılmaz."
        ),
    )


def build_unprotect_root_summary(
    *,
    label: str,
    current_mode: OperationModeWire,
    protected_roots_count: int,
) -> ChangeSummaryViewModel:
    """Builds a pre-save change summary for removing a protected directory root."""
    safe_label = sanitize_plain_text(label, 64)
    remaining = max(0, protected_roots_count - 1)
    summary_lines = [
        f"Kaldırılacak korunan kök etiketi: {safe_label}",
        f"Kalan korunan klasör sayısı: {remaining}",
        f"Mevcut çalışma modu: {current_mode.value}",
    ]
    risk_lines = [
        "Bu dizin artık CyroWall izleme kapsamından çıkarılacaktır.",
        "GUI canary dosyalarını kendisi silmez; izleme kapsamı ve canary yönetimi cyrowalld sorumluluğundadır.",
    ]
    if remaining == 0 and current_mode is OperationModeWire.SUSPEND:
        summary_lines.append("Otomatik mod düşürme: SUSPEND -> ALERT_ONLY (son korunan kök kaldırılıyor)")
        risk_lines.append(
            "Uyarı: Son korunan klasör kaldırıldığı için cyrowalld çalışma modunu güvenli biçimde "
            "ALERT_ONLY moduna düşürecek ve permission_gating ayarını kapatacaktır."
        )

    return ChangeSummaryViewModel(
        title="Korunan Klasör Kaldırma Özeti ve Onayı",
        action_label=f"'{safe_label}' Kökünü Kaldır (polkit)",
        polkit_action_id=POLKIT_ACTION_MANAGE_SCOPE,
        summary_lines=tuple(summary_lines),
        risk_lines=tuple(risk_lines),
        audit_note=(
            "Bu işlem backend audit günlüğüne `PolicyChangeAudit (action=unprotect_root)` "
            "olarak işlenir."
        ),
    )


def build_config_mutation_feedback_vm(
    outcome: ConfigMutationOutcome | None,
) -> ConfigMutationFeedbackViewModel:
    """Builds honest PlainText feedback — never reports success without backend verification."""
    if outcome is None:
        return ConfigMutationFeedbackViewModel(
            visible=False,
            symbol="",
            title="",
            detail="",
            severity=StatusSeverity.NEUTRAL,
        )

    action_titles = {
        "mode_change": "Koruma modu değişikliği",
        "protect_root": "Korunan klasör ekleme",
        "unprotect_root": "Korunan klasör kaldırma",
    }
    action_label = action_titles.get(outcome.action_kind, "Ayar değişikliği")
    safe_target = sanitize_plain_text(outcome.target_summary, 64)

    if outcome.ok and outcome.ack_received and outcome.verified:
        ack_text = sanitize_plain_text(outcome.ack_message, 220)
        return ConfigMutationFeedbackViewModel(
            visible=True,
            symbol="✓",
            title=f"{action_label} backend tarafından doğrulandı ({safe_target})",
            detail=(
                f"Backend yanıtı: {ack_text} • "
                "Değişiklik cyrowalld config ve audit günlüğüne işlendi; güncel durum yeniden okundu."
            ),
            severity=StatusSeverity.HEALTHY,
        )

    code = sanitize_plain_text(outcome.error_code or "IPC_ERROR", 32)
    reason = sanitize_plain_text(outcome.error_message, 220)

    if outcome.ack_received and not outcome.verified:
        return ConfigMutationFeedbackViewModel(
            visible=True,
            symbol="⚠",
            title=f"{action_label} için yanıt alındı ancak durum doğrulanamadı",
            detail=(
                f"Backend doğrulama sorgusu başarısız oldu (kod: {code}). "
                "Sonuç kesin kabul edilmedi — lütfen 'Yenile' ile güncel durumu kontrol edin."
            ),
            severity=StatusSeverity.WARNING,
        )

    if outcome.unauthorized or code == "CYROWALL-E3001":
        return ConfigMutationFeedbackViewModel(
            visible=True,
            symbol="⛔",
            title=f"Yetkilendirme reddedildi — Önceki ayarlar korundu ({code})",
            detail=(
                f"{action_label} yetki kontrolünden geçemedi (polkit / UID sınırı): {reason}. "
                "Önceki backend ayarları değişmeden korundu; işlem otomatik tekrarlanmaz."
            ),
            severity=StatusSeverity.DANGER,
        )

    if code == "CYROWALL-E1003":
        return ConfigMutationFeedbackViewModel(
            visible=True,
            symbol="✕",
            title=f"Geçersiz ayar reddedildi — Önceki ayarlar korundu ({code})",
            detail=(
                f"Backend doğrulaması ayarı reddetti: {reason}. "
                "Önceki ayarlar korundu; lütfen geçerli bir değer girin."
            ),
            severity=StatusSeverity.DANGER,
        )

    return ConfigMutationFeedbackViewModel(
        visible=True,
        symbol="✕",
        title=f"{action_label} uygulanamadı — Önceki ayarlar korundu ({code})",
        detail=(
            f"Hata nedeni: {reason or 'Backend yanıtı alınamadı'}. "
            "Önceki ayarlar korundu; işlem otomatik olarak tekrarlanmaz."
        ),
        severity=StatusSeverity.DANGER,
    )


def build_notification_privacy_view_model(
    snapshot: ConnectionSnapshot,
    *,
    hide_sensitive_paths: bool,
) -> NotificationPrivacyViewModel:
    """Connects backend `cyrowall-agent` & IPC v1 redaction reality with local privacy preference."""
    if not snapshot.has_trusted_status or snapshot.status is None:
        agent_symbol = "?"
        agent_status_text = "Bilinmiyor (daemon bağlantısı yok)"
        agent_severity = StatusSeverity.NEUTRAL
        agent_detail = (
            "cyrowalld erişilebilir olmadığından masaüstü bildirim ajanı (cyrowall-agent) "
            "durumu doğrulanamıyor."
        )
    elif snapshot.status.agent_connected:
        agent_symbol = "✓"
        agent_status_text = "cyrowall-agent bağlı (D-Bus oturum bildirimleri aktif)"
        agent_severity = (
            StatusSeverity.WARNING
            if snapshot.state is ConnectionState.STALE_DATA
            else StatusSeverity.HEALTHY
        )
        agent_detail = (
            "cyrowall-agent yalnızca redakte edilmiş özet bildirimleri alır "
            "(poll_notifications, IPC v1)."
        )
    else:
        agent_symbol = "⚠"
        agent_status_text = "cyrowall-agent bağlı değil (yalnızca GUI/CLI içi bildirimler)"
        agent_severity = StatusSeverity.WARNING
        agent_detail = (
            "Masaüstü D-Bus bildirim ajanı çevrimdışı; cyrowalld koruması ve GUI üst bildirim "
            "şeridi bağımsız olarak çalışmaya devam eder."
        )

    privacy_mask_summary = (
        "Açık — Uyarılar ekranında korunan kök etiketleri maskelenir (Önerilen)."
        if hide_sensitive_paths
        else "Kapalı — Uyarılar ekranında backend'in döndürdüğü redakte kök etiketleri gösterilir."
    )

    return NotificationPrivacyViewModel(
        agent_symbol=agent_symbol,
        agent_status_text=agent_status_text,
        agent_severity=agent_severity,
        agent_detail=agent_detail,
        redaction_summary=(
            "Backend zorunlu redaksiyonu aktif (DH-01..DH-05): Tam dosya yolları ve dosya içerikleri "
            "IPC v1 üzerinden GUI'ye hiçbir zaman gönderilmez; hassas inceleme yalnızca root CLI "
            "(`cyrowallctl incident show <id> --sensitive`) içindir."
        ),
        critical_alert_policy=(
            "Kritik güvenlik uyarıları (süreç askıya alma, self-SIGCONT kaçışı, daemon yeniden başlama) "
            "backend politikası gereği susturulamaz (`suppressible = false`)."
        ),
        privacy_mask_summary=privacy_mask_summary,
        config_authority_note=(
            "Tek konfigürasyon otoritesi `cyrowalld` (schema_version = 1). "
            "Görünüm ve maskeleme tercihleri yerel oturum içindir; ikinci bir daemon config dosyası üretilmez."
        ),
    )


def build_protection_page_view_model(
    snapshot: ConnectionSnapshot,
    *,
    action_in_flight_kind: str | None = None,
    action_in_flight_target: str | None = None,
    last_outcome: ConfigMutationOutcome | None = None,
) -> ProtectionPageViewModel:
    """Converts immutable `ConnectionSnapshot` + action state into `ProtectionPageViewModel`."""
    state = snapshot.state
    is_live = state in (
        ConnectionState.CONNECTED_HEALTHY,
        ConnectionState.CONNECTED_DEGRADED,
    )
    action_in_flight = action_in_flight_kind is not None

    action_flight_labels = {
        "mode_change": "Koruma modu değişikliği (polkit onayı / backend doğrulaması) sürüyor…",
        "protect_root": "Korunan klasör ekleme (polkit onayı / backend doğrulaması) sürüyor…",
        "unprotect_root": "Korunan klasör kaldırma (polkit onayı / backend doğrulaması) sürüyor…",
    }
    in_flight_text = ""
    if action_in_flight_kind is not None:
        base_txt = action_flight_labels.get(action_in_flight_kind, "Ayar değişikliği uygulanıyor…")
        target_clean = sanitize_plain_text(action_in_flight_target or "", 64)
        in_flight_text = f"{base_txt} ({target_clean})" if target_clean else base_txt

    cli_scope_notes = (
        "Konfigürasyon şeması: cyrowalld `CyroWallConfig (schema_version = 1)` tek otoritedir; GUI ikinci config dosyası oluşturmaz.",
        "Allowlist yönetimi: IPC v1 dışındadır — CLI: `cyrowallctl allowlist list` / `cyrowallctl allowlist propose <id>`.",
        "Canary yönetimi: GUI canary dosyası oluşturmaz/silmez — CLI: `cyrowallctl canary status`.",
        "Değişiklik tutarlılığı: GUI üzerinden yapılan tüm mod/kök değişiklikleri `cyrowallctl status` ile anında tutarlıdır ve backend `PolicyChangeAudit` günlüğüne yazılır.",
    )

    feedback = build_config_mutation_feedback_vm(last_outcome)

    if not snapshot.has_trusted_status or snapshot.status is None:
        if state is ConnectionState.CONNECTING:
            load_state = ScreenLoadState.LOADING
            b_sym = "◌"
            b_title = "Servis bağlantısı kuruluyor — Koruma ayarları bekleniyor…"
            b_detail = "cyrowalld yerel IPC v1 bağlantısı kurulmadan mod veya klasör durumu tahmin edilmez."
            b_sev = StatusSeverity.NEUTRAL
            show_retry = False
            lock_reason = "Bağlantı kurulurken ayar değişiklikleri kilitlidir."
        elif state is ConnectionState.UNAUTHORIZED:
            code = sanitize_plain_text(snapshot.last_error_code or "EACCES", 32)
            load_state = ScreenLoadState.ERROR
            b_sym = "⛔"
            b_title = "Erişim izni yok — Koruma ayarları bilinmiyor"
            b_detail = f"Yerel IPC soketi erişimi reddedildi (kod: {code}). Yetkisiz durumda ayar değişikliği yapılamaz."
            b_sev = StatusSeverity.DANGER
            show_retry = True
            lock_reason = "Soket erişim yetkisi olmadan ayar değişikliği yapılamaz."
        else:
            code = sanitize_plain_text(snapshot.last_error_code or "DISCONNECTED", 32)
            load_state = ScreenLoadState.DISCONNECTED
            b_sym = "✕"
            b_title = "Bağlantı yok — Koruma durumu ve ayarları bilinmiyor"
            b_detail = (
                f"cyrowalld servisine erişilemiyor (kod: {code}). "
                "Bağlantı sağlanana kadar mod, izlenen dizinler ve canary durumu bilinmiyor olarak gösterilir."
            )
            b_sev = StatusSeverity.DANGER
            show_retry = True
            lock_reason = "Daemon bağlantısı olmadan ayar değişikliği yapılamaz."

        return ProtectionPageViewModel(
            heading="⛨ Koruma",
            subtitle="Koruma modu, izlenen dizin kapsamı ve salt-okunur canary durumu (tek otorite: cyrowalld)",
            load_state=load_state,
            state_banner_visible=True,
            state_banner_symbol=b_sym,
            state_banner_title=b_title,
            state_banner_detail=b_detail,
            state_banner_severity=b_sev,
            show_retry_action=show_retry,
            current_mode=None,
            current_mode_symbol="?",
            current_mode_text="Bilinmiyor (bağlantı yok)",
            current_mode_severity=StatusSeverity.NEUTRAL,
            open_suspended_count=0,
            protected_roots_count=0,
            roots=(),
            roots_empty_text="Bağlantı kurulmadığından izlenen dizinler bilinmiyor.",
            canary=CanaryStatusViewModel(
                symbol="?",
                count_text="Bilinmiyor",
                severity=StatusSeverity.NEUTRAL,
                policy_note="Canary dosyaları yalnızca cyrowalld tarafından yönetilir; GUI dosya oluşturmaz veya silmez.",
                cli_hint="CLI denetimi: cyrowallctl canary status",
            ),
            mutations_enabled=False,
            mutation_lock_reason=lock_reason,
            action_in_flight=action_in_flight,
            action_in_flight_text=in_flight_text,
            feedback=feedback,
            cli_scope_notes=cli_scope_notes,
        )

    status = snapshot.status
    mode_opt = _MODE_BY_ENUM[status.mode]
    mutations_enabled = is_live and not action_in_flight

    if state is ConnectionState.STALE_DATA:
        load_state = ScreenLoadState.STALE_DATA
        banner_visible = True
        b_sym = "◷"
        b_title = "Bayat veri — Ayar değişiklikleri geçici olarak kilitli"
        b_detail = (
            "Son backend yoklaması başarısız oldu. Güncel bağlantı doğrulanana kadar "
            "mod ve korunan klasör değişiklikleri devre dışıdır."
        )
        b_sev = StatusSeverity.WARNING
        show_retry = True
        lock_reason = "Bayat veri durumunda ayar değişikliği yapılamaz; önce Yenile'ye basın."
    elif state is ConnectionState.CONNECTED_DEGRADED:
        load_state = ScreenLoadState.READY if status.protected_root_labels else ScreenLoadState.EMPTY
        banner_visible = True
        b_sym = "⚠"
        b_title = "Servis bozulmuş durumda (Degraded)"
        reasons = ", ".join(sanitize_plain_text(r, 96) for r in status.degraded_reasons[:3])
        b_detail = reasons if reasons else "cyrowalld kısıtlı veya kurtarma bekleyen durumda çalışıyor."
        b_sev = StatusSeverity.DEGRADED
        show_retry = False
        lock_reason = in_flight_text if action_in_flight else ""
    else:
        load_state = ScreenLoadState.READY if status.protected_root_labels else ScreenLoadState.EMPTY
        banner_visible = False
        b_sym = ""
        b_title = ""
        b_detail = ""
        b_sev = StatusSeverity.HEALTHY
        show_retry = False
        lock_reason = in_flight_text if action_in_flight else ""

    mode_severity = (
        StatusSeverity.WARNING
        if state is ConnectionState.STALE_DATA or status.mode is OperationModeWire.OFF
        else (
            StatusSeverity.NEUTRAL
            if status.mode is OperationModeWire.OBSERVE
            else StatusSeverity.HEALTHY
        )
    )
    mode_text = (
        f"{status.mode.value} — {mode_opt.title.split('—', 1)[-1].strip()}"
        + (" (bayat)" if state is ConnectionState.STALE_DATA else "")
    )

    roots = tuple(
        ProtectedRootRowViewModel(
            label=sanitize_plain_text(lbl, MAX_IPC_LABEL_BYTES),
            status_symbol="◷" if state is ConnectionState.STALE_DATA else "✓",
            status_text="Bayat" if state is ConnectionState.STALE_DATA else "Aktif (izleniyor)",
            can_remove=mutations_enabled,
        )
        for lbl in status.protected_root_labels
    )

    if status.active_canaries_count > 0:
        canary_vm = CanaryStatusViewModel(
            symbol="✓" if is_live else "◷",
            count_text=f"{status.active_canaries_count} aktif canary",
            severity=StatusSeverity.HEALTHY if is_live else StatusSeverity.WARNING,
            policy_note=(
                "Salt-okunur görünüm: Canary dosyaları yalnızca cyrowalld tarafından oluşturulur, "
                "doğrulanır ve yönetilir; GUI hiçbir canary dosyası oluşturmaz veya silmez."
            ),
            cli_hint="Ayrıntılı durum için CLI: cyrowallctl canary status",
        )
    else:
        canary_vm = CanaryStatusViewModel(
            symbol="○",
            count_text="0 aktif canary (devre dışı veya korunan kök yok)",
            severity=StatusSeverity.NEUTRAL,
            policy_note=(
                "Salt-okunur görünüm: Canary etkinleştirme/yapılandırma backend config ve CLI "
                "kapsamındadır; GUI canary dosyası oluşturmaz veya silmez."
            ),
            cli_hint="CLI denetimi: cyrowallctl canary status",
        )

    return ProtectionPageViewModel(
        heading="⛨ Koruma",
        subtitle="Koruma modu, izlenen dizin kapsamı ve salt-okunur canary durumu (tek otorite: cyrowalld)",
        load_state=load_state,
        state_banner_visible=banner_visible,
        state_banner_symbol=b_sym,
        state_banner_title=b_title,
        state_banner_detail=b_detail,
        state_banner_severity=b_sev,
        show_retry_action=show_retry,
        current_mode=status.mode,
        current_mode_symbol=mode_opt.symbol,
        current_mode_text=mode_text,
        current_mode_severity=mode_severity,
        open_suspended_count=status.open_suspended_count,
        protected_roots_count=status.protected_roots_count,
        roots=roots,
        roots_empty_text=(
            "Henüz korunan klasör eklenmemiş. Varsayılan olarak CyroWall hiçbir kullanıcı dizinini "
            "izlemez; açık onayınızla '+ Klasör Ekle (polkit)' üzerinden ekleyebilirsiniz."
        ),
        canary=canary_vm,
        mutations_enabled=mutations_enabled,
        mutation_lock_reason=lock_reason,
        action_in_flight=action_in_flight,
        action_in_flight_text=in_flight_text,
        feedback=feedback,
        cli_scope_notes=cli_scope_notes,
    )
