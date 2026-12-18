//! Accessible bilingual (`tr`/`en`) notification formatting, status rendering, and bounded
//! repeat-rate limiting (`Faz 10`, `ADR-003`, `DH-04`).

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use cyrowall_events::{
    AttributionConfidence, IpcResponse, NotificationKindWire, NotificationUrgencyWire,
    OperationModeWire, RedactedNotificationEvent, ServiceHealth, sanitize_untrusted_text,
};
use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;

/// Maximum distinct notification deduplication keys tracked in memory (`SR-DOS-01`).
pub const MAX_NOTIFICATION_KEYS: usize = 64;

/// Default cooldown (seconds) before repeating an identical suppressible incident notification.
pub const DEFAULT_SAME_INCIDENT_COOLDOWN_SECS: u64 = 30;

/// Short deduplication cooldown (seconds) for critical non-suppressible alerts (e.g. self-SIGCONT).
pub const DEFAULT_CRITICAL_DEDUP_SECS: u64 = 5;

/// Maximum suppressible notifications emitted within a 60-second burst window.
pub const DEFAULT_MAX_NOTIFICATIONS_PER_MINUTE: u32 = 6;

/// Supported user-facing UI/CLI languages (`Faz 10`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    Tr,
    En,
}

impl Locale {
    /// Parses `"tr"` / `"tr_TR"` / `"en"` / `"en_US"` prefixes; defaults to `En` for unknown locales.
    pub fn parse_tag(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("tr") {
            Self::Tr
        } else {
            Self::En
        }
    }

    /// Detects locale from `CYROWALL_LANG`, `LC_ALL`, or `LANG` environment variables.
    pub fn from_env() -> Self {
        for var in ["CYROWALL_LANG", "LC_ALL", "LANG"] {
            if let Ok(val) = std::env::var(var)
                && !val.trim().is_empty()
            {
                return Self::parse_tag(&val);
            }
        }
        Self::En
    }

    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Tr => "tr",
            Self::En => "en",
        }
    }
}

/// Interactive button exposed on a freedesktop D-Bus desktop notification.
///
/// Clicking an action NEVER directly runs `SIGCONT` without verified identity and confirmation;
/// it opens or prints the safe CLI inspection/confirmation workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAction {
    pub id: String,
    pub label: String,
}

/// Ready-to-dispatch freedesktop D-Bus (`org.freedesktop.Notifications`) payload (`DH-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotification {
    pub app_name: String,
    pub replaces_id: u32,
    pub app_icon: String,
    pub summary: String,
    pub body: String,
    pub urgency: NotificationUrgencyWire,
    pub category: String,
    pub resident: bool,
    pub expire_timeout_ms: i32,
    pub actions: Vec<NotificationAction>,
}

/// Escapes XML/HTML markup metacharacters and strips control chars so KDE Plasma / GNOME
/// notification servers cannot interpret untrusted process names as rich markup.
pub fn escape_dbus_markup_safe(raw: &str, max_len: usize) -> String {
    let clean = sanitize_untrusted_text(raw, max_len);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn confidence_label(conf: AttributionConfidence, locale: Locale) -> &'static str {
    match (conf, locale) {
        (AttributionConfidence::High, Locale::Tr) => "yüksek",
        (AttributionConfidence::Medium, Locale::Tr) => "orta",
        (AttributionConfidence::Low, Locale::Tr) => "düşük",
        (AttributionConfidence::Unknown, Locale::Tr) => "bilinmiyor",
        (AttributionConfidence::High, Locale::En) => "high",
        (AttributionConfidence::Medium, Locale::En) => "medium",
        (AttributionConfidence::Low, Locale::En) => "low",
        (AttributionConfidence::Unknown, Locale::En) => "unknown",
    }
}

/// Formats a redacted IPC notification event into an accessible, markup-safe desktop notification
/// showing process name, risk level, confidence, reasons, and safe CLI actions (zero full paths).
pub fn format_notification(
    event: &RedactedNotificationEvent,
    locale: Locale,
) -> DesktopNotification {
    let proc_name = escape_dbus_markup_safe(&event.process_comm_sanitized, 64);
    let root_label = escape_dbus_markup_safe(&event.protected_root_label, 64);
    let risk = escape_dbus_markup_safe(&event.risk_level, 32);
    let conf = confidence_label(event.confidence, locale);
    let inc_id = event
        .incident_id
        .as_deref()
        .map(|id| escape_dbus_markup_safe(id, 64));

    let (summary, app_icon, category, resident, expire_timeout_ms) = match (event.kind, locale) {
        (NotificationKindWire::ProcessSuspended, Locale::Tr) => (
            format!("[KRİTİK] CyroWall: Süreç askıya alındı ({proc_name})"),
            "security-high",
            "security.alert",
            true,
            0,
        ),
        (NotificationKindWire::ProcessSuspended, Locale::En) => (
            format!("[CRITICAL] CyroWall: Process suspended ({proc_name})"),
            "security-high",
            "security.alert",
            true,
            0,
        ),
        (NotificationKindWire::SelfSigcontEvasion, Locale::Tr) => (
            format!("[KRİTİK] CyroWall: Askıdaki süreç dışarıdan devam ettirildi ({proc_name})"),
            "security-high",
            "security.alert",
            true,
            0,
        ),
        (NotificationKindWire::SelfSigcontEvasion, Locale::En) => (
            format!("[CRITICAL] CyroWall: Suspended process resumed externally ({proc_name})"),
            "security-high",
            "security.alert",
            true,
            0,
        ),
        (NotificationKindWire::AlertOnly, Locale::Tr) => (
            format!("[UYARI] CyroWall: Şüpheli etkinlik tespit edildi ({proc_name})"),
            "security-medium",
            "security.alert",
            false,
            10_000,
        ),
        (NotificationKindWire::AlertOnly, Locale::En) => (
            format!("[ALERT] CyroWall: Suspicious activity detected ({proc_name})"),
            "security-medium",
            "security.alert",
            false,
            10_000,
        ),
        (NotificationKindWire::QueueDegraded, Locale::Tr) => (
            "[UYARI] CyroWall: Olay kuyruğu taşması — güvenli ALERT_ONLY moduna geçildi".to_owned(),
            "security-low",
            "security.notice",
            true,
            0,
        ),
        (NotificationKindWire::QueueDegraded, Locale::En) => (
            "[WARNING] CyroWall: Event queue overflow — downgraded safely to ALERT_ONLY".to_owned(),
            "security-low",
            "security.notice",
            true,
            0,
        ),
        (NotificationKindWire::DaemonRestarted, Locale::Tr) => (
            "[BİLGİ] CyroWall servisi yeniden başladı — askıdaki süreçleri kontrol edin".to_owned(),
            "security-medium",
            "security.notice",
            true,
            0,
        ),
        (NotificationKindWire::DaemonRestarted, Locale::En) => (
            "[INFO] CyroWall service restarted — review suspended processes".to_owned(),
            "security-medium",
            "security.notice",
            true,
            0,
        ),
        (NotificationKindWire::ProtectionDisabled, Locale::Tr) => (
            "[BİLGİ] CyroWall koruması kapatıldı (OFF)".to_owned(),
            "security-low",
            "security.notice",
            false,
            8_000,
        ),
        (NotificationKindWire::ProtectionDisabled, Locale::En) => (
            "[INFO] CyroWall protection disabled (OFF)".to_owned(),
            "security-low",
            "security.notice",
            false,
            8_000,
        ),
        (NotificationKindWire::SnapshotNotice, Locale::Tr) => (
            "[BİLGİ] CyroWall snapshot bildirimi (yedek değildir)".to_owned(),
            "security-medium",
            "security.notice",
            false,
            8_000,
        ),
        (NotificationKindWire::SnapshotNotice, Locale::En) => (
            "[INFO] CyroWall snapshot notice (not a backup)".to_owned(),
            "security-medium",
            "security.notice",
            false,
            8_000,
        ),
    };

    let reasons_line = if event.reasons.is_empty() {
        match locale {
            Locale::Tr => "belirtilmedi".to_owned(),
            Locale::En => "none reported".to_owned(),
        }
    } else {
        event
            .reasons
            .iter()
            .take(4)
            .map(|r| escape_dbus_markup_safe(r, 96))
            .collect::<Vec<_>>()
            .join("; ")
    };

    let safe_cmd_hint = match (&inc_id, event.kind, locale) {
        (Some(id), NotificationKindWire::ProcessSuspended, Locale::Tr) => format!(
            "İncele: cyrowallctl incident show {id}\nGüvenli devam: cyrowallctl resume {id} --confirm\nYanlış pozitif: cyrowallctl false-positive {id}"
        ),
        (Some(id), NotificationKindWire::ProcessSuspended, Locale::En) => format!(
            "Inspect: cyrowallctl incident show {id}\nSafe resume: cyrowallctl resume {id} --confirm\nFalse positive: cyrowallctl false-positive {id}"
        ),
        (Some(id), _, Locale::Tr) => format!(
            "İncele: cyrowallctl incident show {id}\nYanlış pozitif: cyrowallctl false-positive {id}"
        ),
        (Some(id), _, Locale::En) => format!(
            "Inspect: cyrowallctl incident show {id}\nFalse positive: cyrowallctl false-positive {id}"
        ),
        (None, _, Locale::Tr) => {
            "Durum: cyrowallctl status | Acil kurtarma: sudo cyrowallctl emergency-status"
                .to_owned()
        }
        (None, _, Locale::En) => {
            "Status: cyrowallctl status | Emergency recovery: sudo cyrowallctl emergency-status"
                .to_owned()
        }
    };

    let body = match locale {
        Locale::Tr => format!(
            "Süreç: {proc_name} | Risk: {risk} | Güven: {conf}\nAlan: {root_label} ({} dosya)\nNedenler: {reasons_line}\n{safe_cmd_hint}",
            event.affected_file_count
        ),
        Locale::En => format!(
            "Process: {proc_name} | Risk: {risk} | Confidence: {conf}\nScope: {root_label} ({} files)\nReasons: {reasons_line}\n{safe_cmd_hint}",
            event.affected_file_count
        ),
    };

    let mut actions = Vec::new();
    for act in &event.safe_actions {
        let label = match (act.as_str(), locale) {
            ("inspect", Locale::Tr) => "Olayı İncele",
            ("inspect", Locale::En) => "Inspect Incident",
            ("resume", Locale::Tr) => "Güvenli Devam Rehberi",
            ("resume", Locale::En) => "Safe Resume Guide",
            ("false_positive", Locale::Tr) => "Yanlış Pozitif Bildir",
            ("false_positive", Locale::En) => "Report False Positive",
            ("status", Locale::Tr) => "Durumu Gör",
            ("status", Locale::En) => "View Status",
            _ => continue,
        };
        actions.push(NotificationAction {
            id: act.clone(),
            label: label.to_owned(),
        });
    }

    DesktopNotification {
        app_name: "CyroWall".to_owned(),
        replaces_id: 0,
        app_icon: app_icon.to_owned(),
        summary,
        body,
        urgency: event.urgency,
        category: category.to_owned(),
        resident,
        expire_timeout_ms,
        actions,
    }
}

/// Decision returned by [`NotificationRateLimiter::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationDeliveryDecision {
    Deliver,
    SuppressedDuplicate,
    SuppressedBurstLimit,
}

/// Bounded repeat-rate limiter and deduplicator for desktop notifications (`Faz 10`).
#[derive(Debug, Clone)]
pub struct NotificationRateLimiter {
    same_incident_cooldown: Duration,
    critical_dedup_cooldown: Duration,
    max_suppressible_per_minute: u32,
    burst_window_start: Instant,
    burst_count: u32,
    last_sent_by_key: HashMap<String, Instant>,
    pub suppressed_total: u64,
}

impl NotificationRateLimiter {
    pub fn new(
        same_incident_cooldown: Duration,
        critical_dedup_cooldown: Duration,
        max_suppressible_per_minute: u32,
        now: Instant,
    ) -> Self {
        Self {
            same_incident_cooldown,
            critical_dedup_cooldown,
            max_suppressible_per_minute: max_suppressible_per_minute.max(1),
            burst_window_start: now,
            burst_count: 0,
            last_sent_by_key: HashMap::new(),
            suppressed_total: 0,
        }
    }

    /// Evaluates whether `event` should be dispatched or rate-limited at monotonic `now`.
    pub fn evaluate(
        &mut self,
        event: &RedactedNotificationEvent,
        now: Instant,
    ) -> NotificationDeliveryDecision {
        let key = format!(
            "{:?}:{}",
            event.kind,
            event.incident_id.as_deref().unwrap_or("global")
        );
        let cooldown = if event.suppressible {
            self.same_incident_cooldown
        } else {
            self.critical_dedup_cooldown
        };

        if let Some(prev) = self.last_sent_by_key.get(&key)
            && now.duration_since(*prev) < cooldown
        {
            self.suppressed_total = self.suppressed_total.saturating_add(1);
            return NotificationDeliveryDecision::SuppressedDuplicate;
        }

        if event.suppressible {
            if now.duration_since(self.burst_window_start) >= Duration::from_secs(60) {
                self.burst_window_start = now;
                self.burst_count = 0;
            }
            if self.burst_count >= self.max_suppressible_per_minute {
                self.suppressed_total = self.suppressed_total.saturating_add(1);
                return NotificationDeliveryDecision::SuppressedBurstLimit;
            }
            self.burst_count = self.burst_count.saturating_add(1);
        }

        if self.last_sent_by_key.len() >= MAX_NOTIFICATION_KEYS
            && !self.last_sent_by_key.contains_key(&key)
        {
            self.last_sent_by_key
                .retain(|_, ts| now.duration_since(*ts) < self.same_incident_cooldown);
            if self.last_sent_by_key.len() >= MAX_NOTIFICATION_KEYS
                && let Some(oldest_key) = self
                    .last_sent_by_key
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
            {
                self.last_sent_by_key.remove(&oldest_key);
            }
        }
        self.last_sent_by_key.insert(key, now);
        NotificationDeliveryDecision::Deliver
    }
}

/// Renders a localized, accessible status summary clearly communicating active protection mode,
/// protected scope labels, unresolved/suspended counts, and CLI emergency recovery guidance.
pub fn format_status_summary(resp: &IpcResponse, locale: Locale) -> Result<String, CyroWallError> {
    let IpcResponse::Status {
        mode,
        health,
        protected_roots_count,
        open_suspended_count,
        dropped_events_total,
        ebpf_active,
        ebpf_dropped_total,
        kernel_overflow_total,
        userspace_dropped_total,
        permission_timeouts_total,
        ignore_excluded_total,
        privilege_degraded,
        restart_recovery_pending,
        active_canaries_count,
        degraded_reasons,
        protected_root_labels,
        unresolved_incidents_count,
        agent_connected,
    } = resp
    else {
        return Err(CyroWallError::ConfigParse(format!(
            "expected IPC Status response, got {resp:?}"
        )));
    };

    let mode_banner = match (mode, locale) {
        (OperationModeWire::Off, Locale::Tr) => "OFF (Koruma kapalı — süreç durdurulmaz)",
        (OperationModeWire::Observe, Locale::Tr) => "OBSERVE (Salt gözlem — süreç durdurulmaz)",
        (OperationModeWire::AlertOnly, Locale::Tr) => {
            "ALERT_ONLY (Varsayılan güvenli mod — yalnızca uyarı, süreç durdurulmaz)"
        }
        (OperationModeWire::Suspend, Locale::Tr) => {
            "SUSPEND (Müdahale ETKİN — doğrulanmış yüksek riskli süreçler askıya alınabilir)"
        }
        (OperationModeWire::Off, Locale::En) => "OFF (Protection disabled — no suspension)",
        (OperationModeWire::Observe, Locale::En) => "OBSERVE (Observe-only — no suspension)",
        (OperationModeWire::AlertOnly, Locale::En) => {
            "ALERT_ONLY (Safe default — alerts only, no automatic process suspension)"
        }
        (OperationModeWire::Suspend, Locale::En) => {
            "SUSPEND (Active enforcement — verified high-risk processes may be suspended)"
        }
    };

    let health_label = match (health, locale) {
        (ServiceHealth::Healthy, Locale::Tr) => "SAĞLIKLI",
        (ServiceHealth::Degraded, Locale::Tr) => "DÜŞÜRÜLMÜŞ (DEGRADED)",
        (ServiceHealth::ObserveFallback, Locale::Tr) => "SALT-GÖZLEM FALLBACK",
        (ServiceHealth::Healthy, Locale::En) => "HEALTHY",
        (ServiceHealth::Degraded, Locale::En) => "DEGRADED",
        (ServiceHealth::ObserveFallback, Locale::En) => "OBSERVE_FALLBACK",
    };

    let roots_text = if protected_root_labels.is_empty() {
        match locale {
            Locale::Tr => {
                "Yok (henüz dizin seçilmedi — eklemek için: cyrowallctl protect <dizin> --label <ad> --confirm)"
                    .to_owned()
            }
            Locale::En => {
                "None (no directories selected — add via: cyrowallctl protect <dir> --label <name> --confirm)"
                    .to_owned()
            }
        }
    } else {
        protected_root_labels.join(", ")
    };

    let mut out = match locale {
        Locale::Tr => format!(
            "CyroWall Durumu\n\
             - Mod: {mode_banner}\n\
             - Sağlık: {health_label}\n\
             - Koruma alanları ({protected_roots_count}): {roots_text}\n\
             - Aktif canary: {active_canaries_count} | eBPF telemetri: {ebpf_active} | Masaüstü ajanı bağlı: {agent_connected}\n\
             - Askıda süreçler: {open_suspended_count} | Çözülmemiş olaylar: {unresolved_incidents_count}\n\
             - Düşen olaylar: toplam={dropped_events_total} (kernel_overflow={kernel_overflow_total}, userspace={userspace_dropped_total}, ebpf={ebpf_dropped_total}, perm_timeout={permission_timeouts_total}, excluded={ignore_excluded_total})\n\
             - Bayraklar: privilege_degraded={privilege_degraded}, restart_recovery_pending={restart_recovery_pending}"
        ),
        Locale::En => format!(
            "CyroWall Status\n\
             - Mode: {mode_banner}\n\
             - Health: {health_label}\n\
             - Protected scopes ({protected_roots_count}): {roots_text}\n\
             - Active canaries: {active_canaries_count} | eBPF telemetry: {ebpf_active} | Desktop agent connected: {agent_connected}\n\
             - Open suspended processes: {open_suspended_count} | Unresolved incidents: {unresolved_incidents_count}\n\
             - Dropped events: total={dropped_events_total} (kernel_overflow={kernel_overflow_total}, userspace={userspace_dropped_total}, ebpf={ebpf_dropped_total}, perm_timeout={permission_timeouts_total}, excluded={ignore_excluded_total})\n\
             - Flags: privilege_degraded={privilege_degraded}, restart_recovery_pending={restart_recovery_pending}"
        ),
    };

    if !degraded_reasons.is_empty() {
        out.push_str(match locale {
            Locale::Tr => "\n- Düşürülmüş durum nedenleri:",
            Locale::En => "\n- Degraded reasons:",
        });
        for reason in degraded_reasons {
            out.push_str("\n  * ");
            out.push_str(reason);
        }
    }

    if *open_suspended_count > 0 || *unresolved_incidents_count > 0 {
        out.push_str(match locale {
            Locale::Tr => {
                "\n[Eylem Gerekli] Açık askıya alınmış süreç veya çözülmemiş olay var:\n\
                 - İncele: cyrowallctl incident list --open-only\n\
                 - Güvenli devam: cyrowallctl resume <incident-id> --confirm\n\
                 - Daemon kapalıysa: sudo cyrowallctl emergency-status"
            }
            Locale::En => {
                "\n[Action Required] Open suspended processes or unresolved incidents present:\n\
                 - Inspect: cyrowallctl incident list --open-only\n\
                 - Safe resume: cyrowallctl resume <incident-id> --confirm\n\
                 - If daemon is offline: sudo cyrowallctl emergency-status"
            }
        });
    }

    Ok(out)
}

/// Clear CLI recovery guidance shown when `cyrowalld` or `cyrowall-agent` is offline.
pub fn format_daemon_offline_guidance(locale: Locale, socket_path: &Path) -> String {
    match locale {
        Locale::Tr => format!(
            "[UYARI] CyroWall servisine yerel IPC soketi üzerinden ulaşılamadı ({}).\n\
             Daemon veya masaüstü ajanı kapalıyken askıda kalmış süreçleri denetlemek ve kurtarmak için:\n\
             1. sudo cyrowallctl emergency-status\n\
             2. Süreç kimliğini ve sahipliğini doğruladıktan sonra: sudo cyrowallctl emergency-resume <incident-id> --confirm",
            socket_path.display()
        ),
        Locale::En => format!(
            "[WARNING] CyroWall daemon is unreachable over local IPC socket ({}).\n\
             To inspect and recover any suspended processes while the daemon or desktop agent is offline:\n\
             1. sudo cyrowallctl emergency-status\n\
             2. After verifying process identity and ownership: sudo cyrowallctl emergency-resume <incident-id> --confirm",
            socket_path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(kind: NotificationKindWire, suppressible: bool) -> RedactedNotificationEvent {
        RedactedNotificationEvent {
            seq: 1,
            wall_time_ms: 1_765_000_000_000,
            kind,
            urgency: NotificationUrgencyWire::Critical,
            suppressible,
            incident_id: Some("inc-42".to_owned()),
            process_comm_sanitized: "evil<b>proc</b>".to_owned(),
            risk_level: "CRITICAL".to_owned(),
            confidence: AttributionConfidence::High,
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 14,
            reasons: vec!["canary_modified".to_owned(), "high_rename_rate".to_owned()],
            safe_actions: vec![
                "inspect".to_owned(),
                "resume".to_owned(),
                "false_positive".to_owned(),
            ],
        }
    }

    #[test]
    fn notification_escapes_markup_and_supports_tr_and_en() {
        let ev = sample_event(NotificationKindWire::ProcessSuspended, false);
        let tr = format_notification(&ev, Locale::Tr);
        assert!(tr.summary.contains("[KRİTİK]"));
        assert!(tr.summary.contains("evil&lt;b&gt;proc&lt;/b&gt;"));
        assert!(tr.body.contains("cyrowallctl resume inc-42 --confirm"));
        assert!(tr.resident);
        assert_eq!(tr.actions.len(), 3);

        let en = format_notification(&ev, Locale::En);
        assert!(en.summary.contains("[CRITICAL]"));
        assert!(en.body.contains("Confidence: high"));
    }

    #[test]
    fn rate_limiter_deduplicates_and_preserves_critical_bypass() {
        let base = Instant::now();
        let mut limiter =
            NotificationRateLimiter::new(Duration::from_secs(30), Duration::from_secs(5), 2, base);

        let mut alert = sample_event(NotificationKindWire::AlertOnly, true);
        assert_eq!(
            limiter.evaluate(&alert, base),
            NotificationDeliveryDecision::Deliver
        );
        // Immediate repeat for same incident suppressed.
        assert_eq!(
            limiter.evaluate(&alert, base + Duration::from_secs(10)),
            NotificationDeliveryDecision::SuppressedDuplicate
        );

        // Second distinct suppressible incident passes, third hits burst cap (2/min).
        alert.incident_id = Some("inc-43".to_owned());
        assert_eq!(
            limiter.evaluate(&alert, base + Duration::from_secs(11)),
            NotificationDeliveryDecision::Deliver
        );
        alert.incident_id = Some("inc-44".to_owned());
        assert_eq!(
            limiter.evaluate(&alert, base + Duration::from_secs(12)),
            NotificationDeliveryDecision::SuppressedBurstLimit
        );

        // Non-suppressible critical event still bypasses normal burst cap.
        let crit = sample_event(NotificationKindWire::SelfSigcontEvasion, false);
        assert_eq!(
            limiter.evaluate(&crit, base + Duration::from_secs(12)),
            NotificationDeliveryDecision::Deliver
        );
        assert_eq!(
            limiter.evaluate(&crit, base + Duration::from_secs(14)),
            NotificationDeliveryDecision::SuppressedDuplicate
        );
    }
}
