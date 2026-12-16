//! User experience domain module (`Faz 10`): bilingual (`tr`/`en`) accessible formatting,
//! redacted desktop notification builder & repeat rate limiting, evidence-based allowlist
//! suggestions, and PII-free redacted diagnostic report export (Phase 14 template compatible).

pub mod notify;
pub mod report;

pub use notify::{
    DEFAULT_CRITICAL_DEDUP_SECS, DEFAULT_MAX_NOTIFICATIONS_PER_MINUTE,
    DEFAULT_SAME_INCIDENT_COOLDOWN_SECS, DesktopNotification, Locale, MAX_NOTIFICATION_KEYS,
    NotificationAction, NotificationDeliveryDecision, NotificationRateLimiter,
    escape_dbus_markup_safe, format_daemon_offline_guidance, format_notification,
    format_status_summary,
};
pub use report::{
    AllowlistSuggestion, EXPORT_REPORT_SCHEMA_VERSION, ExportEnvironmentSummary,
    ExportPolicySummary, ExportPrivacyAttestation, ExportedDiagnosticReport,
    MAX_EXPORTED_INCIDENTS, Phase14TemplateSections, build_redacted_export_report,
    suggest_allowlist_for_incident,
};
