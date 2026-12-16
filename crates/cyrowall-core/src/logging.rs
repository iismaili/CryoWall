//! Structured logging initialization and redacted audit log records (`DH-04`, `SR-STORE-04`).
//!
//! Default operational logs NEVER include file contents, full filesystem paths, or raw command lines.

use cyrowall_events::{
    AttributionConfidence, EventEnvelope, redact_path_for_display, sanitize_untrusted_text,
};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

use crate::config::LogFormat;

/// Redacted operational/audit log projection of an event (`DH-04`).
///
/// Enforces data minimization at the type level: full paths, file names, file contents,
/// and raw `cmdline` fields do not exist on this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedAuditRecord {
    pub schema_version: u16,
    pub sequence_id: u64,
    pub monotonic_ns: u64,
    pub wall_time_ms: u64,
    pub source: &'static str,
    pub kind: &'static str,
    pub redacted_root: String,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub sanitized_comm: Option<String>,
    pub confidence: AttributionConfidence,
    pub is_canary: bool,
    pub canary_id: Option<String>,
    pub dropped_before: u64,
}

impl RedactedAuditRecord {
    /// Builds a redacted operational log record from a validated [`EventEnvelope`].
    pub fn from_envelope(envelope: &EventEnvelope) -> Self {
        let ev = &envelope.event;
        let (pid, uid, sanitized_comm, confidence) = match &ev.process {
            Some(proc_id) => (
                Some(proc_id.pid),
                Some(proc_id.uid),
                Some(sanitize_untrusted_text(&proc_id.untrusted_comm, 64)),
                proc_id.confidence,
            ),
            None => (None, None, None, AttributionConfidence::Unknown),
        };

        let source = match ev.source {
            cyrowall_events::EventSource::FanotifyNotify => "fanotify_notify",
            cyrowall_events::EventSource::FanotifyPerm => "fanotify_perm",
            cyrowall_events::EventSource::EbpfTelemetry => "ebpf_telemetry",
            cyrowall_events::EventSource::SyntheticTest => "synthetic_test",
        };

        let kind = match ev.kind {
            cyrowall_events::EventKind::CloseWrite => "close_write",
            cyrowall_events::EventKind::Modify => "modify",
            cyrowall_events::EventKind::Create => "create",
            cyrowall_events::EventKind::Delete => "delete",
            cyrowall_events::EventKind::MovedFrom => "moved_from",
            cyrowall_events::EventKind::MovedTo => "moved_to",
            cyrowall_events::EventKind::OpenPerm => "open_perm",
            cyrowall_events::EventKind::ReadAccess => "read_access",
            cyrowall_events::EventKind::QueueOverflow => "queue_overflow",
            cyrowall_events::EventKind::CanaryTouched => "canary_touched",
            cyrowall_events::EventKind::ProcessFork => "process_fork",
            cyrowall_events::EventKind::ProcessExec => "process_exec",
            cyrowall_events::EventKind::ProcessExit => "process_exit",
            cyrowall_events::EventKind::NetworkConnect => "network_connect",
        };

        Self {
            schema_version: envelope.schema_version,
            sequence_id: envelope.sequence_id,
            monotonic_ns: ev.monotonic_ns,
            wall_time_ms: ev.wall_time_ms,
            source,
            kind,
            redacted_root: redact_path_for_display(Some(&ev.protected_root_label)),
            pid,
            uid,
            sanitized_comm,
            confidence,
            is_canary: ev.is_canary,
            canary_id: ev.canary_id.clone(),
            dropped_before: ev.dropped_before,
        }
    }

    /// Emits this redacted record to the active `tracing` subscriber.
    pub fn emit_info(&self) {
        tracing::info!(
            target: "cyrowall::audit",
            schema_version = self.schema_version,
            sequence_id = self.sequence_id,
            source = self.source,
            kind = self.kind,
            redacted_root = %self.redacted_root,
            pid = ?self.pid,
            uid = ?self.uid,
            sanitized_comm = ?self.sanitized_comm,
            confidence = ?self.confidence,
            is_canary = self.is_canary,
            canary_id = ?self.canary_id,
            dropped_before = self.dropped_before,
            "normalized_event"
        );
    }
}

/// Initializes structured `tracing` logging (`JSON` by default, no ANSI injection).
///
/// Safe to call multiple times; subsequent calls are ignored cleanly.
pub fn init_structured_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let _ = match format {
        LogFormat::Json => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(false)
            .with_span_list(false)
            .try_init(),
        LogFormat::Compact => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .compact()
            .with_ansi(false)
            .try_init(),
    };
}
