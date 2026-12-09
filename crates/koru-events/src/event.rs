//! Versioned, fixed-field filesystem and process telemetry event schemas (`DH-01`, `SR-ATTR-01`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sanitize::{redact_path_for_display, sanitize_untrusted_text};

/// Current wire and storage schema version for KORU events.
pub const EVENT_SCHEMA_VERSION: u16 = 1;

/// Maximum serialized JSON payload accepted by `EventEnvelope::from_json_bytes`.
pub const MAX_EVENT_JSON_BYTES: usize = 8192;

/// Maximum length of an untrusted process `comm` field.
pub const MAX_COMM_BYTES: usize = 64;

/// Maximum length of a root-only path string carried inside an event record.
pub const MAX_PATH_BYTES: usize = 4096;

/// Maximum length of a protected root label (e.g., `Documents`).
pub const MAX_ROOT_LABEL_BYTES: usize = 64;

/// Errors produced when parsing or validating an event record.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EventError {
    #[error("event payload exceeds maximum allowed size of {max} bytes (got {actual})")]
    PayloadTooLarge { actual: usize, max: usize },

    #[error("unsupported event schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: u16, expected: u16 },

    #[error("invalid event JSON: {0}")]
    InvalidJson(String),

    #[error("event field '{field}' failed validation: {reason}")]
    ValidationFailed {
        field: &'static str,
        reason: &'static str,
    },
}

/// Origin of a normalized telemetry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    FanotifyNotify,
    FanotifyPerm,
    EbpfTelemetry,
    SyntheticTest,
}

/// Normalized filesystem or lifecycle event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    CloseWrite,
    Modify,
    Create,
    Delete,
    MovedFrom,
    MovedTo,
    OpenPerm,
    QueueOverflow,
    CanaryTouched,
    ProcessExec,
    ProcessExit,
}

/// Evidence-backed attribution confidence (`docs/SUCCESS_METRICS.md` §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionConfidence {
    High,
    Medium,
    Low,
    Unknown,
}

/// Process identity captured at event time (`SR-ID-01`, `SR-ID-02`).
///
/// PID alone is never sufficient for signaling; `start_time_ticks` and resolved
/// executable identity are carried explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    /// Process start time in kernel clock ticks (`/proc/<pid>/stat` field 22), if known.
    pub start_time_ticks: Option<u64>,
    /// Whether `FAN_REPORT_PIDFD` (or equivalent) captured an event-time pidfd.
    pub pidfd_verified: bool,
    /// Untrusted process name (`comm`); never used alone for allowlist or attribution.
    pub untrusted_comm: String,
    /// Confidence level of this process identity record.
    pub confidence: AttributionConfidence,
}

impl ProcessIdentity {
    /// Validates bounded fields and rejects empty/oversized untrusted strings.
    pub fn validate(&self) -> Result<(), EventError> {
        if self.untrusted_comm.len() > MAX_COMM_BYTES {
            return Err(EventError::ValidationFailed {
                field: "process.untrusted_comm",
                reason: "exceeds MAX_COMM_BYTES",
            });
        }
        if self
            .untrusted_comm
            .chars()
            .any(|c| c.is_control() || c == '\x1b')
        {
            return Err(EventError::ValidationFailed {
                field: "process.untrusted_comm",
                reason: "contains unsanitized control characters",
            });
        }
        Ok(())
    }

    /// Returns a sanitized copy safe for display and logging.
    pub fn sanitized_comm(&self) -> String {
        sanitize_untrusted_text(&self.untrusted_comm, MAX_COMM_BYTES)
    }
}

/// Bounded filesystem event payload.
///
/// Contains metadata only — never file contents (`DH-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEvent {
    /// Monotonic timestamp in nanoseconds (used for sliding windows).
    pub monotonic_ns: u64,
    /// Wall-clock timestamp in Unix epoch milliseconds (display/audit only).
    pub wall_time_ms: u64,
    pub source: EventSource,
    pub kind: EventKind,
    /// Label of the user-selected protected root (e.g. `"Documents"`).
    pub protected_root_label: String,
    /// Device ID and inode number when available (for identity independent of path).
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    /// Relative path inside the protected root (root-only; redacted in general logs/IPC).
    pub relative_path_root_only: Option<String>,
    /// Process identity associated with this event (`None` on overflow/kernel-dropped PID).
    pub process: Option<ProcessIdentity>,
    /// True if this event represents a canary file touch.
    pub is_canary: bool,
    /// Non-zero when kernel or user-space queue drops occurred prior to this event.
    pub dropped_before: u64,
}

impl FileEvent {
    /// Validates all field bounds and invariants.
    pub fn validate(&self) -> Result<(), EventError> {
        if self.protected_root_label.is_empty()
            || self.protected_root_label.len() > MAX_ROOT_LABEL_BYTES
        {
            return Err(EventError::ValidationFailed {
                field: "protected_root_label",
                reason: "must be 1..=MAX_ROOT_LABEL_BYTES bytes",
            });
        }
        if self
            .protected_root_label
            .chars()
            .any(|c| c.is_control() || c == '\x1b')
        {
            return Err(EventError::ValidationFailed {
                field: "protected_root_label",
                reason: "contains unsanitized control characters",
            });
        }
        if let Some(ref rel) = self.relative_path_root_only {
            if rel.len() > MAX_PATH_BYTES {
                return Err(EventError::ValidationFailed {
                    field: "relative_path_root_only",
                    reason: "exceeds MAX_PATH_BYTES",
                });
            }
            if rel.contains('\0') {
                return Err(EventError::ValidationFailed {
                    field: "relative_path_root_only",
                    reason: "contains NUL byte",
                });
            }
        }
        if let Some(ref proc_id) = self.process {
            proc_id.validate()?;
        }
        Ok(())
    }

    /// Returns a redacted display label suitable for general operational logs and notifications.
    pub fn redacted_location(&self) -> String {
        redact_path_for_display(Some(&self.protected_root_label))
    }
}

/// Top-level versioned event envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    pub schema_version: u16,
    pub sequence_id: u64,
    pub event: FileEvent,
}

impl EventEnvelope {
    /// Creates a new v1 event envelope after validating its payload.
    pub fn new(sequence_id: u64, event: FileEvent) -> Result<Self, EventError> {
        let env = Self {
            schema_version: EVENT_SCHEMA_VERSION,
            sequence_id,
            event,
        };
        env.validate()?;
        Ok(env)
    }

    /// Parses and validates an `EventEnvelope` from bounded UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, EventError> {
        if bytes.len() > MAX_EVENT_JSON_BYTES {
            return Err(EventError::PayloadTooLarge {
                actual: bytes.len(),
                max: MAX_EVENT_JSON_BYTES,
            });
        }
        let env: Self =
            serde_json::from_slice(bytes).map_err(|e| EventError::InvalidJson(e.to_string()))?;
        env.validate()?;
        Ok(env)
    }

    /// Validates schema version and inner payload invariants.
    pub fn validate(&self) -> Result<(), EventError> {
        if self.schema_version != EVENT_SCHEMA_VERSION {
            return Err(EventError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: EVENT_SCHEMA_VERSION,
            });
        }
        self.event.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> FileEvent {
        FileEvent {
            monotonic_ns: 1_000_000,
            wall_time_ms: 1_765_000_000_000,
            source: EventSource::FanotifyNotify,
            kind: EventKind::CloseWrite,
            protected_root_label: "Documents".to_owned(),
            device_id: Some(2049),
            inode: Some(123456),
            relative_path_root_only: Some("report.txt".to_owned()),
            process: Some(ProcessIdentity {
                pid: 4242,
                uid: 1000,
                gid: 1000,
                start_time_ticks: Some(98765),
                pidfd_verified: true,
                untrusted_comm: "editor".to_owned(),
                confidence: AttributionConfidence::High,
            }),
            is_canary: false,
            dropped_before: 0,
        }
    }

    #[test]
    fn roundtrip_valid_event_envelope() {
        let env = EventEnvelope::new(1, sample_event()).expect("valid event");
        let json = serde_json::to_vec(&env).expect("serialize");
        let parsed = EventEnvelope::from_json_bytes(&json).expect("deserialize");
        assert_eq!(env, parsed);
        assert_eq!(parsed.event.redacted_location(), "<root:Documents>");
    }

    #[test]
    fn rejects_unknown_fields_and_wrong_schema_version() {
        let bad_version = br#"{"schema_version":99,"sequence_id":1,"event":{"monotonic_ns":1,"wall_time_ms":1,"source":"fanotify_notify","kind":"close_write","protected_root_label":"Docs","device_id":null,"inode":null,"relative_path_root_only":null,"process":null,"is_canary":false,"dropped_before":0}}"#;
        assert!(matches!(
            EventEnvelope::from_json_bytes(bad_version),
            Err(EventError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            })
        ));

        let extra_field = br#"{"schema_version":1,"sequence_id":1,"file_contents":"leak","event":{"monotonic_ns":1,"wall_time_ms":1,"source":"fanotify_notify","kind":"close_write","protected_root_label":"Docs","device_id":null,"inode":null,"relative_path_root_only":null,"process":null,"is_canary":false,"dropped_before":0}}"#;
        assert!(matches!(
            EventEnvelope::from_json_bytes(extra_field),
            Err(EventError::InvalidJson(_))
        ));
    }

    #[test]
    fn rejects_oversized_payload() {
        let huge = vec![b' '; MAX_EVENT_JSON_BYTES + 1];
        assert!(matches!(
            EventEnvelope::from_json_bytes(&huge),
            Err(EventError::PayloadTooLarge { .. })
        ));
    }
}
