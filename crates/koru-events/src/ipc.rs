//! Versioned, fixed-size IPC frame definitions for local Unix domain socket traffic (`ADR-003`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::event::AttributionConfidence;
use crate::sanitize::sanitize_untrusted_text;

/// Current wire schema version for local `korud` <-> `koructl` / `koru-agent` IPC.
pub const IPC_SCHEMA_VERSION: u16 = 1;

/// Maximum allowed IPC message size in bytes (`ADR-003`: `<= 4096 B`).
pub const MAX_IPC_FRAME_BYTES: usize = 4096;

/// Maximum length of an incident ID string in IPC messages.
pub const MAX_INCIDENT_ID_BYTES: usize = 64;

/// Maximum number of summaries returned in a single bounded IPC page.
pub const MAX_IPC_SUMMARIES_PER_RESPONSE: usize = 16;

/// Maximum number of degraded status reasons carried in `IpcResponse::Status`.
pub const MAX_DEGRADED_REASONS: usize = 8;

/// Maximum length of each degraded status reason string.
pub const MAX_DEGRADED_REASON_BYTES: usize = 128;

/// Errors produced when parsing or validating an IPC frame.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcError {
    #[error("IPC frame exceeds maximum size of {max} bytes (got {actual})")]
    FrameTooLarge { actual: usize, max: usize },

    #[error("unsupported IPC schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: u16, expected: u16 },

    #[error("invalid IPC frame JSON: {0}")]
    InvalidJson(String),

    #[error("IPC validation failed for '{field}': {reason}")]
    ValidationFailed {
        field: &'static str,
        reason: &'static str,
    },
}

/// Wire representation of KORU operation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationModeWire {
    Off,
    Observe,
    AlertOnly,
    Suspend,
}

/// High-level daemon health status surfaced to unprivileged clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealth {
    Healthy,
    Degraded,
    ObserveFallback,
}

/// Redacted incident summary safe to send to unprivileged `koru-agent` / `koructl` (`DH-04`).
///
/// Never carries file contents, full filesystem paths, or raw command lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedIncidentSummary {
    pub incident_id: String,
    pub wall_time_ms: u64,
    pub action: String,
    pub process_comm_sanitized: String,
    pub confidence: AttributionConfidence,
    pub protected_root_label: String,
    pub affected_file_count: u32,
    pub is_open_suspended: bool,
}

impl RedactedIncidentSummary {
    /// Validates field bounds and ensures no control characters or raw path separators leak.
    pub fn validate(&self) -> Result<(), IpcError> {
        if self.incident_id.is_empty() || self.incident_id.len() > MAX_INCIDENT_ID_BYTES {
            return Err(IpcError::ValidationFailed {
                field: "incident_id",
                reason: "must be 1..=64 bytes",
            });
        }
        if self.protected_root_label.contains('/') || self.protected_root_label.contains('\\') {
            return Err(IpcError::ValidationFailed {
                field: "protected_root_label",
                reason: "must be a redacted root label, not a full path",
            });
        }
        if self
            .process_comm_sanitized
            .chars()
            .any(|c| c.is_control() || c == '\x1b')
        {
            return Err(IpcError::ValidationFailed {
                field: "process_comm_sanitized",
                reason: "contains unsanitized control characters",
            });
        }
        Ok(())
    }

    /// Constructs a sanitized summary suitable for desktop notifications or CLI output.
    #[allow(clippy::too_many_arguments)]
    pub fn new_redacted(
        incident_id: &str,
        wall_time_ms: u64,
        action: &str,
        untrusted_comm: &str,
        confidence: AttributionConfidence,
        root_label: &str,
        affected_file_count: u32,
        is_open_suspended: bool,
    ) -> Result<Self, IpcError> {
        let summary = Self {
            incident_id: sanitize_untrusted_text(incident_id, MAX_INCIDENT_ID_BYTES),
            wall_time_ms,
            action: sanitize_untrusted_text(action, 32),
            process_comm_sanitized: sanitize_untrusted_text(untrusted_comm, 64),
            confidence,
            protected_root_label: sanitize_untrusted_text(root_label, 64).replace(['/', '\\'], "_"),
            affected_file_count,
            is_open_suspended,
        };
        summary.validate()?;
        Ok(summary)
    }
}

/// Client-to-daemon IPC requests (`ADR-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcRequest {
    GetStatus,
    ListRedactedIncidents { limit: u8 },
    RequestModeChange { target_mode: OperationModeWire },
    RequestResume { incident_id: String },
}

/// Daemon-to-client IPC responses (`ADR-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcResponse {
    Status {
        mode: OperationModeWire,
        health: ServiceHealth,
        protected_roots_count: u16,
        open_suspended_count: u16,
        dropped_events_total: u64,
        ebpf_active: bool,
        #[serde(default)]
        kernel_overflow_total: u64,
        #[serde(default)]
        userspace_dropped_total: u64,
        #[serde(default)]
        permission_timeouts_total: u64,
        #[serde(default)]
        ignore_excluded_total: u64,
        #[serde(default)]
        privilege_degraded: bool,
        #[serde(default)]
        restart_recovery_pending: bool,
        #[serde(default)]
        active_canaries_count: u16,
        #[serde(default)]
        degraded_reasons: Vec<String>,
    },
    RedactedIncidents {
        items: Vec<RedactedIncidentSummary>,
    },
    Ack {
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Versioned IPC payload body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "direction", content = "payload", rename_all = "snake_case")]
pub enum IpcBody {
    Request(IpcRequest),
    Response(IpcResponse),
}

/// Versioned IPC frame bounded to [`MAX_IPC_FRAME_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcFrame {
    pub schema_version: u16,
    pub request_id: u64,
    pub body: IpcBody,
}

impl IpcFrame {
    /// Creates a new validated v1 IPC request frame.
    pub fn request(request_id: u64, req: IpcRequest) -> Result<Self, IpcError> {
        let frame = Self {
            schema_version: IPC_SCHEMA_VERSION,
            request_id,
            body: IpcBody::Request(req),
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Creates a new validated v1 IPC response frame.
    pub fn response(request_id: u64, resp: IpcResponse) -> Result<Self, IpcError> {
        let frame = Self {
            schema_version: IPC_SCHEMA_VERSION,
            request_id,
            body: IpcBody::Response(resp),
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Parses and validates an IPC frame from bounded UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        if bytes.len() > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge {
                actual: bytes.len(),
                max: MAX_IPC_FRAME_BYTES,
            });
        }
        let frame: Self =
            serde_json::from_slice(bytes).map_err(|e| IpcError::InvalidJson(e.to_string()))?;
        frame.validate()?;
        Ok(frame)
    }

    /// Validates frame version and inner payload bounds.
    pub fn validate(&self) -> Result<(), IpcError> {
        if self.schema_version != IPC_SCHEMA_VERSION {
            return Err(IpcError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: IPC_SCHEMA_VERSION,
            });
        }
        match &self.body {
            IpcBody::Request(IpcRequest::ListRedactedIncidents { limit }) => {
                if usize::from(*limit) > MAX_IPC_SUMMARIES_PER_RESPONSE {
                    return Err(IpcError::ValidationFailed {
                        field: "limit",
                        reason: "exceeds MAX_IPC_SUMMARIES_PER_RESPONSE",
                    });
                }
            }
            IpcBody::Request(IpcRequest::RequestResume { incident_id }) => {
                if incident_id.is_empty() || incident_id.len() > MAX_INCIDENT_ID_BYTES {
                    return Err(IpcError::ValidationFailed {
                        field: "incident_id",
                        reason: "must be 1..=64 bytes",
                    });
                }
            }
            IpcBody::Response(IpcResponse::Status {
                degraded_reasons, ..
            }) => {
                if degraded_reasons.len() > MAX_DEGRADED_REASONS {
                    return Err(IpcError::ValidationFailed {
                        field: "degraded_reasons",
                        reason: "exceeds MAX_DEGRADED_REASONS",
                    });
                }
                for reason in degraded_reasons {
                    if reason.len() > MAX_DEGRADED_REASON_BYTES
                        || reason.chars().any(|c| c.is_control() || c == '\x1b')
                    {
                        return Err(IpcError::ValidationFailed {
                            field: "degraded_reasons",
                            reason: "exceeds MAX_DEGRADED_REASON_BYTES or contains control chars",
                        });
                    }
                }
            }
            IpcBody::Response(IpcResponse::RedactedIncidents { items }) => {
                if items.len() > MAX_IPC_SUMMARIES_PER_RESPONSE {
                    return Err(IpcError::ValidationFailed {
                        field: "items",
                        reason: "exceeds MAX_IPC_SUMMARIES_PER_RESPONSE",
                    });
                }
                for item in items {
                    item.validate()?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipc_status_request() {
        let frame = IpcFrame::request(7, IpcRequest::GetStatus).expect("valid frame");
        let bytes = serde_json::to_vec(&frame).expect("serialize");
        let parsed = IpcFrame::from_json_bytes(&bytes).expect("parse");
        assert_eq!(frame, parsed);
    }

    #[test]
    fn rejects_full_path_in_redacted_summary() {
        let bad = RedactedIncidentSummary {
            incident_id: "inc-001".to_owned(),
            wall_time_ms: 123,
            action: "ALERT".to_owned(),
            process_comm_sanitized: "proc".to_owned(),
            confidence: AttributionConfidence::High,
            protected_root_label: "/home/alice/Documents".to_owned(),
            affected_file_count: 5,
            is_open_suspended: false,
        };
        assert!(matches!(
            bad.validate(),
            Err(IpcError::ValidationFailed {
                field: "protected_root_label",
                ..
            })
        ));
    }

    #[test]
    fn rejects_oversized_ipc_frame() {
        let big = vec![b'a'; MAX_IPC_FRAME_BYTES + 1];
        assert!(matches!(
            IpcFrame::from_json_bytes(&big),
            Err(IpcError::FrameTooLarge { .. })
        ));
    }
}
