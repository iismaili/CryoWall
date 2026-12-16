//! Versioned, fixed-size IPC frame definitions for local Unix domain socket traffic (`ADR-003`).
//!
//! Security invariants:
//! - Every frame is strictly bounded to [`MAX_IPC_FRAME_BYTES`] (`4096 B`).
//! - Unknown fields are rejected (`#[serde(deny_unknown_fields)]`).
//! - Arbitrary shell commands or raw command lines are structurally absent from the schema.
//! - Redacted views and notification summaries forbid full paths, path separators, and control chars.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::event::AttributionConfidence;
use crate::sanitize::sanitize_untrusted_text;

/// Current wire schema version for local `cyrowalld` <-> `cyrowallctl` / `cyrowall-agent` IPC.
pub const IPC_SCHEMA_VERSION: u16 = 1;

/// Maximum allowed IPC message payload size in bytes (`ADR-003`: `<= 4096 B`).
pub const MAX_IPC_FRAME_BYTES: usize = 4096;

/// Fixed 4-byte big-endian length header preceding each framed IPC JSON payload on the socket.
pub const IPC_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum length of an incident ID string in IPC messages.
pub const MAX_INCIDENT_ID_BYTES: usize = 64;

/// Maximum number of summaries returned in a single bounded IPC page.
pub const MAX_IPC_SUMMARIES_PER_RESPONSE: usize = 16;

/// Maximum number of redacted notifications returned per agent poll.
pub const MAX_IPC_NOTIFICATIONS_PER_POLL: usize = 8;

/// Maximum number of degraded status reasons carried in `IpcResponse::Status`.
pub const MAX_DEGRADED_REASONS: usize = 12;

/// Maximum length of each degraded status reason string.
pub const MAX_DEGRADED_REASON_BYTES: usize = 128;

/// Maximum number of protected root labels returned in `IpcResponse::Status`.
pub const MAX_IPC_ROOT_LABELS: usize = 32;

/// Maximum length of a root label or allowlist label.
pub const MAX_IPC_LABEL_BYTES: usize = 64;

/// Maximum length of a directory or executable path submitted in an authenticated IPC request.
pub const MAX_IPC_PATH_BYTES: usize = 512;

/// Maximum length of an operator review/false-positive note.
pub const MAX_IPC_NOTE_BYTES: usize = 256;

/// Maximum number of concise reason/evidence items in a redacted notification or incident detail.
pub const MAX_IPC_REASONS: usize = 8;

/// Maximum length of each reason/evidence string.
pub const MAX_IPC_REASON_BYTES: usize = 128;

/// Maximum number of safe action identifiers advertised per notification/detail.
pub const MAX_IPC_SAFE_ACTIONS: usize = 6;

/// Maximum length of a locale hint string (e.g. `"tr"`, `"en"`).
pub const MAX_IPC_LOCALE_BYTES: usize = 16;

/// Canonical polkit action IDs (`packaging/polkit/org.cyrowall.policy`, `ADR-003`).
pub const POLKIT_ACTION_MANAGE_SCOPE: &str = "org.cyrowall.manage-scope";
pub const POLKIT_ACTION_CHANGE_MODE: &str = "org.cyrowall.change-mode";
pub const POLKIT_ACTION_RESUME_PROCESS: &str = "org.cyrowall.resume-process";
pub const POLKIT_ACTION_MANAGE_ALLOWLIST: &str = "org.cyrowall.manage-allowlist";
pub const POLKIT_ACTION_REVIEW_INCIDENT: &str = "org.cyrowall.review-incident";
pub const POLKIT_ACTION_VIEW_SENSITIVE: &str = "org.cyrowall.view-sensitive";

/// Privilege classification for an IPC request (`ADR-003`, `SR-AUTH-01..02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcPrivilegeScope {
    /// Read-only or session-relay query scoped to the peer's own UID (no polkit prompt).
    UserReadOnly,
    /// State-mutating or sensitive operation requiring `SO_PEERCRED` + `polkit` authorization.
    PrivilegedPolkit { action_id: &'static str },
}

/// Errors produced when parsing, framing, or validating an IPC frame.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcError {
    #[error("IPC frame exceeds maximum size of {max} bytes (got {actual})")]
    FrameTooLarge { actual: usize, max: usize },

    #[error("IPC frame is empty or truncated")]
    TruncatedFrame,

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

/// Wire representation of CyroWall operation mode.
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

/// Urgency hint carried by a redacted desktop notification event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationUrgencyWire {
    Low,
    Normal,
    Critical,
}

/// Semantic category for a redacted desktop notification event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKindWire {
    AlertOnly,
    ProcessSuspended,
    SelfSigcontEvasion,
    QueueDegraded,
    DaemonRestarted,
    ProtectionDisabled,
    SnapshotNotice,
}

/// Redacted incident summary safe to send to unprivileged `cyrowall-agent` / `cyrowallctl` (`DH-04`).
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
        validate_incident_id(&self.incident_id)?;
        validate_safe_label(&self.protected_root_label, "protected_root_label")?;
        validate_no_control_chars(&self.action, "action", 32)?;
        validate_no_control_chars(&self.process_comm_sanitized, "process_comm_sanitized", 64)?;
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
            protected_root_label: sanitize_untrusted_text(root_label, MAX_IPC_LABEL_BYTES)
                .replace(['/', '\\'], "_"),
            affected_file_count,
            is_open_suspended,
        };
        summary.validate()?;
        Ok(summary)
    }
}

/// Redacted incident detail safe to show in `cyrowallctl incident show` without `--sensitive` (`DH-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedIncidentDetailWire {
    pub summary: RedactedIncidentSummary,
    pub risk_score: u32,
    pub risk_level: String,
    #[serde(default)]
    pub exe_basename: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub attribution_evidence: Vec<String>,
    pub stop_ownership: String,
    #[serde(default)]
    pub evasion_count: u32,
    #[serde(default)]
    pub safe_actions: Vec<String>,
    #[serde(default)]
    pub allowlist_suggestion_eligible: bool,
}

impl RedactedIncidentDetailWire {
    pub fn validate(&self) -> Result<(), IpcError> {
        self.summary.validate()?;
        validate_no_control_chars(&self.risk_level, "risk_level", 32)?;
        validate_no_control_chars(&self.stop_ownership, "stop_ownership", 48)?;
        if let Some(ref base) = self.exe_basename {
            validate_safe_label(base, "exe_basename")?;
        }
        validate_redacted_string_list(
            &self.reasons,
            "reasons",
            MAX_IPC_REASONS,
            MAX_IPC_REASON_BYTES,
        )?;
        validate_redacted_string_list(
            &self.attribution_evidence,
            "attribution_evidence",
            MAX_IPC_REASONS,
            MAX_IPC_REASON_BYTES,
        )?;
        validate_redacted_string_list(
            &self.safe_actions,
            "safe_actions",
            MAX_IPC_SAFE_ACTIONS,
            32,
        )?;
        Ok(())
    }
}

/// Redacted notification summary pushed from privileged `cyrowalld` to unprivileged `cyrowall-agent`
/// over the local Unix socket (`ADR-003`, `DH-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedNotificationEvent {
    pub seq: u64,
    pub wall_time_ms: u64,
    pub kind: NotificationKindWire,
    pub urgency: NotificationUrgencyWire,
    pub suppressible: bool,
    #[serde(default)]
    pub incident_id: Option<String>,
    pub process_comm_sanitized: String,
    pub risk_level: String,
    pub confidence: AttributionConfidence,
    pub protected_root_label: String,
    pub affected_file_count: u32,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub safe_actions: Vec<String>,
}

impl RedactedNotificationEvent {
    pub fn validate(&self) -> Result<(), IpcError> {
        if let Some(ref id) = self.incident_id {
            validate_incident_id(id)?;
        }
        validate_no_control_chars(&self.process_comm_sanitized, "process_comm_sanitized", 64)?;
        validate_no_control_chars(&self.risk_level, "risk_level", 32)?;
        validate_safe_label(&self.protected_root_label, "protected_root_label")?;
        validate_redacted_string_list(
            &self.reasons,
            "reasons",
            MAX_IPC_REASONS,
            MAX_IPC_REASON_BYTES,
        )?;
        validate_redacted_string_list(
            &self.safe_actions,
            "safe_actions",
            MAX_IPC_SAFE_ACTIONS,
            32,
        )?;
        Ok(())
    }
}

/// Client-to-daemon IPC requests (`ADR-003`).
///
/// Strictly typed control/query operations only; arbitrary command execution is never supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcRequest {
    GetStatus,
    ListRedactedIncidents {
        limit: u8,
        #[serde(default)]
        open_only: bool,
    },
    GetRedactedIncident {
        incident_id: String,
    },
    RequestModeChange {
        target_mode: OperationModeWire,
        #[serde(default)]
        user_confirmed: bool,
        #[serde(default)]
        suspend_risk_acknowledged: bool,
    },
    RequestResume {
        incident_id: String,
        #[serde(default)]
        user_confirmed: bool,
        #[serde(default)]
        confirm_ambiguous: bool,
    },
    ProtectRoot {
        label: String,
        path: String,
        #[serde(default)]
        user_confirmed: bool,
    },
    UnprotectRoot {
        label: String,
        #[serde(default)]
        user_confirmed: bool,
    },
    ReportFalsePositive {
        incident_id: String,
        #[serde(default)]
        note: String,
    },
    PollNotifications {
        since_seq: u64,
        limit: u8,
    },
    RegisterAgent {
        #[serde(default)]
        locale: String,
    },
}

impl IpcRequest {
    /// Returns the privilege scope and polkit action ID required to authorize this request.
    pub const fn privilege_scope(&self) -> IpcPrivilegeScope {
        match self {
            Self::GetStatus
            | Self::ListRedactedIncidents { .. }
            | Self::GetRedactedIncident { .. }
            | Self::PollNotifications { .. }
            | Self::RegisterAgent { .. } => IpcPrivilegeScope::UserReadOnly,
            Self::ProtectRoot { .. } | Self::UnprotectRoot { .. } => {
                IpcPrivilegeScope::PrivilegedPolkit {
                    action_id: POLKIT_ACTION_MANAGE_SCOPE,
                }
            }
            Self::RequestModeChange { .. } => IpcPrivilegeScope::PrivilegedPolkit {
                action_id: POLKIT_ACTION_CHANGE_MODE,
            },
            Self::RequestResume { .. } => IpcPrivilegeScope::PrivilegedPolkit {
                action_id: POLKIT_ACTION_RESUME_PROCESS,
            },
            Self::ReportFalsePositive { .. } => IpcPrivilegeScope::PrivilegedPolkit {
                action_id: POLKIT_ACTION_REVIEW_INCIDENT,
            },
        }
    }

    /// Returns the polkit action ID if this request requires privileged authorization.
    pub const fn polkit_action_id(&self) -> Option<&'static str> {
        match self.privilege_scope() {
            IpcPrivilegeScope::UserReadOnly => None,
            IpcPrivilegeScope::PrivilegedPolkit { action_id } => Some(action_id),
        }
    }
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
        ebpf_dropped_total: u64,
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
        #[serde(default)]
        protected_root_labels: Vec<String>,
        #[serde(default)]
        unresolved_incidents_count: u16,
        #[serde(default)]
        agent_connected: bool,
    },
    RedactedIncidents {
        items: Vec<RedactedIncidentSummary>,
    },
    RedactedIncidentDetail {
        detail: Box<RedactedIncidentDetailWire>,
    },
    Notifications {
        next_seq: u64,
        items: Vec<RedactedNotificationEvent>,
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

    /// Serializes a validated frame to UTF-8 JSON bytes while enforcing [`MAX_IPC_FRAME_BYTES`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, IpcError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|e| IpcError::InvalidJson(e.to_string()))?;
        if bytes.len() > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge {
                actual: bytes.len(),
                max: MAX_IPC_FRAME_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Serializes this frame with a 4-byte big-endian length header for Unix stream framing.
    pub fn to_length_prefixed_bytes(&self) -> Result<Vec<u8>, IpcError> {
        let payload = self.to_json_bytes()?;
        let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        })?;
        let mut out = Vec::with_capacity(IPC_LENGTH_PREFIX_BYTES + payload.len());
        out.extend_from_slice(&len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Parses a single length-prefixed frame from a complete byte slice (rejecting trailing garbage
    /// or oversize headers before decoding JSON).
    pub fn from_length_prefixed_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        if bytes.len() < IPC_LENGTH_PREFIX_BYTES {
            return Err(IpcError::TruncatedFrame);
        }
        let header: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let declared_len = u32::from_be_bytes(header) as usize;
        if declared_len == 0 {
            return Err(IpcError::TruncatedFrame);
        }
        if declared_len > MAX_IPC_FRAME_BYTES {
            return Err(IpcError::FrameTooLarge {
                actual: declared_len,
                max: MAX_IPC_FRAME_BYTES,
            });
        }
        let payload = bytes
            .get(IPC_LENGTH_PREFIX_BYTES..IPC_LENGTH_PREFIX_BYTES + declared_len)
            .ok_or(IpcError::TruncatedFrame)?;
        Self::from_json_bytes(payload)
    }

    /// Parses and validates an IPC frame from bounded UTF-8 JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, IpcError> {
        if bytes.is_empty() {
            return Err(IpcError::TruncatedFrame);
        }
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
            IpcBody::Request(req) => validate_request(req)?,
            IpcBody::Response(resp) => validate_response(resp)?,
        }
        Ok(())
    }
}

fn validate_request(req: &IpcRequest) -> Result<(), IpcError> {
    match req {
        IpcRequest::GetStatus => Ok(()),
        IpcRequest::ListRedactedIncidents { limit, .. } => {
            if usize::from(*limit) > MAX_IPC_SUMMARIES_PER_RESPONSE {
                return Err(IpcError::ValidationFailed {
                    field: "limit",
                    reason: "exceeds MAX_IPC_SUMMARIES_PER_RESPONSE",
                });
            }
            Ok(())
        }
        IpcRequest::GetRedactedIncident { incident_id } => validate_incident_id(incident_id),
        IpcRequest::RequestModeChange { .. } => Ok(()),
        IpcRequest::RequestResume { incident_id, .. } => validate_incident_id(incident_id),
        IpcRequest::ProtectRoot { label, path, .. } => {
            validate_safe_label(label, "label")?;
            validate_user_submitted_path(path, "path")?;
            Ok(())
        }
        IpcRequest::UnprotectRoot { label, .. } => validate_safe_label(label, "label"),
        IpcRequest::ReportFalsePositive { incident_id, note } => {
            validate_incident_id(incident_id)?;
            validate_no_control_chars(note, "note", MAX_IPC_NOTE_BYTES)?;
            Ok(())
        }
        IpcRequest::PollNotifications { limit, .. } => {
            if usize::from(*limit) > MAX_IPC_NOTIFICATIONS_PER_POLL {
                return Err(IpcError::ValidationFailed {
                    field: "limit",
                    reason: "exceeds MAX_IPC_NOTIFICATIONS_PER_POLL",
                });
            }
            Ok(())
        }
        IpcRequest::RegisterAgent { locale } => {
            if locale.len() > MAX_IPC_LOCALE_BYTES
                || !locale
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(IpcError::ValidationFailed {
                    field: "locale",
                    reason: "must be <= 16 ASCII tag characters",
                });
            }
            Ok(())
        }
    }
}

fn validate_response(resp: &IpcResponse) -> Result<(), IpcError> {
    match resp {
        IpcResponse::Status {
            degraded_reasons,
            protected_root_labels,
            ..
        } => {
            if degraded_reasons.len() > MAX_DEGRADED_REASONS {
                return Err(IpcError::ValidationFailed {
                    field: "degraded_reasons",
                    reason: "exceeds MAX_DEGRADED_REASONS",
                });
            }
            for reason in degraded_reasons {
                validate_no_control_chars(reason, "degraded_reasons", MAX_DEGRADED_REASON_BYTES)?;
            }
            if protected_root_labels.len() > MAX_IPC_ROOT_LABELS {
                return Err(IpcError::ValidationFailed {
                    field: "protected_root_labels",
                    reason: "exceeds MAX_IPC_ROOT_LABELS",
                });
            }
            for label in protected_root_labels {
                validate_safe_label(label, "protected_root_labels")?;
            }
            Ok(())
        }
        IpcResponse::RedactedIncidents { items } => {
            if items.len() > MAX_IPC_SUMMARIES_PER_RESPONSE {
                return Err(IpcError::ValidationFailed {
                    field: "items",
                    reason: "exceeds MAX_IPC_SUMMARIES_PER_RESPONSE",
                });
            }
            for item in items {
                item.validate()?;
            }
            Ok(())
        }
        IpcResponse::RedactedIncidentDetail { detail } => detail.validate(),
        IpcResponse::Notifications { items, .. } => {
            if items.len() > MAX_IPC_NOTIFICATIONS_PER_POLL {
                return Err(IpcError::ValidationFailed {
                    field: "items",
                    reason: "exceeds MAX_IPC_NOTIFICATIONS_PER_POLL",
                });
            }
            for item in items {
                item.validate()?;
            }
            Ok(())
        }
        IpcResponse::Ack { message } => validate_no_control_chars(message, "message", 256),
        IpcResponse::Error { code, message } => {
            validate_no_control_chars(code, "code", 32)?;
            validate_no_control_chars(message, "message", 256)?;
            Ok(())
        }
    }
}

fn validate_incident_id(id: &str) -> Result<(), IpcError> {
    if id.is_empty()
        || id.len() > MAX_INCIDENT_ID_BYTES
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(IpcError::ValidationFailed {
            field: "incident_id",
            reason: "must be 1..=64 ASCII identifier characters",
        });
    }
    Ok(())
}

fn validate_safe_label(label: &str, field: &'static str) -> Result<(), IpcError> {
    if label.is_empty()
        || label.len() > MAX_IPC_LABEL_BYTES
        || label.contains('/')
        || label.contains('\\')
        || label.chars().any(|c| c.is_control() || c == '\x1b')
    {
        return Err(IpcError::ValidationFailed {
            field,
            reason: "must be 1..=64 safe characters without path separators",
        });
    }
    Ok(())
}

fn validate_no_control_chars(
    value: &str,
    field: &'static str,
    max_len: usize,
) -> Result<(), IpcError> {
    if value.len() > max_len || value.chars().any(|c| c.is_control() || c == '\x1b') {
        return Err(IpcError::ValidationFailed {
            field,
            reason: "exceeds max length or contains control characters",
        });
    }
    Ok(())
}

fn validate_redacted_string_list(
    items: &[String],
    field: &'static str,
    max_items: usize,
    max_item_len: usize,
) -> Result<(), IpcError> {
    if items.len() > max_items {
        return Err(IpcError::ValidationFailed {
            field,
            reason: "exceeds maximum item count",
        });
    }
    for item in items {
        validate_no_control_chars(item, field, max_item_len)?;
        if item.contains("/home/") || item.contains("/root/") || item.contains("/var/lib/cyrowall/")
        {
            return Err(IpcError::ValidationFailed {
                field,
                reason: "redacted field must not contain full sensitive paths",
            });
        }
    }
    Ok(())
}

fn validate_user_submitted_path(path: &str, field: &'static str) -> Result<(), IpcError> {
    if path.is_empty()
        || path.len() > MAX_IPC_PATH_BYTES
        || !path.starts_with('/')
        || path == "/"
        || path.contains('\0')
        || path.chars().any(|c| c.is_control() || c == '\x1b')
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(IpcError::ValidationFailed {
            field,
            reason: "must be a clean non-root absolute path without traversal or control chars",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ipc_status_request_and_length_prefixed_frame() {
        let frame = IpcFrame::request(7, IpcRequest::GetStatus).expect("valid frame");
        let bytes = frame.to_length_prefixed_bytes().expect("encode");
        let parsed = IpcFrame::from_length_prefixed_bytes(&bytes).expect("decode");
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
    fn rejects_oversized_ipc_frame_and_header() {
        let big = vec![b'a'; MAX_IPC_FRAME_BYTES + 1];
        assert!(matches!(
            IpcFrame::from_json_bytes(&big),
            Err(IpcError::FrameTooLarge { .. })
        ));

        let mut bad_hdr = ((MAX_IPC_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec();
        bad_hdr.extend_from_slice(b"{}");
        assert!(matches!(
            IpcFrame::from_length_prefixed_bytes(&bad_hdr),
            Err(IpcError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_path_traversal_and_root_in_protect_root() {
        let traversal = IpcFrame::request(
            1,
            IpcRequest::ProtectRoot {
                label: "Docs".to_owned(),
                path: "/home/alice/../etc".to_owned(),
                user_confirmed: true,
            },
        );
        assert!(matches!(
            traversal,
            Err(IpcError::ValidationFailed { field: "path", .. })
        ));

        let root_path = IpcFrame::request(
            2,
            IpcRequest::ProtectRoot {
                label: "Root".to_owned(),
                path: "/".to_owned(),
                user_confirmed: true,
            },
        );
        assert!(matches!(
            root_path,
            Err(IpcError::ValidationFailed { field: "path", .. })
        ));
    }

    #[test]
    fn rejects_unknown_fields_and_arbitrary_command_injection() {
        let raw = br#"{"schema_version":1,"request_id":1,"body":{"direction":"request","payload":{"type":"exec","cmd":"id"}}}"#;
        assert!(matches!(
            IpcFrame::from_json_bytes(raw),
            Err(IpcError::InvalidJson(_))
        ));
    }

    #[test]
    fn classifies_read_only_vs_polkit_privilege_scopes() {
        assert_eq!(
            IpcRequest::GetStatus.privilege_scope(),
            IpcPrivilegeScope::UserReadOnly
        );
        assert_eq!(
            IpcRequest::RequestResume {
                incident_id: "inc-1".to_owned(),
                user_confirmed: true,
                confirm_ambiguous: false,
            }
            .polkit_action_id(),
            Some(POLKIT_ACTION_RESUME_PROCESS)
        );
        assert_eq!(
            IpcRequest::ProtectRoot {
                label: "Docs".to_owned(),
                path: "/home/alice/Docs".to_owned(),
                user_confirmed: true,
            }
            .polkit_action_id(),
            Some(POLKIT_ACTION_MANAGE_SCOPE)
        );
    }

    #[test]
    fn rejects_sensitive_path_in_redacted_notification_reasons() {
        let notif = RedactedNotificationEvent {
            seq: 1,
            wall_time_ms: 1000,
            kind: NotificationKindWire::AlertOnly,
            urgency: NotificationUrgencyWire::Normal,
            suppressible: true,
            incident_id: Some("inc-1".to_owned()),
            process_comm_sanitized: "backup".to_owned(),
            risk_level: "HIGH".to_owned(),
            confidence: AttributionConfidence::High,
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 10,
            reasons: vec!["wrote /home/alice/secret.txt".to_owned()],
            safe_actions: vec!["inspect".to_owned()],
        };
        assert!(matches!(
            notif.validate(),
            Err(IpcError::ValidationFailed {
                field: "reasons",
                ..
            })
        ));
    }
}
