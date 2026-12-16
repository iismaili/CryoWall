#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Versioned, bounded, and redaction-aware event and IPC schemas for CyroWall.
//!
//! All data structures in this crate treat OS-supplied process names, paths, and
//! command-line strings as untrusted input (`SR-ATTR-01`, `DH-04`).

pub mod event;
pub mod ipc;
pub mod sanitize;

pub use event::{
    AttributionConfidence, EVENT_SCHEMA_VERSION, EventEnvelope, EventError, EventKind, EventSource,
    FileEvent, MAX_COMM_BYTES, MAX_EVENT_JSON_BYTES, MAX_PATH_BYTES, MAX_ROOT_LABEL_BYTES,
    NamespaceIsolation, ProcessIdentity,
};
pub use ipc::{
    IPC_LENGTH_PREFIX_BYTES, IPC_SCHEMA_VERSION, IpcError, IpcFrame, IpcPrivilegeScope, IpcRequest,
    IpcResponse, MAX_IPC_FRAME_BYTES, MAX_IPC_NOTIFICATIONS_PER_POLL, MAX_IPC_ROOT_LABELS,
    MAX_IPC_SUMMARIES_PER_RESPONSE, NotificationKindWire, NotificationUrgencyWire,
    OperationModeWire, POLKIT_ACTION_CHANGE_MODE, POLKIT_ACTION_MANAGE_ALLOWLIST,
    POLKIT_ACTION_MANAGE_SCOPE, POLKIT_ACTION_RESUME_PROCESS, POLKIT_ACTION_REVIEW_INCIDENT,
    POLKIT_ACTION_VIEW_SENSITIVE, RedactedIncidentDetailWire, RedactedIncidentSummary,
    RedactedNotificationEvent, ServiceHealth,
};
pub use sanitize::{
    REDACTED_PATH_PLACEHOLDER, REDACTED_SECRET_PLACEHOLDER, redact_cmdline_summary,
    redact_path_for_display, sanitize_untrusted_text,
};
