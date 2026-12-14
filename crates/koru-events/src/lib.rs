#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Versioned, bounded, and redaction-aware event and IPC schemas for KORU.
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
    IPC_SCHEMA_VERSION, IpcError, IpcFrame, IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES,
    OperationModeWire, RedactedIncidentSummary, ServiceHealth,
};
pub use sanitize::{
    REDACTED_PATH_PLACEHOLDER, REDACTED_SECRET_PLACEHOLDER, redact_cmdline_summary,
    redact_path_for_display, sanitize_untrusted_text,
};
