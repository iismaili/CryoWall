//! Policy-gated process response engine, immutable critical-process guard, hash-chained
//! write-ahead incident journal, stop-ownership verification, and daemonless recovery
//! (`Faz 07`, `SR-RESP-01..05`, `SR-REC-01..05`, `ADR-007`, `ADR-010`).

pub mod config;
pub mod controller;
pub mod journal;
pub mod process_ops;
pub mod protected;

pub use config::{
    AllowlistEntry, DEFAULT_EVASION_POLL_INTERVAL_MS, DEFAULT_INCIDENT_DIR,
    DEFAULT_MAX_ACTIVE_SUSPENDED, DEFAULT_MAX_RE_SUSPEND_ATTEMPTS, DEFAULT_MAX_SAMPLE_PATHS,
    MAX_ACTIVE_SUSPENDED_CAP, MAX_ALLOWLIST_ENTRIES, MAX_EVASION_POLL_INTERVAL_MS,
    MAX_RE_SUSPEND_ATTEMPTS_CAP, MAX_SAMPLE_PATHS_CAP, MIN_EVASION_POLL_INTERVAL_MS,
    ResponseConfig,
};
pub use controller::{
    DisableProtectionReviewReport, EmergencyStatusReport, EvasionEvent, MAX_PENDING_SESSION_ALERTS,
    ResponseContext, ResponseController, ResponseDecision, ResponseStats, ResumeExecutionRequest,
    ResumeExecutionResult, SessionAlert, SessionAlertKind, StartupReconcileReport,
    StopOwnershipReport, evaluate_emergency_status, evaluate_stop_ownership,
    execute_verified_resume, record_manual_review_in_journal,
};
pub use journal::{
    GENESIS_PREV_HASH, INCIDENT_JOURNAL_SCHEMA_VERSION, IncidentJournal, IncidentJournalEvent,
    IncidentStatus, JOURNAL_FILENAME, JournalRecord, LineageContextEntry, MAX_JOURNAL_BYTES_CAP,
    MAX_JOURNAL_LINE_BYTES, ManualReviewDecision, MvpActionBoundary, PersistedProcessIdentity,
    ReconstructedIncident, RedactedIncidentView, VerifiedJournalState,
    parse_and_verify_journal_bytes,
};
pub use process_ops::{
    LiveProcessSnapshot, ProcessControlOps, ProcessState, ReversibleSignal, SignalMechanism,
    SignalOutcome, StopOwnership, VerifiedSignalTarget,
};
pub use protected::{ProtectionReason, check_protected_process};
