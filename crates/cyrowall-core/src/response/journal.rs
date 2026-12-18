//! Write-ahead, append-only, SHA-256 hash-chained incident journal (`ADR-007`, `SR-REC-01`,
//! `SR-STORE-01..04`, `DATA_HANDLING.md` §3.2 & §4).
//!
//! Safety & privacy invariants:
//! - Every `SUSPEND` writes and `fsync`s a `SuspendIntent` record BEFORE `SIGSTOP` is delivered.
//!   If the journal write or `fsync` fails, `SIGSTOP` is strictly aborted (`SR-REC-01`).
//! - Every record carries `prev_hash` + `record_hash` (SHA-256 over the canonical record payload).
//!   Any 1-byte tamper, truncation, or sequence gap is detected on load and blocks blind signaling.
//! - Root-only full details (full `exe_path`, bounded sample paths `<= 20`, full `SourceAttribution`)
//!   remain strictly inside the `0700`/`0600` journal file. Notifications, IPC, and non-root views
//!   consume [`RedactedIncidentView`] / [`RedactedIncidentSummary`] only (`DH-04`).
//! - Retention pruning (`prune_closed`) removes only closed incidents and NEVER deletes open
//!   `Suspended` or `SuspendPendingWriteAhead` records (`DATA_HANDLING.md` §4).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cyrowall_events::{AttributionConfidence, RedactedIncidentSummary, sanitize_untrusted_text};
use serde::{Deserialize, Serialize};

use crate::attribution::{ParentSummary, RedactedAttributionSummary, SourceAttribution};
use crate::detection::{EvidenceItem, RiskLevel};
use crate::error::CyroWallError;
use crate::response::process_ops::{
    ProcessState, SignalMechanism, SignalOutcome, StopOwnership, VerifiedSignalTarget,
};
use crate::sha256::sha256_hex;

/// Current incident journal schema version.
pub const INCIDENT_JOURNAL_SCHEMA_VERSION: u16 = 1;

/// Default filename inside `response.incident_dir`.
pub const JOURNAL_FILENAME: &str = "journal.jsonl";

/// Hard upper cap on journal bytes read into memory (`DATA_HANDLING.md` §4: 50 MiB).
pub const MAX_JOURNAL_BYTES_CAP: usize = 50 * 1024 * 1024;

/// Maximum single JSONL line size in bytes (`SR-DOS-01`).
pub const MAX_JOURNAL_LINE_BYTES: usize = 65_536;

/// Genesis `prev_hash` value (64 hex zeros) for sequence number 1.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Lifecycle state of a tracked CyroWall incident reconstructed from the append-only journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    /// Alert recorded without suspending any process (`ALERT_ONLY` or refused suspend).
    AlertOnly,
    /// Write-ahead `SuspendIntent` persisted before `SIGSTOP`, but no `SuspendOutcome` followed
    /// (e.g. daemon crashed or upgrade interrupted mid-suspend). Treated as open & `Ambiguous`!
    SuspendPendingWriteAhead,
    /// Process was suspended by CyroWall and verified stopped (`State: T`).
    Suspended,
    /// Process was suspended by CyroWall, but pre-existing stop or debugger ambiguity was noted.
    SuspendedAmbiguous,
    /// Process was explicitly resumed by user confirmation via normal `incident resume`.
    Resumed,
    /// Process was explicitly resumed via daemonless `emergency-resume`.
    ResumedEmergency,
    /// Process exited before or while suspended; no `SIGCONT` needed.
    ExitedWhileSuspended,
    /// Suspend intent was aborted (e.g. `ESRCH`, `EPERM`, or identity mismatch at signal time).
    SuspendAborted,
    /// Operator recorded a manual review/acknowledgment on a non-suspended incident.
    Reviewed,
}

impl IncidentStatus {
    /// Returns true if this incident represents an open CyroWall suspension that MUST NOT be
    /// pruned by retention and MUST be surfaced on daemon restart / `emergency-status`.
    pub const fn is_open_suspended(self) -> bool {
        matches!(
            self,
            Self::SuspendPendingWriteAhead | Self::Suspended | Self::SuspendedAmbiguous
        )
    }
}

/// Operator manual review decision stored in the audit journal (`07-MUDAHALE-MOTORU/TODO.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualReviewDecision {
    Acknowledged,
    ConfirmedFalsePositive,
    ConfirmedThreat,
    TerminateRequestedDisabledInMvp,
}

/// Snapshot of verified target identity persisted inside the root-only journal (`SR-REC-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedProcessIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time_ticks: u64,
    pub untrusted_comm: String,
    pub exe_path_root_only: Option<PathBuf>,
    pub exe_deleted: bool,
    pub exe_memfd: bool,
    pub exe_sha256: Option<String>,
    pub cgroup_path: Option<String>,
    pub systemd_unit: Option<String>,
}

impl PersistedProcessIdentity {
    /// Converts persisted identity into a strict [`VerifiedSignalTarget`] for `Resume`.
    pub fn to_verified_target(&self) -> VerifiedSignalTarget {
        VerifiedSignalTarget {
            pid: self.pid,
            uid: self.uid,
            start_time_ticks: self.start_time_ticks,
            exe_path: self.exe_path_root_only.clone(),
            exe_deleted: self.exe_deleted,
            exe_memfd: self.exe_memfd,
        }
    }
}

/// Bounded lineage context stored for operator inspection ONLY (never auto-suspended in MVP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageContextEntry {
    pub pid: u32,
    pub start_time_ticks: Option<u64>,
    pub untrusted_comm: String,
    pub exe_basename: Option<String>,
}

impl From<&ParentSummary> for LineageContextEntry {
    fn from(parent: &ParentSummary) -> Self {
        Self {
            pid: parent.pid,
            start_time_ticks: parent.start_time_ticks,
            untrusted_comm: sanitize_untrusted_text(&parent.untrusted_comm, 64),
            exe_basename: parent
                .exe_basename
                .as_deref()
                .map(|b| sanitize_untrusted_text(b, 64)),
        }
    }
}

/// Typed event payload written to each append-only journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum IncidentJournalEvent {
    /// Non-blocking alert recorded (`ALERT_ONLY`, degraded fallback, protected refusal, etc.).
    AlertRecorded {
        target: Option<PersistedProcessIdentity>,
        risk_score: u32,
        risk_level: RiskLevel,
        confidence: AttributionConfidence,
        protected_root_label: String,
        affected_file_count: u32,
        reason: String,
        evidence: Vec<EvidenceItem>,
        #[serde(default)]
        sample_paths_root_only: Vec<String>,
        #[serde(default)]
        attribution_root_only: Option<SourceAttribution>,
        #[serde(default)]
        lineage_context: Vec<LineageContextEntry>,
    },
    /// Write-ahead intent persisted and `fsync`ed BEFORE `SIGSTOP` (`SR-REC-01`).
    SuspendIntent {
        target: PersistedProcessIdentity,
        cyrowall_action: String,
        risk_score: u32,
        risk_level: RiskLevel,
        confidence: AttributionConfidence,
        protected_root_label: String,
        affected_file_count: u32,
        evidence: Vec<EvidenceItem>,
        #[serde(default)]
        sample_paths_root_only: Vec<String>,
        #[serde(default)]
        attribution_root_only: Option<SourceAttribution>,
        #[serde(default)]
        lineage_context: Vec<LineageContextEntry>,
        /// True if process was already in `State: T/t` before CyroWall sent `SIGSTOP`.
        pre_existing_stop_detected: bool,
        /// Count of other active processes observed in the same session/cgroup (`SR-RESP-05`).
        fan_out_active_peers: u32,
    },
    /// Outcome persisted and `fsync`ed immediately AFTER `SIGSTOP` (`SR-REC-01`).
    SuspendOutcome {
        signal_outcome: SignalOutcome,
        observed_state_after: Option<ProcessState>,
        /// Latency from first suspicious event to verified `SIGSTOP` in nanoseconds (if known).
        stop_latency_ns: Option<u64>,
        /// Synthetic/observed files affected before the process stopped.
        files_lost_before_stop: u32,
    },
    /// Same-UID self-`SIGCONT` evasion detected on an open suspended process (`ADR-010`, `T-07`).
    SelfSigcontEvasion {
        observed_state: ProcessState,
        re_suspend_attempt: u8,
        re_suspend_outcome: Option<SignalOutcome>,
        alert_message: String,
    },
    /// Warning emitted when peer processes in the same cgroup/session continue writing (`SR-RESP-05`).
    FanOutPeerActivity {
        group_label: String,
        active_peer_count: u32,
        note: String,
    },
    /// Explicit user-confirmed resume request recorded before `SIGCONT` (`SR-REC-02..05`).
    ResumeRequested {
        actor_uid: u32,
        via_emergency_cli: bool,
        ownership_assessment: StopOwnership,
        user_confirmed: bool,
        ambiguous_double_confirmed: bool,
    },
    /// Result of `SIGCONT` delivery recorded after resume attempt (`SR-REC-04`).
    ResumeOutcome {
        actor_uid: u32,
        via_emergency_cli: bool,
        signal_outcome: SignalOutcome,
        note: String,
    },
    /// Process exited naturally or was terminated externally while CyroWall had it suspended.
    ProcessExitedObserved { reason: String },
    /// Manual operator review/approval recorded in the tamper-evident audit trail.
    ManualReviewAudit {
        actor_uid: u32,
        decision: ManualReviewDecision,
        note: String,
    },
    /// Recorded on daemon startup when open suspended incidents are reconciled (never auto-resumed).
    DaemonRestartRecovery {
        open_suspended_incident_ids: Vec<String>,
        auto_resumed: bool,
    },
    /// Recorded when operator invokes single-step "disable protection & review suspended processes".
    ProtectionDisableReview {
        actor_uid: u32,
        open_suspended_incident_ids: Vec<String>,
        auto_resumed: bool,
    },
    /// Recorded whenever a user policy change (protect/unprotect, mode, allowlist) is attempted.
    PolicyChangeAudit {
        actor_uid: u32,
        action: String,
        polkit_action_id: String,
        authorized: bool,
        summary: String,
    },
    /// Recorded whenever `--sensitive` / `--root-details` incident access is attempted (`Faz 10`).
    SensitiveAccessAudit {
        actor_uid: u32,
        polkit_action_id: String,
        authorized: bool,
        reason: String,
    },
    /// Recorded when the unprivileged user-session agent connects or unexpectedly disconnects (`ADR-003`).
    AgentLifecycleAudit {
        agent_uid: u32,
        event: String,
        note: String,
    },
}

/// Single tamper-evident append-only record stored as one JSONL line in `journal.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRecord {
    pub schema_version: u16,
    pub seq: u64,
    pub incident_id: String,
    pub wall_time_ms: u64,
    pub monotonic_ns: u64,
    pub event: IncidentJournalEvent,
    pub prev_hash: String,
    pub record_hash: String,
}

/// Canonical subset hashed to compute `JournalRecord::record_hash`.
#[derive(Serialize)]
struct HashableJournalPayload<'a> {
    schema_version: u16,
    seq: u64,
    incident_id: &'a str,
    wall_time_ms: u64,
    monotonic_ns: u64,
    event: &'a IncidentJournalEvent,
    prev_hash: &'a str,
}

impl JournalRecord {
    /// Computes the deterministic SHA-256 hex digest over all record fields and `prev_hash`.
    pub fn compute_hash(
        schema_version: u16,
        seq: u64,
        incident_id: &str,
        wall_time_ms: u64,
        monotonic_ns: u64,
        event: &IncidentJournalEvent,
        prev_hash: &str,
    ) -> Result<String, CyroWallError> {
        let payload = HashableJournalPayload {
            schema_version,
            seq,
            incident_id,
            wall_time_ms,
            monotonic_ns,
            event,
            prev_hash,
        };
        let bytes = serde_json::to_vec(&payload)
            .map_err(|e| CyroWallError::IncidentJournalFailure(format!("hash serialize: {e}")))?;
        Ok(sha256_hex(&bytes))
    }

    /// Creates a newly hashed v1 journal record linked to `prev_hash`.
    pub fn new(
        seq: u64,
        incident_id: String,
        wall_time_ms: u64,
        monotonic_ns: u64,
        event: IncidentJournalEvent,
        prev_hash: String,
    ) -> Result<Self, CyroWallError> {
        let record_hash = Self::compute_hash(
            INCIDENT_JOURNAL_SCHEMA_VERSION,
            seq,
            &incident_id,
            wall_time_ms,
            monotonic_ns,
            &event,
            &prev_hash,
        )?;
        Ok(Self {
            schema_version: INCIDENT_JOURNAL_SCHEMA_VERSION,
            seq,
            incident_id,
            wall_time_ms,
            monotonic_ns,
            event,
            prev_hash,
            record_hash,
        })
    }

    /// Recomputes and verifies this record's `record_hash` and `prev_hash` linkage.
    pub fn verify_against(
        &self,
        expected_seq: u64,
        expected_prev_hash: &str,
    ) -> Result<(), String> {
        if self.schema_version != INCIDENT_JOURNAL_SCHEMA_VERSION {
            return Err(format!(
                "unsupported journal schema_version {} (expected {INCIDENT_JOURNAL_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.seq != expected_seq {
            return Err(format!(
                "sequence discontinuity: expected {expected_seq}, got {}",
                self.seq
            ));
        }
        if self.prev_hash != expected_prev_hash {
            return Err(format!(
                "hash chain broken at seq {}: prev_hash mismatch",
                self.seq
            ));
        }
        let expected_hash = Self::compute_hash(
            self.schema_version,
            self.seq,
            &self.incident_id,
            self.wall_time_ms,
            self.monotonic_ns,
            &self.event,
            &self.prev_hash,
        )
        .map_err(|e| e.to_string())?;
        if self.record_hash != expected_hash {
            return Err(format!(
                "tampering detected at seq {}: record_hash mismatch",
                self.seq
            ));
        }
        Ok(())
    }
}

/// Reconstructed state of one incident from the verified append-only journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconstructedIncident {
    pub incident_id: String,
    pub status: IncidentStatus,
    pub created_wall_time_ms: u64,
    pub updated_wall_time_ms: u64,
    pub target: Option<PersistedProcessIdentity>,
    pub cyrowall_action: String,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub confidence: AttributionConfidence,
    pub protected_root_label: String,
    pub affected_file_count: u32,
    pub pre_existing_stop_detected: bool,
    pub fan_out_active_peers: u32,
    pub evasion_count: u32,
    pub re_suspend_attempts: u8,
    pub stop_latency_ns: Option<u64>,
    pub files_lost_before_stop: Option<u32>,
    pub signal_mechanism: Option<SignalMechanism>,
    pub evidence: Vec<EvidenceItem>,
    pub sample_paths_root_only: Vec<String>,
    pub attribution_root_only: Option<SourceAttribution>,
    pub lineage_context: Vec<LineageContextEntry>,
    pub notes: Vec<String>,
}

impl ReconstructedIncident {
    /// Produces a strictly redacted view safe for notifications, non-root CLI, and IPC (`DH-04`).
    ///
    /// Never contains full file paths, `cwd`, interpreter script paths, or raw `argv`.
    pub fn to_redacted_view(&self) -> RedactedIncidentView {
        let comm = self
            .target
            .as_ref()
            .map(|t| sanitize_untrusted_text(&t.untrusted_comm, 64))
            .unwrap_or_else(|| "unknown".to_owned());
        let exe_basename = self.target.as_ref().and_then(|t| {
            t.exe_path_root_only
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .map(|s| sanitize_untrusted_text(s, 64))
        });

        RedactedIncidentView {
            incident_id: sanitize_untrusted_text(&self.incident_id, 64),
            status: self.status,
            created_wall_time_ms: self.created_wall_time_ms,
            updated_wall_time_ms: self.updated_wall_time_ms,
            pid: self.target.as_ref().map(|t| t.pid),
            uid: self.target.as_ref().map(|t| t.uid),
            start_time_ticks: self.target.as_ref().map(|t| t.start_time_ticks),
            process_comm_sanitized: comm,
            exe_basename,
            cyrowall_action: sanitize_untrusted_text(&self.cyrowall_action, 32),
            risk_score: self.risk_score,
            risk_level: self.risk_level,
            confidence: self.confidence,
            protected_root_label: sanitize_untrusted_text(&self.protected_root_label, 64)
                .replace(['/', '\\'], "_"),
            affected_file_count: self.affected_file_count,
            is_open_suspended: self.status.is_open_suspended(),
            pre_existing_stop_detected: self.pre_existing_stop_detected,
            fan_out_active_peers: self.fan_out_active_peers,
            evasion_count: self.evasion_count,
            re_suspend_attempts: self.re_suspend_attempts,
            stop_latency_ns: self.stop_latency_ns,
            files_lost_before_stop: self.files_lost_before_stop,
            attribution_summary: self
                .attribution_root_only
                .as_ref()
                .map(SourceAttribution::to_redacted_summary),
            lineage_context: self.lineage_context.clone(),
            evidence: self.evidence.clone(),
            available_actions_mvp: MvpActionBoundary::for_status(self.status),
        }
    }

    /// Produces a compact [`RedactedIncidentSummary`] wire record for `cyrowall-events` IPC (`ADR-003`).
    pub fn to_ipc_summary(&self) -> Result<RedactedIncidentSummary, CyroWallError> {
        let comm = self
            .target
            .as_ref()
            .map(|t| t.untrusted_comm.as_str())
            .unwrap_or("unknown");
        RedactedIncidentSummary::new_redacted(
            &self.incident_id,
            self.updated_wall_time_ms,
            &self.cyrowall_action,
            comm,
            self.confidence,
            &self.protected_root_label,
            self.affected_file_count,
            self.status.is_open_suspended(),
        )
        .map_err(CyroWallError::from)
    }
}

/// Explicit MVP action boundary surfaced to users on every incident (`07-MUDAHALE-MOTORU/TODO.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvpActionBoundary {
    pub resume_available: bool,
    pub resume_requires_confirmation: bool,
    pub terminate_available: bool,
    pub terminate_note: String,
    pub process_tree_action: String,
}

impl MvpActionBoundary {
    pub fn for_status(status: IncidentStatus) -> Self {
        Self {
            resume_available: status.is_open_suspended(),
            resume_requires_confirmation: true,
            terminate_available: false,
            terminate_note:
                "Terminate (SIGKILL/SIGTERM) is disabled in CyroWall MVP; only reversible SIGSTOP/SIGCONT is supported."
                    .to_owned(),
            process_tree_action:
                "Parent/sibling process-tree suspension is disabled in MVP; lineage is displayed as context only."
                    .to_owned(),
        }
    }
}

/// Redacted view of an incident safe for non-root CLI, session notifications, and logs (`DH-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedIncidentView {
    pub incident_id: String,
    pub status: IncidentStatus,
    pub created_wall_time_ms: u64,
    pub updated_wall_time_ms: u64,
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub start_time_ticks: Option<u64>,
    pub process_comm_sanitized: String,
    pub exe_basename: Option<String>,
    pub cyrowall_action: String,
    pub risk_score: u32,
    pub risk_level: RiskLevel,
    pub confidence: AttributionConfidence,
    pub protected_root_label: String,
    pub affected_file_count: u32,
    pub is_open_suspended: bool,
    pub pre_existing_stop_detected: bool,
    pub fan_out_active_peers: u32,
    pub evasion_count: u32,
    pub re_suspend_attempts: u8,
    pub stop_latency_ns: Option<u64>,
    pub files_lost_before_stop: Option<u32>,
    pub attribution_summary: Option<RedactedAttributionSummary>,
    pub lineage_context: Vec<LineageContextEntry>,
    pub evidence: Vec<EvidenceItem>,
    pub available_actions_mvp: MvpActionBoundary,
}

/// Verified in-memory projection of an entire incident journal file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedJournalState {
    pub records: Vec<JournalRecord>,
    pub incidents: BTreeMap<String, ReconstructedIncident>,
    pub last_seq: u64,
    pub last_hash: String,
    pub byte_len: usize,
}

impl VerifiedJournalState {
    /// Returns all currently open CyroWall-suspended incidents (including crash-interrupted WAL).
    pub fn open_suspended_incidents(&self) -> Vec<&ReconstructedIncident> {
        self.incidents
            .values()
            .filter(|inc| inc.status.is_open_suspended())
            .collect()
    }
}

/// Parses and strictly verifies a raw JSONL incident journal byte slice (`ADR-007`, `SR-STORE-02`).
///
/// Exposed as a pure function so fuzzers (`fuzz/fuzz_targets/parse_incident_journal.rs`) and
/// offline verification tools can test arbitrary inputs deterministically.
pub fn parse_and_verify_journal_bytes(bytes: &[u8]) -> Result<VerifiedJournalState, CyroWallError> {
    if bytes.len() > MAX_JOURNAL_BYTES_CAP {
        return Err(CyroWallError::IncidentJournalFailure(format!(
            "incident journal exceeds maximum {MAX_JOURNAL_BYTES_CAP} bytes (got {})",
            bytes.len()
        )));
    }

    if bytes.is_empty() {
        return Ok(VerifiedJournalState {
            records: Vec::new(),
            incidents: BTreeMap::new(),
            last_seq: 0,
            last_hash: GENESIS_PREV_HASH.to_owned(),
            byte_len: 0,
        });
    }

    let text = std::str::from_utf8(bytes).map_err(|e| {
        CyroWallError::IncidentJournalFailure(format!("incident journal is not valid UTF-8: {e}"))
    })?;

    let mut records = Vec::new();
    let mut expected_seq: u64 = 1;
    let mut expected_prev_hash = GENESIS_PREV_HASH.to_owned();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        if raw_line.is_empty() {
            return Err(CyroWallError::IncidentJournalFailure(format!(
                "unexpected empty line at line {line_no} in hash-chained journal"
            )));
        }
        if raw_line.len() > MAX_JOURNAL_LINE_BYTES {
            return Err(CyroWallError::IncidentJournalFailure(format!(
                "journal line {line_no} exceeds maximum {MAX_JOURNAL_LINE_BYTES} bytes"
            )));
        }
        let rec: JournalRecord = serde_json::from_str(raw_line).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!(
                "corrupted or truncated JSON at journal line {line_no}: {e}"
            ))
        })?;
        rec.verify_against(expected_seq, &expected_prev_hash)
            .map_err(|msg| {
                CyroWallError::IncidentJournalFailure(format!("journal line {line_no}: {msg}"))
            })?;
        expected_prev_hash = rec.record_hash.clone();
        expected_seq = expected_seq.saturating_add(1);
        records.push(rec);
    }

    let incidents = reconstruct_incidents(&records);
    let last_seq = records.last().map_or(0, |r| r.seq);
    Ok(VerifiedJournalState {
        records,
        incidents,
        last_seq,
        last_hash: expected_prev_hash,
        byte_len: bytes.len(),
    })
}

fn reconstruct_incidents(records: &[JournalRecord]) -> BTreeMap<String, ReconstructedIncident> {
    let mut map: BTreeMap<String, ReconstructedIncident> = BTreeMap::new();

    for rec in records {
        match &rec.event {
            IncidentJournalEvent::AlertRecorded {
                target,
                risk_score,
                risk_level,
                confidence,
                protected_root_label,
                affected_file_count,
                reason,
                evidence,
                sample_paths_root_only,
                attribution_root_only,
                lineage_context,
            } => {
                map.insert(
                    rec.incident_id.clone(),
                    ReconstructedIncident {
                        incident_id: rec.incident_id.clone(),
                        status: IncidentStatus::AlertOnly,
                        created_wall_time_ms: rec.wall_time_ms,
                        updated_wall_time_ms: rec.wall_time_ms,
                        target: target.clone(),
                        cyrowall_action: "ALERT_ONLY".to_owned(),
                        risk_score: *risk_score,
                        risk_level: *risk_level,
                        confidence: *confidence,
                        protected_root_label: protected_root_label.clone(),
                        affected_file_count: *affected_file_count,
                        pre_existing_stop_detected: false,
                        fan_out_active_peers: 0,
                        evasion_count: 0,
                        re_suspend_attempts: 0,
                        stop_latency_ns: None,
                        files_lost_before_stop: None,
                        signal_mechanism: None,
                        evidence: evidence.clone(),
                        sample_paths_root_only: sample_paths_root_only.clone(),
                        attribution_root_only: attribution_root_only.clone(),
                        lineage_context: lineage_context.clone(),
                        notes: vec![reason.clone()],
                    },
                );
            }
            IncidentJournalEvent::SuspendIntent {
                target,
                cyrowall_action,
                risk_score,
                risk_level,
                confidence,
                protected_root_label,
                affected_file_count,
                evidence,
                sample_paths_root_only,
                attribution_root_only,
                lineage_context,
                pre_existing_stop_detected,
                fan_out_active_peers,
            } => {
                map.insert(
                    rec.incident_id.clone(),
                    ReconstructedIncident {
                        incident_id: rec.incident_id.clone(),
                        status: IncidentStatus::SuspendPendingWriteAhead,
                        created_wall_time_ms: rec.wall_time_ms,
                        updated_wall_time_ms: rec.wall_time_ms,
                        target: Some(target.clone()),
                        cyrowall_action: cyrowall_action.clone(),
                        risk_score: *risk_score,
                        risk_level: *risk_level,
                        confidence: *confidence,
                        protected_root_label: protected_root_label.clone(),
                        affected_file_count: *affected_file_count,
                        pre_existing_stop_detected: *pre_existing_stop_detected,
                        fan_out_active_peers: *fan_out_active_peers,
                        evasion_count: 0,
                        re_suspend_attempts: 0,
                        stop_latency_ns: None,
                        files_lost_before_stop: None,
                        signal_mechanism: None,
                        evidence: evidence.clone(),
                        sample_paths_root_only: sample_paths_root_only.clone(),
                        attribution_root_only: attribution_root_only.clone(),
                        lineage_context: lineage_context.clone(),
                        notes: Vec::new(),
                    },
                );
            }
            IncidentJournalEvent::SuspendOutcome {
                signal_outcome,
                observed_state_after,
                stop_latency_ns,
                files_lost_before_stop,
            } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    inc.stop_latency_ns = *stop_latency_ns;
                    inc.files_lost_before_stop = Some(*files_lost_before_stop);
                    match signal_outcome {
                        SignalOutcome::Delivered { mechanism } => {
                            inc.signal_mechanism = Some(*mechanism);
                            inc.status = if inc.pre_existing_stop_detected
                                || matches!(observed_state_after, Some(ProcessState::TracingStop))
                            {
                                IncidentStatus::SuspendedAmbiguous
                            } else {
                                IncidentStatus::Suspended
                            };
                        }
                        SignalOutcome::ProcessExited => {
                            inc.status = IncidentStatus::ExitedWhileSuspended;
                            inc.notes.push("process exited before SIGSTOP".to_owned());
                        }
                        SignalOutcome::PermissionDenied { detail } => {
                            inc.status = IncidentStatus::SuspendAborted;
                            inc.notes
                                .push(format!("SIGSTOP permission denied: {detail}"));
                        }
                        SignalOutcome::IdentityMismatch { reason } => {
                            inc.status = IncidentStatus::SuspendAborted;
                            inc.notes
                                .push(format!("SIGSTOP identity mismatch: {reason}"));
                        }
                        SignalOutcome::Failed { detail } => {
                            inc.status = IncidentStatus::SuspendAborted;
                            inc.notes.push(format!("SIGSTOP failed: {detail}"));
                        }
                    }
                }
            }
            IncidentJournalEvent::SelfSigcontEvasion {
                observed_state,
                re_suspend_attempt,
                re_suspend_outcome,
                alert_message,
            } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    inc.evasion_count = inc.evasion_count.saturating_add(1);
                    inc.re_suspend_attempts = (*re_suspend_attempt).max(inc.re_suspend_attempts);
                    inc.notes.push(format!(
                        "SELF_SIGCONT_EVASION (state={observed_state:?}, attempt={re_suspend_attempt}, outcome={re_suspend_outcome:?}): {alert_message}"
                    ));
                }
            }
            IncidentJournalEvent::FanOutPeerActivity {
                group_label,
                active_peer_count,
                note,
            } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    inc.fan_out_active_peers = inc.fan_out_active_peers.max(*active_peer_count);
                    inc.notes.push(format!(
                        "fan_out_peers({group_label}={active_peer_count}): {note}"
                    ));
                }
            }
            IncidentJournalEvent::ResumeRequested {
                actor_uid,
                via_emergency_cli,
                ..
            } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    inc.notes.push(format!(
                        "resume_requested by uid={actor_uid} emergency={via_emergency_cli}"
                    ));
                }
            }
            IncidentJournalEvent::ResumeOutcome {
                actor_uid,
                via_emergency_cli,
                signal_outcome,
                note,
            } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    match signal_outcome {
                        SignalOutcome::Delivered { .. } => {
                            inc.status = if *via_emergency_cli {
                                IncidentStatus::ResumedEmergency
                            } else {
                                IncidentStatus::Resumed
                            };
                            inc.cyrowall_action = if *via_emergency_cli {
                                "RESUMED_EMERGENCY".to_owned()
                            } else {
                                "RESUMED".to_owned()
                            };
                        }
                        SignalOutcome::ProcessExited => {
                            inc.status = IncidentStatus::ExitedWhileSuspended;
                        }
                        _ => {}
                    }
                    inc.notes.push(format!(
                        "resume_outcome uid={actor_uid} emergency={via_emergency_cli} ({signal_outcome:?}): {note}"
                    ));
                }
            }
            IncidentJournalEvent::ProcessExitedObserved { reason } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    inc.status = IncidentStatus::ExitedWhileSuspended;
                    inc.notes.push(reason.clone());
                }
            }
            IncidentJournalEvent::ManualReviewAudit {
                actor_uid,
                decision,
                note,
            } => {
                if let Some(inc) = map.get_mut(&rec.incident_id) {
                    inc.updated_wall_time_ms = rec.wall_time_ms;
                    if inc.status == IncidentStatus::AlertOnly {
                        inc.status = IncidentStatus::Reviewed;
                    }
                    inc.notes.push(format!(
                        "manual_review uid={actor_uid} decision={decision:?}: {note}"
                    ));
                }
            }
            IncidentJournalEvent::DaemonRestartRecovery { .. }
            | IncidentJournalEvent::ProtectionDisableReview { .. }
            | IncidentJournalEvent::PolicyChangeAudit { .. }
            | IncidentJournalEvent::SensitiveAccessAudit { .. }
            | IncidentJournalEvent::AgentLifecycleAudit { .. } => {
                // Global/access audit records; do not alter individual incident status (never auto-resume).
            }
        }
    }

    map
}

/// Persistent root-only append-only hash-chained incident journal store (`SR-REC-01`, `SR-STORE-01..03`).
#[derive(Debug, Clone)]
pub struct IncidentJournal {
    journal_path: PathBuf,
    max_bytes: usize,
    last_seq: u64,
    last_hash: String,
    byte_len: usize,
    /// Optional fault injection flag for deterministic unit tests (simulates disk full / fsync error).
    simulate_write_failure: bool,
}

impl IncidentJournal {
    /// Opens (or initializes) a hash-chained incident journal at `<dir>/journal.jsonl`,
    /// rejecting symlinks and verifying the entire existing hash chain on open.
    pub fn open_in_dir(dir: &Path, max_mib: u16) -> Result<Self, CyroWallError> {
        let max_bytes = usize::from(max_mib.clamp(1, 50)) * 1024 * 1024;
        ensure_safe_dir(dir)?;
        let journal_path = dir.join(JOURNAL_FILENAME);
        Self::open_file(journal_path, max_bytes)
    }

    /// Opens (or initializes) a hash-chained incident journal at an explicit file path.
    pub fn open_file(journal_path: PathBuf, max_bytes: usize) -> Result<Self, CyroWallError> {
        let clamped_max = max_bytes.clamp(4096, MAX_JOURNAL_BYTES_CAP);
        if let Some(parent) = journal_path.parent() {
            ensure_safe_dir(parent)?;
        }

        if journal_path.exists() {
            reject_symlink(&journal_path)?;
            let state = Self::read_and_verify_file(&journal_path)?;
            Ok(Self {
                journal_path,
                max_bytes: clamped_max,
                last_seq: state.last_seq,
                last_hash: state.last_hash,
                byte_len: state.byte_len,
                simulate_write_failure: false,
            })
        } else {
            Ok(Self {
                journal_path,
                max_bytes: clamped_max,
                last_seq: 0,
                last_hash: GENESIS_PREV_HASH.to_owned(),
                byte_len: 0,
                simulate_write_failure: false,
            })
        }
    }

    /// Reads and verifies an existing journal file read-only without creating or mutating files.
    /// Used by `emergency-status` and `incident list/show`.
    pub fn load_readonly(journal_path: &Path) -> Result<VerifiedJournalState, CyroWallError> {
        if !journal_path.exists() {
            return Ok(VerifiedJournalState {
                records: Vec::new(),
                incidents: BTreeMap::new(),
                last_seq: 0,
                last_hash: GENESIS_PREV_HASH.to_owned(),
                byte_len: 0,
            });
        }
        Self::read_and_verify_file(journal_path)
    }

    fn read_and_verify_file(journal_path: &Path) -> Result<VerifiedJournalState, CyroWallError> {
        reject_symlink(journal_path)?;
        let meta = fs::symlink_metadata(journal_path).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!(
                "cannot stat journal {}: {e}",
                journal_path.display()
            ))
        })?;
        if !meta.file_type().is_file() {
            return Err(CyroWallError::IncidentJournalFailure(
                "incident journal path is not a regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o7777;
            if (mode & 0o002) != 0 {
                return Err(CyroWallError::IncidentJournalFailure(format!(
                    "incident journal '{}' is world-writable (mode {:04o}); refusing untrusted state",
                    journal_path.display(),
                    mode
                )));
            }
        }
        if meta.len() > MAX_JOURNAL_BYTES_CAP as u64 {
            return Err(CyroWallError::IncidentJournalFailure(format!(
                "incident journal file size {} exceeds hard cap {MAX_JOURNAL_BYTES_CAP}",
                meta.len()
            )));
        }

        let mut file = File::open(journal_path).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!(
                "cannot open journal {}: {e}",
                journal_path.display()
            ))
        })?;
        let mut buf = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut buf).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("cannot read journal: {e}"))
        })?;
        parse_and_verify_journal_bytes(&buf)
    }

    /// Enables or disables simulated write/`fsync` failure (for deterministic crash/WAL tests).
    pub fn set_simulate_write_failure(&mut self, fail: bool) {
        self.simulate_write_failure = fail;
    }

    /// Returns the filesystem path of this journal file.
    pub fn path(&self) -> &Path {
        &self.journal_path
    }

    /// Returns the current sequence number.
    pub const fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Returns the current chain tip hash.
    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Reloads and verifies the entire journal from disk.
    pub fn load_verified(&self) -> Result<VerifiedJournalState, CyroWallError> {
        Self::load_readonly(&self.journal_path)
    }

    /// Appends a single hash-chained record and calls `fsync` (`sync_all`) before returning (`SR-REC-01`).
    pub fn append(
        &mut self,
        incident_id: String,
        wall_time_ms: u64,
        monotonic_ns: u64,
        event: IncidentJournalEvent,
    ) -> Result<JournalRecord, CyroWallError> {
        if self.simulate_write_failure {
            return Err(CyroWallError::IncidentJournalFailure(
                "simulated journal write/fsync failure".to_owned(),
            ));
        }

        if let Some(parent) = self.journal_path.parent() {
            ensure_safe_dir(parent)?;
        }
        if self.journal_path.exists() {
            reject_symlink(&self.journal_path)?;
        }

        let next_seq = self.last_seq.saturating_add(1);
        let record = JournalRecord::new(
            next_seq,
            incident_id,
            wall_time_ms,
            monotonic_ns,
            event,
            self.last_hash.clone(),
        )?;

        let mut line = serde_json::to_string(&record)
            .map_err(|e| CyroWallError::IncidentJournalFailure(format!("serialize record: {e}")))?;
        line.push('\n');

        if line.len() > MAX_JOURNAL_LINE_BYTES {
            return Err(CyroWallError::IncidentJournalFailure(format!(
                "serialized journal line {} bytes exceeds cap {MAX_JOURNAL_LINE_BYTES}",
                line.len()
            )));
        }

        if self.byte_len.saturating_add(line.len()) > self.max_bytes {
            return Err(CyroWallError::IncidentJournalFailure(format!(
                "incident journal size cap ({} bytes) exceeded; prune closed incidents first",
                self.max_bytes
            )));
        }

        let created_new = !self.journal_path.exists();
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&self.journal_path).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("failed to open journal for append: {e}"))
        })?;

        file.write_all(line.as_bytes()).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("failed to write journal record: {e}"))
        })?;
        file.sync_all().map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("failed to fsync journal record: {e}"))
        })?;

        if created_new && let Some(parent) = self.journal_path.parent() {
            sync_directory(parent)?;
        }

        self.last_seq = next_seq;
        self.last_hash = record.record_hash.clone();
        self.byte_len = self.byte_len.saturating_add(line.len());

        Ok(record)
    }

    /// Prunes closed incidents older than `cutoff_wall_time_ms` while preserving EVERY open
    /// `Suspended` / `SuspendPendingWriteAhead` incident (`DATA_HANDLING.md` §4).
    ///
    /// Re-chains the surviving records deterministically and replaces the journal atomically.
    pub fn prune_closed(&mut self, cutoff_wall_time_ms: u64) -> Result<usize, CyroWallError> {
        let state = self.load_verified()?;
        if state.records.is_empty() {
            return Ok(0);
        }

        let mut kept_events = Vec::new();
        let mut pruned_count = 0usize;

        for rec in &state.records {
            let keep = match state.incidents.get(&rec.incident_id) {
                Some(inc) => {
                    inc.status.is_open_suspended()
                        || inc.updated_wall_time_ms >= cutoff_wall_time_ms
                }
                None => rec.wall_time_ms >= cutoff_wall_time_ms,
            };
            if keep {
                kept_events.push((
                    rec.incident_id.clone(),
                    rec.wall_time_ms,
                    rec.monotonic_ns,
                    rec.event.clone(),
                ));
            } else {
                pruned_count += 1;
            }
        }

        if pruned_count == 0 {
            return Ok(0);
        }

        let mut new_buf = Vec::new();
        let mut prev_hash = GENESIS_PREV_HASH.to_owned();
        let mut seq = 0u64;
        for (incident_id, wall_time_ms, monotonic_ns, event) in kept_events {
            seq += 1;
            let rec = JournalRecord::new(
                seq,
                incident_id,
                wall_time_ms,
                monotonic_ns,
                event,
                prev_hash,
            )?;
            prev_hash = rec.record_hash.clone();
            let line = serde_json::to_string(&rec).map_err(|e| {
                CyroWallError::IncidentJournalFailure(format!("re-chain serialize: {e}"))
            })?;
            new_buf.extend_from_slice(line.as_bytes());
            new_buf.push(b'\n');
        }

        let tmp_path = self.journal_path.with_extension("jsonl.tmp");
        if tmp_path.exists() {
            reject_symlink(&tmp_path)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("open prune temp file: {e}"))
        })?;
        tmp_file.write_all(&new_buf).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("write prune temp file: {e}"))
        })?;
        tmp_file.sync_all().map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("fsync prune temp file: {e}"))
        })?;
        drop(tmp_file);

        fs::rename(&tmp_path, &self.journal_path).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!("atomic rename pruned journal: {e}"))
        })?;
        if let Some(parent) = self.journal_path.parent() {
            sync_directory(parent)?;
        }

        self.last_seq = seq;
        self.last_hash = prev_hash;
        self.byte_len = new_buf.len();
        Ok(pruned_count)
    }
}

fn ensure_safe_dir(dir: &Path) -> Result<(), CyroWallError> {
    if dir.exists() {
        reject_symlink(dir)?;
        let meta = fs::symlink_metadata(dir).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!(
                "cannot inspect incident dir {}: {e}",
                dir.display()
            ))
        })?;
        if !meta.file_type().is_dir() {
            return Err(CyroWallError::IncidentJournalFailure(format!(
                "incident path {} is not a directory",
                dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o7777;
            if (mode & 0o002) != 0 {
                return Err(CyroWallError::IncidentJournalFailure(format!(
                    "incident dir {} is world-writable (mode {:04o}); refusing unsafe storage",
                    dir.display(),
                    mode
                )));
            }
            if (mode & 0o077) != 0 {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    } else {
        fs::create_dir_all(dir).map_err(|e| {
            CyroWallError::IncidentJournalFailure(format!(
                "cannot create incident dir {}: {e}",
                dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

fn reject_symlink(path: &Path) -> Result<(), CyroWallError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        CyroWallError::IncidentJournalFailure(format!("cannot stat path {}: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CyroWallError::IncidentJournalFailure(format!(
            "symlink hazard rejected for incident journal path {}",
            path.display()
        )));
    }
    Ok(())
}

fn sync_directory(dir: &Path) -> Result<(), CyroWallError> {
    let dir_file = File::open(dir).map_err(|e| {
        CyroWallError::IncidentJournalFailure(format!("open dir for fsync {}: {e}", dir.display()))
    })?;
    dir_file.sync_all().map_err(|e| {
        CyroWallError::IncidentJournalFailure(format!("fsync dir {}: {e}", dir.display()))
    })
}
