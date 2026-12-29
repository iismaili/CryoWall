//! Policy-gated `ResponseController`, stop-ownership verifier, self-`SIGCONT` evasion monitor,
//! and daemonless recovery executors (`Faz 07`, `SR-RESP-01..05`, `SR-REC-01..05`, `ADR-007`, `ADR-010`).

use std::collections::BTreeMap;
use std::path::Path;

use cyrowall_events::{AttributionConfidence, sanitize_untrusted_text};
use serde::{Deserialize, Serialize};

use crate::attribution::SourceAttribution;
use crate::bounded::{BoundedRingQueue, QueuePushOutcome};
use crate::canary::SelfProcessIdentity;
use crate::config::OperationMode;
use crate::detection::{RiskAssessment, RiskLevel};
use crate::error::CyroWallError;
use crate::response::config::ResponseConfig;
use crate::response::journal::{
    IncidentJournal, IncidentJournalEvent, IncidentStatus, LineageContextEntry,
    ManualReviewDecision, MvpActionBoundary, PersistedProcessIdentity, ReconstructedIncident,
    RedactedIncidentView, VerifiedJournalState,
};
use crate::response::process_ops::{
    LiveProcessSnapshot, ProcessControlOps, ProcessState, ReversibleSignal, SignalMechanism,
    SignalOutcome, StopOwnership, VerifiedSignalTarget,
};
use crate::response::protected::{ProtectionReason, check_protected_process};

/// Maximum buffered redacted session alerts kept in memory by `ResponseController`.
pub const MAX_PENDING_SESSION_ALERTS: usize = 128;

/// Event-side context passed alongside a [`RiskAssessment`] into [`ResponseController`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseContext {
    /// Redacted protected root label (e.g. `"Documents"`).
    pub protected_root_label: String,
    /// Number of affected files observed for this process up to the intervention point.
    pub affected_file_count: u32,
    /// Monotonic timestamp (ns) of the first suspicious event in the current burst (for latency measurement).
    pub first_suspicious_event_ns: Option<u64>,
    /// Bounded root-only sample file paths (capped to `max_sample_paths_per_incident <= 20`).
    pub sample_paths_root_only: Vec<String>,
    /// Optional cgroup/session group label for fan-out peer warnings.
    pub group_label: Option<String>,
}

impl Default for ResponseContext {
    fn default() -> Self {
        Self {
            protected_root_label: "unknown".to_owned(),
            affected_file_count: 0,
            first_suspicious_event_ns: None,
            sample_paths_root_only: Vec::new(),
            group_label: None,
        }
    }
}

/// High-level alert kind surfaced to the user session agent / CLI (`SR-CAN-04`, `DH-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionAlertKind {
    BehavioralAlert,
    ProcessSuspended,
    SelfSigcontEvasion,
    FanOutPeerWarning,
    RestartOrphanedSuspended,
    JournalDegraded,
    ProtectedProcessRefused,
}

/// Strictly redacted user-session alert (`DH-04`, `SR-CAN-04`).
///
/// Never contains full file paths, `cwd`, script paths, or raw command lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAlert {
    pub kind: SessionAlertKind,
    pub incident_id: Option<String>,
    pub wall_time_ms: u64,
    /// `false` for critical security alerts (`ProcessSuspended`, `SelfSigcontEvasion`,
    /// `RestartOrphanedSuspended`, `JournalDegraded`) so noisy events cannot suppress them (`SR-CAN-04`).
    pub suppressible: bool,
    pub title: String,
    pub summary: String,
    pub mvp_boundary: Option<MvpActionBoundary>,
}

/// Outcome returned by [`ResponseController::handle_assessment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ResponseDecision {
    /// Risk level below alert/action threshold (`Low` or `Medium`).
    NoAction,
    /// Alert recorded without signaling (`ALERT_ONLY`, unconfirmed opt-in, degraded telemetry, low confidence).
    AlertOnly { incident_id: String, reason: String },
    /// Process matched immutable critical-process protection or verified allowlist (`SR-RESP-02`).
    ProtectedRefused {
        incident_id: String,
        reason: ProtectionReason,
    },
    /// Target process is already suspended under an open CyroWall incident.
    AlreadySuspended { incident_id: String },
    /// Process identity could not be verified, exited, or PID reuse detected before signaling (`SR-ID-02..03`).
    Aborted {
        incident_id: Option<String>,
        reason: String,
    },
    /// Write-ahead incident journal failed; `SIGSTOP` strictly aborted (`SR-REC-01`).
    JournalFailureAborted { error: String },
    /// Verified target process was suspended via reversible `SIGSTOP` (`ADR-007`, `ADR-010`).
    Suspended {
        incident_id: String,
        pid: u32,
        start_time_ticks: u64,
        mechanism: SignalMechanism,
        verified_stopped: bool,
        pre_existing_stop_detected: bool,
        stop_latency_ns: Option<u64>,
        files_lost_before_stop: u32,
        fan_out_active_peers: u32,
    },
}

/// Event emitted when active monitoring detects same-UID self-`SIGCONT` evasion (`ADR-010`, `T-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvasionEvent {
    pub incident_id: String,
    pub pid: u32,
    pub observed_state: ProcessState,
    pub re_suspend_attempt: u8,
    pub re_suspend_outcome: Option<SignalOutcome>,
}

/// Detailed stop-ownership evaluation for one incident (`SR-REC-02`, `ADR-007`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopOwnershipReport {
    pub incident_id: String,
    pub incident_status: Option<IncidentStatus>,
    pub ownership: StopOwnership,
    pub expected_pid: Option<u32>,
    pub expected_start_time_ticks: Option<u64>,
    pub expected_uid: Option<u32>,
    pub observed_state: Option<ProcessState>,
    pub observed_tracer_pid: Option<u32>,
    pub process_comm_sanitized: String,
    pub exe_basename: Option<String>,
    pub requires_double_confirmation: bool,
    pub mvp_boundary: MvpActionBoundary,
}

/// Request parameters for executing a verified `Resume` (`SIGCONT`) (`SR-REC-03..05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeExecutionRequest {
    pub actor_uid: u32,
    pub via_emergency_cli: bool,
    /// Must be `true`; automatic resume is strictly forbidden (`SR-REC-03`).
    pub user_confirmed: bool,
    /// Must be `true` when `StopOwnership::Ambiguous` is detected (e.g. `TracerPid != 0` or WAL crash).
    pub confirm_ambiguous: bool,
    pub wall_time_ms: u64,
    pub monotonic_ns: u64,
}

/// Outcome of a verified `Resume` (`SIGCONT`) execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeExecutionResult {
    pub incident_id: String,
    pub ownership: StopOwnership,
    pub signal_outcome: SignalOutcome,
    pub via_emergency_cli: bool,
}

/// Report returned by daemon startup reconciliation (`ADR-007`, `SR-REC-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupReconcileReport {
    pub open_suspended_count: usize,
    pub still_suspended_incidents: Vec<StopOwnershipReport>,
    pub exited_while_down_ids: Vec<String>,
    pub auto_resumed_count: usize,
}

/// Report returned by daemonless `emergency-status` (`ADR-007`, `SR-REC-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyStatusReport {
    pub journal_verified: bool,
    pub total_records: usize,
    pub open_suspended_count: usize,
    pub open_incidents: Vec<StopOwnershipReport>,
    pub pidfd_supported: bool,
    pub caller_euid: u32,
    pub daemon_required: bool,
}

/// Result of single-step "disable protection & review CyroWall-suspended processes" flow (`TODO` line 19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisableProtectionReviewReport {
    pub previous_mode: OperationMode,
    pub new_mode: OperationMode,
    pub auto_resumed_count: usize,
    pub open_suspended_to_review: Vec<StopOwnershipReport>,
    pub guidance: String,
}

/// Operational counters exposed by [`ResponseController`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseStats {
    pub assessments_seen: u64,
    pub alerts_recorded: u64,
    pub suspends_attempted: u64,
    pub suspends_succeeded: u64,
    pub suspends_aborted: u64,
    pub protected_refusals: u64,
    pub journal_failures: u64,
    pub evasion_detections: u64,
    pub re_suspend_attempts: u64,
    pub resumes_succeeded: u64,
    pub resumes_refused: u64,
    pub alerts_dropped: u64,
}

/// Internal tracking record for an actively monitored CyroWall-suspended process.
#[derive(Debug, Clone)]
struct ActiveSuspendedTrack {
    incident_id: String,
    target: VerifiedSignalTarget,
    re_suspend_attempts: u8,
    last_evasion_poll_ns: u64,
}

/// Decoupled, policy-gated process response controller (`SR-RESP-03`).
#[derive(Debug)]
pub struct ResponseController<P: ProcessControlOps> {
    config: ResponseConfig,
    mode: OperationMode,
    journal: IncidentJournal,
    ops: P,
    self_identity: SelfProcessIdentity,
    active_suspended: BTreeMap<String, ActiveSuspendedTrack>,
    critical_alerts: BoundedRingQueue<SessionAlert>,
    pending_alerts: BoundedRingQueue<SessionAlert>,
    stats: ResponseStats,
    journal_degraded: bool,
    next_incident_nonce: u64,
}

impl<P: ProcessControlOps> ResponseController<P> {
    /// Constructs a new `ResponseController` with strict validation and verified journal state.
    pub fn new(
        config: ResponseConfig,
        mode: OperationMode,
        journal: IncidentJournal,
        ops: P,
        self_identity: SelfProcessIdentity,
    ) -> Result<Self, CyroWallError> {
        config.validate()?;
        Ok(Self {
            config,
            mode,
            journal,
            ops,
            self_identity,
            active_suspended: BTreeMap::new(),
            critical_alerts: BoundedRingQueue::with_capacity(MAX_PENDING_SESSION_ALERTS),
            pending_alerts: BoundedRingQueue::with_capacity(MAX_PENDING_SESSION_ALERTS),
            stats: ResponseStats::default(),
            journal_degraded: false,
            next_incident_nonce: 1,
        })
    }

    pub const fn mode(&self) -> OperationMode {
        self.mode
    }

    /// Dynamically updates response policy and operational mode (e.g., on live IPC `mode`
    /// or `unprotect` changes) while preserving open suspended tracking and the single
    /// hash-chained incident journal.
    pub fn update_policy(
        &mut self,
        config: ResponseConfig,
        mode: OperationMode,
    ) -> Result<(), CyroWallError> {
        config.validate()?;
        self.config = config;
        self.mode = mode;
        Ok(())
    }

    pub const fn stats(&self) -> ResponseStats {
        self.stats
    }

    pub const fn is_journal_degraded(&self) -> bool {
        self.journal_degraded
    }

    pub fn open_suspended_count(&self) -> usize {
        self.active_suspended.len()
    }

    pub fn journal(&self) -> &IncidentJournal {
        &self.journal
    }

    pub fn journal_mut(&mut self) -> &mut IncidentJournal {
        &mut self.journal
    }

    pub fn ops(&self) -> &P {
        &self.ops
    }

    /// Drains pending redacted session alerts for delivery to `cyrowall-agent` / CLI.
    /// Critical un-suppressible alerts (`SUSPEND`, self-`SIGCONT`, `degraded`, restart) are
    /// always returned first (`SR-CAN-04`).
    pub fn drain_alerts(&mut self) -> Vec<SessionAlert> {
        let mut out = Vec::new();
        while let Some(alert) = self.critical_alerts.pop() {
            out.push(alert);
        }
        while let Some(alert) = self.pending_alerts.pop() {
            out.push(alert);
        }
        out
    }

    fn push_alert(&mut self, alert: SessionAlert) {
        let queue = if alert.suppressible {
            &mut self.pending_alerts
        } else {
            &mut self.critical_alerts
        };
        if matches!(
            queue.try_push(alert),
            QueuePushOutcome::DroppedOverflow { .. }
        ) {
            self.stats.alerts_dropped = self.stats.alerts_dropped.saturating_add(1);
        }
    }

    fn allocate_incident_id(&mut self, wall_time_ms: u64) -> String {
        let nonce = self.next_incident_nonce;
        self.next_incident_nonce = self.next_incident_nonce.saturating_add(1);
        format!("inc-{wall_time_ms}-{nonce}")
    }

    /// Reconciles persisted open suspended incidents on daemon startup (`ADR-007`, `SR-REC-03`).
    ///
    /// **Invariant:** NEVER sends automatic `SIGCONT`. Re-registers still-alive suspended processes
    /// for active `T-07` monitoring and emits an un-suppressible alert so the user knows recovery
    /// is available via `incident resume` or `emergency-resume`.
    pub fn reconcile_on_startup(
        &mut self,
        wall_time_ms: u64,
        now_ns: u64,
    ) -> Result<StartupReconcileReport, CyroWallError> {
        let state = self.journal.load_verified()?;
        let mut still_suspended = Vec::new();
        let mut still_suspended_ids = Vec::new();
        let mut exited_ids = Vec::new();

        for inc in state.open_suspended_incidents() {
            let report = evaluate_stop_ownership(&state, &inc.incident_id, &self.ops);
            match report.ownership {
                StopOwnership::ProcessExited => {
                    let _ = self.journal.append(
                        inc.incident_id.clone(),
                        wall_time_ms,
                        now_ns,
                        IncidentJournalEvent::ProcessExitedObserved {
                            reason: "process no longer alive on daemon startup reconciliation"
                                .to_owned(),
                        },
                    );
                    exited_ids.push(inc.incident_id.clone());
                }
                StopOwnership::IdentityMismatch { ref reason } => {
                    let _ = self.journal.append(
                        inc.incident_id.clone(),
                        wall_time_ms,
                        now_ns,
                        IncidentJournalEvent::ProcessExitedObserved {
                            reason: format!(
                                "original process gone (PID reused across restart/reboot): {reason}"
                            ),
                        },
                    );
                    exited_ids.push(inc.incident_id.clone());
                }
                StopOwnership::CyroWallOwned
                | StopOwnership::Ambiguous { .. }
                | StopOwnership::NotStopped { .. } => {
                    if let Some(ref target) = inc.target
                        && self.active_suspended.len() < self.config.max_active_suspended
                    {
                        self.active_suspended.insert(
                            inc.incident_id.clone(),
                            ActiveSuspendedTrack {
                                incident_id: inc.incident_id.clone(),
                                target: target.to_verified_target(),
                                re_suspend_attempts: inc.re_suspend_attempts,
                                last_evasion_poll_ns: now_ns,
                            },
                        );
                    }
                    still_suspended_ids.push(inc.incident_id.clone());
                    still_suspended.push(report);
                }
                StopOwnership::NotCyroWallOwned { .. } => {}
            }
        }

        if !still_suspended_ids.is_empty() {
            let _ = self.journal.append(
                format!("sys-restart-{wall_time_ms}"),
                wall_time_ms,
                now_ns,
                IncidentJournalEvent::DaemonRestartRecovery {
                    open_suspended_incident_ids: still_suspended_ids.clone(),
                    auto_resumed: false,
                },
            );
            self.push_alert(SessionAlert {
                kind: SessionAlertKind::RestartOrphanedSuspended,
                incident_id: still_suspended_ids.first().cloned(),
                wall_time_ms,
                suppressible: false,
                title: "CyroWall restarted with suspended processes".to_owned(),
                summary: format!(
                    "{} CyroWall-suspended process(es) remain paused after restart (never auto-resumed). Run `cyrowallctl emergency-status` or `cyrowallctl incident list` to review.",
                    still_suspended_ids.len()
                ),
                mvp_boundary: Some(MvpActionBoundary::for_status(IncidentStatus::Suspended)),
            });
        }

        Ok(StartupReconcileReport {
            open_suspended_count: still_suspended.len(),
            still_suspended_incidents: still_suspended,
            exited_while_down_ids: exited_ids,
            auto_resumed_count: 0,
        })
    }

    /// Evaluates a [`RiskAssessment`] from `DetectionEngine` under response policy (`SR-RESP-01..05`).
    pub fn handle_assessment(
        &mut self,
        assessment: &RiskAssessment,
        context: &ResponseContext,
        attribution: Option<SourceAttribution>,
        wall_time_ms: u64,
        now_ns: u64,
    ) -> ResponseDecision {
        self.stats.assessments_seen = self.stats.assessments_seen.saturating_add(1);

        if assessment.level < RiskLevel::High {
            return ResponseDecision::NoAction;
        }

        let root_label =
            sanitize_untrusted_text(&context.protected_root_label, 64).replace(['/', '\\'], "_");
        let bounded_sample_paths: Vec<String> = context
            .sample_paths_root_only
            .iter()
            .take(self.config.max_sample_paths_per_incident)
            .map(|p| sanitize_untrusted_text(p, 512))
            .collect();
        let lineage_context: Vec<LineageContextEntry> = attribution
            .as_ref()
            .map(|a| a.lineage.iter().map(LineageContextEntry::from).collect())
            .unwrap_or_default();

        // 1. Check whether policy allows automated suspension at all.
        let non_suspend_reason = if !self.mode.allows_intervention() {
            Some(format!("operation mode is {:?} (non-blocking)", self.mode))
        } else if !self.config.suspend_opt_in_confirmed {
            Some("SUSPEND mode lacks explicit response.suspend_opt_in_confirmed=true".to_owned())
        } else if self.journal_degraded {
            Some("incident journal is degraded; automatic SUSPEND blocked (SR-REC-01)".to_owned())
        } else if assessment.telemetry_degraded {
            Some(
                "telemetry degraded (event drop/overflow); downgraded to ALERT_ONLY (SR-FAIL-02)"
                    .to_owned(),
            )
        } else if assessment.level < RiskLevel::Critical {
            Some(format!(
                "risk level {:?} below Critical threshold",
                assessment.level
            ))
        } else if !assessment.action_eligible {
            Some(
                "risk assessment not action_eligible (single-signal or confidence guard)"
                    .to_owned(),
            )
        } else if let Some(ref attr) = attribution
            && matches!(
                attr.confidence,
                AttributionConfidence::Low | AttributionConfidence::Unknown
            )
        {
            Some(format!(
                "source attribution confidence {:?} insufficient for automatic SUSPEND (SR-ID-03)",
                attr.confidence
            ))
        } else {
            None
        };

        if let Some(reason) = non_suspend_reason {
            let target_persisted = assessment
                .target_process
                .as_ref()
                .and_then(|p| self.ops.inspect_live(p.pid))
                .map(|snap| snapshot_to_persisted(&snap, attribution.as_ref()));
            return self.record_alert_only(
                assessment,
                target_persisted,
                root_label,
                context.affected_file_count,
                reason,
                bounded_sample_paths,
                attribution,
                lineage_context,
                wall_time_ms,
                now_ns,
            );
        }

        // 2. Verify target process identity immediately before signaling (`SR-ID-02`, `SR-ID-03`).
        let Some(ref proc_id) = assessment.target_process else {
            self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
            return ResponseDecision::Aborted {
                incident_id: None,
                reason: "assessment missing target_process identity".to_owned(),
            };
        };

        if !proc_id.is_action_eligible() {
            return self.record_alert_only(
                assessment,
                None,
                root_label,
                context.affected_file_count,
                "target process identity is not action_eligible (unknown/low confidence or missing starttime)"
                    .to_owned(),
                bounded_sample_paths,
                attribution,
                lineage_context,
                wall_time_ms,
                now_ns,
            );
        }

        let Some(expected_start_time) = proc_id.start_time_ticks else {
            self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
            return ResponseDecision::Aborted {
                incident_id: None,
                reason: "missing start_time_ticks on target process".to_owned(),
            };
        };

        // Check idempotency: if this exact (pid, start_time) is already suspended, do not duplicate.
        if let Some(existing_id) = self.active_suspended.values().find_map(|t| {
            if t.target.pid == proc_id.pid && t.target.start_time_ticks == expected_start_time {
                Some(t.incident_id.clone())
            } else {
                None
            }
        }) {
            return ResponseDecision::AlreadySuspended {
                incident_id: existing_id,
            };
        }

        let Some(live) = self.ops.inspect_live(proc_id.pid) else {
            self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
            return ResponseDecision::Aborted {
                incident_id: None,
                reason: format!(
                    "target pid {} exited before pre-signal verification",
                    proc_id.pid
                ),
            };
        };

        if live.start_time_ticks != expected_start_time || live.uid != proc_id.uid {
            self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
            let reason = format!(
                "PID reuse or identity mismatch before SIGSTOP (expected start={} uid={}, observed start={} uid={})",
                expected_start_time, proc_id.uid, live.start_time_ticks, live.uid
            );
            let incident_id = self.allocate_incident_id(wall_time_ms);
            let _ = self.journal.append(
                incident_id.clone(),
                wall_time_ms,
                now_ns,
                IncidentJournalEvent::AlertRecorded {
                    target: Some(snapshot_to_persisted(&live, attribution.as_ref())),
                    risk_score: assessment.score,
                    risk_level: assessment.level,
                    confidence: AttributionConfidence::Unknown,
                    protected_root_label: root_label,
                    affected_file_count: context.affected_file_count,
                    reason: reason.clone(),
                    evidence: assessment.evidence.clone(),
                    sample_paths_root_only: bounded_sample_paths,
                    attribution_root_only: attribution,
                    lineage_context,
                },
            );
            return ResponseDecision::Aborted {
                incident_id: Some(incident_id),
                reason,
            };
        }

        if live.state.is_exited() {
            self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
            return ResponseDecision::Aborted {
                incident_id: None,
                reason: format!(
                    "target pid {} is already zombie/dead ({:?})",
                    live.pid, live.state
                ),
            };
        }

        // 3. Immutable critical-process protection & verified allowlist guard (`SR-RESP-02`).
        if let Some(protection_reason) =
            check_protected_process(&live, &self.self_identity, &self.config.allowlist)
        {
            self.stats.protected_refusals = self.stats.protected_refusals.saturating_add(1);
            let incident_id = self.allocate_incident_id(wall_time_ms);
            let persisted = snapshot_to_persisted(&live, attribution.as_ref());
            let reason_text = format!("protected process refused SIGSTOP: {protection_reason:?}");
            let _ = self.journal.append(
                incident_id.clone(),
                wall_time_ms,
                now_ns,
                IncidentJournalEvent::AlertRecorded {
                    target: Some(persisted),
                    risk_score: assessment.score,
                    risk_level: assessment.level,
                    confidence: assessment.confidence,
                    protected_root_label: root_label.clone(),
                    affected_file_count: context.affected_file_count,
                    reason: reason_text.clone(),
                    evidence: assessment.evidence.clone(),
                    sample_paths_root_only: bounded_sample_paths,
                    attribution_root_only: attribution,
                    lineage_context,
                },
            );
            self.push_alert(SessionAlert {
                kind: SessionAlertKind::ProtectedProcessRefused,
                incident_id: Some(incident_id.clone()),
                wall_time_ms,
                suppressible: false,
                title: "Protected process triggered high risk (NOT suspended)".to_owned(),
                summary: format!(
                    "Suspicious activity in '{root_label}' from protected process '{}' (pid={}); SIGSTOP refused per safety invariant.",
                    sanitize_untrusted_text(&live.untrusted_comm, 32),
                    live.pid
                ),
                mvp_boundary: Some(MvpActionBoundary::for_status(IncidentStatus::AlertOnly)),
            });
            return ResponseDecision::ProtectedRefused {
                incident_id,
                reason: protection_reason,
            };
        }

        // 4. Hard cap on concurrently tracked suspended incidents (`SR-DOS-01`).
        if self.active_suspended.len() >= self.config.max_active_suspended {
            return self.record_alert_only(
                assessment,
                Some(snapshot_to_persisted(&live, attribution.as_ref())),
                root_label,
                context.affected_file_count,
                format!(
                    "max_active_suspended ({}) reached; refusing unbounded suspend state",
                    self.config.max_active_suspended
                ),
                bounded_sample_paths,
                attribution,
                lineage_context,
                wall_time_ms,
                now_ns,
            );
        }

        // 5. Write-ahead journal entry BEFORE SIGSTOP (`SR-REC-01`, `ADR-007`).
        let pre_existing_stop_detected = live.state.is_stopped_or_traced() || live.tracer_pid != 0;
        let fan_out_active_peers = assessment.metrics.group_distinct_members.saturating_sub(1);
        let incident_id = self.allocate_incident_id(wall_time_ms);
        let persisted_target = snapshot_to_persisted(&live, attribution.as_ref());
        let verified_target = persisted_target.to_verified_target();

        self.stats.suspends_attempted = self.stats.suspends_attempted.saturating_add(1);

        if let Err(err) = self.journal.append(
            incident_id.clone(),
            wall_time_ms,
            now_ns,
            IncidentJournalEvent::SuspendIntent {
                target: persisted_target.clone(),
                cyrowall_action: "SIGSTOP".to_owned(),
                risk_score: assessment.score,
                risk_level: assessment.level,
                confidence: assessment.confidence,
                protected_root_label: root_label.clone(),
                affected_file_count: context.affected_file_count,
                evidence: assessment.evidence.clone(),
                sample_paths_root_only: bounded_sample_paths,
                attribution_root_only: attribution,
                lineage_context,
                pre_existing_stop_detected,
                fan_out_active_peers,
            },
        ) {
            // SR-REC-01: NEVER send SIGSTOP if WAL write or fsync failed!
            self.journal_degraded = true;
            self.stats.journal_failures = self.stats.journal_failures.saturating_add(1);
            self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
            self.push_alert(SessionAlert {
                kind: SessionAlertKind::JournalDegraded,
                incident_id: None,
                wall_time_ms,
                suppressible: false,
                title: "Incident journal write failed — SUSPEND disabled".to_owned(),
                summary: format!(
                    "CYROWALL-E5002: Write-ahead incident journal failed ({err}); automatic SIGSTOP aborted and degraded to ALERT_ONLY."
                ),
                mvp_boundary: None,
            });
            return ResponseDecision::JournalFailureAborted {
                error: err.to_string(),
            };
        }

        // 6. Send verified SIGSTOP (pidfd_send_signal preferred; explicit fallback).
        let signal_outcome = self
            .ops
            .send_signal_verified(&verified_target, ReversibleSignal::SigStop);
        let observed_state_after = self.ops.inspect_live(live.pid).map(|s| s.state);
        let stop_latency_ns = context
            .first_suspicious_event_ns
            .map(|first_ns| now_ns.saturating_sub(first_ns));
        let files_lost_before_stop = context.affected_file_count;

        // 7. Record post-signal outcome with fsync.
        if self
            .journal
            .append(
                incident_id.clone(),
                wall_time_ms,
                now_ns,
                IncidentJournalEvent::SuspendOutcome {
                    signal_outcome: signal_outcome.clone(),
                    observed_state_after,
                    stop_latency_ns,
                    files_lost_before_stop,
                },
            )
            .is_err()
        {
            self.journal_degraded = true;
            self.stats.journal_failures = self.stats.journal_failures.saturating_add(1);
        }

        match signal_outcome {
            SignalOutcome::Delivered { mechanism } => {
                self.stats.suspends_succeeded = self.stats.suspends_succeeded.saturating_add(1);
                let verified_stopped =
                    observed_state_after.is_some_and(ProcessState::is_stopped_or_traced);
                self.active_suspended.insert(
                    incident_id.clone(),
                    ActiveSuspendedTrack {
                        incident_id: incident_id.clone(),
                        target: verified_target,
                        re_suspend_attempts: 0,
                        last_evasion_poll_ns: now_ns,
                    },
                );

                // Multi-process fan-out warning WITHOUT auto-suspending sibling/parent processes (`SR-RESP-05`).
                if fan_out_active_peers > 0 {
                    let group_label = context
                        .group_label
                        .clone()
                        .or_else(|| live.systemd_unit.clone())
                        .unwrap_or_else(|| "same_cgroup_or_session".to_owned());
                    let peer_note = format!(
                        "{fan_out_active_peers} other process(es) active in same session/cgroup; MVP suspends only the single verified process (no automatic tree action)."
                    );
                    let _ = self.journal.append(
                        incident_id.clone(),
                        wall_time_ms,
                        now_ns,
                        IncidentJournalEvent::FanOutPeerActivity {
                            group_label: sanitize_untrusted_text(&group_label, 128),
                            active_peer_count: fan_out_active_peers,
                            note: peer_note.clone(),
                        },
                    );
                    self.push_alert(SessionAlert {
                        kind: SessionAlertKind::FanOutPeerWarning,
                        incident_id: Some(incident_id.clone()),
                        wall_time_ms,
                        suppressible: false,
                        title: "Multi-process fan-out activity detected".to_owned(),
                        summary: peer_note,
                        mvp_boundary: Some(MvpActionBoundary::for_status(
                            IncidentStatus::Suspended,
                        )),
                    });
                }

                let comm_safe = sanitize_untrusted_text(&live.untrusted_comm, 32);
                self.push_alert(SessionAlert {
                    kind: SessionAlertKind::ProcessSuspended,
                    incident_id: Some(incident_id.clone()),
                    wall_time_ms,
                    suppressible: false,
                    title: format!("Process suspended ({comm_safe}, pid={})", live.pid),
                    summary: format!(
                        "CyroWall paused process '{comm_safe}' (pid={}, root='{root_label}', files={}, risk={}). Review via `cyrowallctl incident show {incident_id}`. Resume requires explicit confirmation; Terminate is disabled in MVP.",
                        live.pid, files_lost_before_stop, assessment.score
                    ),
                    mvp_boundary: Some(MvpActionBoundary::for_status(if pre_existing_stop_detected {
                        IncidentStatus::SuspendedAmbiguous
                    } else {
                        IncidentStatus::Suspended
                    })),
                });

                ResponseDecision::Suspended {
                    incident_id,
                    pid: live.pid,
                    start_time_ticks: live.start_time_ticks,
                    mechanism,
                    verified_stopped,
                    pre_existing_stop_detected,
                    stop_latency_ns,
                    files_lost_before_stop,
                    fan_out_active_peers,
                }
            }
            SignalOutcome::ProcessExited => {
                self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
                ResponseDecision::Aborted {
                    incident_id: Some(incident_id),
                    reason: "target process exited during SIGSTOP delivery (ESRCH)".to_owned(),
                }
            }
            SignalOutcome::PermissionDenied { detail } => {
                self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
                ResponseDecision::Aborted {
                    incident_id: Some(incident_id),
                    reason: format!("permission denied delivering SIGSTOP: {detail}"),
                }
            }
            SignalOutcome::IdentityMismatch { reason } => {
                self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
                ResponseDecision::Aborted {
                    incident_id: Some(incident_id),
                    reason: format!("identity mismatch at SIGSTOP delivery: {reason}"),
                }
            }
            SignalOutcome::Failed { detail } => {
                self.stats.suspends_aborted = self.stats.suspends_aborted.saturating_add(1);
                ResponseDecision::Aborted {
                    incident_id: Some(incident_id),
                    reason: format!("SIGSTOP failed: {detail}"),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_alert_only(
        &mut self,
        assessment: &RiskAssessment,
        target: Option<PersistedProcessIdentity>,
        root_label: String,
        affected_file_count: u32,
        reason: String,
        sample_paths_root_only: Vec<String>,
        attribution_root_only: Option<SourceAttribution>,
        lineage_context: Vec<LineageContextEntry>,
        wall_time_ms: u64,
        now_ns: u64,
    ) -> ResponseDecision {
        self.stats.alerts_recorded = self.stats.alerts_recorded.saturating_add(1);
        let incident_id = self.allocate_incident_id(wall_time_ms);
        if self
            .journal
            .append(
                incident_id.clone(),
                wall_time_ms,
                now_ns,
                IncidentJournalEvent::AlertRecorded {
                    target,
                    risk_score: assessment.score,
                    risk_level: assessment.level,
                    confidence: assessment.confidence,
                    protected_root_label: root_label.clone(),
                    affected_file_count,
                    reason: reason.clone(),
                    evidence: assessment.evidence.clone(),
                    sample_paths_root_only,
                    attribution_root_only,
                    lineage_context,
                },
            )
            .is_err()
        {
            self.journal_degraded = true;
            self.stats.journal_failures = self.stats.journal_failures.saturating_add(1);
        }

        self.push_alert(SessionAlert {
            kind: SessionAlertKind::BehavioralAlert,
            incident_id: Some(incident_id.clone()),
            wall_time_ms,
            suppressible: true,
            title: format!("Suspicious activity alert ({:?})", assessment.level),
            summary: format!(
                "Risk score {} in '{root_label}' ({affected_file_count} files). Action: ALERT_ONLY ({reason}).",
                assessment.score
            ),
            mvp_boundary: Some(MvpActionBoundary::for_status(IncidentStatus::AlertOnly)),
        });

        ResponseDecision::AlertOnly {
            incident_id,
            reason,
        }
    }

    /// Actively polls all open CyroWall-suspended processes for unexpected same-UID self-`SIGCONT`
    /// resumption (`ADR-010`, `SR-RESP-04`, `T-07`).
    ///
    /// On detection: emits an un-suppressible `SELF_SIGCONT_EVASION` alert, logs to the journal,
    /// and optionally issues bounded re-`SIGSTOP` attempts (never `SIGKILL`).
    pub fn poll_suspended_evasion(&mut self, wall_time_ms: u64, now_ns: u64) -> Vec<EvasionEvent> {
        let poll_interval_ns = self
            .config
            .evasion_poll_interval_ms
            .saturating_mul(1_000_000);
        let ids: Vec<String> = self.active_suspended.keys().cloned().collect();
        let mut evasions = Vec::new();
        let mut to_remove = Vec::new();

        for id in ids {
            let Some(track) = self.active_suspended.get(&id).cloned() else {
                continue;
            };
            if now_ns.saturating_sub(track.last_evasion_poll_ns) < poll_interval_ns
                && now_ns > track.last_evasion_poll_ns
            {
                continue;
            }
            if let Some(entry) = self.active_suspended.get_mut(&id) {
                entry.last_evasion_poll_ns = now_ns;
            }

            let Some(live) = self.ops.inspect_live(track.target.pid) else {
                let _ = self.journal.append(
                    id.clone(),
                    wall_time_ms,
                    now_ns,
                    IncidentJournalEvent::ProcessExitedObserved {
                        reason: "suspended process exited during evasion poll".to_owned(),
                    },
                );
                to_remove.push(id);
                continue;
            };

            if let Err(mismatch) = track.target.matches_snapshot(&live) {
                let _ = self.journal.append(
                    id.clone(),
                    wall_time_ms,
                    now_ns,
                    IncidentJournalEvent::ProcessExitedObserved {
                        reason: format!("original suspended process gone ({mismatch})"),
                    },
                );
                to_remove.push(id);
                continue;
            }

            if live.state.is_exited() {
                let _ = self.journal.append(
                    id.clone(),
                    wall_time_ms,
                    now_ns,
                    IncidentJournalEvent::ProcessExitedObserved {
                        reason: format!("suspended process entered {:?} state", live.state),
                    },
                );
                to_remove.push(id);
                continue;
            }

            if live.state.is_active_execution() {
                // Unexpected transition out of `State: T` without CyroWall resume approval!
                self.stats.evasion_detections = self.stats.evasion_detections.saturating_add(1);
                let mut re_attempt = track.re_suspend_attempts;
                let mut re_outcome = None;

                if self.mode == OperationMode::Suspend
                    && self.config.re_suspend_on_self_sigcont
                    && track.re_suspend_attempts < self.config.max_re_suspend_attempts
                {
                    re_attempt = track.re_suspend_attempts.saturating_add(1);
                    self.stats.re_suspend_attempts =
                        self.stats.re_suspend_attempts.saturating_add(1);
                    let outcome = self
                        .ops
                        .send_signal_verified(&track.target, ReversibleSignal::SigStop);
                    re_outcome = Some(outcome);
                    if let Some(entry) = self.active_suspended.get_mut(&id) {
                        entry.re_suspend_attempts = re_attempt;
                    }
                }

                let alert_message = format!(
                    "SELF_SIGCONT_EVASION: suspended pid={} resumed unexpectedly (state={:?}) without CyroWall approval; re-SIGSTOP attempt={}/{} (never SIGKILL).",
                    track.target.pid, live.state, re_attempt, self.config.max_re_suspend_attempts
                );

                let _ = self.journal.append(
                    id.clone(),
                    wall_time_ms,
                    now_ns,
                    IncidentJournalEvent::SelfSigcontEvasion {
                        observed_state: live.state,
                        re_suspend_attempt: re_attempt,
                        re_suspend_outcome: re_outcome.clone(),
                        alert_message: alert_message.clone(),
                    },
                );

                self.push_alert(SessionAlert {
                    kind: SessionAlertKind::SelfSigcontEvasion,
                    incident_id: Some(id.clone()),
                    wall_time_ms,
                    suppressible: false,
                    title: format!("SELF_SIGCONT_EVASION detected (pid={})", track.target.pid),
                    summary: alert_message,
                    mvp_boundary: Some(MvpActionBoundary::for_status(IncidentStatus::Suspended)),
                });

                evasions.push(EvasionEvent {
                    incident_id: id,
                    pid: track.target.pid,
                    observed_state: live.state,
                    re_suspend_attempt: re_attempt,
                    re_suspend_outcome: re_outcome,
                });
            }
        }

        for id in to_remove {
            self.active_suspended.remove(&id);
        }

        evasions
    }

    /// Executes an explicitly user-confirmed `Resume` (`SIGCONT`) via the controller (`SR-REC-02..03`).
    pub fn resume_incident(
        &mut self,
        incident_id: &str,
        request: ResumeExecutionRequest,
    ) -> Result<ResumeExecutionResult, CyroWallError> {
        let result = execute_verified_resume(&mut self.journal, incident_id, &self.ops, request);
        match result {
            Ok(res) => {
                if res.signal_outcome.is_delivered()
                    || matches!(res.signal_outcome, SignalOutcome::ProcessExited)
                {
                    self.active_suspended.remove(incident_id);
                }
                if res.signal_outcome.is_delivered() {
                    self.stats.resumes_succeeded = self.stats.resumes_succeeded.saturating_add(1);
                } else {
                    self.stats.resumes_refused = self.stats.resumes_refused.saturating_add(1);
                }
                Ok(res)
            }
            Err(err) => {
                self.stats.resumes_refused = self.stats.resumes_refused.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Single-step "disable protection and review CyroWall-suspended processes" flow (`07-MUDAHALE-MOTORU/TODO.md`).
    ///
    /// Switches operational mode to `Off` (disabling further enforcement) and returns every open
    /// CyroWall-suspended incident for explicit per-process user review. **NEVER auto-resumes.**
    pub fn disable_protection_and_review(
        &mut self,
        actor_uid: u32,
        wall_time_ms: u64,
        now_ns: u64,
    ) -> Result<DisableProtectionReviewReport, CyroWallError> {
        let previous_mode = self.mode;
        self.mode = OperationMode::Off;

        let state = self.journal.load_verified()?;
        let mut to_review = Vec::new();
        let mut open_ids = Vec::new();
        for inc in state.open_suspended_incidents() {
            open_ids.push(inc.incident_id.clone());
            to_review.push(evaluate_stop_ownership(&state, &inc.incident_id, &self.ops));
        }

        let _ = self.journal.append(
            format!("sys-disable-{wall_time_ms}"),
            wall_time_ms,
            now_ns,
            IncidentJournalEvent::ProtectionDisableReview {
                actor_uid,
                open_suspended_incident_ids: open_ids,
                auto_resumed: false,
            },
        );

        let guidance = if to_review.is_empty() {
            "Protection disabled (mode=OFF). No CyroWall-suspended processes require review."
                .to_owned()
        } else {
            format!(
                "Protection disabled (mode=OFF). {} CyroWall-suspended process(es) were NOT auto-resumed (SR-REC-03). Review each incident and run `cyrowallctl incident resume <incident_id> --confirm` explicitly.",
                to_review.len()
            )
        };

        Ok(DisableProtectionReviewReport {
            previous_mode,
            new_mode: OperationMode::Off,
            auto_resumed_count: 0,
            open_suspended_to_review: to_review,
            guidance,
        })
    }

    /// Records a manual operator review / incident approval in the hash-chained audit journal.
    pub fn record_manual_review(
        &mut self,
        incident_id: &str,
        actor_uid: u32,
        decision: ManualReviewDecision,
        note: &str,
        wall_time_ms: u64,
        now_ns: u64,
    ) -> Result<(), CyroWallError> {
        record_manual_review_in_journal(
            &mut self.journal,
            incident_id,
            actor_uid,
            decision,
            note,
            wall_time_ms,
            now_ns,
        )
    }

    /// Returns redacted views of all recorded incidents for CLI/UI display.
    pub fn list_redacted_incidents(&self) -> Result<Vec<RedactedIncidentView>, CyroWallError> {
        let state = self.journal.load_verified()?;
        Ok(state
            .incidents
            .values()
            .map(ReconstructedIncident::to_redacted_view)
            .collect())
    }
}

/// Evaluates stop-ownership for a given `incident_id` against live `/proc` state (`ADR-007`, `SR-REC-02`).
///
/// Purely read-only and daemonless: used identically by `ResponseController`, `cyrowallctl incident show/resume`,
/// and `cyrowallctl emergency-status/emergency-resume`.
pub fn evaluate_stop_ownership(
    state: &VerifiedJournalState,
    incident_id: &str,
    ops: &dyn ProcessControlOps,
) -> StopOwnershipReport {
    let Some(inc) = state.incidents.get(incident_id) else {
        return StopOwnershipReport {
            incident_id: sanitize_untrusted_text(incident_id, 64),
            incident_status: None,
            ownership: StopOwnership::NotCyroWallOwned {
                reason: "incident_id not found in verified CyroWall journal".to_owned(),
            },
            expected_pid: None,
            expected_start_time_ticks: None,
            expected_uid: None,
            observed_state: None,
            observed_tracer_pid: None,
            process_comm_sanitized: "unknown".to_owned(),
            exe_basename: None,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(IncidentStatus::AlertOnly),
        };
    };

    let comm_safe = inc
        .target
        .as_ref()
        .map(|t| sanitize_untrusted_text(&t.untrusted_comm, 64))
        .unwrap_or_else(|| "unknown".to_owned());
    let exe_basename = inc.target.as_ref().and_then(|t| {
        t.exe_path_root_only
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map(|s| sanitize_untrusted_text(s, 64))
    });

    if !inc.status.is_open_suspended() {
        return StopOwnershipReport {
            incident_id: inc.incident_id.clone(),
            incident_status: Some(inc.status),
            ownership: StopOwnership::NotCyroWallOwned {
                reason: format!(
                    "incident status is {:?} (not an open CyroWall suspension)",
                    inc.status
                ),
            },
            expected_pid: inc.target.as_ref().map(|t| t.pid),
            expected_start_time_ticks: inc.target.as_ref().map(|t| t.start_time_ticks),
            expected_uid: inc.target.as_ref().map(|t| t.uid),
            observed_state: None,
            observed_tracer_pid: None,
            process_comm_sanitized: comm_safe,
            exe_basename,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(inc.status),
        };
    }

    let Some(ref target) = inc.target else {
        return StopOwnershipReport {
            incident_id: inc.incident_id.clone(),
            incident_status: Some(inc.status),
            ownership: StopOwnership::NotCyroWallOwned {
                reason: "incident lacks verified target process metadata".to_owned(),
            },
            expected_pid: None,
            expected_start_time_ticks: None,
            expected_uid: None,
            observed_state: None,
            observed_tracer_pid: None,
            process_comm_sanitized: comm_safe,
            exe_basename,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(inc.status),
        };
    };

    let Some(live) = ops.inspect_live(target.pid) else {
        return StopOwnershipReport {
            incident_id: inc.incident_id.clone(),
            incident_status: Some(inc.status),
            ownership: StopOwnership::ProcessExited,
            expected_pid: Some(target.pid),
            expected_start_time_ticks: Some(target.start_time_ticks),
            expected_uid: Some(target.uid),
            observed_state: None,
            observed_tracer_pid: None,
            process_comm_sanitized: comm_safe,
            exe_basename,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(IncidentStatus::ExitedWhileSuspended),
        };
    };

    if let Err(reason) = target.to_verified_target().matches_snapshot(&live) {
        return StopOwnershipReport {
            incident_id: inc.incident_id.clone(),
            incident_status: Some(inc.status),
            ownership: StopOwnership::IdentityMismatch { reason },
            expected_pid: Some(target.pid),
            expected_start_time_ticks: Some(target.start_time_ticks),
            expected_uid: Some(target.uid),
            observed_state: Some(live.state),
            observed_tracer_pid: Some(live.tracer_pid),
            process_comm_sanitized: comm_safe,
            exe_basename,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(IncidentStatus::SuspendAborted),
        };
    }

    if live.state.is_exited() {
        return StopOwnershipReport {
            incident_id: inc.incident_id.clone(),
            incident_status: Some(inc.status),
            ownership: StopOwnership::ProcessExited,
            expected_pid: Some(target.pid),
            expected_start_time_ticks: Some(target.start_time_ticks),
            expected_uid: Some(target.uid),
            observed_state: Some(live.state),
            observed_tracer_pid: Some(live.tracer_pid),
            process_comm_sanitized: comm_safe,
            exe_basename,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(IncidentStatus::ExitedWhileSuspended),
        };
    }

    if !live.state.is_stopped_or_traced() {
        return StopOwnershipReport {
            incident_id: inc.incident_id.clone(),
            incident_status: Some(inc.status),
            ownership: StopOwnership::NotStopped {
                current_state: live.state,
            },
            expected_pid: Some(target.pid),
            expected_start_time_ticks: Some(target.start_time_ticks),
            expected_uid: Some(target.uid),
            observed_state: Some(live.state),
            observed_tracer_pid: Some(live.tracer_pid),
            process_comm_sanitized: comm_safe,
            exe_basename,
            requires_double_confirmation: false,
            mvp_boundary: MvpActionBoundary::for_status(inc.status),
        };
    }

    let mut ambiguity_reasons = Vec::new();
    if live.tracer_pid != 0 {
        ambiguity_reasons.push(format!(
            "TracerPid={} attached (debugger such as gdb/strace may own the stop)",
            live.tracer_pid
        ));
    }
    if live.state == ProcessState::TracingStop {
        ambiguity_reasons.push("process is in TracingStop ('t') state".to_owned());
    }
    if inc.pre_existing_stop_detected || inc.status == IncidentStatus::SuspendedAmbiguous {
        ambiguity_reasons
            .push("process was already stopped or traced before CyroWall sent SIGSTOP".to_owned());
    }
    if inc.status == IncidentStatus::SuspendPendingWriteAhead {
        ambiguity_reasons.push(
            "daemon crashed/restarted after SuspendIntent WAL before SuspendOutcome was recorded; stop ownership is uncertain"
                .to_owned(),
        );
    }

    let (ownership, requires_double_confirmation) = if ambiguity_reasons.is_empty() {
        (StopOwnership::CyroWallOwned, false)
    } else {
        (
            StopOwnership::Ambiguous {
                reasons: ambiguity_reasons,
            },
            true,
        )
    };

    StopOwnershipReport {
        incident_id: inc.incident_id.clone(),
        incident_status: Some(inc.status),
        ownership,
        expected_pid: Some(target.pid),
        expected_start_time_ticks: Some(target.start_time_ticks),
        expected_uid: Some(target.uid),
        observed_state: Some(live.state),
        observed_tracer_pid: Some(live.tracer_pid),
        process_comm_sanitized: comm_safe,
        exe_basename,
        requires_double_confirmation,
        mvp_boundary: MvpActionBoundary::for_status(inc.status),
    }
}

/// Daemonless `emergency-status` evaluator (`ADR-007`, `SR-REC-04`).
///
/// Works even when `cyrowalld`, `cyrowall-agent`, D-Bus, and local IPC are completely down.
pub fn evaluate_emergency_status(
    journal_path: &Path,
    ops: &dyn ProcessControlOps,
) -> Result<EmergencyStatusReport, CyroWallError> {
    let state = IncidentJournal::load_readonly(journal_path)?;
    let open_incidents: Vec<StopOwnershipReport> = state
        .open_suspended_incidents()
        .into_iter()
        .map(|inc| evaluate_stop_ownership(&state, &inc.incident_id, ops))
        .collect();

    Ok(EmergencyStatusReport {
        journal_verified: true,
        total_records: state.records.len(),
        open_suspended_count: open_incidents.len(),
        open_incidents,
        pidfd_supported: ops.pidfd_supported(),
        caller_euid: ops.current_euid(),
        daemon_required: false,
    })
}

/// Daemonless verified `Resume` (`SIGCONT`) executor used by both `ResponseController` and
/// `cyrowallctl emergency-resume` (`ADR-007`, `SR-REC-02..05`).
pub fn execute_verified_resume(
    journal: &mut IncidentJournal,
    incident_id: &str,
    ops: &dyn ProcessControlOps,
    request: ResumeExecutionRequest,
) -> Result<ResumeExecutionResult, CyroWallError> {
    if !request.user_confirmed {
        return Err(CyroWallError::ConfigSafetyViolation(
            "automatic SIGCONT is forbidden (SR-REC-03): explicit user confirmation (--confirm) is required"
                .to_owned(),
        ));
    }

    let state = journal.load_verified()?;
    let report = evaluate_stop_ownership(&state, incident_id, ops);

    match &report.ownership {
        StopOwnership::CyroWallOwned => {}
        StopOwnership::Ambiguous { reasons } => {
            if !request.confirm_ambiguous {
                return Err(CyroWallError::ProcessIdentityUnverified(format!(
                    "stop ownership for '{incident_id}' is AMBIGUOUS ({}) — SIGCONT refused without explicit double confirmation (--confirm-ambiguous)",
                    reasons.join("; ")
                )));
            }
        }
        StopOwnership::NotCyroWallOwned { reason } => {
            return Err(CyroWallError::ProcessIdentityUnverified(format!(
                "refusing SIGCONT: '{incident_id}' is NOT CyroWall-owned ({reason})"
            )));
        }
        StopOwnership::IdentityMismatch { reason } => {
            return Err(CyroWallError::ProcessIdentityUnverified(format!(
                "refusing SIGCONT: process identity mismatch for '{incident_id}' ({reason})"
            )));
        }
        StopOwnership::ProcessExited => {
            let _ = journal.append(
                incident_id.to_owned(),
                request.wall_time_ms,
                request.monotonic_ns,
                IncidentJournalEvent::ProcessExitedObserved {
                    reason: "process exited before resume".to_owned(),
                },
            );
            return Err(CyroWallError::ProcessIdentityUnverified(format!(
                "refusing SIGCONT: process for '{incident_id}' has already exited"
            )));
        }
        StopOwnership::NotStopped { current_state } => {
            return Err(CyroWallError::ProcessIdentityUnverified(format!(
                "refusing SIGCONT: process for '{incident_id}' is not stopped (current state={current_state:?})"
            )));
        }
    }

    let inc = state.incidents.get(incident_id).ok_or_else(|| {
        CyroWallError::ProcessIdentityUnverified(format!("incident '{incident_id}' not found"))
    })?;
    let target = inc.target.as_ref().ok_or_else(|| {
        CyroWallError::ProcessIdentityUnverified(format!(
            "incident '{incident_id}' missing persisted target identity"
        ))
    })?;

    journal.append(
        incident_id.to_owned(),
        request.wall_time_ms,
        request.monotonic_ns,
        IncidentJournalEvent::ResumeRequested {
            actor_uid: request.actor_uid,
            via_emergency_cli: request.via_emergency_cli,
            ownership_assessment: report.ownership.clone(),
            user_confirmed: request.user_confirmed,
            ambiguous_double_confirmed: request.confirm_ambiguous,
        },
    )?;

    let verified_target = target.to_verified_target();
    let signal_outcome = ops.send_signal_verified(&verified_target, ReversibleSignal::SigCont);

    let note = match &signal_outcome {
        SignalOutcome::Delivered { mechanism } => {
            format!("SIGCONT delivered via {mechanism:?}")
        }
        SignalOutcome::ProcessExited => "process exited before SIGCONT delivery (ESRCH)".to_owned(),
        SignalOutcome::PermissionDenied { detail } => {
            format!("permission denied sending SIGCONT: {detail}")
        }
        SignalOutcome::IdentityMismatch { reason } => {
            format!("identity mismatch at SIGCONT delivery: {reason}")
        }
        SignalOutcome::Failed { detail } => format!("SIGCONT failed: {detail}"),
    };

    journal.append(
        incident_id.to_owned(),
        request.wall_time_ms,
        request.monotonic_ns,
        IncidentJournalEvent::ResumeOutcome {
            actor_uid: request.actor_uid,
            via_emergency_cli: request.via_emergency_cli,
            signal_outcome: signal_outcome.clone(),
            note,
        },
    )?;

    Ok(ResumeExecutionResult {
        incident_id: incident_id.to_owned(),
        ownership: report.ownership,
        signal_outcome,
        via_emergency_cli: request.via_emergency_cli,
    })
}

/// Appends an audited manual operator review decision to the hash-chained journal.
pub fn record_manual_review_in_journal(
    journal: &mut IncidentJournal,
    incident_id: &str,
    actor_uid: u32,
    decision: ManualReviewDecision,
    note: &str,
    wall_time_ms: u64,
    now_ns: u64,
) -> Result<(), CyroWallError> {
    let state = journal.load_verified()?;
    if !state.incidents.contains_key(incident_id) {
        return Err(CyroWallError::ProcessIdentityUnverified(format!(
            "cannot record manual review: incident '{incident_id}' not found"
        )));
    }
    let safe_note = sanitize_untrusted_text(note, 256);
    journal.append(
        incident_id.to_owned(),
        wall_time_ms,
        now_ns,
        IncidentJournalEvent::ManualReviewAudit {
            actor_uid,
            decision,
            note: safe_note,
        },
    )?;
    Ok(())
}

fn snapshot_to_persisted(
    snap: &LiveProcessSnapshot,
    attribution: Option<&SourceAttribution>,
) -> PersistedProcessIdentity {
    let exe_sha256 = snap
        .exe_sha256
        .clone()
        .or_else(|| attribution.and_then(|a| a.exe_sha256.clone()));
    let cgroup_path = snap
        .cgroup_path
        .clone()
        .or_else(|| attribution.and_then(|a| a.cgroup_path.clone()));
    let systemd_unit = snap
        .systemd_unit
        .clone()
        .or_else(|| attribution.and_then(|a| a.systemd_unit.clone()));

    PersistedProcessIdentity {
        pid: snap.pid,
        uid: snap.uid,
        gid: snap.gid,
        start_time_ticks: snap.start_time_ticks,
        untrusted_comm: sanitize_untrusted_text(&snap.untrusted_comm, 64),
        exe_path_root_only: snap.exe_path.clone(),
        exe_deleted: snap.exe_deleted,
        exe_memfd: snap.exe_memfd,
        exe_sha256,
        cgroup_path,
        systemd_unit,
    }
}
