//! Explainable, deterministic, monotonic sliding-window behavioral risk engine
//! (`Faz 06`, `SR-RESP-03`, `SR-RESP-05`, `SR-ATTR-04`, `SR-FAIL-02`, `docs/DETECTION_MODEL.md`).
//!
//! Safety & architectural invariants:
//! - Strictly decoupled from process signaling (`SR-RESP-03`): this module NEVER sends signals.
//! - Uses monotonic timestamps (`FileEvent::monotonic_ns`) exclusively for windowing.
//! - Every table, window, and evidence list has a fixed upper cap (`SR-DOS-01`).
//! - Single-signal high entropy or read-only canary access NEVER reaches `Critical` or
//!   sets `action_eligible = true` (`README.md` §2, `SR-CAN-02`).
//! - Telemetry loss (`QueueOverflow` or `dropped_before > 0`) visibly downgrades risk confidence
//!   and disables `action_eligible` (`SR-FAIL-02`).
//! - Multi-process group correlation (`cgroup`/session/parent) detects slow-parallel worker pools
//!   while keeping the single verified offending process as the only candidate target (`SR-RESP-05`).

pub mod config;
pub mod entropy;
pub mod window;

use std::path::PathBuf;

use cyrowall_events::{AttributionConfidence, EventKind, FileEvent, ProcessIdentity};
use serde::{Deserialize, Serialize};

use crate::config::OperationMode;
use crate::detection::config::{
    DetectionConfig, ProcessPolicyEffect, WEIGHT_SCALE_BPS_ONE, is_interpreter_basename,
};
use crate::detection::entropy::{EntropyObservation, FileTypeClass};
use crate::detection::window::{
    BoundedLruTable, GroupKey, GroupWindowState, ProcessKey, ProcessWindowState, WindowCounters,
    dir_fingerprint, file_fingerprint, fnv1a_64,
};
use crate::error::CyroWallError;

pub use config::{
    DEFAULT_ENTROPY_SAMPLE_BYTES, DEFAULT_MAX_BASELINE_ENTRIES,
    DEFAULT_MAX_ENTROPY_BYTES_PER_WINDOW, DEFAULT_MAX_ENTROPY_SAMPLES_PER_WINDOW,
    DEFAULT_MAX_TRACKED_GROUPS, DetectionConfig as RiskDetectionConfig, EntropyBudgetConfig,
    FileTypeWeightPolicy, INTERPRETER_BASENAMES, MAX_BASELINE_ENTRIES_CAP,
    MAX_ENTROPY_BYTES_PER_WINDOW_CAP, MAX_ENTROPY_SAMPLE_BYTES, MAX_ENTROPY_SAMPLES_PER_WINDOW_CAP,
    MAX_PROCESS_POLICIES, MAX_TRACKED_GROUPS_CAP, MIN_ENTROPY_SAMPLE_BYTES, ProcessPolicyOverride,
    RiskThresholds, ScoringWeights,
};
pub use entropy::{
    EntropySampler, EntropySamplerStats, SampleOutcome, classify_magic_bytes, shannon_entropy_bits,
    shannon_entropy_mbits,
};

/// Maximum serialized JSON size accepted by [`ReplayScenario::from_json_bytes`].
pub const MAX_REPLAY_SCENARIO_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of synthetic steps accepted in a single replay scenario fixture.
pub const MAX_REPLAY_STEPS: usize = 10_000;

/// Four-tier explainable risk severity level (`06-DAVRANIS-ANALIZI/TODO.md`).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

/// Canonical identifier for each behavioral signal contributing to a [`RiskAssessment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalId {
    CanaryWriteOrDelete,
    CanaryReadOnly,
    WriteBurst,
    DistinctFilesSpread,
    DistinctDirsSpread,
    RenameDeleteRatio,
    ExtensionChange,
    ContextualHighEntropy,
    MagicByteDestroyed,
    BenignHighEntropyFormat,
    GroupFanOutCorrelation,
    PolicyWeightApplied,
    AllowlistAnomalyAudit,
    SingleSignalCapApplied,
    TelemetryDropDegraded,
    UnverifiedIdentityGuard,
}

/// High-level signal category for structured explanations and UI/CLI presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalCategory {
    Canary,
    FileVelocity,
    ScopeSpread,
    MutationPattern,
    ContentEntropy,
    GroupCorrelation,
    PolicyContext,
    SafetyGuard,
}

/// Single explainable evidence row explaining "why suspicious" (`06-DAVRANIS-ANALIZI/TODO.md`).
///
/// Contains strictly numeric/redacted metadata — never raw file contents or full user paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub signal: SignalId,
    pub category: SignalCategory,
    pub raw_value: u64,
    pub points: i32,
    pub summary: String,
}

/// Optional process-group context supplied alongside an event for fan-out aggregation (`SR-RESP-05`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupContext {
    /// Cgroup v2 path or systemd scope (hashed internally for bounded storage).
    #[serde(default)]
    pub cgroup_path: Option<String>,
    /// Login session ID if known.
    #[serde(default)]
    pub session_id: Option<u32>,
    /// Verified parent PID + parent start time ticks if known.
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub parent_start_time_ticks: Option<u64>,
}

/// Verified off-hot-path executable profile used to match `ProcessPolicyOverride` safely (`SR-ATTR-01`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedProcessProfile {
    pub exe_path: Option<PathBuf>,
    pub exe_sha256: Option<String>,
    pub exe_deleted: bool,
}

/// Snapshot of window counts exposed in [`RiskAssessment`] for audit & replay verification.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMetricsSnapshot {
    pub write_and_close_ops: u32,
    pub distinct_files: u32,
    pub distinct_dirs: u32,
    pub rename_ops: u32,
    pub delete_ops: u32,
    pub ext_change_ops: u32,
    pub canary_write_ops: u32,
    pub canary_read_ops: u32,
    pub suspicious_entropy_ops: u32,
    pub benign_high_entropy_ops: u32,
    pub magic_destroyed_ops: u32,
    pub group_distinct_members: u32,
    pub group_distinct_files: u32,
    pub group_distinct_dirs: u32,
}

/// Complete explainable risk output for an observed event (`SR-RESP-03`, `SR-FAIL-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// Final bounded numeric score after policy & single-signal safety caps.
    pub score: u32,
    /// Unattenuated behavioral score prior to allowlist suppression (for `SR-ATTR-04` anomaly audit).
    pub raw_behavioral_score: u32,
    /// Derived threshold tier (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`).
    pub level: RiskLevel,
    /// Confidence in this risk assessment (downgraded on telemetry drop or weak process identity).
    pub confidence: AttributionConfidence,
    /// True if kernel/user-space drops occurred in this window (`SR-FAIL-02`).
    pub telemetry_degraded: bool,
    /// True only when ALL safety gates pass (Critical + verified identity + non-degraded + multi-signal/canary + Suspend mode + not allowlisted).
    /// NOTE: Detection engine NEVER signals directly; `ResponseController` (Faz 07) re-verifies before acting.
    pub action_eligible: bool,
    /// True if a verified allowlisted executable exhibited extreme anomaly or canary touch (`SR-ATTR-04`).
    pub allowlist_anomaly_audit: bool,
    /// Single candidate offending process (`SR-RESP-05`: never a process tree).
    pub target_process: Option<ProcessIdentity>,
    /// Structured evidence list explaining every point contribution and safety guard.
    pub evidence: Vec<EvidenceItem>,
    /// Window metrics snapshot at evaluation time.
    pub metrics: WindowMetricsSnapshot,
}

/// Bounded engine health & eviction counters (`performance.md`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionEngineStats {
    pub events_processed: u64,
    pub overflow_events_seen: u64,
    pub telemetry_drops_observed: u64,
    pub tracked_processes: usize,
    pub max_tracked_processes: usize,
    pub process_evictions_expired: u64,
    pub process_evictions_capacity: u64,
    pub tracked_groups: usize,
    pub max_tracked_groups: usize,
    pub group_evictions_expired: u64,
    pub group_evictions_capacity: u64,
}

/// Deterministic, bounded behavioral risk engine.
#[derive(Debug)]
pub struct DetectionEngine {
    config: DetectionConfig,
    mode: OperationMode,
    window_ns: u64,
    processes: BoundedLruTable<ProcessKey, ProcessWindowState>,
    groups: BoundedLruTable<GroupKey, GroupWindowState>,
    last_telemetry_drop_ns: Option<u64>,
    events_processed: u64,
    overflow_events_seen: u64,
    telemetry_drops_observed: u64,
}

impl DetectionEngine {
    /// Constructs a bounded detection engine with explicit memory & monotonic window caps.
    pub fn new(
        config: DetectionConfig,
        mode: OperationMode,
        max_tracked_processes: usize,
        window_secs: u64,
    ) -> Result<Self, CyroWallError> {
        config.validate()?;
        let window_ns = window_secs.clamp(1, 3600).saturating_mul(1_000_000_000);
        let max_procs = max_tracked_processes.max(1);
        let max_groups = config.max_tracked_groups.max(1);
        Ok(Self {
            config,
            mode,
            window_ns,
            processes: BoundedLruTable::new(max_procs, window_ns),
            groups: BoundedLruTable::new(max_groups, window_ns),
            last_telemetry_drop_ns: None,
            events_processed: 0,
            overflow_events_seen: 0,
            telemetry_drops_observed: 0,
        })
    }

    /// Evaluates a single normalized [`FileEvent`] in O(1) amortized time with optional off-hot-path
    /// entropy sample, group context, and verified executable profile.
    pub fn evaluate(
        &mut self,
        event: &FileEvent,
        entropy: Option<&EntropyObservation>,
        group_ctx: Option<&GroupContext>,
        verified_profile: Option<&VerifiedProcessProfile>,
    ) -> RiskAssessment {
        self.events_processed = self.events_processed.saturating_add(1);
        let now_ns = event.monotonic_ns;
        let cutoff_ns = now_ns.saturating_sub(self.window_ns);

        // Opportunistic O(1) bounded expiration sweep (at most 2 stale tail entries per event).
        let _ = self.processes.purge_expired_bounded(now_ns, 2);
        let _ = self.groups.purge_expired_bounded(now_ns, 2);

        // Track explicit event loss / queue overflow (`SR-FAIL-02`, exit gate #4).
        if event.kind == EventKind::QueueOverflow || event.dropped_before > 0 {
            self.last_telemetry_drop_ns = Some(now_ns);
            if event.kind == EventKind::QueueOverflow {
                self.overflow_events_seen = self.overflow_events_seen.saturating_add(1);
            }
            if event.dropped_before > 0 {
                self.telemetry_drops_observed = self
                    .telemetry_drops_observed
                    .saturating_add(event.dropped_before);
            }
        }

        let telemetry_degraded = self
            .last_telemetry_drop_ns
            .is_some_and(|drop_ns| now_ns.saturating_sub(drop_ns) <= self.window_ns);

        // Overflow or process-less events return an immediate visible degraded/unattributed assessment.
        let Some(ref proc_id) = event.process else {
            let mut evidence = Vec::with_capacity(2);
            if telemetry_degraded {
                evidence.push(EvidenceItem {
                    signal: SignalId::TelemetryDropDegraded,
                    category: SignalCategory::SafetyGuard,
                    raw_value: event.dropped_before.max(1),
                    points: 0,
                    summary: "Telemetry queue overflow or event drop in active window; confidence downgraded and auto-action disabled".to_owned(),
                });
            }
            evidence.push(EvidenceItem {
                signal: SignalId::UnverifiedIdentityGuard,
                category: SignalCategory::SafetyGuard,
                raw_value: 0,
                points: 0,
                summary: "Event lacks verified process identity; automatic action prohibited"
                    .to_owned(),
            });
            return RiskAssessment {
                score: 0,
                raw_behavioral_score: 0,
                level: RiskLevel::Low,
                confidence: AttributionConfidence::Unknown,
                telemetry_degraded,
                action_eligible: false,
                allowlist_anomaly_audit: false,
                target_process: None,
                evidence,
                metrics: WindowMetricsSnapshot::default(),
            };
        };

        // 1. Update per-process O(1) monotonic sliding window
        let proc_key = ProcessKey::from_identity(proc_id);
        let window_ns = self.window_ns;
        let state = self.processes.get_or_insert_with(proc_key, now_ns, || {
            ProcessWindowState::new(window_ns, now_ns)
        });
        let delta = state.observe(event, entropy, window_ns);
        let totals = state.window.totals();
        let distinct_files = state.distinct_files.active_count(cutoff_ns);
        let distinct_dirs = state.distinct_dirs.active_count(cutoff_ns);

        // 2. Update bounded cgroup/session/parent group windows (`SR-RESP-05`)
        let group_summary = self.update_groups(
            proc_key,
            proc_id.uid,
            event,
            group_ctx,
            &delta,
            now_ns,
            cutoff_ns,
        );

        // 3. Score all signals deterministically and build structured evidence
        self.score_window(
            proc_id,
            &totals,
            distinct_files,
            distinct_dirs,
            group_summary,
            entropy.map(|e| e.file_type),
            verified_profile,
            telemetry_degraded,
            event.dropped_before,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn update_groups(
        &mut self,
        proc_key: ProcessKey,
        uid: u32,
        event: &FileEvent,
        group_ctx: Option<&GroupContext>,
        delta: &WindowCounters,
        now_ns: u64,
        cutoff_ns: u64,
    ) -> GroupAggregateMetrics {
        let Some(ctx) = group_ctx else {
            return GroupAggregateMetrics::default();
        };

        let member_fp = match proc_key {
            ProcessKey::Verified {
                pid,
                start_time_ticks,
            } => {
                let mut buf = [0u8; 12];
                buf[..4].copy_from_slice(&pid.to_le_bytes());
                buf[4..].copy_from_slice(&start_time_ticks.to_le_bytes());
                fnv1a_64(&buf)
            }
            ProcessKey::Unverified { pid } => fnv1a_64(&pid.to_le_bytes()),
        };
        let file_fp = file_fingerprint(event);
        let dir_fp = dir_fingerprint(event);
        let window_ns = self.window_ns;

        let mut keys = [None; 3];
        let mut count = 0usize;
        if let Some(ref cgroup) = ctx.cgroup_path
            && !cgroup.is_empty()
        {
            keys[count] = Some(GroupKey::Cgroup(fnv1a_64(cgroup.as_bytes())));
            count += 1;
        }
        if let Some(session_id) = ctx.session_id {
            keys[count] = Some(GroupKey::Session { uid, session_id });
            count += 1;
        }
        if let (Some(ppid), Some(pstart)) = (ctx.parent_pid, ctx.parent_start_time_ticks)
            && ppid > 1
        {
            keys[count] = Some(GroupKey::Parent {
                ppid,
                parent_start_ticks: pstart,
            });
            count += 1;
        }

        let mut best = GroupAggregateMetrics::default();
        for key in keys.into_iter().take(count).flatten() {
            let gstate = self
                .groups
                .get_or_insert_with(key, now_ns, || GroupWindowState::new(window_ns, now_ns));
            gstate.observe_delta(member_fp, file_fp, dir_fp, now_ns, window_ns, delta);
            let members = gstate.distinct_members.active_count(cutoff_ns);
            let files = gstate.distinct_files.active_count(cutoff_ns);
            let dirs = gstate.distinct_dirs.active_count(cutoff_ns);
            let gtot = gstate.window.totals();
            if members >= 2
                && (files > best.distinct_files
                    || gtot.canary_write_ops > best.canary_write_ops
                    || gtot.suspicious_entropy_ops > best.suspicious_entropy_ops)
            {
                best = GroupAggregateMetrics {
                    distinct_members: members,
                    distinct_files: files,
                    distinct_dirs: dirs,
                    write_ops: gtot
                        .close_write_ops
                        .saturating_add(gtot.write_ops)
                        .saturating_add(gtot.create_ops),
                    canary_write_ops: gtot.canary_write_ops,
                    suspicious_entropy_ops: gtot.suspicious_entropy_ops,
                };
            }
        }
        best
    }

    #[allow(clippy::too_many_arguments)]
    fn score_window(
        &self,
        proc_id: &ProcessIdentity,
        totals: &WindowCounters,
        distinct_files: u32,
        distinct_dirs: u32,
        group: GroupAggregateMetrics,
        last_file_type: Option<FileTypeClass>,
        verified_profile: Option<&VerifiedProcessProfile>,
        telemetry_degraded: bool,
        dropped_before: u64,
    ) -> RiskAssessment {
        let w = &self.config.weights;
        let mut evidence: Vec<EvidenceItem> = Vec::with_capacity(12);
        let mut behavioral_non_entropy_pts: u32 = 0;
        let mut entropy_pts: u32 = 0;
        let mut canary_write_pts: u32 = 0;
        let mut distinct_signal_families: u32 = 0;

        // 1. Canary write/modify/rename/delete (strong, context-aware)
        if totals.canary_write_ops > 0 {
            let mut pts = w.canary_write_base;
            if totals.canary_write_ops >= 2 {
                pts = pts.saturating_add(w.canary_multi_bonus);
            }
            canary_write_pts = pts;
            distinct_signal_families += 1;
            evidence.push(EvidenceItem {
                signal: SignalId::CanaryWriteOrDelete,
                category: SignalCategory::Canary,
                raw_value: u64::from(totals.canary_write_ops),
                points: pts as i32,
                summary: format!(
                    "Verified canary file mutated/deleted {} time(s) in active window",
                    totals.canary_write_ops
                ),
            });
        } else if totals.canary_read_ops > 0 && w.canary_read_only > 0 {
            // Read-only canary access (`SR-CAN-02`): low-priority context only, never SUSPEND.
            let pts = w.canary_read_only.min(15);
            behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(pts);
            evidence.push(EvidenceItem {
                signal: SignalId::CanaryReadOnly,
                category: SignalCategory::Canary,
                raw_value: u64::from(totals.canary_read_ops),
                points: pts as i32,
                summary: format!(
                    "Canary read-only access ({}x); low-weight context only (cannot trigger action)",
                    totals.canary_read_ops
                ),
            });
        }

        // 2. Write / close_write intensity
        let write_total = totals
            .close_write_ops
            .saturating_add(totals.write_ops)
            .saturating_add(totals.create_ops);
        let write_pts = if write_total >= 40 {
            w.write_burst_max
        } else if write_total >= 20 {
            (w.write_burst_max * 2) / 3
        } else if write_total >= 8 {
            w.write_burst_max / 3
        } else {
            0
        };
        if write_pts > 0 {
            behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(write_pts);
            distinct_signal_families += 1;
            evidence.push(EvidenceItem {
                signal: SignalId::WriteBurst,
                category: SignalCategory::FileVelocity,
                raw_value: u64::from(write_total),
                points: write_pts as i32,
                summary: format!(
                    "Sustained file write/create burst ({write_total} ops in sliding window)"
                ),
            });
        }

        // 3. Distinct modified files
        let files_pts = if distinct_files >= 25 {
            w.distinct_files_max
        } else if distinct_files >= 12 {
            (w.distinct_files_max * 2) / 3
        } else if distinct_files >= 4 {
            w.distinct_files_max / 3
        } else {
            0
        };
        if files_pts > 0 {
            behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(files_pts);
            distinct_signal_families += 1;
            evidence.push(EvidenceItem {
                signal: SignalId::DistinctFilesSpread,
                category: SignalCategory::ScopeSpread,
                raw_value: u64::from(distinct_files),
                points: files_pts as i32,
                summary: format!(
                    "{distinct_files} distinct protected files modified in active window"
                ),
            });
        }

        // 4. Distinct directories traversed
        let dirs_pts = if distinct_dirs >= 8 {
            w.distinct_dirs_max
        } else if distinct_dirs >= 4 {
            (w.distinct_dirs_max * 2) / 3
        } else if distinct_dirs >= 2 {
            w.distinct_dirs_max / 3
        } else {
            0
        };
        if dirs_pts > 0 {
            behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(dirs_pts);
            distinct_signal_families += 1;
            evidence.push(EvidenceItem {
                signal: SignalId::DistinctDirsSpread,
                category: SignalCategory::ScopeSpread,
                raw_value: u64::from(distinct_dirs),
                points: dirs_pts as i32,
                summary: format!(
                    "Modifications spanned {distinct_dirs} distinct directories in active window"
                ),
            });
        }

        // 5. Rename / delete ratio
        let rd_ops = totals.rename_ops.saturating_add(totals.delete_ops);
        let mutating = totals.mutating_ops().max(1);
        let rd_ratio_pct = (u64::from(rd_ops) * 100) / u64::from(mutating);
        let rd_pts = if rd_ops >= 12 && rd_ratio_pct >= 50 {
            w.rename_delete_max
        } else if rd_ops >= 4 && rd_ratio_pct >= 35 {
            (w.rename_delete_max * 3) / 5
        } else {
            0
        };
        if rd_pts > 0 {
            behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(rd_pts);
            distinct_signal_families += 1;
            evidence.push(EvidenceItem {
                signal: SignalId::RenameDeleteRatio,
                category: SignalCategory::MutationPattern,
                raw_value: rd_ratio_pct,
                points: rd_pts as i32,
                summary: format!(
                    "High rename/delete ratio ({rd_ops} ops, {rd_ratio_pct}% of mutating operations)"
                ),
            });
        }

        // 6. Extension change signal (bounded; never trusted alone)
        let ext_pts = if totals.ext_change_ops >= 10 {
            w.extension_change_max
        } else if totals.ext_change_ops >= 3 {
            (w.extension_change_max * 55) / 100
        } else {
            0
        };
        if ext_pts > 0 {
            behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(ext_pts);
            distinct_signal_families += 1;
            evidence.push(EvidenceItem {
                signal: SignalId::ExtensionChange,
                category: SignalCategory::MutationPattern,
                raw_value: u64::from(totals.ext_change_ops),
                points: ext_pts as i32,
                summary: format!(
                    "File extension mutations detected on {} operations (corroborating signal only)",
                    totals.ext_change_ops
                ),
            });
        }

        // 7. Contextual opaque high entropy & magic-byte destruction (never standalone trigger)
        if totals.suspicious_entropy_ops > 0 {
            let base_ent = if totals.suspicious_entropy_ops >= 8 {
                w.suspicious_entropy_max
            } else if totals.suspicious_entropy_ops >= 3 {
                (w.suspicious_entropy_max * 3) / 5
            } else {
                w.suspicious_entropy_max / 3
            };
            let scaled_ent = match last_file_type {
                Some(ft) => {
                    let bps = u32::from(ft.weight_bps(&self.config.file_type_weights));
                    (base_ent.saturating_mul(bps) / u32::from(WEIGHT_SCALE_BPS_ONE))
                        .min(w.suspicious_entropy_max)
                }
                None => base_ent,
            };
            if scaled_ent > 0 {
                entropy_pts = entropy_pts.saturating_add(scaled_ent);
                distinct_signal_families += 1;
                evidence.push(EvidenceItem {
                    signal: SignalId::ContextualHighEntropy,
                    category: SignalCategory::ContentEntropy,
                    raw_value: u64::from(totals.suspicious_entropy_ops),
                    points: scaled_ent as i32,
                    summary: format!(
                        "{} non-compressed/opaque file sample(s) exceeded entropy threshold",
                        totals.suspicious_entropy_ops
                    ),
                });
            }
        }
        if totals.magic_destroyed_ops > 0 && w.magic_destroyed_bonus > 0 {
            entropy_pts = entropy_pts.saturating_add(w.magic_destroyed_bonus);
            evidence.push(EvidenceItem {
                signal: SignalId::MagicByteDestroyed,
                category: SignalCategory::ContentEntropy,
                raw_value: u64::from(totals.magic_destroyed_ops),
                points: w.magic_destroyed_bonus as i32,
                summary: format!(
                    "Known document/text magic header overwritten with opaque high-entropy bytes ({} file(s))",
                    totals.magic_destroyed_ops
                ),
            });
        }
        if totals.benign_high_entropy_ops > 0 && totals.suspicious_entropy_ops == 0 {
            evidence.push(EvidenceItem {
                signal: SignalId::BenignHighEntropyFormat,
                category: SignalCategory::ContentEntropy,
                raw_value: u64::from(totals.benign_high_entropy_ops),
                points: 0,
                summary: format!(
                    "{} high-entropy sample(s) matched known compressed/media/encrypted magic header (0 risk points)",
                    totals.benign_high_entropy_ops
                ),
            });
        }

        // 8. Group / cgroup / session / parent fan-out correlation (`SR-RESP-05`)
        let mut group_pts = 0u32;
        if group.distinct_members >= 2 {
            if group.canary_write_ops > 0
                || (group.distinct_files >= 16 && group.distinct_dirs >= 2)
                || (group.distinct_files >= 12 && group.suspicious_entropy_ops >= 4)
            {
                group_pts = w.group_correlation_max;
            } else if group.distinct_files >= 10 || group.write_ops >= 16 {
                group_pts = (w.group_correlation_max * 60) / 100;
            }
            if group_pts > 0 {
                behavioral_non_entropy_pts = behavioral_non_entropy_pts.saturating_add(group_pts);
                distinct_signal_families += 1;
                evidence.push(EvidenceItem {
                    signal: SignalId::GroupFanOutCorrelation,
                    category: SignalCategory::GroupCorrelation,
                    raw_value: u64::from(group.distinct_members),
                    points: group_pts as i32,
                    summary: format!(
                        "Multi-process group fan-out across {} processes ({} files, {} dirs); action remains scoped to single verified process",
                        group.distinct_members, group.distinct_files, group.distinct_dirs
                    ),
                });
            }
        }

        let raw_behavioral_score = canary_write_pts
            .saturating_add(behavioral_non_entropy_pts)
            .saturating_add(entropy_pts);

        // 9. Enforce single-signal safety invariant:
        //    - High entropy alone (with zero canary write and zero spread/burst/rename) NEVER reaches High/Critical.
        //    - Canary read-only alone NEVER reaches High/Critical.
        let mut effective_score = raw_behavioral_score;
        let entropy_only =
            entropy_pts > 0 && canary_write_pts == 0 && behavioral_non_entropy_pts == 0;
        if entropy_only && effective_score > w.entropy_only_score_cap {
            let delta_cap = (effective_score - w.entropy_only_score_cap) as i32;
            effective_score = w.entropy_only_score_cap;
            evidence.push(EvidenceItem {
                signal: SignalId::SingleSignalCapApplied,
                category: SignalCategory::SafetyGuard,
                raw_value: u64::from(w.entropy_only_score_cap),
                points: -delta_cap,
                summary: "High entropy alone cannot trigger High/Critical risk or automatic action"
                    .to_owned(),
            });
        }

        // 10. Verified process policy override (NEVER matches on `untrusted_comm` alone — `SR-ATTR-01`, `SR-ATTR-03..04`)
        let mut verified_allowlisted = false;
        let mut allowlist_anomaly_audit = false;
        if let Some(policy) = self.match_verified_policy(verified_profile) {
            match policy.effect {
                ProcessPolicyEffect::ScaleWeight => {
                    let non_canary = behavioral_non_entropy_pts.saturating_add(entropy_pts);
                    let scaled = (non_canary.saturating_mul(u32::from(policy.weight_scale_bps)))
                        / u32::from(WEIGHT_SCALE_BPS_ONE);
                    let new_total = canary_write_pts.saturating_add(scaled);
                    let diff = (new_total as i32) - (effective_score as i32);
                    effective_score = new_total;
                    evidence.push(EvidenceItem {
                        signal: SignalId::PolicyWeightApplied,
                        category: SignalCategory::PolicyContext,
                        raw_value: u64::from(policy.weight_scale_bps),
                        points: diff,
                        summary: format!(
                            "Verified executable policy scaled non-canary risk by {} bps",
                            policy.weight_scale_bps
                        ),
                    });
                }
                ProcessPolicyEffect::VerifiedAllowlist => {
                    verified_allowlisted = true;
                    // `SR-ATTR-04`: never silently suppress canary touches or critical anomaly
                    if totals.canary_write_ops > 0
                        || raw_behavioral_score >= self.config.thresholds.critical
                    {
                        allowlist_anomaly_audit = true;
                        effective_score = self
                            .config
                            .thresholds
                            .high
                            .min(self.config.thresholds.critical.saturating_sub(1));
                        evidence.push(EvidenceItem {
                            signal: SignalId::AllowlistAnomalyAudit,
                            category: SignalCategory::PolicyContext,
                            raw_value: u64::from(raw_behavioral_score),
                            points: 0,
                            summary: "Allowlisted binary exhibited extreme anomaly or canary mutation; emitting ALERT_ONLY audit (SR-ATTR-04)".to_owned(),
                        });
                    } else {
                        let reduced = effective_score / 4;
                        let diff = (reduced as i32) - (effective_score as i32);
                        effective_score = reduced;
                        evidence.push(EvidenceItem {
                            signal: SignalId::PolicyWeightApplied,
                            category: SignalCategory::PolicyContext,
                            raw_value: 250,
                            points: diff,
                            summary:
                                "Verified allowlisted executable attenuated normal behavioral score"
                                    .to_owned(),
                        });
                    }
                }
            }
        }

        // 11. Derive risk level from calibrated thresholds
        let level = if effective_score >= self.config.thresholds.critical {
            RiskLevel::Critical
        } else if effective_score >= self.config.thresholds.high {
            RiskLevel::High
        } else if effective_score >= self.config.thresholds.medium {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        };

        // 12. Compute assessment confidence & apply explicit drop downgrade (`SR-FAIL-02`, exit gate #4)
        let mut confidence = proc_id.confidence;
        if telemetry_degraded {
            confidence = downgrade_confidence(confidence);
            evidence.push(EvidenceItem {
                signal: SignalId::TelemetryDropDegraded,
                category: SignalCategory::SafetyGuard,
                raw_value: dropped_before.max(1),
                points: 0,
                summary: "Event drop/overflow in active window downgraded assessment confidence and blocked auto-action".to_owned(),
            });
        }

        if !proc_id.is_action_eligible() {
            evidence.push(EvidenceItem {
                signal: SignalId::UnverifiedIdentityGuard,
                category: SignalCategory::SafetyGuard,
                raw_value: u64::from(proc_id.pid),
                points: 0,
                summary: "Process identity is unverified, low-confidence, or unresolved; automatic action prohibited".to_owned(),
            });
        }

        // 13. Action eligibility gate (strict conjunction of every safety invariant)
        let multi_signal_corroborated = distinct_signal_families >= 2;
        let action_eligible = self.mode.allows_intervention()
            && level == RiskLevel::Critical
            && !telemetry_degraded
            && !verified_allowlisted
            && !entropy_only
            && multi_signal_corroborated
            && proc_id.is_action_eligible()
            && matches!(
                confidence,
                AttributionConfidence::High | AttributionConfidence::Medium
            );

        RiskAssessment {
            score: effective_score,
            raw_behavioral_score,
            level,
            confidence,
            telemetry_degraded,
            action_eligible,
            allowlist_anomaly_audit,
            target_process: Some(proc_id.clone()),
            evidence,
            metrics: WindowMetricsSnapshot {
                write_and_close_ops: write_total,
                distinct_files,
                distinct_dirs,
                rename_ops: totals.rename_ops,
                delete_ops: totals.delete_ops,
                ext_change_ops: totals.ext_change_ops,
                canary_write_ops: totals.canary_write_ops,
                canary_read_ops: totals.canary_read_ops,
                suspicious_entropy_ops: totals.suspicious_entropy_ops,
                benign_high_entropy_ops: totals.benign_high_entropy_ops,
                magic_destroyed_ops: totals.magic_destroyed_ops,
                group_distinct_members: group.distinct_members,
                group_distinct_files: group.distinct_files,
                group_distinct_dirs: group.distinct_dirs,
            },
        }
    }

    fn match_verified_policy(
        &self,
        profile: Option<&VerifiedProcessProfile>,
    ) -> Option<&ProcessPolicyOverride> {
        let prof = profile?;
        if prof.exe_deleted {
            return None;
        }
        let exe = prof.exe_path.as_ref()?;
        let base = exe.file_name().and_then(|s| s.to_str()).unwrap_or_default();

        for policy in &self.config.process_policies {
            if &policy.exe_path != exe {
                continue;
            }
            if policy.effect == ProcessPolicyEffect::VerifiedAllowlist
                && is_interpreter_basename(base)
            {
                continue;
            }
            if let Some(ref required_hash) = policy.exe_sha256 {
                let Some(ref actual_hash) = prof.exe_sha256 else {
                    continue;
                };
                if !actual_hash.eq_ignore_ascii_case(required_hash) {
                    continue;
                }
            }
            return Some(policy);
        }
        None
    }

    /// Returns bounded operational & eviction metrics for observability and soak tests.
    pub fn stats(&self) -> DetectionEngineStats {
        DetectionEngineStats {
            events_processed: self.events_processed,
            overflow_events_seen: self.overflow_events_seen,
            telemetry_drops_observed: self.telemetry_drops_observed,
            tracked_processes: self.processes.len(),
            max_tracked_processes: self.processes.max_entries(),
            process_evictions_expired: self.processes.evicted_expired(),
            process_evictions_capacity: self.processes.evicted_capacity(),
            tracked_groups: self.groups.len(),
            max_tracked_groups: self.groups.max_entries(),
            group_evictions_expired: self.groups.evicted_expired(),
            group_evictions_capacity: self.groups.evicted_capacity(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct GroupAggregateMetrics {
    distinct_members: u32,
    distinct_files: u32,
    distinct_dirs: u32,
    write_ops: u32,
    canary_write_ops: u32,
    suspicious_entropy_ops: u32,
}

const fn downgrade_confidence(conf: AttributionConfidence) -> AttributionConfidence {
    match conf {
        AttributionConfidence::High => AttributionConfidence::Medium,
        AttributionConfidence::Medium => AttributionConfidence::Low,
        AttributionConfidence::Low => AttributionConfidence::Low,
        AttributionConfidence::Unknown => AttributionConfidence::Unknown,
    }
}

/// Deterministic synthetic replay step used for fixture-based FP/FN verification (`tests/fixtures/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayStep {
    pub event: FileEvent,
    #[serde(default)]
    pub entropy: Option<EntropyObservation>,
    #[serde(default)]
    pub group: Option<GroupContext>,
    #[serde(default)]
    pub verified_profile: Option<VerifiedProcessProfile>,
}

/// Expected outcome bounds asserted by deterministic replay suites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayExpectation {
    pub min_peak_level: RiskLevel,
    pub max_peak_level: RiskLevel,
    pub expect_action_eligible: bool,
    #[serde(default)]
    pub expect_telemetry_degraded: bool,
    #[serde(default)]
    pub expect_allowlist_anomaly_audit: bool,
}

/// Self-contained versioned synthetic replay scenario (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayScenario {
    pub schema_version: u16,
    pub name: String,
    pub category: String,
    pub description: String,
    #[serde(default = "default_replay_window_secs")]
    pub window_secs: u64,
    #[serde(default)]
    pub mode: OperationMode,
    #[serde(default)]
    pub detection_config: DetectionConfig,
    pub expected: ReplayExpectation,
    pub steps: Vec<ReplayStep>,
}

const fn default_replay_window_secs() -> u64 {
    60
}

/// Summary produced after running a [`ReplayScenario`] deterministically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub scenario_name: String,
    pub category: String,
    pub steps_evaluated: usize,
    pub peak_score: u32,
    pub peak_level: RiskLevel,
    pub any_action_eligible: bool,
    pub any_telemetry_degraded: bool,
    pub any_allowlist_anomaly_audit: bool,
    pub first_critical_step: Option<usize>,
    pub final_assessment: Option<RiskAssessment>,
}

impl ReplayScenario {
    /// Parses and validates a bounded JSON replay scenario fixture (fuzz-tested).
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, CyroWallError> {
        if bytes.len() > MAX_REPLAY_SCENARIO_BYTES {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "replay scenario payload {} bytes exceeds max {MAX_REPLAY_SCENARIO_BYTES}",
                bytes.len()
            )));
        }
        let scenario: Self =
            serde_json::from_slice(bytes).map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
        if scenario.schema_version != 1 {
            return Err(CyroWallError::ConfigSchemaVersion {
                found: scenario.schema_version,
                max_supported: 1,
            });
        }
        if scenario.name.is_empty() || scenario.name.len() > 128 {
            return Err(CyroWallError::ConfigSafetyViolation(
                "replay scenario name must be 1..=128 characters".to_owned(),
            ));
        }
        if scenario.steps.len() > MAX_REPLAY_STEPS {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "replay scenario has {} steps (max {MAX_REPLAY_STEPS})",
                scenario.steps.len()
            )));
        }
        scenario.detection_config.validate()?;
        for step in &scenario.steps {
            step.event.validate()?;
        }
        Ok(scenario)
    }

    /// Executes the scenario through a fresh [`DetectionEngine`] and returns deterministic results.
    pub fn run(&self) -> Result<ReplaySummary, CyroWallError> {
        let mut engine = DetectionEngine::new(
            self.detection_config.clone(),
            self.mode,
            2048,
            self.window_secs,
        )?;
        let mut peak_score = 0u32;
        let mut peak_level = RiskLevel::Low;
        let mut any_action_eligible = false;
        let mut any_telemetry_degraded = false;
        let mut any_allowlist_anomaly_audit = false;
        let mut first_critical_step = None;
        let mut final_assessment = None;

        for (idx, step) in self.steps.iter().enumerate() {
            let assessment = engine.evaluate(
                &step.event,
                step.entropy.as_ref(),
                step.group.as_ref(),
                step.verified_profile.as_ref(),
            );
            if assessment.score >= peak_score {
                peak_score = assessment.score;
            }
            if assessment.level > peak_level {
                peak_level = assessment.level;
            }
            if assessment.level == RiskLevel::Critical && first_critical_step.is_none() {
                first_critical_step = Some(idx + 1);
            }
            any_action_eligible |= assessment.action_eligible;
            any_telemetry_degraded |= assessment.telemetry_degraded;
            any_allowlist_anomaly_audit |= assessment.allowlist_anomaly_audit;
            final_assessment = Some(assessment);
        }

        Ok(ReplaySummary {
            scenario_name: self.name.clone(),
            category: self.category.clone(),
            steps_evaluated: self.steps.len(),
            peak_score,
            peak_level,
            any_action_eligible,
            any_telemetry_degraded,
            any_allowlist_anomaly_audit,
            first_critical_step,
            final_assessment,
        })
    }
}

#[cfg(test)]
mod tests {
    use cyrowall_events::{EventSource, NamespaceIsolation};

    use super::*;

    fn mk_proc(pid: u32, start: u64, comm: &str) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(start),
            pidfd_verified: true,
            untrusted_comm: comm.to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }
    }

    fn mk_event(
        ts_sec: u64,
        kind: EventKind,
        ino: u64,
        rel: &str,
        proc_id: Option<ProcessIdentity>,
        is_canary: bool,
    ) -> FileEvent {
        FileEvent {
            monotonic_ns: ts_sec * 1_000_000_000,
            wall_time_ms: 1_765_000_000_000 + ts_sec * 1000,
            source: EventSource::SyntheticTest,
            kind,
            protected_root_label: "Documents".to_owned(),
            device_id: Some(2049),
            inode: Some(ino),
            relative_path_root_only: Some(rel.to_owned()),
            process: proc_id,
            is_canary,
            canary_id: if is_canary {
                Some("cnr-aabbccddeeff".to_owned())
            } else {
                None
            },
            dropped_before: 0,
        }
    }

    #[test]
    fn high_entropy_alone_never_triggers_high_critical_or_action() {
        let mut cfg = DetectionConfig::default();
        // Even with aggressively configured entropy weights, single-signal cap enforces <= 35 (Medium)
        cfg.weights.suspicious_entropy_max = 80;
        cfg.weights.magic_destroyed_bonus = 20;
        let mut engine =
            DetectionEngine::new(cfg, OperationMode::Suspend, 256, 30).expect("engine");
        let proc_id = mk_proc(5001, 100, "single_writer");
        let obs = EntropyObservation {
            file_type: FileTypeClass::UnknownOpaque,
            previous_file_type: Some(FileTypeClass::PlainTextStructured),
            entropy_mbits: 7980,
            delta_mbits: Some(3200),
            bytes_sampled: 4096,
            is_suspicious_high_entropy: true,
            is_benign_high_entropy: false,
            magic_destroyed: true,
        };
        // Feed 3 writes to the same file -> below write_burst(>=8), distinct_files(>=4), distinct_dirs(>=2)
        let mut last = None;
        for i in 1..=3 {
            let ev = mk_event(
                i,
                EventKind::CloseWrite,
                10,
                "one.bin",
                Some(proc_id.clone()),
                false,
            );
            last = Some(engine.evaluate(&ev, Some(&obs), None, None));
        }
        let res = last.expect("assessment");
        assert!(res.raw_behavioral_score >= 60);
        assert_eq!(res.score, 35);
        assert_eq!(res.level, RiskLevel::Medium);
        assert!(!res.action_eligible);
        assert!(
            res.evidence
                .iter()
                .any(|e| e.signal == SignalId::SingleSignalCapApplied)
        );
    }

    #[test]
    fn event_drop_downgrades_confidence_and_blocks_auto_action() {
        let mut engine =
            DetectionEngine::new(DetectionConfig::default(), OperationMode::Suspend, 256, 30)
                .expect("engine");
        let proc_id = mk_proc(5002, 200, "fast_actor");
        // Canary write + burst with dropped_before > 0
        let mut ev = mk_event(
            1,
            EventKind::CanaryTouched,
            1,
            "a/canary.docx",
            Some(proc_id.clone()),
            true,
        );
        ev.dropped_before = 3;
        let _ = engine.evaluate(&ev, None, None, None);

        let mut last = None;
        for i in 1..=12u64 {
            let e = mk_event(
                2,
                EventKind::MovedTo,
                100 + i,
                &format!("dir{}/f{i}.docx.locked", i % 4),
                Some(proc_id.clone()),
                false,
            );
            last = Some(engine.evaluate(&e, None, None, None));
        }
        let res = last.expect("assessment");
        assert_eq!(res.level, RiskLevel::Critical);
        assert!(res.telemetry_degraded);
        // Confidence downgraded from High -> Medium due to dropped events
        assert_eq!(res.confidence, AttributionConfidence::Medium);
        // Auto-action strictly disabled while degraded (`SR-FAIL-02`)
        assert!(!res.action_eligible);
    }

    #[test]
    fn pid_reuse_never_merges_sliding_windows() {
        let mut engine = DetectionEngine::new(
            DetectionConfig::default(),
            OperationMode::AlertOnly,
            256,
            30,
        )
        .expect("engine");
        let old_proc = mk_proc(7000, 1000, "old_bad");
        let new_proc = mk_proc(7000, 2000, "new_clean");

        let ev_bad = mk_event(
            1,
            EventKind::CanaryTouched,
            1,
            "canary.txt",
            Some(old_proc),
            true,
        );
        let res_bad = engine.evaluate(&ev_bad, None, None, None);
        assert!(res_bad.score >= 55);

        // Same PID 7000, different start_time_ticks -> completely fresh clean window!
        let ev_clean = mk_event(
            2,
            EventKind::CloseWrite,
            2,
            "notes.txt",
            Some(new_proc),
            false,
        );
        let res_clean = engine.evaluate(&ev_clean, None, None, None);
        assert_eq!(res_clean.score, 0);
        assert_eq!(res_clean.level, RiskLevel::Low);
        assert_eq!(res_clean.metrics.canary_write_ops, 0);
    }
}
