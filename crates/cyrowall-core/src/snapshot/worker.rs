//! Asynchronous, bounded, low-priority, failure-isolated snapshot worker (`ADR-006`,
//! `SR-DOS-02`, `SR-STORE-03`, `09-SNAPSHOT-KURTARMA/TODO.md`).
//!
//! Design guarantees:
//! - Enqueueing a snapshot job from the hot path or response flow (`try_enqueue`) is strictly
//!   non-blocking O(1) via a bounded `sync_channel` (`try_send`) and atomic counters.
//! - Snapshot execution runs on an independent background thread with a hard per-job deadline
//!   (`job_timeout_secs`), disk-space threshold check (`min_free_space_percent` + `min_free_space_mib`),
//!   and low I/O priority (`ionice`).
//! - Any snapshot failure (non-Btrfs fallback, ENOSPC, permission error, timeout, catalog error)
//!   is isolated, counted, and surfaced via redacted [`SnapshotAlert`]s without EVER blocking or
//!   degrading `fanotify` event processing or `ResponseController`.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;
use crate::snapshot::catalog::{
    CreationHealth, SnapshotCatalog, SnapshotCatalogStore, SnapshotKind, SnapshotRecord,
    SnapshotState, plan_retention_prune,
};
use crate::snapshot::config::{ConfiguredSubvolume, SnapshotConfig, SnapshotIoPriority};
use crate::snapshot::restore::ReadonlySnapshotContentSummary;
use crate::snapshot::{
    NESTED_SUBVOLUME_WARNING, POST_INCIDENT_CORRUPTION_WARNING, SNAPSHOT_NOT_A_BACKUP_DISCLAIMER,
};

/// Maximum buffered redacted snapshot alerts kept in memory.
pub const MAX_SNAPSHOT_ALERTS: usize = 32;

/// Maximum buffered completed job outcomes retained for diagnostics/testing.
pub const MAX_RECENT_OUTCOMES: usize = 32;

/// Filesystem disk-space reading used for pre-flight threshold checks (`SR-STORE-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSpaceReading {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl DiskSpaceReading {
    /// Available percentage rounded down (`0..=100`).
    pub fn available_percent(&self) -> u8 {
        if self.total_bytes == 0 {
            return 0;
        }
        let pct = (u128::from(self.available_bytes) * 100) / u128::from(self.total_bytes);
        pct.min(100) as u8
    }

    /// Available space in whole MiB (rounded down).
    pub fn available_mib(&self) -> u64 {
        self.available_bytes / (1024 * 1024)
    }

    /// Returns true if both percentage and absolute MiB thresholds are satisfied.
    pub fn meets_thresholds(&self, min_percent: u8, min_mib: u64) -> bool {
        self.available_percent() >= min_percent && self.available_mib() >= min_mib
    }
}

/// Platform validation result for a pre-configured subvolume and snapshot destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubvolumeValidation {
    pub is_btrfs: bool,
    pub is_subvolume_root: bool,
    pub snapshot_root_isolated_ok: bool,
    pub detected_nested_subvolumes: Vec<String>,
    pub diagnostic: String,
}

/// Metadata returned by a platform backend after creating a read-only Btrfs snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedSnapshotInfo {
    pub snapshot_path: PathBuf,
    pub read_only_verified: bool,
    pub btrfs_uuid: Option<String>,
    pub btrfs_generation: Option<u64>,
    pub duration_ms: u64,
    pub io_priority_applied: SnapshotIoPriority,
}

/// Backend error distinguishing clean fallback, disk-full skip, timeout, and hard failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotBackendError {
    /// Target filesystem is not Btrfs or Btrfs tools are unavailable (clean fallback).
    UnsupportedFilesystem(String),
    /// Destination directory failed `0700 root:root` / symlink / isolation check.
    PermissionOrIsolationDenied(String),
    /// Filesystem ran out of space (`ENOSPC`) or disk-space check failed.
    DiskSpaceInsufficient(String),
    /// Snapshot command exceeded the configured per-job deadline and was terminated.
    TimedOut { elapsed_ms: u64, timeout_ms: u64 },
    /// Other backend failure.
    CommandFailed(String),
}

impl std::fmt::Display for SnapshotBackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedFilesystem(m) => write!(f, "unsupported filesystem fallback: {m}"),
            Self::PermissionOrIsolationDenied(m) => {
                write!(f, "permission/isolation check failed: {m}")
            }
            Self::DiskSpaceInsufficient(m) => write!(f, "insufficient disk space: {m}"),
            Self::TimedOut {
                elapsed_ms,
                timeout_ms,
            } => write!(
                f,
                "snapshot job timed out after {elapsed_ms} ms (limit {timeout_ms} ms)"
            ),
            Self::CommandFailed(m) => write!(f, "snapshot command failed: {m}"),
        }
    }
}

/// Platform abstraction implemented by `LinuxBtrfsSnapshotBackend` and `SimulatedBtrfsBackend`.
pub trait SnapshotBackend: Send + 'static {
    /// Checks whether `subvol` resides on Btrfs, verifies `snapshot_root` isolation (`0700`),
    /// and discovers any nested subvolumes inside `subvol`.
    fn validate_subvolume(
        &self,
        subvol: &ConfiguredSubvolume,
        snapshot_root: &Path,
    ) -> Result<SubvolumeValidation, SnapshotBackendError>;

    /// Reads current available/total bytes on the filesystem hosting `snapshot_root`.
    fn check_disk_space(
        &self,
        snapshot_root: &Path,
    ) -> Result<DiskSpaceReading, SnapshotBackendError>;

    /// Creates a read-only (`-r`) Btrfs snapshot at `dest_path` under low I/O priority and
    /// bounded wall-clock timeout, verifying `ro=true` before returning.
    fn create_readonly_snapshot(
        &self,
        source_subvolume: &Path,
        dest_path: &Path,
        io_priority: SnapshotIoPriority,
        timeout: Duration,
    ) -> Result<CreatedSnapshotInfo, SnapshotBackendError>;

    /// Safely deletes an expired/pruned CyroWall-owned snapshot inside `snapshot_root`.
    fn delete_snapshot(
        &self,
        snapshot_root: &Path,
        snapshot_path: &Path,
        timeout: Duration,
    ) -> Result<(), SnapshotBackendError>;

    /// Performs bounded read-only inspection of a snapshot for Step 1 of guided restore.
    fn inspect_readonly_snapshot(
        &self,
        snapshot_root: &Path,
        snapshot_path: &Path,
    ) -> Result<ReadonlySnapshotContentSummary, SnapshotBackendError>;
}

/// Asynchronous snapshot job request submitted off the hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotJobRequest {
    pub subvolume_label: String,
    pub kind: SnapshotKind,
    pub wall_time_ms: u64,
    pub monotonic_ns: Option<u64>,
    pub boot_id: Option<String>,
    pub health_at_creation: CreationHealth,
    pub correlated_incident_id: Option<String>,
}

/// Immediate non-blocking result of [`AsyncSnapshotWorker::try_enqueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnqueueOutcome {
    Accepted,
    DisabledByConfig,
    QueueFullDropped,
    WorkerStopped,
}

/// Outcome of an executed background snapshot job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotJobOutcome {
    Created {
        snapshot_id: String,
        subvolume_label: String,
        kind: SnapshotKind,
        duration_ms: u64,
        nested_subvolume_count: usize,
        pruned_count: usize,
    },
    SkippedPolicyDisabled {
        subvolume_label: String,
        reason: String,
    },
    SkippedDiskSpace {
        subvolume_label: String,
        available_percent: u8,
        available_mib: u64,
        required_percent: u8,
        required_mib: u64,
    },
    FallbackUnsupported {
        subvolume_label: String,
        reason: String,
    },
    TimedOut {
        subvolume_label: String,
        elapsed_ms: u64,
        timeout_ms: u64,
    },
    Failed {
        subvolume_label: String,
        error: String,
    },
}

/// Redacted alert surfaced to operators/UI when snapshot events occur (`DH-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotAlertKind {
    FallbackNonBtrfs,
    SkippedLowDiskSpace,
    NestedSubvolumeExcluded,
    PostIncidentCorruptionWarning,
    JobTimedOut,
    JobFailed,
    QueueFullDropped,
}

/// Redacted user-facing snapshot alert (never leaks full paths or file contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotAlert {
    pub kind: SnapshotAlertKind,
    pub subvolume_label: String,
    pub snapshot_id: Option<String>,
    pub message: String,
    pub disclaimer: String,
}

/// Atomic snapshot worker counters snapshot.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotWorkerStats {
    pub enabled: bool,
    pub enqueued_total: u64,
    pub queue_full_dropped: u64,
    pub completed_total: u64,
    pub skipped_disk_space_total: u64,
    pub skipped_policy_total: u64,
    pub fallback_unsupported_total: u64,
    pub timed_out_total: u64,
    pub failed_total: u64,
    pub pruned_total: u64,
}

struct SharedWorkerState {
    enabled: bool,
    stopped: AtomicBool,
    enqueued_total: AtomicU64,
    queue_full_dropped: AtomicU64,
    completed_total: AtomicU64,
    skipped_disk_space_total: AtomicU64,
    skipped_policy_total: AtomicU64,
    fallback_unsupported_total: AtomicU64,
    timed_out_total: AtomicU64,
    failed_total: AtomicU64,
    pruned_total: AtomicU64,
    alerts: Mutex<VecDeque<SnapshotAlert>>,
    outcomes: Mutex<VecDeque<SnapshotJobOutcome>>,
}

impl SharedWorkerState {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            stopped: AtomicBool::new(false),
            enqueued_total: AtomicU64::new(0),
            queue_full_dropped: AtomicU64::new(0),
            completed_total: AtomicU64::new(0),
            skipped_disk_space_total: AtomicU64::new(0),
            skipped_policy_total: AtomicU64::new(0),
            fallback_unsupported_total: AtomicU64::new(0),
            timed_out_total: AtomicU64::new(0),
            failed_total: AtomicU64::new(0),
            pruned_total: AtomicU64::new(0),
            alerts: Mutex::new(VecDeque::with_capacity(MAX_SNAPSHOT_ALERTS)),
            outcomes: Mutex::new(VecDeque::with_capacity(MAX_RECENT_OUTCOMES)),
        }
    }

    fn push_alert(&self, alert: SnapshotAlert) {
        if let Ok(mut guard) = self.alerts.lock() {
            if guard.len() >= MAX_SNAPSHOT_ALERTS {
                let _ = guard.pop_front();
            }
            guard.push_back(alert);
        }
    }

    fn push_outcome(&self, outcome: SnapshotJobOutcome) {
        if let Ok(mut guard) = self.outcomes.lock() {
            if guard.len() >= MAX_RECENT_OUTCOMES {
                let _ = guard.pop_front();
            }
            guard.push_back(outcome);
        }
    }

    fn stats(&self) -> SnapshotWorkerStats {
        SnapshotWorkerStats {
            enabled: self.enabled,
            enqueued_total: self.enqueued_total.load(Ordering::Relaxed),
            queue_full_dropped: self.queue_full_dropped.load(Ordering::Relaxed),
            completed_total: self.completed_total.load(Ordering::Relaxed),
            skipped_disk_space_total: self.skipped_disk_space_total.load(Ordering::Relaxed),
            skipped_policy_total: self.skipped_policy_total.load(Ordering::Relaxed),
            fallback_unsupported_total: self.fallback_unsupported_total.load(Ordering::Relaxed),
            timed_out_total: self.timed_out_total.load(Ordering::Relaxed),
            failed_total: self.failed_total.load(Ordering::Relaxed),
            pruned_total: self.pruned_total.load(Ordering::Relaxed),
        }
    }
}

enum WorkerCommand {
    RunJob(SnapshotJobRequest),
    Flush(mpsc::SyncSender<()>),
    Shutdown,
}

/// Bounded asynchronous background worker for optional Btrfs read-only snapshots.
pub struct AsyncSnapshotWorker {
    tx: Option<mpsc::SyncSender<WorkerCommand>>,
    shared: Arc<SharedWorkerState>,
    handle: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for AsyncSnapshotWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncSnapshotWorker")
            .field("stats", &self.stats())
            .finish()
    }
}

impl AsyncSnapshotWorker {
    /// Creates an inactive no-op worker when `optional_features.btrfs_snapshots = false`.
    /// Spawns zero background threads.
    pub fn disabled() -> Self {
        Self {
            tx: None,
            shared: Arc::new(SharedWorkerState::new(false)),
            handle: None,
        }
    }

    /// Spawns a bounded background snapshot worker thread with isolated failure handling.
    pub fn spawn<B: SnapshotBackend>(
        config: SnapshotConfig,
        backend: B,
    ) -> Result<Self, CyroWallError> {
        let queue_cap = config.queue_capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(queue_cap);
        let shared = Arc::new(SharedWorkerState::new(true));
        let worker_shared = Arc::clone(&shared);

        let handle = thread::Builder::new()
            .name("cyrowall-snap".to_owned())
            .spawn(move || {
                run_worker_loop(config, backend, rx, worker_shared);
            })
            .map_err(|e| {
                CyroWallError::SnapshotOperationFailure(format!(
                    "failed to spawn snapshot worker thread: {e}"
                ))
            })?;

        Ok(Self {
            tx: Some(tx),
            shared,
            handle: Some(handle),
        })
    }

    /// Strictly non-blocking O(1) job submission from the daemon event/response loop.
    /// NEVER waits on I/O, disk locks, or the background thread.
    pub fn try_enqueue(&self, req: SnapshotJobRequest) -> EnqueueOutcome {
        if !self.shared.enabled {
            return EnqueueOutcome::DisabledByConfig;
        }
        if self.shared.stopped.load(Ordering::Relaxed) {
            return EnqueueOutcome::WorkerStopped;
        }
        let Some(ref tx) = self.tx else {
            return EnqueueOutcome::DisabledByConfig;
        };
        match tx.try_send(WorkerCommand::RunJob(req)) {
            Ok(()) => {
                self.shared.enqueued_total.fetch_add(1, Ordering::Relaxed);
                EnqueueOutcome::Accepted
            }
            Err(mpsc::TrySendError::Full(WorkerCommand::RunJob(dropped))) => {
                self.shared
                    .queue_full_dropped
                    .fetch_add(1, Ordering::Relaxed);
                self.shared.push_alert(SnapshotAlert {
                    kind: SnapshotAlertKind::QueueFullDropped,
                    subvolume_label: dropped.subvolume_label,
                    snapshot_id: None,
                    message: "Snapshot worker queue full; job dropped without blocking main protection loop."
                        .to_owned(),
                    disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
                });
                EnqueueOutcome::QueueFullDropped
            }
            Err(_) => EnqueueOutcome::WorkerStopped,
        }
    }

    /// Waits up to `timeout` for currently queued jobs to finish (used in tests/shutdown only;
    /// NEVER called from the hot path).
    pub fn flush_within(&self, timeout: Duration) -> bool {
        let Some(ref tx) = self.tx else {
            return true;
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if tx.send(WorkerCommand::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }

    /// Returns a lock-free snapshot of worker counters.
    pub fn stats(&self) -> SnapshotWorkerStats {
        self.shared.stats()
    }

    /// Drains buffered redacted snapshot alerts for CLI/IPC/logging.
    pub fn drain_alerts(&self) -> Vec<SnapshotAlert> {
        match self.shared.alerts.lock() {
            Ok(mut guard) => guard.drain(..).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Drains buffered job outcomes for structured logging or test verification.
    pub fn drain_outcomes(&self) -> Vec<SnapshotJobOutcome> {
        match self.shared.outcomes.lock() {
            Ok(mut guard) => guard.drain(..).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Cleanly signals worker shutdown and joins the background thread.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.shared.stopped.store(true, Ordering::Relaxed);
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(WorkerCommand::Shutdown);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AsyncSnapshotWorker {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn run_worker_loop<B: SnapshotBackend>(
    config: SnapshotConfig,
    backend: B,
    rx: mpsc::Receiver<WorkerCommand>,
    shared: Arc<SharedWorkerState>,
) {
    let store = SnapshotCatalogStore::new(config.metadata_dir.clone());
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WorkerCommand::RunJob(req) => {
                let outcome = execute_single_job(&config, &backend, &store, &shared, req);
                shared.push_outcome(outcome);
            }
            WorkerCommand::Flush(ack) => {
                let _ = ack.try_send(());
            }
            WorkerCommand::Shutdown => break,
        }
    }
    shared.stopped.store(true, Ordering::Relaxed);
}

fn execute_single_job<B: SnapshotBackend>(
    config: &SnapshotConfig,
    backend: &B,
    store: &SnapshotCatalogStore,
    shared: &SharedWorkerState,
    req: SnapshotJobRequest,
) -> SnapshotJobOutcome {
    // 1. Strict pre-configured subvolume check (`09-SNAPSHOT-KURTARMA/TODO.md`).
    let Some(subvol) = config.find_subvolume(&req.subvolume_label) else {
        shared.skipped_policy_total.fetch_add(1, Ordering::Relaxed);
        return SnapshotJobOutcome::SkippedPolicyDisabled {
            subvolume_label: req.subvolume_label,
            reason: "subvolume is not explicitly pre-configured in `[snapshot]`".to_owned(),
        };
    };

    // 2. Separate periodic vs post-incident policy gating.
    if req.kind == SnapshotKind::PeriodicPreAttack && !subvol.periodic_enabled {
        shared.skipped_policy_total.fetch_add(1, Ordering::Relaxed);
        return SnapshotJobOutcome::SkippedPolicyDisabled {
            subvolume_label: req.subvolume_label,
            reason: "periodic snapshots disabled for this subvolume".to_owned(),
        };
    }
    if req.kind == SnapshotKind::PostIncidentDiagnostic && !subvol.post_incident_enabled {
        shared.skipped_policy_total.fetch_add(1, Ordering::Relaxed);
        return SnapshotJobOutcome::SkippedPolicyDisabled {
            subvolume_label: req.subvolume_label,
            reason: "post-incident diagnostic snapshots disabled for this subvolume (default safe setting)"
                .to_owned(),
        };
    }
    // Never take a PeriodicPreAttack snapshot while an active incident is open (preserves clean baseline semantics).
    if req.kind == SnapshotKind::PeriodicPreAttack
        && req.health_at_creation == CreationHealth::ActiveIncidentPresent
    {
        shared.skipped_policy_total.fetch_add(1, Ordering::Relaxed);
        return SnapshotJobOutcome::SkippedPolicyDisabled {
            subvolume_label: req.subvolume_label,
            reason: "periodic pre-attack snapshot skipped while an active incident is in progress"
                .to_owned(),
        };
    }

    // 3. Validate Btrfs filesystem, subvolume root, root-only destination isolation, and nested subvolumes.
    let validation = match backend.validate_subvolume(subvol, &config.snapshot_root) {
        Ok(v) => v,
        Err(SnapshotBackendError::UnsupportedFilesystem(reason)) => {
            shared
                .fallback_unsupported_total
                .fetch_add(1, Ordering::Relaxed);
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::FallbackNonBtrfs,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: None,
                message: format!(
                    "Snapshot skipped (clean fallback): {reason}. Main file protection continues normally."
                ),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::FallbackUnsupported {
                subvolume_label: req.subvolume_label,
                reason,
            };
        }
        Err(err) => {
            shared.failed_total.fetch_add(1, Ordering::Relaxed);
            let msg = err.to_string();
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::JobFailed,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: None,
                message: format!("Snapshot pre-check failed (main protection unaffected): {msg}"),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::Failed {
                subvolume_label: req.subvolume_label,
                error: msg,
            };
        }
    };

    if !validation.is_btrfs || !validation.is_subvolume_root {
        shared
            .fallback_unsupported_total
            .fetch_add(1, Ordering::Relaxed);
        let reason = validation.diagnostic;
        shared.push_alert(SnapshotAlert {
            kind: SnapshotAlertKind::FallbackNonBtrfs,
            subvolume_label: req.subvolume_label.clone(),
            snapshot_id: None,
            message: format!(
                "Snapshot skipped (non-Btrfs or non-subvolume fallback): {reason}. Main protection continues."
            ),
            disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        });
        return SnapshotJobOutcome::FallbackUnsupported {
            subvolume_label: req.subvolume_label,
            reason,
        };
    }

    if !validation.snapshot_root_isolated_ok {
        shared.failed_total.fetch_add(1, Ordering::Relaxed);
        let msg = format!(
            "snapshot destination isolation/0700 root-only check failed: {}",
            validation.diagnostic
        );
        shared.push_alert(SnapshotAlert {
            kind: SnapshotAlertKind::JobFailed,
            subvolume_label: req.subvolume_label.clone(),
            snapshot_id: None,
            message: msg.clone(),
            disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        });
        return SnapshotJobOutcome::Failed {
            subvolume_label: req.subvolume_label,
            error: msg,
        };
    }

    // 4. Pre-flight disk free-space threshold check (`SR-STORE-03`).
    match backend.check_disk_space(&config.snapshot_root) {
        Ok(space) => {
            if !space.meets_thresholds(config.min_free_space_percent, config.min_free_space_mib) {
                shared
                    .skipped_disk_space_total
                    .fetch_add(1, Ordering::Relaxed);
                let avail_pct = space.available_percent();
                let avail_mib = space.available_mib();
                shared.push_alert(SnapshotAlert {
                    kind: SnapshotAlertKind::SkippedLowDiskSpace,
                    subvolume_label: req.subvolume_label.clone(),
                    snapshot_id: None,
                    message: format!(
                        "Snapshot skipped due to low disk space (available={avail_pct}% / {avail_mib} MiB; required >= {}% and >= {} MiB).",
                        config.min_free_space_percent, config.min_free_space_mib
                    ),
                    disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
                });
                return SnapshotJobOutcome::SkippedDiskSpace {
                    subvolume_label: req.subvolume_label,
                    available_percent: avail_pct,
                    available_mib: avail_mib,
                    required_percent: config.min_free_space_percent,
                    required_mib: config.min_free_space_mib,
                };
            }
        }
        Err(err) => {
            shared.failed_total.fetch_add(1, Ordering::Relaxed);
            let msg = err.to_string();
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::JobFailed,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: None,
                message: format!("Disk space check failed before snapshot: {msg}"),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::Failed {
                subvolume_label: req.subvolume_label,
                error: msg,
            };
        }
    }

    // 5. Load catalog and allocate deterministic ID.
    let mut catalog = match store.load_or_default() {
        Ok(c) => c,
        Err(err) => {
            shared.failed_total.fetch_add(1, Ordering::Relaxed);
            let msg = err.to_string();
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::JobFailed,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: None,
                message: format!("Snapshot catalog load failed: {msg}"),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::Failed {
                subvolume_label: req.subvolume_label,
                error: msg,
            };
        }
    };

    let snapshot_id =
        catalog.allocate_snapshot_id(&req.subvolume_label, req.kind, req.wall_time_ms);
    let dest_path = config.snapshot_root.join(&snapshot_id);
    let timeout = Duration::from_secs(config.job_timeout_secs);
    let started = Instant::now();

    // 6. Execute low-priority bounded-timeout read-only snapshot creation.
    let created = match backend.create_readonly_snapshot(
        &subvol.subvolume_path,
        &dest_path,
        config.io_priority,
        timeout,
    ) {
        Ok(info) => info,
        Err(SnapshotBackendError::TimedOut {
            elapsed_ms,
            timeout_ms,
        }) => {
            shared.timed_out_total.fetch_add(1, Ordering::Relaxed);
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::JobTimedOut,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: Some(snapshot_id),
                message: format!(
                    "Snapshot job exceeded {timeout_ms} ms deadline ({elapsed_ms} ms) and was aborted; main protection unaffected."
                ),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::TimedOut {
                subvolume_label: req.subvolume_label,
                elapsed_ms,
                timeout_ms,
            };
        }
        Err(SnapshotBackendError::DiskSpaceInsufficient(reason)) => {
            shared
                .skipped_disk_space_total
                .fetch_add(1, Ordering::Relaxed);
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::SkippedLowDiskSpace,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: Some(snapshot_id),
                message: format!("Snapshot aborted due to ENOSPC/low disk space: {reason}"),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::Failed {
                subvolume_label: req.subvolume_label,
                error: reason,
            };
        }
        Err(err) => {
            shared.failed_total.fetch_add(1, Ordering::Relaxed);
            let msg = err.to_string();
            shared.push_alert(SnapshotAlert {
                kind: SnapshotAlertKind::JobFailed,
                subvolume_label: req.subvolume_label.clone(),
                snapshot_id: Some(snapshot_id),
                message: format!("Snapshot creation failed (main protection unaffected): {msg}"),
                disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
            });
            return SnapshotJobOutcome::Failed {
                subvolume_label: req.subvolume_label,
                error: msg,
            };
        }
    };

    let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    if !created.read_only_verified {
        // Safety invariant: never register a writable snapshot as active.
        let _ = backend.delete_snapshot(&config.snapshot_root, &created.snapshot_path, timeout);
        shared.failed_total.fetch_add(1, Ordering::Relaxed);
        let msg = "created snapshot failed read-only verification and was discarded".to_owned();
        shared.push_alert(SnapshotAlert {
            kind: SnapshotAlertKind::JobFailed,
            subvolume_label: req.subvolume_label.clone(),
            snapshot_id: Some(snapshot_id),
            message: msg.clone(),
            disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        });
        return SnapshotJobOutcome::Failed {
            subvolume_label: req.subvolume_label,
            error: msg,
        };
    }

    // Merge configured + auto-detected nested subvolumes (deduplicated & bounded).
    let mut nested = subvol.known_nested_subvolumes.clone();
    for det in validation.detected_nested_subvolumes {
        if !nested.contains(&det)
            && nested.len() < crate::snapshot::config::MAX_KNOWN_NESTED_SUBVOLUMES
        {
            nested.push(det);
        }
    }
    let nested_count = nested.len();

    // If this is a post-incident diagnostic snapshot, auto-pin the most recent healthy periodic
    // pre-attack snapshot for this subvolume so retention cannot evict it during investigation!
    if req.kind.is_post_incident()
        && let Some(latest_clean_id) =
            find_latest_healthy_periodic_id(&catalog, &req.subvolume_label)
    {
        let _ = catalog.set_pinned(&latest_clean_id, true);
    }

    let record = SnapshotRecord {
        snapshot_id: snapshot_id.clone(),
        subvolume_label: req.subvolume_label.clone(),
        owner_uid: subvol.owner_uid,
        kind: req.kind,
        created_wall_ms: req.wall_time_ms,
        created_monotonic_ns: req.monotonic_ns,
        boot_id: req.boot_id,
        read_only_verified: created.read_only_verified,
        health_at_creation: req.health_at_creation,
        correlated_incident_id: req.correlated_incident_id,
        pinned_for_incident: false,
        nested_subvolumes_excluded: nested,
        btrfs_uuid: created.btrfs_uuid,
        btrfs_generation: created.btrfs_generation,
        snapshot_path_root_only: created.snapshot_path,
        state: SnapshotState::ActiveReadOnly,
    };
    catalog.records.push(record);

    // 7. Apply bounded retention pruning (separate periodic vs post-incident buckets; pinned kept).
    let prune_plan = plan_retention_prune(&catalog, config, req.wall_time_ms);
    let mut pruned_count = 0usize;
    for candidate in &prune_plan.to_prune {
        if let Some(target_path) = catalog
            .find_active(&candidate.snapshot_id)
            .map(|r| r.snapshot_path_root_only.clone())
        {
            match backend.delete_snapshot(&config.snapshot_root, &target_path, timeout) {
                Ok(()) => {
                    if catalog.mark_pruned(&candidate.snapshot_id) {
                        pruned_count += 1;
                        shared.pruned_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(err) => {
                    shared.push_alert(SnapshotAlert {
                        kind: SnapshotAlertKind::JobFailed,
                        subvolume_label: candidate.subvolume_label.clone(),
                        snapshot_id: Some(candidate.snapshot_id.clone()),
                        message: format!("Retention prune failed for old snapshot: {err}"),
                        disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
                    });
                }
            }
        }
    }

    if let Err(err) = store.save_atomic(&catalog) {
        shared.failed_total.fetch_add(1, Ordering::Relaxed);
        let msg = format!("failed to persist snapshot catalog atomically: {err}");
        shared.push_alert(SnapshotAlert {
            kind: SnapshotAlertKind::JobFailed,
            subvolume_label: req.subvolume_label.clone(),
            snapshot_id: Some(snapshot_id),
            message: msg.clone(),
            disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        });
        return SnapshotJobOutcome::Failed {
            subvolume_label: req.subvolume_label,
            error: msg,
        };
    }

    // Emit explicit warnings for post-incident corruption risk and nested subvolumes.
    if req.kind.is_post_incident() {
        shared.push_alert(SnapshotAlert {
            kind: SnapshotAlertKind::PostIncidentCorruptionWarning,
            subvolume_label: req.subvolume_label.clone(),
            snapshot_id: Some(snapshot_id.clone()),
            message: POST_INCIDENT_CORRUPTION_WARNING.to_owned(),
            disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        });
    }
    if nested_count > 0 {
        shared.push_alert(SnapshotAlert {
            kind: SnapshotAlertKind::NestedSubvolumeExcluded,
            subvolume_label: req.subvolume_label.clone(),
            snapshot_id: Some(snapshot_id.clone()),
            message: format!(
                "{nested_count} nested subvolume(s) were NOT included in this snapshot. {NESTED_SUBVOLUME_WARNING}"
            ),
            disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        });
    }

    shared.completed_total.fetch_add(1, Ordering::Relaxed);
    SnapshotJobOutcome::Created {
        snapshot_id,
        subvolume_label: req.subvolume_label,
        kind: req.kind,
        duration_ms: elapsed_ms.max(created.duration_ms),
        nested_subvolume_count: nested_count,
        pruned_count,
    }
}

fn find_latest_healthy_periodic_id(
    catalog: &SnapshotCatalog,
    subvolume_label: &str,
) -> Option<String> {
    catalog
        .active_for_subvolume(subvolume_label)
        .into_iter()
        .find(|r| {
            r.kind == SnapshotKind::PeriodicPreAttack
                && r.health_at_creation == CreationHealth::Healthy
                && r.read_only_verified
        })
        .map(|r| r.snapshot_id.clone())
}
