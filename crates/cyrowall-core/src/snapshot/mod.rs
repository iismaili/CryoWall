//! Optional Btrfs read-only snapshot policy, metadata catalog, incident timeline correlation,
//! bounded asynchronous worker, and confirmation-gated guided restore workflow
//! (`ADR-006`, `SR-FS-03`, `SR-STORE-01`, `SR-STORE-03`, `SR-DOS-02`).
//!
//! Core safety disclaimers enforced across every view and API:
//! - Btrfs snapshots share the same storage pool and hardware media as live data; they are
//!   NEVER a backup and NEVER promise zero data loss.
//! - Post-incident snapshots may contain encrypted, truncated, or half-written files.
//! - Nested Btrfs subvolumes are NOT included in parent subvolume snapshots.
//! - MVP NEVER executes automatic restore (`MVP_AUTO_RESTORE_DISABLED = true`).

pub mod catalog;
pub mod config;
pub mod restore;
pub mod worker;

/// Canonical disclaimer surfaced in CLI, UI, logs, and restore plans.
pub const SNAPSHOT_NOT_A_BACKUP_DISCLAIMER: &str = "Btrfs snapshots are a local recovery aid sharing the same storage pool and media as live files; they are NOT a backup and do NOT guarantee zero data loss.";

/// Mandatory UI/CLI warning attached to post-incident or non-clean snapshots.
pub const POST_INCIDENT_CORRUPTION_WARNING: &str = "WARNING: This snapshot was taken during or after an incident (or degraded telemetry window) and may contain encrypted, truncated, or half-written files. Do NOT assume it is a clean pre-attack copy.";

/// Mandatory UI/CLI warning when nested Btrfs subvolumes exist under a configured subvolume.
pub const NESTED_SUBVOLUME_WARNING: &str = "WARNING: Btrfs snapshots do NOT include nested subvolumes; nested subvolumes appear as empty stub directories inside the snapshot and must be configured or backed up separately.";

pub use catalog::{
    CorrelatedSnapshotEntry, CreationHealth, IncidentTimelineBoundary, MAX_SNAPSHOT_CATALOG_BYTES,
    PruneCandidate, PruneReason, RecoveryCandidateSafety, RedactedSnapshotView, RetentionPrunePlan,
    SNAPSHOT_CATALOG_FILENAME, SNAPSHOT_CATALOG_SCHEMA_VERSION, SnapshotCatalog,
    SnapshotCatalogStore, SnapshotKind, SnapshotRecord, SnapshotState, TimelineCorrelationReport,
    correlate_snapshots_for_incident, parse_snapshot_catalog_bytes, plan_retention_prune,
};
pub use config::{
    ConfiguredSubvolume, DEFAULT_CGROUP_IO_WEIGHT, DEFAULT_CORRELATION_SAFETY_MARGIN_SECS,
    DEFAULT_MAX_TOTAL_SNAPSHOTS, DEFAULT_MIN_FREE_SPACE_MIB, DEFAULT_MIN_FREE_SPACE_PERCENT,
    DEFAULT_PERIODIC_INTERVAL_SECS, DEFAULT_PERIODIC_SNAPSHOTS_PER_SUBVOL,
    DEFAULT_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL, DEFAULT_SNAPSHOT_JOB_TIMEOUT_SECS,
    DEFAULT_SNAPSHOT_METADATA_DIR, DEFAULT_SNAPSHOT_QUEUE_CAPACITY,
    DEFAULT_SNAPSHOT_RETENTION_DAYS, DEFAULT_SNAPSHOT_ROOT, MAX_CGROUP_IO_WEIGHT,
    MAX_CORRELATION_SAFETY_MARGIN_SECS, MAX_FREE_SPACE_MIB_CEIL, MAX_FREE_SPACE_PERCENT_CEIL,
    MAX_KNOWN_NESTED_SUBVOLUMES, MAX_PERIODIC_INTERVAL_SECS, MAX_PERIODIC_SNAPSHOTS_PER_SUBVOL,
    MAX_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL, MAX_SNAPSHOT_JOB_TIMEOUT_SECS,
    MAX_SNAPSHOT_QUEUE_CAPACITY, MAX_SNAPSHOT_RETENTION_DAYS, MAX_SNAPSHOT_SUBVOLUMES,
    MAX_TOTAL_SNAPSHOTS_CAP, MIN_CGROUP_IO_WEIGHT, MIN_CORRELATION_SAFETY_MARGIN_SECS,
    MIN_FREE_SPACE_MIB_FLOOR, MIN_FREE_SPACE_PERCENT_FLOOR, MIN_PERIODIC_INTERVAL_SECS,
    MIN_SNAPSHOT_JOB_TIMEOUT_SECS, MIN_SNAPSHOT_RETENTION_DAYS, SnapshotConfig, SnapshotIoPriority,
};
pub use restore::{
    GuidedRestorePlan, INSPECTION_TOKEN_TTL_MS, MAX_INSPECTION_SAMPLE_ENTRIES,
    MVP_AUTO_RESTORE_DISABLED, ReadonlyInspectionReport, ReadonlySnapshotContentSummary,
    RestorePlanRequest, RestoreStep, RestoreStrategy, RollbackPlan, build_guided_restore_plan,
    compute_inspection_token, inspect_snapshot_readonly,
};
pub use worker::{
    AsyncSnapshotWorker, CreatedSnapshotInfo, DiskSpaceReading, EnqueueOutcome,
    MAX_RECENT_OUTCOMES, MAX_SNAPSHOT_ALERTS, SnapshotAlert, SnapshotAlertKind, SnapshotBackend,
    SnapshotBackendError, SnapshotJobOutcome, SnapshotJobRequest, SnapshotWorkerStats,
    SubvolumeValidation,
};
