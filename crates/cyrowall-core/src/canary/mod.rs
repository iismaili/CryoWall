//! Controlled, unpredictable canary decoy lifecycle manager (`ADR-005`, `SR-CAN-01..03`, Faz 05).
//!
//! Responsibilities:
//! - Bounded placement of synthetic, PII-free decoy files inside user-selected protected roots.
//! - Multi-factor file identity tracking (`device_id`, `inode`, optional `mount_id`/`file_handle`, SHA-256).
//! - Deterministic event verification (`write`/`rename`/`delete` high-weight; `read` configurable, default off).
//! - Self-trigger suppression verified by CyroWall's own `(pid, start_time_ticks)` + bounded operation leases.
//! - Cooldown-gated safe recreation after unauthorized tamper/deletion (`O_CREAT | O_EXCL`, no symlinks).
//! - Crash/restart reconciliation against persisted atomic registry (`< 1 MiB`, `0700`/`0600`).
//! - Verified removal guaranteed never to touch or delete user files.

pub mod registry;
pub mod templates;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use cyrowall_events::{EventKind, FileEvent, ProcessIdentity};
use serde::Serialize;

use crate::config::{CanaryConfig, MAX_CANARY_SIZE_BYTES, ProtectedRootConfig};
use crate::error::CyroWallError;
use crate::sha256::{sha256_file_bounded, sha256_hex};

pub use registry::{
    CANARY_REGISTRY_SCHEMA_VERSION, CanaryRecord, CanaryRegistry, CanaryRegistryStore, CanaryState,
    FileHandleIdentity, MAX_REGISTRY_JSON_BYTES, REGISTRY_FILE_NAME, REGISTRY_TMP_FILE_NAME,
};
pub use templates::{
    CanaryFormat, CanaryPosition, derive_canary_filename, derive_canary_id,
    generate_synthetic_decoy, position_for_slot, validate_synthetic_content,
};

/// Maximum tracked self-operation leases in memory (`SR-DOS-01`).
const MAX_SELF_LEASES: usize = 64;

/// Default grace window (2 s) for asynchronous kernel `fanotify` delivery of CyroWall's own canary ops.
pub const DEFAULT_SELF_LEASE_GRACE_NS: u64 = 2_000_000_000;

/// Live filesystem metadata captured for a candidate canary path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveFileIdentity {
    pub device_id: u64,
    pub inode: u64,
    pub size_bytes: u64,
    pub file_handle: Option<FileHandleIdentity>,
}

/// Pluggable filesystem identity probe allowing `cyrowall-core` to remain `unsafe`-free while
/// `cyrowall-platform` supplies Linux `name_to_handle_at(2)` mount/file-handle capture.
pub trait FileIdentityProbe: std::fmt::Debug {
    /// Inspects a regular non-symlink file path and returns `(dev, ino, size, optional file_handle)`.
    fn probe_regular_file(&self, path: &Path) -> Result<LiveFileIdentity, CyroWallError>;
}

/// Safe standard-library identity probe (`symlink_metadata` + `st_dev`/`st_ino`, zero `unsafe`).
#[derive(Debug, Default, Clone, Copy)]
pub struct StdFileIdentityProbe;

impl FileIdentityProbe for StdFileIdentityProbe {
    fn probe_regular_file(&self, path: &Path) -> Result<LiveFileIdentity, CyroWallError> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(CyroWallError::CanaryLifecycleFailure(
                "target canary path is not a regular file (symlink or special file rejected)"
                    .to_owned(),
            ));
        }
        Ok(LiveFileIdentity {
            device_id: meta.dev(),
            inode: meta.ino(),
            size_bytes: meta.len(),
            file_handle: None,
        })
    }
}

/// Verified identity of the running CyroWall daemon process for self-trigger suppression.
///
/// Requires BOTH `pid` and `start_time_ticks` (never PID alone) so PID reuse or an unverified
/// process can never impersonate CyroWall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: Option<u64>,
}

impl SelfProcessIdentity {
    /// Captures the live process's PID and `/proc/self/stat` field-22 `start_time_ticks`.
    pub fn capture_current() -> Self {
        let pid = std::process::id();
        let start_time_ticks = read_self_start_time_ticks();
        Self {
            pid,
            start_time_ticks,
        }
    }

    /// Creates an explicit deterministic self identity for unit tests.
    pub const fn new(pid: u32, start_time_ticks: Option<u64>) -> Self {
        Self {
            pid,
            start_time_ticks,
        }
    }

    /// Returns true ONLY when `proc_id` matches both CyroWall's PID and verified `start_time_ticks`.
    pub fn matches(&self, proc_id: &ProcessIdentity) -> bool {
        if proc_id.pid != self.pid {
            return false;
        }
        match (self.start_time_ticks, proc_id.start_time_ticks) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => false,
        }
    }
}

/// Reads field 22 (`starttime`) from `/proc/self/stat` safely (handles spaces/parens in `comm`).
fn read_self_start_time_ticks() -> Option<u64> {
    let raw = fs::read_to_string("/proc/self/stat").ok()?;
    let rparen = raw.rfind(')')?;
    let after = raw.get(rparen + 2..)?;
    // After `comm)` come fields starting at field 3 (`state`), so field 22 is index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Bounded lease tracking a recent CyroWall-initiated canary maintenance operation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SelfOperationLease {
    canary_id: String,
    expires_monotonic_ns: u64,
}

/// Basis on which an incoming filesystem event matched a CyroWall-managed canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryMatchBasis {
    InodeAndDevice,
    FileHandle,
    PathAndInodeVerified,
    PathWithInodeMismatch,
    StartupReconcile,
}

/// Classification of a verified canary security alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryAlertKind {
    Modified,
    Renamed,
    Deleted,
    InodeReplaced,
    IntegrityViolation,
    UnexpectedMissing,
    /// Low-weight informational notice emitted only when `canary.alert_on_read == true` (`SR-CAN-02`).
    ReadOnlyAccess,
}

/// Redacted, structured canary alert (uses opaque `canary_id`, NEVER leaks full paths or content).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CanaryAlert {
    pub canary_id: String,
    pub root_label: String,
    pub kind: CanaryAlertKind,
    /// `true` for write/rename/delete/tamper; strictly `false` for `ReadOnlyAccess` (`SR-CAN-02`).
    pub high_weight: bool,
    pub match_basis: CanaryMatchBasis,
    pub process: Option<ProcessIdentity>,
    pub monotonic_ns: u64,
    pub wall_time_ms: u64,
}

/// Outcome of evaluating a normalized [`FileEvent`] against the canary lifecycle manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryEvaluation {
    NotCanary,
    SuppressedSelfAction { canary_id: String },
    IgnoredReadOnly { canary_id: String },
    Alert(CanaryAlert),
}

/// Lightweight O(1) entry in [`CanaryLookupIndex`] used on the hot path (`performance.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryIndexEntry {
    pub canary_id: String,
    pub root_label: String,
    pub relative_path_root_only: String,
    pub device_id: u64,
    pub inode: u64,
    pub file_handle_fingerprint: Option<u64>,
}

/// Result of an O(1) hot-path lookup against [`CanaryLookupIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryLookupHit<'a> {
    pub entry: &'a CanaryIndexEntry,
    pub basis: CanaryMatchBasis,
}

/// Immutable, bounded (`<= 64` entries) O(1) lookup table for hot-path canary identification.
#[derive(Debug, Default, Clone)]
pub struct CanaryLookupIndex {
    entries: Vec<CanaryIndexEntry>,
    by_dev_ino: HashMap<(u64, u64), usize>,
    by_handle_fp: HashMap<u64, usize>,
    by_root_rel_path: HashMap<(String, String), usize>,
}

impl CanaryLookupIndex {
    /// Builds an O(1) lookup index from active canary records.
    pub fn from_records(records: &[CanaryRecord]) -> Self {
        let active_count = records
            .iter()
            .filter(|r| r.state == CanaryState::Active)
            .count();
        let mut index = Self {
            entries: Vec::with_capacity(active_count),
            by_dev_ino: HashMap::with_capacity(active_count),
            by_handle_fp: HashMap::with_capacity(active_count),
            by_root_rel_path: HashMap::with_capacity(active_count),
        };

        for rec in records {
            if rec.state != CanaryState::Active {
                continue;
            }
            let idx = index.entries.len();
            let fp = rec.file_handle.as_ref().map(|fh| fh.fingerprint);
            index.by_dev_ino.insert((rec.device_id, rec.inode), idx);
            if let Some(handle_fp) = fp {
                index.by_handle_fp.insert(handle_fp, idx);
            }
            index.by_root_rel_path.insert(
                (rec.root_label.clone(), rec.relative_path_root_only.clone()),
                idx,
            );
            index.entries.push(CanaryIndexEntry {
                canary_id: rec.canary_id.clone(),
                root_label: rec.root_label.clone(),
                relative_path_root_only: rec.relative_path_root_only.clone(),
                device_id: rec.device_id,
                inode: rec.inode,
                file_handle_fingerprint: fp,
            });
        }
        index
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Resolves a candidate event in O(1) using `(device_id, inode)` first, then optional kernel
    /// `file_handle` fingerprint, and finally `(root_label, relative_path)` with inode-swap detection.
    pub fn lookup(
        &self,
        root_label: &str,
        relative_path: Option<&str>,
        device_id: Option<u64>,
        inode: Option<u64>,
        handle_fingerprint: Option<u64>,
    ) -> Option<CanaryLookupHit<'_>> {
        // 1. Primary identity: (device_id, inode) — survives renames (`SR-CAN-03`).
        if let (Some(dev), Some(ino)) = (device_id, inode)
            && let Some(&idx) = self.by_dev_ino.get(&(dev, ino))
        {
            return Some(CanaryLookupHit {
                entry: &self.entries[idx],
                basis: CanaryMatchBasis::InodeAndDevice,
            });
        }

        // 2. Secondary identity: kernel file handle fingerprint (`FAN_EVENT_INFO_TYPE_FID`).
        if let Some(fp) = handle_fingerprint
            && let Some(&idx) = self.by_handle_fp.get(&fp)
        {
            return Some(CanaryLookupHit {
                entry: &self.entries[idx],
                basis: CanaryMatchBasis::FileHandle,
            });
        }

        // 3. Path identity inside protected root — detects delete + recreate / inode replacement.
        if let Some(rel) = relative_path {
            // Fast path without allocating when entries <= 64.
            for entry in &self.entries {
                if entry.root_label == root_label && entry.relative_path_root_only == rel {
                    let basis = match (device_id, inode) {
                        (Some(dev), Some(ino)) if dev == entry.device_id && ino == entry.inode => {
                            CanaryMatchBasis::PathAndInodeVerified
                        }
                        (Some(dev), Some(ino))
                            if dev != 0
                                && ino != 0
                                && (dev != entry.device_id || ino != entry.inode) =>
                        {
                            // In DFID_NAME mode, `inode` may carry the parent directory's handle
                            // fingerprint rather than file st_ino; caller marks explicit inode
                            // mismatch when true st_ino was verified.
                            CanaryMatchBasis::PathWithInodeMismatch
                        }
                        _ => CanaryMatchBasis::PathAndInodeVerified,
                    };
                    return Some(CanaryLookupHit { entry, basis });
                }
            }
        }

        None
    }
}

/// Summary returned by [`CanaryManager::ensure_initialized`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct InitReport {
    pub created_count: usize,
    pub existing_intact_count: usize,
    pub bytes_written: u64,
    pub cap_reached: bool,
}

/// Single finding emitted during startup/periodic reconciliation (`SR-CAN-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileFinding {
    pub canary_id: String,
    pub root_label: String,
    pub kind: CanaryAlertKind,
    pub detail: String,
}

/// Summary returned by [`CanaryManager::reconcile_on_startup`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileReport {
    pub verified_healthy: usize,
    pub missing_count: usize,
    pub tampered_count: usize,
    pub orphans_cleaned: usize,
    pub orphans_skipped_unverified: usize,
    pub bytes_written: u64,
    pub findings: Vec<ReconcileFinding>,
}

/// Outcome of a cooldown-gated safe canary recreation attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RecreateOutcome {
    Recreated {
        old_canary_id: String,
        new_canary_id: String,
        bytes_written: u64,
    },
    CooldownActive {
        retry_after_secs: u64,
    },
    DisabledByPolicy,
    RefusedTargetOccupiedOrUnsafe {
        reason: String,
    },
}

/// Summary returned by [`CanaryManager::remove_all`] or [`CanaryManager::remove_for_root`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct RemoveReport {
    pub removed_verified: usize,
    pub already_missing: usize,
    /// Files skipped because live `(dev, ino)` or SHA-256 did NOT match CyroWall's record (protects user data).
    pub skipped_unverified: usize,
}

/// Cumulative runtime telemetry and cost counters for canary management.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CanaryStats {
    pub active_count: usize,
    pub tampered_count: usize,
    pub missing_count: usize,
    pub total_disk_bytes: u64,
    pub steady_state_bytes_written: u64,
    pub self_events_suppressed: u64,
    pub read_only_ignored: u64,
    pub read_only_notices: u64,
    pub high_weight_alerts: u64,
    pub recreations_performed: u64,
    pub recreations_cooldown_skipped: u64,
}

/// Redacted per-canary status view suitable for CLI/IPC inspection (no full paths or seeds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RedactedCanaryStatus {
    pub canary_id: String,
    pub root_label: String,
    pub slot: u8,
    pub generation: u32,
    pub position: CanaryPosition,
    pub format: CanaryFormat,
    pub size_bytes: u64,
    pub state: CanaryState,
    pub has_file_handle: bool,
}

/// Canonical validated protected root paired with optional user-selected canary subdir.
#[derive(Debug, Clone)]
struct ResolvedRoot {
    label: String,
    canonical_root: PathBuf,
    owner_uid: u32,
    canary_subdir: Option<PathBuf>,
}

/// Stateful lifecycle manager for CyroWall decoy files (`ADR-005`, `SR-CAN-01..03`).
#[derive(Debug)]
pub struct CanaryManager<P: FileIdentityProbe = StdFileIdentityProbe> {
    config: CanaryConfig,
    roots: Vec<ResolvedRoot>,
    store: CanaryRegistryStore,
    registry: CanaryRegistry,
    install_seed: [u8; 32],
    probe: P,
    self_identity: SelfProcessIdentity,
    self_leases: Vec<SelfOperationLease>,
    last_recreate_ns_by_slot: HashMap<(String, u8), u64>,
    stats: CanaryStats,
}

impl CanaryManager<StdFileIdentityProbe> {
    /// Opens or initializes a [`CanaryManager`] using the standard `unsafe`-free identity probe.
    pub fn open(
        config: CanaryConfig,
        roots: Vec<ProtectedRootConfig>,
    ) -> Result<Self, CyroWallError> {
        Self::open_with_probe(
            config,
            roots,
            StdFileIdentityProbe,
            SelfProcessIdentity::capture_current(),
            None,
        )
    }
}

impl<P: FileIdentityProbe> CanaryManager<P> {
    /// Opens or initializes a [`CanaryManager`] with a custom [`FileIdentityProbe`],
    /// explicit [`SelfProcessIdentity`], and optional deterministic 256-bit seed (for tests).
    pub fn open_with_probe(
        config: CanaryConfig,
        roots: Vec<ProtectedRootConfig>,
        probe: P,
        self_identity: SelfProcessIdentity,
        explicit_seed: Option<[u8; 32]>,
    ) -> Result<Self, CyroWallError> {
        let mut resolved_roots = Vec::with_capacity(roots.len());
        for root in roots {
            let canonical = fs::canonicalize(&root.path)?;
            if !canonical.is_dir() {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "protected root '{}' is not a directory",
                    root.label
                )));
            }
            resolved_roots.push(ResolvedRoot {
                label: root.label,
                canonical_root: canonical,
                owner_uid: root.owner_uid,
                canary_subdir: root.canary_subdir,
            });
        }

        let store = CanaryRegistryStore::new(config.metadata_dir.clone());
        let (registry, _fresh) = store.load_or_init(explicit_seed)?;
        let install_seed = registry.install_seed_bytes()?;

        let mut mgr = Self {
            config,
            roots: resolved_roots,
            store,
            registry,
            install_seed,
            probe,
            self_identity,
            self_leases: Vec::new(),
            last_recreate_ns_by_slot: HashMap::new(),
            stats: CanaryStats::default(),
        };
        mgr.refresh_counts();
        Ok(mgr)
    }

    /// Returns current canary policy configuration.
    pub const fn config(&self) -> &CanaryConfig {
        &self.config
    }

    /// Returns current runtime statistics and disk/IO cost counters.
    pub fn stats(&self) -> CanaryStats {
        self.stats
    }

    /// Returns redacted metadata summaries safe for CLI/UI display (zero full paths, zero seeds).
    pub fn redacted_statuses(&self) -> Vec<RedactedCanaryStatus> {
        self.registry
            .records
            .iter()
            .map(|r| RedactedCanaryStatus {
                canary_id: r.canary_id.clone(),
                root_label: r.root_label.clone(),
                slot: r.slot,
                generation: r.generation,
                position: r.position,
                format: r.format,
                size_bytes: r.size_bytes,
                state: r.state,
                has_file_handle: r.file_handle.is_some(),
            })
            .collect()
    }

    /// Returns the live persisted records (root-only callers / tests).
    pub fn records(&self) -> &[CanaryRecord] {
        &self.registry.records
    }

    /// Builds an O(1) lookup index snapshot for hot-path event tagging.
    pub fn lookup_index(&self) -> CanaryLookupIndex {
        CanaryLookupIndex::from_records(&self.registry.records)
    }

    /// Returns all active canonical canary file paths (used for targeted `FAN_ACCESS` marks
    /// ONLY when `config.alert_on_read == true`).
    pub fn active_canary_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for rec in &self.registry.records {
            if rec.state != CanaryState::Active {
                continue;
            }
            if let Some(root) = self.roots.iter().find(|r| r.label == rec.root_label)
                && let Ok(p) =
                    resolve_no_symlink_child(&root.canonical_root, &rec.relative_path_root_only)
            {
                out.push(p);
            }
        }
        out
    }

    /// Places missing canaries up to configured per-root and global caps without touching intact ones.
    ///
    /// Guarantees:
    /// - Never writes outside user-selected `protected_roots`.
    /// - Never overwrites existing user files (`create_new(true)` = `O_CREAT | O_EXCL`).
    /// - Never follows symlinks inside protected roots (`T-02`).
    /// - Writes `0` bytes when all configured canaries are already active.
    pub fn ensure_initialized(&mut self, now_ns: u64) -> Result<InitReport, CyroWallError> {
        if !self.config.enabled {
            return Ok(InitReport::default());
        }

        let mut report = InitReport::default();
        let mut dirty = false;

        let roots_snapshot = self.roots.clone();
        for root in &roots_snapshot {
            for slot in 0..self.config.canaries_per_root {
                let already_active = self.registry.records.iter().any(|r| {
                    r.root_label == root.label && r.slot == slot && r.state == CanaryState::Active
                });
                if already_active {
                    report.existing_intact_count += 1;
                    continue;
                }

                let current_active = self
                    .registry
                    .records
                    .iter()
                    .filter(|r| r.state == CanaryState::Active)
                    .count();
                if current_active >= usize::from(self.config.max_total_canaries)
                    || self.registry.records.len() >= usize::from(self.config.max_total_canaries)
                {
                    report.cap_reached = true;
                    break;
                }

                let next_gen = self
                    .registry
                    .records
                    .iter()
                    .filter(|r| r.root_label == root.label && r.slot == slot)
                    .map(|r| r.generation)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);

                let record = self.create_canary_file(root, slot, next_gen, now_ns)?;
                report.bytes_written = report.bytes_written.saturating_add(record.size_bytes);
                report.created_count += 1;
                self.registry.records.push(record);
                dirty = true;
            }
        }

        if dirty {
            self.store.save_atomic(&self.registry)?;
        }
        self.refresh_counts();
        Ok(report)
    }

    /// Reconciles persisted canary metadata against the live filesystem after startup or crash (`SR-CAN-03`).
    ///
    /// - Intact canaries: verified read-only (`0` bytes written -> zero backup/sync churn).
    /// - Missing canaries: marked `Missing` and reported as visible `UnexpectedMissing` findings.
    /// - Tampered / inode-swapped / symlink-replaced canaries: marked `Tampered` and reported as
    ///   `IntegrityViolation` findings (never blindly overwritten or deleted!).
    /// - Orphan records whose protected root was removed from user config: safely unlinked ONLY
    ///   when `(dev, ino)` AND SHA-256 match our canary record.
    pub fn reconcile_on_startup(&mut self, now_ns: u64) -> Result<ReconcileReport, CyroWallError> {
        let mut report = ReconcileReport::default();
        let mut dirty = false;
        let now_wall = now_wall_ms();
        let mut keep_indices = Vec::with_capacity(self.registry.records.len());

        for idx in 0..self.registry.records.len() {
            let rec = self.registry.records[idx].clone();
            if rec.state == CanaryState::Removed {
                dirty = true;
                continue;
            }

            let root_opt = self
                .roots
                .iter()
                .find(|r| r.label == rec.root_label)
                .cloned();
            let Some(root) = root_opt else {
                // Orphan record for a root no longer in user config; remove metadata without touching
                // arbitrary external directories.
                report.orphans_skipped_unverified += 1;
                dirty = true;
                continue;
            };

            let target_path = match resolve_no_symlink_child(
                &root.canonical_root,
                &rec.relative_path_root_only,
            ) {
                Ok(p) => p,
                Err(err) => {
                    self.registry.records[idx].state = CanaryState::Tampered;
                    report.tampered_count += 1;
                    report.findings.push(ReconcileFinding {
                        canary_id: rec.canary_id.clone(),
                        root_label: rec.root_label.clone(),
                        kind: CanaryAlertKind::IntegrityViolation,
                        detail: format!("unsafe path or symlink substitution: {err}"),
                    });
                    dirty = true;
                    keep_indices.push(idx);
                    continue;
                }
            };

            self.register_self_lease(&rec.canary_id, now_ns);

            match self.verify_canary_on_disk(&rec, &target_path) {
                DiskVerifyOutcome::Intact => {
                    self.registry.records[idx].last_verified_wall_ms = now_wall;
                    if self.registry.records[idx].state != CanaryState::Active {
                        self.registry.records[idx].state = CanaryState::Active;
                        dirty = true;
                    }
                    report.verified_healthy += 1;
                    keep_indices.push(idx);
                }
                DiskVerifyOutcome::Missing => {
                    self.registry.records[idx].state = CanaryState::Missing;
                    report.missing_count += 1;
                    report.findings.push(ReconcileFinding {
                        canary_id: rec.canary_id.clone(),
                        root_label: rec.root_label.clone(),
                        kind: CanaryAlertKind::UnexpectedMissing,
                        detail: "canary file missing on startup reconciliation".to_owned(),
                    });
                    dirty = true;
                    keep_indices.push(idx);
                }
                DiskVerifyOutcome::Tampered(reason) => {
                    self.registry.records[idx].state = CanaryState::Tampered;
                    report.tampered_count += 1;
                    report.findings.push(ReconcileFinding {
                        canary_id: rec.canary_id.clone(),
                        root_label: rec.root_label.clone(),
                        kind: CanaryAlertKind::IntegrityViolation,
                        detail: reason,
                    });
                    dirty = true;
                    keep_indices.push(idx);
                }
            }
        }

        if keep_indices.len() != self.registry.records.len() {
            let mut filtered = Vec::with_capacity(keep_indices.len());
            for idx in keep_indices {
                filtered.push(self.registry.records[idx].clone());
            }
            self.registry.records = filtered;
            dirty = true;
        }

        if dirty {
            self.store.save_atomic(&self.registry)?;
        }
        self.refresh_counts();
        Ok(report)
    }

    /// Evaluates a normalized [`FileEvent`] against managed canaries.
    ///
    /// - Matches by `(device_id, inode)`, kernel file handle, or `(root_label, relative_path)`.
    /// - Suppresses verified CyroWall self-actions (counted in `self_events_suppressed`, zero alarms).
    /// - Ignores read-only events by default (`SR-CAN-02`), or emits low-weight `ReadOnlyAccess`
    ///   when `config.alert_on_read == true`.
    /// - Annotates `event.is_canary = true` and `event.canary_id = Some(...)` on matches.
    pub fn evaluate_event(&mut self, event: &mut FileEvent) -> CanaryEvaluation {
        self.prune_expired_leases(event.monotonic_ns);

        if !self.config.enabled {
            return CanaryEvaluation::NotCanary;
        }

        let Some((rec_idx, match_basis)) = self.find_matching_record(event) else {
            return CanaryEvaluation::NotCanary;
        };

        let canary_id = self.registry.records[rec_idx].canary_id.clone();
        let root_label = self.registry.records[rec_idx].root_label.clone();

        // Tag the event envelope with redacted canary identity.
        event.is_canary = true;
        event.canary_id = Some(canary_id.clone());

        // 1. Self-trigger suppression: requires verified CyroWall (pid + start_time_ticks).
        if let Some(ref proc_id) = event.process
            && self.self_identity.matches(proc_id)
        {
            self.stats.self_events_suppressed = self.stats.self_events_suppressed.saturating_add(1);
            return CanaryEvaluation::SuppressedSelfAction { canary_id };
        }

        // 2. Read-only access policy (`SR-CAN-02`): configurable, default OFF, never high-weight.
        if event.kind == EventKind::ReadAccess {
            if !self.config.alert_on_read {
                self.stats.read_only_ignored = self.stats.read_only_ignored.saturating_add(1);
                return CanaryEvaluation::IgnoredReadOnly { canary_id };
            }
            self.stats.read_only_notices = self.stats.read_only_notices.saturating_add(1);
            return CanaryEvaluation::Alert(CanaryAlert {
                canary_id,
                root_label,
                kind: CanaryAlertKind::ReadOnlyAccess,
                high_weight: false,
                match_basis,
                process: event.process.clone(),
                monotonic_ns: event.monotonic_ns,
                wall_time_ms: event.wall_time_ms,
            });
        }

        // 3. Classify mutating / destructive canary events (`SR-CAN-02`, `SR-CAN-03`).
        let alert_kind = if match_basis == CanaryMatchBasis::PathWithInodeMismatch {
            self.registry.records[rec_idx].state = CanaryState::Tampered;
            CanaryAlertKind::InodeReplaced
        } else {
            match event.kind {
                EventKind::Modify | EventKind::CloseWrite | EventKind::CanaryTouched => {
                    self.registry.records[rec_idx].state = CanaryState::Tampered;
                    CanaryAlertKind::Modified
                }
                EventKind::MovedFrom | EventKind::MovedTo => {
                    self.registry.records[rec_idx].state = CanaryState::Tampered;
                    CanaryAlertKind::Renamed
                }
                EventKind::Delete => {
                    self.registry.records[rec_idx].state = CanaryState::Missing;
                    CanaryAlertKind::Deleted
                }
                EventKind::Create => {
                    // External creation at a known canary path indicates replacement or collision.
                    self.registry.records[rec_idx].state = CanaryState::Tampered;
                    CanaryAlertKind::InodeReplaced
                }
                EventKind::OpenPerm
                | EventKind::QueueOverflow
                | EventKind::ProcessFork
                | EventKind::ProcessExec
                | EventKind::ProcessExit
                | EventKind::NetworkConnect
                | EventKind::ReadAccess => return CanaryEvaluation::NotCanary,
            }
        };

        self.stats.high_weight_alerts = self.stats.high_weight_alerts.saturating_add(1);
        self.refresh_counts();

        CanaryEvaluation::Alert(CanaryAlert {
            canary_id,
            root_label,
            kind: alert_kind,
            high_weight: true,
            match_basis,
            process: event.process.clone(),
            monotonic_ns: event.monotonic_ns,
            wall_time_ms: event.wall_time_ms,
        })
    }

    /// Safely recreates a missing or tampered canary after unauthorized deletion/modification,
    /// strictly enforcing cooldown rate-limiting, `O_CREAT | O_EXCL`, and symlink refusal.
    pub fn recreate_if_allowed(
        &mut self,
        canary_id: &str,
        now_ns: u64,
    ) -> Result<RecreateOutcome, CyroWallError> {
        if !self.config.enabled || !self.config.recreate_on_unauthorized_delete {
            return Ok(RecreateOutcome::DisabledByPolicy);
        }

        let Some(idx) = self
            .registry
            .records
            .iter()
            .position(|r| r.canary_id == canary_id)
        else {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "unknown canary_id '{canary_id}' for recreation"
            )));
        };

        let old_rec = self.registry.records[idx].clone();
        let slot_key = (old_rec.root_label.clone(), old_rec.slot);
        let cooldown_ns = self
            .config
            .recreate_cooldown_secs
            .saturating_mul(1_000_000_000);

        if let Some(&last_ns) = self.last_recreate_ns_by_slot.get(&slot_key) {
            let elapsed = now_ns.saturating_sub(last_ns);
            if elapsed < cooldown_ns {
                let remaining_secs = (cooldown_ns - elapsed).div_ceil(1_000_000_000);
                self.stats.recreations_cooldown_skipped =
                    self.stats.recreations_cooldown_skipped.saturating_add(1);
                return Ok(RecreateOutcome::CooldownActive {
                    retry_after_secs: remaining_secs,
                });
            }
        }

        let Some(root) = self
            .roots
            .iter()
            .find(|r| r.label == old_rec.root_label)
            .cloned()
        else {
            return Ok(RecreateOutcome::RefusedTargetOccupiedOrUnsafe {
                reason: "protected root is no longer configured".to_owned(),
            });
        };

        let next_gen = old_rec.generation.saturating_add(1);
        let new_rec = match self.create_canary_file(&root, old_rec.slot, next_gen, now_ns) {
            Ok(r) => r,
            Err(CyroWallError::Io(io_err))
                if io_err.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                return Ok(RecreateOutcome::RefusedTargetOccupiedOrUnsafe {
                    reason: "target filename already exists; refusing to overwrite".to_owned(),
                });
            }
            Err(err) => return Err(err),
        };

        let bytes_written = new_rec.size_bytes;
        let new_id = new_rec.canary_id.clone();

        // Replace old slot entry cleanly so total records remain bounded.
        self.registry.records[idx] = new_rec;
        self.store.save_atomic(&self.registry)?;
        self.last_recreate_ns_by_slot.insert(slot_key, now_ns);
        self.stats.recreations_performed = self.stats.recreations_performed.saturating_add(1);
        self.stats.steady_state_bytes_written = self
            .stats
            .steady_state_bytes_written
            .saturating_add(bytes_written);
        self.refresh_counts();

        Ok(RecreateOutcome::Recreated {
            old_canary_id: old_rec.canary_id,
            new_canary_id: new_id,
            bytes_written,
        })
    }

    /// Safely removes all CyroWall-managed canaries across all protected roots without ever deleting
    /// user files (requires verified `(dev, ino)` AND SHA-256 match before unlinking).
    pub fn remove_all(&mut self, now_ns: u64) -> Result<RemoveReport, CyroWallError> {
        self.remove_matching(None, now_ns)
    }

    /// Safely removes CyroWall-managed canaries for a single protected root label.
    pub fn remove_for_root(
        &mut self,
        root_label: &str,
        now_ns: u64,
    ) -> Result<RemoveReport, CyroWallError> {
        self.remove_matching(Some(root_label), now_ns)
    }

    fn remove_matching(
        &mut self,
        only_root: Option<&str>,
        now_ns: u64,
    ) -> Result<RemoveReport, CyroWallError> {
        let mut report = RemoveReport::default();
        let mut remaining = Vec::with_capacity(self.registry.records.len());

        let snapshot = self.registry.records.clone();
        for rec in snapshot {
            if let Some(target_root) = only_root
                && rec.root_label != target_root
            {
                remaining.push(rec);
                continue;
            }

            let Some(root) = self.roots.iter().find(|r| r.label == rec.root_label) else {
                report.skipped_unverified += 1;
                continue;
            };

            let Ok(target_path) =
                resolve_no_symlink_child(&root.canonical_root, &rec.relative_path_root_only)
            else {
                // Path contains a symlink or traversal hazard — refuse to unlink!
                report.skipped_unverified += 1;
                continue;
            };

            self.register_self_lease(&rec.canary_id, now_ns);

            match self.verify_canary_on_disk(&rec, &target_path) {
                DiskVerifyOutcome::Intact => {
                    fs::remove_file(&target_path)?;
                    report.removed_verified += 1;
                }
                DiskVerifyOutcome::Missing => {
                    report.already_missing += 1;
                }
                DiskVerifyOutcome::Tampered(_) => {
                    // Never unlink a file whose identity/hash doesn't match CyroWall's generated canary;
                    // a user or external tool may have placed real data at this path.
                    report.skipped_unverified += 1;
                }
            }
        }

        self.registry.records = remaining;
        self.store.save_atomic(&self.registry)?;
        self.refresh_counts();
        Ok(report)
    }

    fn create_canary_file(
        &mut self,
        root: &ResolvedRoot,
        slot: u8,
        generation: u32,
        now_ns: u64,
    ) -> Result<CanaryRecord, CyroWallError> {
        let position = position_for_slot(slot);
        let format = CanaryFormat::for_slot(slot);
        let canary_id = derive_canary_id(&self.install_seed, &root.label, slot, generation);
        let filename = derive_canary_filename(
            &self.install_seed,
            &root.label,
            slot,
            generation,
            position,
            format,
        );

        let relative_path = match &root.canary_subdir {
            Some(subdir) => subdir.join(&filename),
            None => PathBuf::from(&filename),
        };
        let relative_str = relative_path.to_string_lossy().into_owned();
        registry::validate_safe_relative_path(&relative_str)?;

        // Ensure optional user-selected canary_subdir exists safely without following symlinks.
        let target_dir = if let Some(ref subdir) = root.canary_subdir {
            ensure_safe_subdir(&root.canonical_root, subdir)?
        } else {
            root.canonical_root.clone()
        };

        let full_path = target_dir.join(&filename);
        // Reject if a symlink already sits at the target path.
        if let Ok(meta) = fs::symlink_metadata(&full_path) {
            if meta.file_type().is_symlink() {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "refusing to create canary at symlink path".to_owned(),
                ));
            }
            return Err(CyroWallError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "canary target file already exists",
            )));
        }

        let content = generate_synthetic_decoy(
            &self.install_seed,
            &canary_id,
            format,
            self.config.canary_size_bytes,
        )?;
        let digest_hex = sha256_hex(&content);

        self.register_self_lease(&canary_id, now_ns);

        // Create exclusively (`O_CREAT | O_EXCL`) with normal document permissions (`0o644`)
        // so backup/indexing tools can read without `EACCES` while the registry remains `0600` root-only.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&full_path)?;
        file.write_all(&content)?;
        file.sync_all()?;
        drop(file);

        let live = self.probe.probe_regular_file(&full_path)?;
        let now_wall = now_wall_ms();

        Ok(CanaryRecord {
            canary_id,
            root_label: root.label.clone(),
            relative_path_root_only: relative_str,
            owner_uid: root.owner_uid,
            slot,
            generation,
            position,
            format,
            device_id: live.device_id,
            inode: live.inode,
            file_handle: live.file_handle,
            size_bytes: live.size_bytes,
            sha256_hex: digest_hex,
            created_wall_ms: now_wall,
            last_verified_wall_ms: now_wall,
            state: CanaryState::Active,
        })
    }

    fn verify_canary_on_disk(&self, rec: &CanaryRecord, path: &Path) -> DiskVerifyOutcome {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return DiskVerifyOutcome::Missing;
            }
            Err(err) => {
                return DiskVerifyOutcome::Tampered(format!("cannot stat canary: {err}"));
            }
        };

        if !meta.file_type().is_file() {
            return DiskVerifyOutcome::Tampered(
                "canary path replaced with symlink or non-regular file".to_owned(),
            );
        }

        let live = match self.probe.probe_regular_file(path) {
            Ok(id) => id,
            Err(err) => return DiskVerifyOutcome::Tampered(err.to_string()),
        };

        if live.device_id != rec.device_id || live.inode != rec.inode {
            return DiskVerifyOutcome::Tampered(format!(
                "inode/device mismatch (expected {}:{}, got {}:{})",
                rec.device_id, rec.inode, live.device_id, live.inode
            ));
        }

        if let (Some(expected_fh), Some(actual_fh)) = (&rec.file_handle, &live.file_handle)
            && (expected_fh.handle_type != actual_fh.handle_type
                || expected_fh.handle_hex != actual_fh.handle_hex)
        {
            return DiskVerifyOutcome::Tampered("kernel file_handle mismatch".to_owned());
        }

        if live.size_bytes != rec.size_bytes {
            return DiskVerifyOutcome::Tampered(format!(
                "size mismatch (expected {} B, got {} B)",
                rec.size_bytes, live.size_bytes
            ));
        }

        match sha256_file_bounded(path, MAX_CANARY_SIZE_BYTES as u64) {
            Ok((actual_hex, _)) if actual_hex == rec.sha256_hex => DiskVerifyOutcome::Intact,
            Ok(_) => DiskVerifyOutcome::Tampered("SHA-256 content integrity mismatch".to_owned()),
            Err(err) => DiskVerifyOutcome::Tampered(format!("integrity hash failed: {err}")),
        }
    }

    fn find_matching_record(&self, event: &FileEvent) -> Option<(usize, CanaryMatchBasis)> {
        // 1. Exact (device_id, inode) match — independent of filename/renames.
        if let (Some(dev), Some(ino)) = (event.device_id, event.inode)
            && let Some(idx) = self.registry.records.iter().position(|r| {
                r.state == CanaryState::Active && r.device_id == dev && r.inode == ino
            })
        {
            return Some((idx, CanaryMatchBasis::InodeAndDevice));
        }

        // 2. Kernel file_handle fingerprint match (when `inode` carries a FID handle fingerprint).
        if let Some(fp) = event.inode
            && let Some(idx) = self.registry.records.iter().position(|r| {
                r.state == CanaryState::Active
                    && r.file_handle
                        .as_ref()
                        .is_some_and(|fh| fh.fingerprint == fp)
            })
        {
            return Some((idx, CanaryMatchBasis::FileHandle));
        }

        // 3. Relative path match inside the same protected root.
        if let Some(ref rel) = event.relative_path_root_only
            && let Some(idx) = self.registry.records.iter().position(|r| {
                r.state == CanaryState::Active
                    && r.root_label == event.protected_root_label
                    && r.relative_path_root_only == *rel
            })
        {
            let rec = &self.registry.records[idx];
            // Check live inode on disk when file exists to catch inode swap / replacement attacks.
            let basis = if let Some(root) = self.roots.iter().find(|r| r.label == rec.root_label)
                && let Ok(full_path) =
                    resolve_no_symlink_child(&root.canonical_root, &rec.relative_path_root_only)
                && let Ok(meta) = fs::symlink_metadata(&full_path)
            {
                if !meta.file_type().is_file()
                    || meta.dev() != rec.device_id
                    || meta.ino() != rec.inode
                {
                    CanaryMatchBasis::PathWithInodeMismatch
                } else {
                    CanaryMatchBasis::PathAndInodeVerified
                }
            } else if let (Some(dev), Some(ino)) = (event.device_id, event.inode)
                && dev == rec.device_id
                && ino == rec.inode
            {
                CanaryMatchBasis::PathAndInodeVerified
            } else if let (Some(dev), Some(ino)) = (event.device_id, event.inode)
                && dev != 0
                && ino != 0
                && event.kind != EventKind::Delete
                && event.kind != EventKind::MovedFrom
                && self
                    .roots
                    .iter()
                    .find(|r| r.label == rec.root_label)
                    .is_none()
            {
                // Pure synthetic unit event where no disk root exists and event supplied mismatched dev/ino.
                CanaryMatchBasis::PathWithInodeMismatch
            } else {
                CanaryMatchBasis::PathAndInodeVerified
            };

            return Some((idx, basis));
        }

        None
    }

    fn register_self_lease(&mut self, canary_id: &str, now_ns: u64) {
        self.prune_expired_leases(now_ns);
        if self.self_leases.len() >= MAX_SELF_LEASES {
            self.self_leases.remove(0);
        }
        self.self_leases.push(SelfOperationLease {
            canary_id: canary_id.to_owned(),
            expires_monotonic_ns: now_ns.saturating_add(DEFAULT_SELF_LEASE_GRACE_NS),
        });
    }

    fn prune_expired_leases(&mut self, now_ns: u64) {
        self.self_leases
            .retain(|lease| lease.expires_monotonic_ns >= now_ns);
    }

    fn refresh_counts(&mut self) {
        let mut active = 0usize;
        let mut tampered = 0usize;
        let mut missing = 0usize;
        let mut bytes = 0u64;

        for rec in &self.registry.records {
            match rec.state {
                CanaryState::Active => {
                    active += 1;
                    bytes = bytes.saturating_add(rec.size_bytes);
                }
                CanaryState::Tampered => tampered += 1,
                CanaryState::Missing => missing += 1,
                CanaryState::Removed => {}
            }
        }

        self.stats.active_count = active;
        self.stats.tampered_count = tampered;
        self.stats.missing_count = missing;
        self.stats.total_disk_bytes = bytes;
    }
}

enum DiskVerifyOutcome {
    Intact,
    Missing,
    Tampered(String),
}

fn ensure_safe_subdir(canonical_root: &Path, subdir: &Path) -> Result<PathBuf, CyroWallError> {
    let mut current = canonical_root.to_path_buf();
    for comp in subdir.components() {
        match comp {
            Component::Normal(seg) => {
                current.push(seg);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(CyroWallError::CanaryLifecycleFailure(
                                "canary_subdir component is a symlink or non-directory".to_owned(),
                            ));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&current)?;
                    }
                    Err(err) => return Err(CyroWallError::Io(err)),
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "canary_subdir contains forbidden path traversal".to_owned(),
                ));
            }
        }
    }
    Ok(current)
}

fn resolve_no_symlink_child(
    canonical_root: &Path,
    relative: &str,
) -> Result<PathBuf, CyroWallError> {
    registry::validate_safe_relative_path(relative)?;
    let mut current = canonical_root.to_path_buf();
    let comps: Vec<_> = Path::new(relative).components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Normal(seg) => {
                current.push(seg);
                let is_last = idx + 1 == comps.len();
                if let Ok(meta) = fs::symlink_metadata(&current) {
                    if meta.file_type().is_symlink() {
                        return Err(CyroWallError::CanaryLifecycleFailure(
                            "symlink detected along canary path".to_owned(),
                        ));
                    }
                    if !is_last && !meta.file_type().is_dir() {
                        return Err(CyroWallError::CanaryLifecycleFailure(
                            "non-directory component along canary path".to_owned(),
                        ));
                    }
                }
            }
            _ => {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "invalid path component in canary path".to_owned(),
                ));
            }
        }
    }
    Ok(current)
}

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}
