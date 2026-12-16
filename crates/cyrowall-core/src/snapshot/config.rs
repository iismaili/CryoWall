//! Bounded configuration for optional Btrfs read-only snapshots (`ADR-006`, `SR-STORE-01`,
//! `SR-STORE-03`, `SR-FS-03`, `DATA_HANDLING.md` §2 & §4).
//!
//! Safety defaults:
//! - Optional Btrfs snapshots are strictly OFF by default (`optional_features.btrfs_snapshots = false`).
//! - Only explicitly pre-configured Btrfs subvolumes may be snapshotted.
//! - Post-incident diagnostic snapshots are disabled by default (`post_incident_enabled = false`)
//!   and kept in a separate quota bucket so they can NEVER evict clean pre-attack periodic snapshots.
//! - Snapshot storage root defaults to a root-only directory (`/var/lib/cyrowall/snapshots`, `0700`)
//!   strictly separated from user-writable protected directories.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::ProtectedRootConfig;
use crate::error::CyroWallError;

/// Default root-only managed snapshot directory (`0700 root:root`, `SR-STORE-01`).
pub const DEFAULT_SNAPSHOT_ROOT: &str = "/var/lib/cyrowall/snapshots";

/// Default root-only snapshot catalog metadata directory (`0700 root:root`, `< 1 MiB`).
pub const DEFAULT_SNAPSHOT_METADATA_DIR: &str = "/var/lib/cyrowall/snapshots";

/// Hard upper bound on pre-configured snapshot target subvolumes.
pub const MAX_SNAPSHOT_SUBVOLUMES: usize = 16;

/// Hard upper bound on known/acknowledged nested subvolume entries per configured subvolume.
pub const MAX_KNOWN_NESTED_SUBVOLUMES: usize = 32;

/// Minimum and maximum disk free-space threshold percentage (`10%..=50%`, default `15%`).
pub const MIN_FREE_SPACE_PERCENT_FLOOR: u8 = 10;
pub const DEFAULT_MIN_FREE_SPACE_PERCENT: u8 = 15;
pub const MAX_FREE_SPACE_PERCENT_CEIL: u8 = 50;

/// Minimum and maximum absolute free-space floor in MiB (`256 MiB..=102400 MiB`, default `1024 MiB`).
pub const MIN_FREE_SPACE_MIB_FLOOR: u64 = 256;
pub const DEFAULT_MIN_FREE_SPACE_MIB: u64 = 1024;
pub const MAX_FREE_SPACE_MIB_CEIL: u64 = 102_400;

/// Retention and snapshot count hard bounds (`DATA_HANDLING.md` §4).
pub const MAX_PERIODIC_SNAPSHOTS_PER_SUBVOL: u16 = 32;
pub const DEFAULT_PERIODIC_SNAPSHOTS_PER_SUBVOL: u16 = 8;

pub const MAX_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL: u16 = 8;
pub const DEFAULT_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL: u16 = 4;

pub const MAX_TOTAL_SNAPSHOTS_CAP: u16 = 64;
pub const DEFAULT_MAX_TOTAL_SNAPSHOTS: u16 = 32;

pub const MIN_SNAPSHOT_RETENTION_DAYS: u16 = 1;
pub const DEFAULT_SNAPSHOT_RETENTION_DAYS: u16 = 7;
pub const MAX_SNAPSHOT_RETENTION_DAYS: u16 = 30;

/// Periodic snapshot interval bounds (`300 s..=86400 s`, default `3600 s` = 1 hour).
pub const MIN_PERIODIC_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_PERIODIC_INTERVAL_SECS: u64 = 3600;
pub const MAX_PERIODIC_INTERVAL_SECS: u64 = 86_400;

/// Hard per-job timeout bounds (`5 s..=60 s`, default `15 s`).
pub const MIN_SNAPSHOT_JOB_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_SNAPSHOT_JOB_TIMEOUT_SECS: u64 = 15;
pub const MAX_SNAPSHOT_JOB_TIMEOUT_SECS: u64 = 60;

/// Bounded off-hot-path async worker queue capacity (`1..=16`, default `4`).
pub const DEFAULT_SNAPSHOT_QUEUE_CAPACITY: usize = 4;
pub const MAX_SNAPSHOT_QUEUE_CAPACITY: usize = 16;

/// Pre-attack timeline correlation safety margin bounds (`10 s..=3600 s`, default `60 s`).
pub const MIN_CORRELATION_SAFETY_MARGIN_SECS: u64 = 10;
pub const DEFAULT_CORRELATION_SAFETY_MARGIN_SECS: u64 = 60;
pub const MAX_CORRELATION_SAFETY_MARGIN_SECS: u64 = 3600;

/// Recommended systemd cgroup `IOWeight` bounds (`1..=10000`, default `10` = very low priority).
pub const MIN_CGROUP_IO_WEIGHT: u16 = 1;
pub const DEFAULT_CGROUP_IO_WEIGHT: u16 = 10;
pub const MAX_CGROUP_IO_WEIGHT: u16 = 100;

/// Low-priority I/O scheduling class applied to background snapshot jobs (`ionice`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotIoPriority {
    /// Linux `ionice -c 3` (Idle I/O class): only runs when no interactive desktop I/O is queued.
    #[default]
    Idle,
    /// Linux `ionice -c 2 -n 7` (Best-Effort lowest priority): fallback when idle class is restricted.
    BestEffortLowest,
}

impl SnapshotIoPriority {
    /// Returns `(ionice_class, optional_level)` arguments for `/usr/bin/ionice`.
    pub const fn ionice_args(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::Idle => ("3", None),
            Self::BestEffortLowest => ("2", Some("7")),
        }
    }
}

/// An explicitly pre-configured Btrfs subvolume eligible for CyroWall read-only snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredSubvolume {
    /// Short redacted display label (1..=64 safe chars, no path separators).
    pub label: String,
    /// Absolute path to the pre-configured Btrfs subvolume root (e.g. `/home`).
    pub subvolume_path: PathBuf,
    /// Owning user UID whose consent authorizes snapshotting this subvolume (`SR-MULTI-01`).
    pub owner_uid: u32,
    /// Enable scheduled pre-attack periodic read-only snapshots for this subvolume.
    #[serde(default = "default_true")]
    pub periodic_enabled: bool,
    /// Optional opt-in diagnostic snapshot taken asynchronously AFTER an incident.
    /// Default `false`: post-incident snapshots may contain corrupted/half-written data and are
    /// NEVER treated as clean pre-attack recovery baselines.
    #[serde(default)]
    pub post_incident_enabled: bool,
    /// Relative paths of known nested subvolumes explicitly acknowledged as NOT covered by
    /// snapshotting this parent subvolume (`SR-FS-03`).
    #[serde(default)]
    pub known_nested_subvolumes: Vec<String>,
}

const fn default_true() -> bool {
    true
}

/// Policy and resource limits for the optional Btrfs snapshot layer (`ADR-006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnapshotConfig {
    /// Root-only destination directory for read-only snapshots (`0700 root:root`).
    /// Must reside outside user-writable protected directories (`SR-STORE-01`).
    pub snapshot_root: PathBuf,
    /// Root-only metadata directory storing `snapshot_catalog.json` (`<= 1 MiB`).
    pub metadata_dir: PathBuf,
    /// Explicit pre-configured list of Btrfs subvolumes eligible for snapshots.
    pub subvolumes: Vec<ConfiguredSubvolume>,
    /// Skip snapshot creation if filesystem available space falls below this percentage (`10..=50`).
    pub min_free_space_percent: u8,
    /// Skip snapshot creation if filesystem available space falls below this absolute MiB floor.
    pub min_free_space_mib: u64,
    /// Maximum periodic pre-attack snapshots kept per subvolume (`1..=32`).
    pub max_periodic_snapshots_per_subvolume: u16,
    /// Separate quota for post-incident diagnostic snapshots per subvolume (`1..=8`).
    /// Never allowed to evict periodic pre-attack snapshots.
    pub max_post_incident_snapshots_per_subvolume: u16,
    /// Global hard cap on total managed snapshots across all subvolumes (`1..=64`).
    pub max_total_snapshots: u16,
    /// Retention duration in days (`1..=30`, default `7`).
    pub retention_days: u16,
    /// Scheduled interval between periodic pre-attack snapshots in seconds (`300..=86400`).
    pub periodic_interval_secs: u64,
    /// Hard wall-clock timeout per asynchronous snapshot job in seconds (`5..=60`).
    pub job_timeout_secs: u64,
    /// Bounded off-hot-path async worker queue depth (`1..=16`).
    pub queue_capacity: usize,
    /// Safety margin before earliest suspicious event required to classify a snapshot as
    /// `LikelyPreAttackClean` (`10..=3600` seconds, default `60`).
    pub correlation_safety_margin_secs: u64,
    /// Low-priority `ionice` class applied to background snapshot tasks.
    pub io_priority: SnapshotIoPriority,
    /// Target systemd cgroup `IOWeight` (`1..=100`, default `10`) for desktop responsiveness.
    pub cgroup_io_weight: u16,
    /// Optional informational Btrfs qgroup limit in MiB (never auto-enables destructive quota rescan).
    pub btrfs_qgroup_limit_mib: Option<u64>,
    /// Explicit acknowledgment that Btrfs snapshots are NOT a backup and do NOT guarantee zero
    /// data loss. Required when `optional_features.btrfs_snapshots = true`.
    pub acknowledged_not_a_backup: bool,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            snapshot_root: PathBuf::from(DEFAULT_SNAPSHOT_ROOT),
            metadata_dir: PathBuf::from(DEFAULT_SNAPSHOT_METADATA_DIR),
            subvolumes: Vec::new(),
            min_free_space_percent: DEFAULT_MIN_FREE_SPACE_PERCENT,
            min_free_space_mib: DEFAULT_MIN_FREE_SPACE_MIB,
            max_periodic_snapshots_per_subvolume: DEFAULT_PERIODIC_SNAPSHOTS_PER_SUBVOL,
            max_post_incident_snapshots_per_subvolume: DEFAULT_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL,
            max_total_snapshots: DEFAULT_MAX_TOTAL_SNAPSHOTS,
            retention_days: DEFAULT_SNAPSHOT_RETENTION_DAYS,
            periodic_interval_secs: DEFAULT_PERIODIC_INTERVAL_SECS,
            job_timeout_secs: DEFAULT_SNAPSHOT_JOB_TIMEOUT_SECS,
            queue_capacity: DEFAULT_SNAPSHOT_QUEUE_CAPACITY,
            correlation_safety_margin_secs: DEFAULT_CORRELATION_SAFETY_MARGIN_SECS,
            io_priority: SnapshotIoPriority::Idle,
            cgroup_io_weight: DEFAULT_CGROUP_IO_WEIGHT,
            btrfs_qgroup_limit_mib: None,
            acknowledged_not_a_backup: false,
        }
    }
}

impl SnapshotConfig {
    /// Looks up a pre-configured subvolume by its redacted label.
    pub fn find_subvolume(&self, label: &str) -> Option<&ConfiguredSubvolume> {
        self.subvolumes.iter().find(|s| s.label == label)
    }

    /// Validates all bounds, path safety invariants, and opt-in acknowledgments.
    pub fn validate(
        &self,
        feature_enabled: bool,
        protected_roots: &[ProtectedRootConfig],
    ) -> Result<(), CyroWallError> {
        if !self.snapshot_root.is_absolute()
            || self.snapshot_root == Path::new("/")
            || has_parent_traversal(&self.snapshot_root)
        {
            return Err(CyroWallError::ConfigSafetyViolation(
                "snapshot.snapshot_root must be a canonical non-root absolute path without `..`"
                    .to_owned(),
            ));
        }
        if is_forbidden_snapshot_destination(&self.snapshot_root) {
            return Err(CyroWallError::ConfigSafetyViolation(
                "snapshot.snapshot_root must be separated from user home/system directories (use root-only location such as `/var/lib/cyrowall/snapshots`)"
                    .to_owned(),
            ));
        }

        if !self.metadata_dir.is_absolute()
            || self.metadata_dir == Path::new("/")
            || has_parent_traversal(&self.metadata_dir)
        {
            return Err(CyroWallError::ConfigSafetyViolation(
                "snapshot.metadata_dir must be a canonical non-root absolute path without `..`"
                    .to_owned(),
            ));
        }

        // Snapshot destination MUST NOT reside inside any user-writable protected root (`SR-STORE-01`).
        for root in protected_roots {
            if self.snapshot_root.starts_with(&root.path) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "snapshot.snapshot_root cannot reside inside user-writable protected root '{}'",
                    root.label
                )));
            }
        }

        if self.subvolumes.len() > MAX_SNAPSHOT_SUBVOLUMES {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.subvolumes count {} exceeds maximum {MAX_SNAPSHOT_SUBVOLUMES}",
                self.subvolumes.len()
            )));
        }

        let mut seen_labels = HashSet::new();
        let mut seen_paths = HashSet::new();
        for subvol in &self.subvolumes {
            validate_label(&subvol.label)?;
            if !seen_labels.insert(subvol.label.as_str()) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "duplicate snapshot subvolume label '{}'",
                    subvol.label
                )));
            }
            if !subvol.subvolume_path.is_absolute()
                || subvol.subvolume_path == Path::new("/")
                || has_parent_traversal(&subvol.subvolume_path)
            {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "snapshot subvolume '{}' path must be a non-root absolute path without `..`",
                    subvol.label
                )));
            }
            if is_forbidden_subvolume_source(&subvol.subvolume_path) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "system directory cannot be configured as a user snapshot subvolume ('{}')",
                    subvol.label
                )));
            }
            if !seen_paths.insert(subvol.subvolume_path.as_path()) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "duplicate snapshot subvolume path configured for '{}'",
                    subvol.label
                )));
            }
            // Snapshot root must not be inside a snapshotted subvolume (prevents recursive bloat
            // and user-accessible nesting).
            if self.snapshot_root.starts_with(&subvol.subvolume_path) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "snapshot.snapshot_root must be isolated outside snapshotted subvolume '{}'",
                    subvol.label
                )));
            }
            if subvol.known_nested_subvolumes.len() > MAX_KNOWN_NESTED_SUBVOLUMES {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "known_nested_subvolumes for '{}' exceeds max {MAX_KNOWN_NESTED_SUBVOLUMES}",
                    subvol.label
                )));
            }
            for nested in &subvol.known_nested_subvolumes {
                if nested.is_empty()
                    || nested.len() > 256
                    || nested.starts_with('/')
                    || nested.contains("..")
                    || nested.chars().any(|c| c.is_control() || c == '\x1b')
                {
                    return Err(CyroWallError::ConfigSafetyViolation(format!(
                        "known_nested_subvolumes entry in '{}' must be a safe relative path",
                        subvol.label
                    )));
                }
            }
        }

        if !(MIN_FREE_SPACE_PERCENT_FLOOR..=MAX_FREE_SPACE_PERCENT_CEIL)
            .contains(&self.min_free_space_percent)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.min_free_space_percent must be {MIN_FREE_SPACE_PERCENT_FLOOR}..={MAX_FREE_SPACE_PERCENT_CEIL}"
            )));
        }

        if !(MIN_FREE_SPACE_MIB_FLOOR..=MAX_FREE_SPACE_MIB_CEIL).contains(&self.min_free_space_mib)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.min_free_space_mib must be {MIN_FREE_SPACE_MIB_FLOOR}..={MAX_FREE_SPACE_MIB_CEIL}"
            )));
        }

        if self.max_periodic_snapshots_per_subvolume == 0
            || self.max_periodic_snapshots_per_subvolume > MAX_PERIODIC_SNAPSHOTS_PER_SUBVOL
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.max_periodic_snapshots_per_subvolume must be 1..={MAX_PERIODIC_SNAPSHOTS_PER_SUBVOL}"
            )));
        }

        if self.max_post_incident_snapshots_per_subvolume == 0
            || self.max_post_incident_snapshots_per_subvolume
                > MAX_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.max_post_incident_snapshots_per_subvolume must be 1..={MAX_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL}"
            )));
        }

        if self.max_total_snapshots == 0 || self.max_total_snapshots > MAX_TOTAL_SNAPSHOTS_CAP {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.max_total_snapshots must be 1..={MAX_TOTAL_SNAPSHOTS_CAP}"
            )));
        }

        if !(MIN_SNAPSHOT_RETENTION_DAYS..=MAX_SNAPSHOT_RETENTION_DAYS)
            .contains(&self.retention_days)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.retention_days must be {MIN_SNAPSHOT_RETENTION_DAYS}..={MAX_SNAPSHOT_RETENTION_DAYS}"
            )));
        }

        if !(MIN_PERIODIC_INTERVAL_SECS..=MAX_PERIODIC_INTERVAL_SECS)
            .contains(&self.periodic_interval_secs)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.periodic_interval_secs must be {MIN_PERIODIC_INTERVAL_SECS}..={MAX_PERIODIC_INTERVAL_SECS}"
            )));
        }

        if !(MIN_SNAPSHOT_JOB_TIMEOUT_SECS..=MAX_SNAPSHOT_JOB_TIMEOUT_SECS)
            .contains(&self.job_timeout_secs)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.job_timeout_secs must be {MIN_SNAPSHOT_JOB_TIMEOUT_SECS}..={MAX_SNAPSHOT_JOB_TIMEOUT_SECS}"
            )));
        }

        if self.queue_capacity == 0 || self.queue_capacity > MAX_SNAPSHOT_QUEUE_CAPACITY {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.queue_capacity must be 1..={MAX_SNAPSHOT_QUEUE_CAPACITY}"
            )));
        }

        if !(MIN_CORRELATION_SAFETY_MARGIN_SECS..=MAX_CORRELATION_SAFETY_MARGIN_SECS)
            .contains(&self.correlation_safety_margin_secs)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.correlation_safety_margin_secs must be {MIN_CORRELATION_SAFETY_MARGIN_SECS}..={MAX_CORRELATION_SAFETY_MARGIN_SECS}"
            )));
        }

        if !(MIN_CGROUP_IO_WEIGHT..=MAX_CGROUP_IO_WEIGHT).contains(&self.cgroup_io_weight) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "snapshot.cgroup_io_weight must be {MIN_CGROUP_IO_WEIGHT}..={MAX_CGROUP_IO_WEIGHT}"
            )));
        }

        if let Some(qgroup_mib) = self.btrfs_qgroup_limit_mib
            && !(512..=10_485_760).contains(&qgroup_mib)
        {
            return Err(CyroWallError::ConfigSafetyViolation(
                "snapshot.btrfs_qgroup_limit_mib must be 512..=10485760 MiB".to_owned(),
            ));
        }

        if feature_enabled {
            if !self.acknowledged_not_a_backup {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "enabling optional Btrfs snapshots requires explicit acknowledgment (`[snapshot] acknowledged_not_a_backup = true`): Btrfs snapshots are NOT a backup and do not guarantee zero data loss"
                        .to_owned(),
                ));
            }
            if self.subvolumes.is_empty() {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "enabling optional Btrfs snapshots requires at least one explicitly pre-configured `[[snapshot.subvolumes]]` entry"
                        .to_owned(),
                ));
            }
        }

        Ok(())
    }
}

fn validate_label(label: &str) -> Result<(), CyroWallError> {
    if label.is_empty()
        || label.len() > 64
        || label.contains('/')
        || label.contains('\\')
        || label.chars().any(|c| c.is_control() || c == '\x1b')
    {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "snapshot subvolume label '{label}' must be 1..=64 safe characters without path separators"
        )));
    }
    Ok(())
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_forbidden_subvolume_source(path: &Path) -> bool {
    const FORBIDDEN: &[&str] = &[
        "/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/usr", "/var",
    ];
    FORBIDDEN.iter().any(|p| path == Path::new(p))
}

fn is_forbidden_snapshot_destination(path: &Path) -> bool {
    const FORBIDDEN_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/boot", "/etc", "/usr"];
    if FORBIDDEN_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return true;
    }
    // Reject `/home` or anything inside `/home/<user>` as a snapshot destination because user
    // processes have write/rename access there (`SR-STORE-01`).
    path == Path::new("/home") || path.starts_with("/home/")
}
