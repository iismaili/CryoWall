//! Bounded, atomic snapshot metadata catalog, retention planner, and timeline-incident
//! correlation (`ADR-006`, `SR-STORE-01`, `SR-STORE-03`, `DATA_HANDLING.md` §2 & §4).
//!
//! Safety & privacy invariants:
//! - Stores ONLY snapshot metadata (never user file contents).
//! - Persisted in root-only storage (`0700`/`0600`, `O_NOFOLLOW`, atomic rename, hard cap `1 MiB`).
//! - Separates `PeriodicPreAttack` snapshots from `PostIncidentDiagnostic` snapshots in both
//!   classification and retention quotas so an incident storm can NEVER evict clean pre-attack
//!   snapshots.
//! - Timeline correlation NEVER assumes an incident-time or post-incident snapshot is clean.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use cyrowall_events::sanitize_untrusted_text;
use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;
use crate::snapshot::config::{
    MAX_KNOWN_NESTED_SUBVOLUMES, MAX_TOTAL_SNAPSHOTS_CAP, SnapshotConfig,
};
use crate::snapshot::{
    NESTED_SUBVOLUME_WARNING, POST_INCIDENT_CORRUPTION_WARNING, SNAPSHOT_NOT_A_BACKUP_DISCLAIMER,
};

/// Current on-disk snapshot catalog schema version.
pub const SNAPSHOT_CATALOG_SCHEMA_VERSION: u16 = 1;

/// Hard size cap for serialized snapshot catalog JSON (`1 MiB`, `DATA_HANDLING.md` §4).
pub const MAX_SNAPSHOT_CATALOG_BYTES: usize = 1024 * 1024;

/// Canonical catalog filename inside `snapshot.metadata_dir`.
pub const SNAPSHOT_CATALOG_FILENAME: &str = "snapshot_catalog.json";

/// Temporary atomic-write filename cleaned up on crash recovery.
pub const SNAPSHOT_CATALOG_TMP_FILENAME: &str = "snapshot_catalog.json.tmp";

/// Distinct snapshot provenance classes (`09-SNAPSHOT-KURTARMA/TODO.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    /// Scheduled periodic read-only snapshot taken while system health is clean.
    PeriodicPreAttack,
    /// Explicit manual baseline snapshot requested by the operator.
    ManualUserRequested,
    /// Optional asynchronous diagnostic snapshot taken AFTER an incident/response.
    /// NEVER treated as a clean pre-attack recovery point.
    PostIncidentDiagnostic,
}

impl SnapshotKind {
    /// Returns true if this snapshot belongs to the post-incident diagnostic bucket.
    pub const fn is_post_incident(self) -> bool {
        matches!(self, Self::PostIncidentDiagnostic)
    }
}

/// System/telemetry health observed at the moment the snapshot was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreationHealth {
    /// Healthy telemetry window with no active incident.
    Healthy,
    /// Telemetry queue overflowed or was degraded when the snapshot was taken.
    DegradedOverflow,
    /// An active high/critical incident was already open when the snapshot was taken.
    ActiveIncidentPresent,
}

/// Lifecycle state of a cataloged CyroWall snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotState {
    /// Present on disk and verified read-only.
    ActiveReadOnly,
    /// Pruned by retention policy or operator action.
    Pruned,
    /// Missing on disk or failed read-only verification during reconciliation.
    IntegrityWarning,
}

/// Persisted metadata for a single CyroWall-managed Btrfs read-only snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecord {
    /// Unique opaque snapshot identifier (`snap-<kind>-<wall_ms>-<seq>`).
    pub snapshot_id: String,
    /// Redacted configured subvolume label (e.g. `"Home"`).
    pub subvolume_label: String,
    /// Owning user UID matching the configured subvolume.
    pub owner_uid: u32,
    /// Provenance class separating periodic pre-attack baselines from post-incident snapshots.
    pub kind: SnapshotKind,
    /// Wall-clock creation time (Unix ms).
    pub created_wall_ms: u64,
    /// Monotonic creation timestamp (ns since boot/daemon reference) for same-boot correlation.
    pub created_monotonic_ns: Option<u64>,
    /// Optional Linux `/proc/sys/kernel/random/boot_id` prefix for same-boot monotonic matching.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// Whether read-only flag (`ro=true`) was explicitly verified after snapshot creation.
    pub read_only_verified: bool,
    /// System/telemetry health at snapshot creation time.
    pub health_at_creation: CreationHealth,
    /// Optional incident ID correlated with this snapshot (e.g. for `PostIncidentDiagnostic`).
    #[serde(default)]
    pub correlated_incident_id: Option<String>,
    /// If true, retention pruning MUST NOT delete this snapshot until unpinned.
    #[serde(default)]
    pub pinned_for_incident: bool,
    /// Relative paths of nested subvolumes known to be EXCLUDED from this snapshot (`SR-FS-03`).
    #[serde(default)]
    pub nested_subvolumes_excluded: Vec<String>,
    /// Optional Btrfs subvolume UUID reported by `btrfs subvolume show`.
    #[serde(default)]
    pub btrfs_uuid: Option<String>,
    /// Optional Btrfs transaction generation number.
    #[serde(default)]
    pub btrfs_generation: Option<u64>,
    /// Root-only full path under `snapshot.snapshot_root` (NEVER exposed in redacted views).
    pub snapshot_path_root_only: PathBuf,
    /// Lifecycle state.
    pub state: SnapshotState,
}

impl SnapshotRecord {
    /// Validates field bounds, safe IDs, and path safety.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.snapshot_id.is_empty()
            || self.snapshot_id.len() > 96
            || !self
                .snapshot_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CyroWallError::SnapshotOperationFailure(
                "invalid snapshot_id in snapshot catalog".to_owned(),
            ));
        }
        if self.subvolume_label.is_empty()
            || self.subvolume_label.len() > 64
            || self.subvolume_label.contains('/')
            || self.subvolume_label.contains('\\')
            || self
                .subvolume_label
                .chars()
                .any(|c| c.is_control() || c == '\x1b')
        {
            return Err(CyroWallError::SnapshotOperationFailure(
                "invalid subvolume_label in snapshot catalog".to_owned(),
            ));
        }
        if !self.snapshot_path_root_only.is_absolute()
            || self.snapshot_path_root_only == Path::new("/")
            || self
                .snapshot_path_root_only
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(CyroWallError::SnapshotOperationFailure(
                "invalid snapshot_path_root_only in snapshot catalog".to_owned(),
            ));
        }
        if let Some(ref inc) = self.correlated_incident_id
            && (inc.is_empty() || inc.len() > 64 || inc.chars().any(|c| c.is_control()))
        {
            return Err(CyroWallError::SnapshotOperationFailure(
                "invalid correlated_incident_id in snapshot catalog".to_owned(),
            ));
        }
        if let Some(ref bid) = self.boot_id
            && (bid.is_empty() || bid.len() > 64 || bid.chars().any(|c| c.is_control()))
        {
            return Err(CyroWallError::SnapshotOperationFailure(
                "invalid boot_id in snapshot catalog".to_owned(),
            ));
        }
        if self.nested_subvolumes_excluded.len() > MAX_KNOWN_NESTED_SUBVOLUMES {
            return Err(CyroWallError::SnapshotOperationFailure(
                "nested_subvolumes_excluded exceeds hard limit".to_owned(),
            ));
        }
        for nested in &self.nested_subvolumes_excluded {
            if nested.is_empty()
                || nested.len() > 256
                || nested.starts_with('/')
                || nested.contains("..")
                || nested.chars().any(|c| c.is_control() || c == '\x1b')
            {
                return Err(CyroWallError::SnapshotOperationFailure(
                    "invalid nested_subvolumes_excluded entry in snapshot catalog".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Produces a redacted view safe for unprivileged CLI/UI/notifications (`DH-04`).
    /// Never exposes `snapshot_path_root_only` or any user file content.
    pub fn to_redacted_view(&self) -> RedactedSnapshotView {
        let corruption_warning =
            if self.kind.is_post_incident() || self.health_at_creation != CreationHealth::Healthy {
                Some(POST_INCIDENT_CORRUPTION_WARNING.to_owned())
            } else {
                None
            };
        let nested_warning = if !self.nested_subvolumes_excluded.is_empty() {
            Some(NESTED_SUBVOLUME_WARNING.to_owned())
        } else {
            None
        };
        RedactedSnapshotView {
            snapshot_id: self.snapshot_id.clone(),
            subvolume_label: self.subvolume_label.clone(),
            kind: self.kind,
            created_wall_ms: self.created_wall_ms,
            read_only_verified: self.read_only_verified,
            health_at_creation: self.health_at_creation,
            correlated_incident_id: self.correlated_incident_id.clone(),
            pinned_for_incident: self.pinned_for_incident,
            nested_subvolume_count: self.nested_subvolumes_excluded.len(),
            state: self.state,
            post_incident_corruption_warning: corruption_warning,
            nested_subvolume_warning: nested_warning,
            not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        }
    }
}

/// Unprivileged, redacted view of a snapshot record (`DH-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedSnapshotView {
    pub snapshot_id: String,
    pub subvolume_label: String,
    pub kind: SnapshotKind,
    pub created_wall_ms: u64,
    pub read_only_verified: bool,
    pub health_at_creation: CreationHealth,
    pub correlated_incident_id: Option<String>,
    pub pinned_for_incident: bool,
    pub nested_subvolume_count: usize,
    pub state: SnapshotState,
    pub post_incident_corruption_warning: Option<String>,
    pub nested_subvolume_warning: Option<String>,
    pub not_a_backup_disclaimer: String,
}

/// Versioned snapshot catalog persisted in root-only metadata storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCatalog {
    pub schema_version: u16,
    pub next_seq: u64,
    pub records: Vec<SnapshotRecord>,
}

impl Default for SnapshotCatalog {
    fn default() -> Self {
        Self {
            schema_version: SNAPSHOT_CATALOG_SCHEMA_VERSION,
            next_seq: 1,
            records: Vec::new(),
        }
    }
}

impl SnapshotCatalog {
    /// Validates schema version, record count cap, uniqueness, and every record.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.schema_version != SNAPSHOT_CATALOG_SCHEMA_VERSION {
            return Err(CyroWallError::SnapshotOperationFailure(format!(
                "unsupported snapshot catalog schema_version {} (expected {SNAPSHOT_CATALOG_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        // Allow active + historical pruned entries up to 2x max cap, bounded strictly.
        let max_records = usize::from(MAX_TOTAL_SNAPSHOTS_CAP) * 2;
        if self.records.len() > max_records {
            return Err(CyroWallError::SnapshotOperationFailure(format!(
                "snapshot catalog contains {} records, exceeding hard bound {max_records}",
                self.records.len()
            )));
        }
        let mut seen = HashSet::new();
        for rec in &self.records {
            rec.validate()?;
            if !seen.insert(rec.snapshot_id.as_str()) {
                return Err(CyroWallError::SnapshotOperationFailure(format!(
                    "duplicate snapshot_id '{}' in snapshot catalog",
                    rec.snapshot_id
                )));
            }
        }
        Ok(())
    }

    /// Allocates the next deterministic snapshot ID.
    pub fn allocate_snapshot_id(
        &mut self,
        subvolume_label: &str,
        kind: SnapshotKind,
        wall_ms: u64,
    ) -> String {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let prefix = match kind {
            SnapshotKind::PeriodicPreAttack => "periodic",
            SnapshotKind::ManualUserRequested => "manual",
            SnapshotKind::PostIncidentDiagnostic => "postinc",
        };
        let safe_label: String = sanitize_untrusted_text(subvolume_label, 24)
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("snap-{prefix}-{safe_label}-{wall_ms}-{seq:04}")
    }

    /// Finds an active read-only snapshot record by ID.
    pub fn find_active(&self, snapshot_id: &str) -> Option<&SnapshotRecord> {
        self.records
            .iter()
            .find(|r| r.snapshot_id == snapshot_id && r.state == SnapshotState::ActiveReadOnly)
    }

    /// Returns all active read-only snapshots for a given subvolume label, newest first.
    pub fn active_for_subvolume(&self, subvolume_label: &str) -> Vec<&SnapshotRecord> {
        let mut items: Vec<&SnapshotRecord> = self
            .records
            .iter()
            .filter(|r| {
                r.subvolume_label == subvolume_label && r.state == SnapshotState::ActiveReadOnly
            })
            .collect();
        items.sort_by(|a, b| {
            b.created_wall_ms
                .cmp(&a.created_wall_ms)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        items
    }

    /// Marks a snapshot as pruned (removes it from active set and bounds historical log).
    pub fn mark_pruned(&mut self, snapshot_id: &str) -> bool {
        let mut changed = false;
        for rec in &mut self.records {
            if rec.snapshot_id == snapshot_id && rec.state == SnapshotState::ActiveReadOnly {
                rec.state = SnapshotState::Pruned;
                changed = true;
            }
        }
        // Compact oldest pruned records if approaching hard catalog cap.
        let max_records = usize::from(MAX_TOTAL_SNAPSHOTS_CAP) * 2;
        if self.records.len() > max_records.saturating_sub(8) {
            self.records
                .retain(|r| r.state != SnapshotState::Pruned || r.pinned_for_incident);
        }
        changed
    }

    /// Pins or unpins a snapshot so retention will not evict it while an incident is active.
    pub fn set_pinned(&mut self, snapshot_id: &str, pinned: bool) -> bool {
        for rec in &mut self.records {
            if rec.snapshot_id == snapshot_id {
                rec.pinned_for_incident = pinned;
                return true;
            }
        }
        false
    }
}

/// Parses and validates raw snapshot catalog JSON bytes (size-bounded, fuzz-safe).
pub fn parse_snapshot_catalog_bytes(raw: &[u8]) -> Result<SnapshotCatalog, CyroWallError> {
    if raw.len() > MAX_SNAPSHOT_CATALOG_BYTES {
        return Err(CyroWallError::SnapshotOperationFailure(format!(
            "snapshot catalog exceeds {} byte limit (got {} bytes)",
            MAX_SNAPSHOT_CATALOG_BYTES,
            raw.len()
        )));
    }
    let catalog: SnapshotCatalog = serde_json::from_slice(raw).map_err(|e| {
        CyroWallError::SnapshotOperationFailure(format!("invalid catalog JSON: {e}"))
    })?;
    catalog.validate()?;
    Ok(catalog)
}

/// Root-only atomic JSON persistence for [`SnapshotCatalog`].
#[derive(Debug, Clone)]
pub struct SnapshotCatalogStore {
    metadata_dir: PathBuf,
}

impl SnapshotCatalogStore {
    pub fn new(metadata_dir: PathBuf) -> Self {
        Self { metadata_dir }
    }

    pub fn catalog_path(&self) -> PathBuf {
        self.metadata_dir.join(SNAPSHOT_CATALOG_FILENAME)
    }

    /// Loads an existing catalog read-only (`O_NOFOLLOW`, bounded read `<= 1 MiB`).
    pub fn load_existing_readonly(&self) -> Result<Option<SnapshotCatalog>, CyroWallError> {
        let path = self.catalog_path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CyroWallError::Io(e)),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CyroWallError::SnapshotOperationFailure(
                "snapshot catalog path is a symlink or non-regular file (refusing to read)"
                    .to_owned(),
            ));
        }
        if meta.len() as usize > MAX_SNAPSHOT_CATALOG_BYTES {
            return Err(CyroWallError::SnapshotOperationFailure(format!(
                "snapshot catalog exceeds {} byte safety cap",
                MAX_SNAPSHOT_CATALOG_BYTES
            )));
        }

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(&path)?;
        let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
        file.take((MAX_SNAPSHOT_CATALOG_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        parse_snapshot_catalog_bytes(&buf).map(Some)
    }

    /// Loads existing catalog or returns a fresh empty catalog.
    pub fn load_or_default(&self) -> Result<SnapshotCatalog, CyroWallError> {
        Ok(self.load_existing_readonly()?.unwrap_or_default())
    }

    /// Atomically persists the catalog inside `0700` directory with `0600` permissions + `fsync`.
    pub fn save_atomic(&self, catalog: &SnapshotCatalog) -> Result<(), CyroWallError> {
        catalog.validate()?;
        ensure_private_metadata_dir(&self.metadata_dir)?;

        let bytes = serde_json::to_vec_pretty(catalog).map_err(|e| {
            CyroWallError::SnapshotOperationFailure(format!("failed to serialize catalog: {e}"))
        })?;
        if bytes.len() > MAX_SNAPSHOT_CATALOG_BYTES {
            return Err(CyroWallError::SnapshotOperationFailure(format!(
                "serialized snapshot catalog {} bytes exceeds {MAX_SNAPSHOT_CATALOG_BYTES} cap",
                bytes.len()
            )));
        }

        let tmp_path = self.metadata_dir.join(SNAPSHOT_CATALOG_TMP_FILENAME);
        if let Ok(m) = fs::symlink_metadata(&tmp_path) {
            if m.file_type().is_symlink() {
                return Err(CyroWallError::SnapshotOperationFailure(
                    "refusing to write through symlink at temporary catalog path".to_owned(),
                ));
            }
            let _ = fs::remove_file(&tmp_path);
        }

        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc_o_nofollow())
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }

        let final_path = self.catalog_path();
        if let Ok(m) = fs::symlink_metadata(&final_path)
            && m.file_type().is_symlink()
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(CyroWallError::SnapshotOperationFailure(
                "refusing to overwrite symlink at snapshot catalog path".to_owned(),
            ));
        }

        fs::rename(&tmp_path, &final_path)?;
        if let Ok(dir) = File::open(&self.metadata_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

fn ensure_private_metadata_dir(dir: &Path) -> Result<(), CyroWallError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CyroWallError::SnapshotOperationFailure(
                "snapshot metadata_dir is a symlink or non-directory".to_owned(),
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(target_os = "linux")]
const fn libc_o_nofollow() -> i32 {
    0o400_000 // Linux O_NOFOLLOW (matches x86_64/aarch64 asm-generic/fcntl.h)
}

#[cfg(not(target_os = "linux"))]
const fn libc_o_nofollow() -> i32 {
    0
}

// ---------------------------------------------------------------------------
// Incident-Snapshot Timeline Correlation (`09-SNAPSHOT-KURTARMA/TODO.md`)
// ---------------------------------------------------------------------------

/// Safety classification of a snapshot relative to an incident timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryCandidateSafety {
    /// Periodic or manual baseline taken in a healthy window strictly before
    /// `incident_first_suspicious - safety_margin`. Best local recovery candidate,
    /// though NEVER guaranteed zero-loss if compromise predated detection.
    LikelyPreAttackClean,
    /// Snapshot was taken within the safety margin before detection, OR while telemetry
    /// was degraded (`DegradedOverflow`) / an incident was active. Manual verification required.
    UncertainNearIncident,
    /// Snapshot was taken at/after the earliest suspicious event or is a `PostIncidentDiagnostic`
    /// snapshot. May contain encrypted/half-written/corrupted files — NEVER assumed clean.
    PostIncidentPotentiallyCorrupted,
}

/// Correlation input describing an incident's earliest observed suspicious boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentTimelineBoundary {
    pub incident_id: String,
    pub subvolume_label: String,
    /// Earliest observed suspicious event wall time (Unix ms).
    pub first_suspicious_wall_ms: u64,
    /// Detection / alert wall time (Unix ms).
    pub detected_wall_ms: u64,
    /// Optional monotonic ns of earliest suspicious event (for same-boot immune comparison).
    pub first_suspicious_monotonic_ns: Option<u64>,
    /// Optional boot_id matching `SnapshotRecord::boot_id`.
    pub boot_id: Option<String>,
}

/// Evaluated timeline entry for a single snapshot relative to an incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedSnapshotEntry {
    pub snapshot: RedactedSnapshotView,
    pub safety: RecoveryCandidateSafety,
    /// Signed lead time before earliest suspicious event in milliseconds (negative = after).
    pub lead_time_before_incident_ms: i64,
    /// Whether same-boot monotonic clock was used (immune to NTP wall-clock jumps).
    pub used_monotonic_clock: bool,
    pub rationale: String,
}

/// Full timeline-correlation report for an incident and configured subvolume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineCorrelationReport {
    pub incident_id: String,
    pub subvolume_label: String,
    pub first_suspicious_wall_ms: u64,
    pub safety_margin_ms: u64,
    /// Latest `LikelyPreAttackClean` snapshot ID, if one exists. NEVER selects a post-incident
    /// or degraded snapshot automatically.
    pub recommended_pre_attack_snapshot_id: Option<String>,
    pub candidates: Vec<CorrelatedSnapshotEntry>,
    pub warnings: Vec<String>,
    pub not_a_backup_disclaimer: String,
}

/// Correlates all active snapshots of a subvolume against an incident's earliest suspicious
/// timestamp to identify whether a pre-attack baseline exists.
///
/// Guarantees:
/// - Never classifies `PostIncidentDiagnostic` as `LikelyPreAttackClean`.
/// - Never classifies snapshots taken during `DegradedOverflow` or `ActiveIncidentPresent` as clean.
/// - Applies `safety_margin_secs` before `first_suspicious_wall_ms` (and uses monotonic time when
///   `boot_id` and monotonic timestamps match to defend against wall-clock jumps).
pub fn correlate_snapshots_for_incident(
    catalog: &SnapshotCatalog,
    boundary: &IncidentTimelineBoundary,
    safety_margin_secs: u64,
) -> TimelineCorrelationReport {
    let safety_margin_ms = safety_margin_secs.saturating_mul(1_000);
    let safety_margin_ns = safety_margin_secs.saturating_mul(1_000_000_000);

    let active = catalog.active_for_subvolume(&boundary.subvolume_label);
    let mut candidates = Vec::with_capacity(active.len());
    let mut warnings = Vec::new();
    let mut saw_wall_clock_fallback = false;
    let mut saw_nested_exclusions = false;

    for rec in active {
        if !rec.nested_subvolumes_excluded.is_empty() {
            saw_nested_exclusions = true;
        }

        let same_boot_monotonic = match (
            boundary.boot_id.as_deref(),
            rec.boot_id.as_deref(),
            boundary.first_suspicious_monotonic_ns,
            rec.created_monotonic_ns,
        ) {
            (Some(b1), Some(b2), Some(inc_ns), Some(snap_ns)) if b1 == b2 => {
                Some((inc_ns, snap_ns))
            }
            _ => None,
        };

        let (lead_ms, used_monotonic, strictly_before_margin, at_or_after_incident) =
            if let Some((inc_ns, snap_ns)) = same_boot_monotonic {
                let diff_ns = i128::from(inc_ns) - i128::from(snap_ns);
                let lead_ms =
                    (diff_ns / 1_000_000).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
                let before_margin = snap_ns.saturating_add(safety_margin_ns) < inc_ns;
                let after = snap_ns >= inc_ns;
                (lead_ms, true, before_margin, after)
            } else {
                saw_wall_clock_fallback = true;
                let diff_ms =
                    i128::from(boundary.first_suspicious_wall_ms) - i128::from(rec.created_wall_ms);
                let lead_ms = diff_ms.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
                let before_margin = rec.created_wall_ms.saturating_add(safety_margin_ms)
                    < boundary.first_suspicious_wall_ms;
                let after = rec.created_wall_ms >= boundary.first_suspicious_wall_ms;
                (lead_ms, false, before_margin, after)
            };

        let (safety, rationale) = if !rec.read_only_verified {
            (
                RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted,
                "Snapshot read-only integrity was not verified; cannot be trusted as clean pre-attack copy.".to_owned(),
            )
        } else if rec.kind.is_post_incident() {
            (
                RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted,
                format!("Post-incident diagnostic snapshot ({POST_INCIDENT_CORRUPTION_WARNING})"),
            )
        } else if at_or_after_incident {
            (
                RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted,
                format!(
                    "Snapshot timestamp is at or after the earliest suspicious event (lead={lead_ms} ms). {POST_INCIDENT_CORRUPTION_WARNING}"
                ),
            )
        } else if rec.health_at_creation != CreationHealth::Healthy {
            (
                RecoveryCandidateSafety::UncertainNearIncident,
                format!(
                    "Snapshot was created while daemon telemetry health was {:?}; stealth modifications could have been missed.",
                    rec.health_at_creation
                ),
            )
        } else if !strictly_before_margin {
            (
                RecoveryCandidateSafety::UncertainNearIncident,
                format!(
                    "Snapshot falls within the {safety_margin_secs}s pre-incident safety margin (lead={lead_ms} ms); inspect carefully before restoring."
                ),
            )
        } else {
            (
                RecoveryCandidateSafety::LikelyPreAttackClean,
                format!(
                    "Periodic/manual read-only baseline created {lead_ms} ms before earliest observed suspicious event in healthy telemetry state (still verify files read-only; earlier stealth compromise cannot be ruled out)."
                ),
            )
        };

        candidates.push(CorrelatedSnapshotEntry {
            snapshot: rec.to_redacted_view(),
            safety,
            lead_time_before_incident_ms: lead_ms,
            used_monotonic_clock: used_monotonic,
            rationale,
        });
    }

    let recommended_pre_attack_snapshot_id = candidates
        .iter()
        .find(|c| c.safety == RecoveryCandidateSafety::LikelyPreAttackClean)
        .map(|c| c.snapshot.snapshot_id.clone());

    if recommended_pre_attack_snapshot_id.is_none() {
        warnings.push(
            "No verified clean pre-attack snapshot was found before the incident safety margin. Do NOT assume any post-incident snapshot is uncorrupted; rely on external offline backups if available."
                .to_owned(),
        );
    }
    if saw_wall_clock_fallback {
        warnings.push(
            "One or more snapshots were compared using wall-clock timestamps across boots (NTP/clock skew possible); verify file modification times during mandatory read-only inspection."
                .to_owned(),
        );
    }
    if saw_nested_exclusions {
        warnings.push(NESTED_SUBVOLUME_WARNING.to_owned());
    }

    TimelineCorrelationReport {
        incident_id: boundary.incident_id.clone(),
        subvolume_label: boundary.subvolume_label.clone(),
        first_suspicious_wall_ms: boundary.first_suspicious_wall_ms,
        safety_margin_ms,
        recommended_pre_attack_snapshot_id,
        candidates,
        warnings,
        not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Retention & Separate-Bucket Quota Pruning (`SR-STORE-03`)
// ---------------------------------------------------------------------------

/// Reason a snapshot was selected for retention pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneReason {
    ExpiredRetentionAge,
    ExceededPerSubvolumePeriodicCap,
    ExceededPerSubvolumePostIncidentCap,
    ExceededGlobalSnapshotCap,
}

/// One snapshot scheduled for removal by retention policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneCandidate {
    pub snapshot_id: String,
    pub subvolume_label: String,
    pub kind: SnapshotKind,
    pub reason: PruneReason,
}

/// Deterministic plan returned by [`plan_retention_prune`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPrunePlan {
    pub to_prune: Vec<PruneCandidate>,
    pub skipped_pinned_count: usize,
}

/// Computes which active snapshots should be pruned according to retention age, separate per-subvolume
/// periodic vs post-incident caps, and the global snapshot cap.
///
/// Security invariants:
/// - Snapshots with `pinned_for_incident == true` are NEVER pruned automatically.
/// - `PostIncidentDiagnostic` snapshots sit in their own cap bucket and NEVER evict
///   `PeriodicPreAttack` snapshots when per-subvolume caps are enforced.
/// - When global cap is exceeded, unpinned `PostIncidentDiagnostic` snapshots are evicted BEFORE
///   any `PeriodicPreAttack` baseline snapshot.
pub fn plan_retention_prune(
    catalog: &SnapshotCatalog,
    config: &SnapshotConfig,
    now_wall_ms: u64,
) -> RetentionPrunePlan {
    let retention_ms = u64::from(config.retention_days).saturating_mul(86_400_000);
    let cutoff_wall_ms = now_wall_ms.saturating_sub(retention_ms);

    let mut active: Vec<&SnapshotRecord> = catalog
        .records
        .iter()
        .filter(|r| r.state == SnapshotState::ActiveReadOnly)
        .collect();
    // Deterministic newest-first ordering.
    active.sort_by(|a, b| {
        b.created_wall_ms
            .cmp(&a.created_wall_ms)
            .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
    });

    let mut marked: BTreeMap<String, PruneCandidate> = BTreeMap::new();
    let mut skipped_pinned = 0usize;

    // 1. Retention age expiry (never touches pinned snapshots).
    for rec in &active {
        if rec.created_wall_ms < cutoff_wall_ms {
            if rec.pinned_for_incident {
                skipped_pinned = skipped_pinned.saturating_add(1);
            } else {
                marked.insert(
                    rec.snapshot_id.clone(),
                    PruneCandidate {
                        snapshot_id: rec.snapshot_id.clone(),
                        subvolume_label: rec.subvolume_label.clone(),
                        kind: rec.kind,
                        reason: PruneReason::ExpiredRetentionAge,
                    },
                );
            }
        }
    }

    // 2. Per-subvolume separate caps (periodic/manual bucket vs post-incident bucket).
    let mut periodic_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut post_incident_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let max_periodic = usize::from(config.max_periodic_snapshots_per_subvolume);
    let max_post = usize::from(config.max_post_incident_snapshots_per_subvolume);

    for rec in &active {
        if marked.contains_key(&rec.snapshot_id) {
            continue;
        }
        if rec.kind.is_post_incident() {
            let count = post_incident_counts
                .entry(rec.subvolume_label.as_str())
                .or_insert(0);
            *count += 1;
            if *count > max_post {
                if rec.pinned_for_incident {
                    skipped_pinned = skipped_pinned.saturating_add(1);
                } else {
                    marked.insert(
                        rec.snapshot_id.clone(),
                        PruneCandidate {
                            snapshot_id: rec.snapshot_id.clone(),
                            subvolume_label: rec.subvolume_label.clone(),
                            kind: rec.kind,
                            reason: PruneReason::ExceededPerSubvolumePostIncidentCap,
                        },
                    );
                }
            }
        } else {
            let count = periodic_counts
                .entry(rec.subvolume_label.as_str())
                .or_insert(0);
            *count += 1;
            if *count > max_periodic {
                if rec.pinned_for_incident {
                    skipped_pinned = skipped_pinned.saturating_add(1);
                } else {
                    marked.insert(
                        rec.snapshot_id.clone(),
                        PruneCandidate {
                            snapshot_id: rec.snapshot_id.clone(),
                            subvolume_label: rec.subvolume_label.clone(),
                            kind: rec.kind,
                            reason: PruneReason::ExceededPerSubvolumePeriodicCap,
                        },
                    );
                }
            }
        }
    }

    // 3. Global cap enforcement: evict oldest unpinned PostIncidentDiagnostic FIRST, then oldest
    //    unpinned periodic/manual baselines.
    let remaining: Vec<&SnapshotRecord> = active
        .iter()
        .copied()
        .filter(|r| !marked.contains_key(&r.snapshot_id))
        .collect();
    let global_cap = usize::from(config.max_total_snapshots);
    if remaining.len() > global_cap {
        let mut excess = remaining.len() - global_cap;
        // Evict oldest post-incident first.
        for rec in remaining.iter().rev().filter(|r| r.kind.is_post_incident()) {
            if excess == 0 {
                break;
            }
            if rec.pinned_for_incident {
                skipped_pinned = skipped_pinned.saturating_add(1);
                continue;
            }
            marked.insert(
                rec.snapshot_id.clone(),
                PruneCandidate {
                    snapshot_id: rec.snapshot_id.clone(),
                    subvolume_label: rec.subvolume_label.clone(),
                    kind: rec.kind,
                    reason: PruneReason::ExceededGlobalSnapshotCap,
                },
            );
            excess -= 1;
        }
        // If still over global cap, evict oldest unpinned periodic/manual.
        for rec in remaining
            .iter()
            .rev()
            .filter(|r| !r.kind.is_post_incident())
        {
            if excess == 0 {
                break;
            }
            if rec.pinned_for_incident {
                skipped_pinned = skipped_pinned.saturating_add(1);
                continue;
            }
            marked.insert(
                rec.snapshot_id.clone(),
                PruneCandidate {
                    snapshot_id: rec.snapshot_id.clone(),
                    subvolume_label: rec.subvolume_label.clone(),
                    kind: rec.kind,
                    reason: PruneReason::ExceededGlobalSnapshotCap,
                },
            );
            excess -= 1;
        }
    }

    RetentionPrunePlan {
        to_prune: marked.into_values().collect(),
        skipped_pinned_count: skipped_pinned,
    }
}
