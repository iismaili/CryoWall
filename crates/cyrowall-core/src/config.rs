//! Versioned configuration schema, safe defaults, validation, and migration (`SR-RESP-01`, `DH-02`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::attribution::AttributionConfig;
use crate::detection::config::DetectionConfig;
use crate::ebpf::EbpfTelemetryConfig;
use crate::error::CyroWallError;
use crate::explainer::LocalLlmConfig;
use crate::response::config::ResponseConfig;
use crate::snapshot::SnapshotConfig;

/// Current configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u16 = 1;

/// Hard upper limit on protected root entries in MVP.
pub const MAX_PROTECTED_ROOTS: usize = 32;

/// Hard upper limit on explicit user-configured excluded paths.
pub const MAX_EXCLUDED_PATHS: usize = 64;

/// Bounds for reusable `fanotify` event read buffer (`4 KiB..=64 KiB`, default `16 KiB`).
pub const MIN_READ_BUFFER_BYTES: usize = 4096;
pub const DEFAULT_READ_BUFFER_BYTES: usize = 16_384;
pub const MAX_READ_BUFFER_BYTES: usize = 65_536;

/// Bounds for hot-path batch drain size (`1..=4096`, default `256`).
pub const DEFAULT_MAX_BATCH_EVENTS: usize = 256;
pub const MAX_BATCH_EVENTS_LIMIT: usize = 4096;

/// ADR-008 hard cap for opt-in permission event response deadline (`5..=50 ms`).
pub const MIN_PERMISSION_DEADLINE_MS: u64 = 5;
pub const MAX_PERMISSION_DEADLINE_MS: u64 = 50;

/// Hard cap for concurrent in-flight opt-in permission evaluations (`1..=256`).
pub const DEFAULT_PERMISSION_MAX_INFLIGHT: usize = 64;
pub const MAX_PERMISSION_INFLIGHT_LIMIT: usize = 256;

/// Default internal CyroWall directories always excluded from monitoring to prevent feedback loops.
pub fn default_cyrowall_internal_exclusions() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/var/lib/cyrowall"),
        PathBuf::from("/var/log/cyrowall"),
        PathBuf::from("/run/cyrowall"),
    ]
}

/// Hard upper limit on in-memory hot-path event queue capacity (`SR-DOS-01`).
pub const MAX_EVENT_QUEUE_CAPACITY: usize = 65_536;

/// Hard upper limit on tracked processes in the sliding-window map (`SR-DOS-01`).
pub const MAX_TRACKED_PROCESSES: usize = 16_384;

/// Hard upper limit on incident retention days (`DATA_HANDLING.md` §2).
pub const MIN_RETENTION_DAYS: u16 = 7;
pub const MAX_RETENTION_DAYS: u16 = 90;

/// Canary lifecycle hard bounds (`ADR-005`, Faz 05).
pub const MAX_CANARIES_PER_ROOT: u8 = 4;
pub const DEFAULT_CANARIES_PER_ROOT: u8 = 2;
pub const MAX_TOTAL_CANARIES: u16 = 64;
pub const DEFAULT_MAX_TOTAL_CANARIES: u16 = 32;
pub const MIN_CANARY_SIZE_BYTES: usize = 512;
pub const DEFAULT_CANARY_SIZE_BYTES: usize = 2048;
pub const MAX_CANARY_SIZE_BYTES: usize = 16_384;
pub const MIN_RECREATE_COOLDOWN_SECS: u64 = 10;
pub const DEFAULT_RECREATE_COOLDOWN_SECS: u64 = 60;
pub const MAX_RECREATE_COOLDOWN_SECS: u64 = 3600;
pub const MAX_CANARY_SUBDIR_BYTES: usize = 256;

/// CyroWall operational enforcement mode.
///
/// Default is strictly [`OperationMode::AlertOnly`] (`README.md` §4 #4, `SR-RESP-01`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationMode {
    Off,
    Observe,
    #[default]
    AlertOnly,
    Suspend,
}

impl OperationMode {
    /// Returns true if this mode allows active process intervention.
    pub const fn allows_intervention(self) -> bool {
        matches!(self, Self::Suspend)
    }

    /// Returns true if this mode is observe-only / non-blocking (`SR-FAIL-01`).
    pub const fn is_non_blocking(self) -> bool {
        matches!(self, Self::Off | Self::Observe | Self::AlertOnly)
    }
}

/// Structured logging output format.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Compact,
}

/// A single user-selected directory root within monitoring scope (`SR-MULTI-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedRootConfig {
    /// Short redacted display label (e.g. `"Documents"`).
    pub label: String,
    /// Absolute directory path owned by `owner_uid`.
    pub path: PathBuf,
    /// Explicit local UID whose consent authorizes monitoring this directory.
    pub owner_uid: u32,
    /// Optional user-selected relative subdirectory inside `path` for canary placement (`ADR-005`).
    #[serde(default)]
    pub canary_subdir: Option<PathBuf>,
}

/// Bounded canary lifecycle policy (`ADR-005`, `SR-CAN-01..03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanaryConfig {
    /// Whether canary generation & verification is enabled for configured protected roots.
    pub enabled: bool,
    /// Number of decoy files placed per protected root (`1..=4`, default `2`: early + late).
    pub canaries_per_root: u8,
    /// Hard global ceiling on total active canaries across all roots (`1..=64`, default `32`).
    pub max_total_canaries: u16,
    /// Target decoy file size in bytes (`512..=16384`, default `2048`).
    pub canary_size_bytes: usize,
    /// Whether read-only canary access emits a low-priority notice (default `false` per `SR-CAN-02`).
    /// Never triggers `SUSPEND` alone.
    pub alert_on_read: bool,
    /// Whether CyroWall safely recreates a canary after unauthorized deletion (cooldown-gated).
    pub recreate_on_unauthorized_delete: bool,
    /// Minimum cooldown seconds between recreations for the same canary slot (`10..=3600`).
    pub recreate_cooldown_secs: u64,
    /// Root-only directory storing persisted canary metadata (`< 1 MiB`, `DATA_HANDLING.md` §4).
    pub metadata_dir: PathBuf,
}

impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            canaries_per_root: DEFAULT_CANARIES_PER_ROOT,
            max_total_canaries: DEFAULT_MAX_TOTAL_CANARIES,
            canary_size_bytes: DEFAULT_CANARY_SIZE_BYTES,
            alert_on_read: false,
            recreate_on_unauthorized_delete: true,
            recreate_cooldown_secs: DEFAULT_RECREATE_COOLDOWN_SECS,
            metadata_dir: PathBuf::from("/var/lib/cyrowall/canary"),
        }
    }
}

/// Bounded hot-path queue and window limits (`SR-DOS-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QueueLimitsConfig {
    /// Maximum buffered normalized events before explicit drop + degraded state.
    pub event_queue_capacity: usize,
    /// Maximum tracked PIDs in the sliding-window registry.
    pub max_tracked_processes: usize,
    /// Sliding detection window in seconds (monotonic clock).
    pub window_secs: u64,
    /// Reusable aligned `fanotify` read buffer size in bytes (`4096..=65536`).
    pub read_buffer_bytes: usize,
    /// Maximum normalized events drained per batch iteration (`1..=4096`).
    pub max_batch_events: usize,
    /// ADR-008 response deadline (ms) for opt-in permission gating (`5..=50`).
    pub permission_deadline_ms: u64,
    /// Maximum concurrent in-flight permission evaluations (`1..=256`).
    pub permission_max_inflight: usize,
}

impl Default for QueueLimitsConfig {
    fn default() -> Self {
        Self {
            event_queue_capacity: 4096,
            max_tracked_processes: 2048,
            window_secs: 30,
            read_buffer_bytes: DEFAULT_READ_BUFFER_BYTES,
            max_batch_events: DEFAULT_MAX_BATCH_EVENTS,
            permission_deadline_ms: MAX_PERMISSION_DEADLINE_MS,
            permission_max_inflight: DEFAULT_PERMISSION_MAX_INFLIGHT,
        }
    }
}

/// Retention and size caps for local metadata stores (`DATA_HANDLING.md` §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Closed incident retention in days (`7..=90`, default 30).
    pub incident_retention_days: u16,
    /// Total incident journal cap in MiB (`1..=50`, default 50).
    pub incident_max_mib: u16,
    /// Operational/audit log retention in days (`7..=90`, default 30).
    pub audit_log_retention_days: u16,
    /// Total audit log cap in MiB (`1..=20`, default 20).
    pub audit_log_max_mib: u16,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            incident_retention_days: 30,
            incident_max_mib: 50,
            audit_log_retention_days: 30,
            audit_log_max_mib: 20,
        }
    }
}

/// Optional late-phase features — every single one defaults to `false`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OptionalFeaturesConfig {
    /// Optional eBPF telemetry (Faz 08). Never required for core protection.
    pub ebpf_telemetry: bool,
    /// Optional Btrfs read-only snapshots (Faz 09). Never presented as backup.
    pub btrfs_snapshots: bool,
    /// Optional local explanatory LLM (Faz 11). Strictly off by default; never triggers actions.
    pub local_llm_explainer: bool,
    /// Optional opt-in fanotify permission gating (ADR-008). Strictly off by default.
    pub permission_gating: bool,
}

/// Top-level versioned CyroWall configuration (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CyroWallConfig {
    pub schema_version: u16,
    #[serde(default)]
    pub mode: OperationMode,
    #[serde(default)]
    pub log_format: LogFormat,
    /// Default empty: user must explicitly opt in to protected roots (`README.md` §4 #1).
    #[serde(default)]
    pub protected_roots: Vec<ProtectedRootConfig>,
    /// Optional explicit directory exclusions (e.g. build caches) applied via ignore masks.
    #[serde(default)]
    pub excluded_paths: Vec<PathBuf>,
    #[serde(default)]
    pub queues: QueueLimitsConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub canary: CanaryConfig,
    #[serde(default)]
    pub detection: DetectionConfig,
    #[serde(default)]
    pub attribution: AttributionConfig,
    #[serde(default)]
    pub response: ResponseConfig,
    #[serde(default)]
    pub ebpf: EbpfTelemetryConfig,
    #[serde(default)]
    pub snapshot: SnapshotConfig,
    #[serde(default)]
    pub llm: LocalLlmConfig,
    #[serde(default)]
    pub optional_features: OptionalFeaturesConfig,
}

impl Default for CyroWallConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            mode: OperationMode::AlertOnly,
            log_format: LogFormat::Json,
            protected_roots: Vec::new(),
            excluded_paths: Vec::new(),
            queues: QueueLimitsConfig::default(),
            retention: RetentionConfig::default(),
            canary: CanaryConfig::default(),
            detection: DetectionConfig::default(),
            attribution: AttributionConfig::default(),
            response: ResponseConfig::default(),
            ebpf: EbpfTelemetryConfig::default(),
            snapshot: SnapshotConfig::default(),
            llm: LocalLlmConfig::default(),
            optional_features: OptionalFeaturesConfig::default(),
        }
    }
}

impl CyroWallConfig {
    /// Validates all safety invariants, bounds, and privacy rules.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(CyroWallError::ConfigSchemaVersion {
                found: self.schema_version,
                max_supported: CONFIG_SCHEMA_VERSION,
            });
        }

        if self.protected_roots.len() > MAX_PROTECTED_ROOTS {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "protected_roots count {} exceeds maximum {MAX_PROTECTED_ROOTS}",
                self.protected_roots.len()
            )));
        }

        if self.mode.allows_intervention() && self.protected_roots.is_empty() {
            return Err(CyroWallError::ConfigSafetyViolation(
                "SUSPEND mode requires at least one explicitly configured protected root"
                    .to_owned(),
            ));
        }

        if self.mode.allows_intervention() && !self.response.suspend_opt_in_confirmed {
            return Err(CyroWallError::ConfigSafetyViolation(
                "SUSPEND mode requires explicit opt-in acknowledgment (`[response] suspend_opt_in_confirmed = true`)"
                    .to_owned(),
            ));
        }

        if self.optional_features.permission_gating && self.mode.is_non_blocking() {
            return Err(CyroWallError::ConfigSafetyViolation(
                "permission_gating cannot be enabled in non-blocking modes (OFF/OBSERVE/ALERT_ONLY)"
                    .to_owned(),
            ));
        }

        for root in &self.protected_roots {
            if root.label.is_empty()
                || root.label.len() > 64
                || root.label.contains('/')
                || root.label.contains('\\')
                || root.label.chars().any(|c| c.is_control() || c == '\x1b')
            {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "protected root label '{}' must be 1..=64 safe characters without path separators",
                    root.label
                )));
            }
            if !root.path.is_absolute() {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "protected root '{}' must be an absolute path",
                    root.label
                )));
            }
            if root.path == std::path::Path::new("/") {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "root filesystem `/` cannot be added as a protected root".to_owned(),
                ));
            }
            if is_forbidden_system_root(&root.path) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "system directory for root '{}' cannot be monitored as a user protected root",
                    root.label
                )));
            }
            if let Some(ref subdir) = root.canary_subdir {
                validate_canary_subdir(subdir, &root.label)?;
            }
        }

        if self.excluded_paths.len() > MAX_EXCLUDED_PATHS {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "excluded_paths count {} exceeds maximum {MAX_EXCLUDED_PATHS}",
                self.excluded_paths.len()
            )));
        }

        for excluded in &self.excluded_paths {
            if !excluded.is_absolute() || excluded == std::path::Path::new("/") {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "excluded_paths entries must be non-root absolute paths".to_owned(),
                ));
            }
        }

        if self.queues.event_queue_capacity == 0
            || self.queues.event_queue_capacity > MAX_EVENT_QUEUE_CAPACITY
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "event_queue_capacity must be 1..={MAX_EVENT_QUEUE_CAPACITY}"
            )));
        }

        if self.queues.max_tracked_processes == 0
            || self.queues.max_tracked_processes > MAX_TRACKED_PROCESSES
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "max_tracked_processes must be 1..={MAX_TRACKED_PROCESSES}"
            )));
        }

        if self.queues.window_secs == 0 || self.queues.window_secs > 3600 {
            return Err(CyroWallError::ConfigSafetyViolation(
                "window_secs must be 1..=3600".to_owned(),
            ));
        }

        if !(MIN_READ_BUFFER_BYTES..=MAX_READ_BUFFER_BYTES).contains(&self.queues.read_buffer_bytes)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "read_buffer_bytes must be {MIN_READ_BUFFER_BYTES}..={MAX_READ_BUFFER_BYTES}"
            )));
        }

        if self.queues.max_batch_events == 0
            || self.queues.max_batch_events > MAX_BATCH_EVENTS_LIMIT
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "max_batch_events must be 1..={MAX_BATCH_EVENTS_LIMIT}"
            )));
        }

        if !(MIN_PERMISSION_DEADLINE_MS..=MAX_PERMISSION_DEADLINE_MS)
            .contains(&self.queues.permission_deadline_ms)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "permission_deadline_ms must be {MIN_PERMISSION_DEADLINE_MS}..={MAX_PERMISSION_DEADLINE_MS}"
            )));
        }

        if self.queues.permission_max_inflight == 0
            || self.queues.permission_max_inflight > MAX_PERMISSION_INFLIGHT_LIMIT
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "permission_max_inflight must be 1..={MAX_PERMISSION_INFLIGHT_LIMIT}"
            )));
        }

        if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS)
            .contains(&self.retention.incident_retention_days)
            || !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS)
                .contains(&self.retention.audit_log_retention_days)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "retention days must be within {MIN_RETENTION_DAYS}..={MAX_RETENTION_DAYS}"
            )));
        }

        if self.retention.incident_max_mib == 0 || self.retention.incident_max_mib > 50 {
            return Err(CyroWallError::ConfigSafetyViolation(
                "incident_max_mib must be 1..=50".to_owned(),
            ));
        }

        if self.retention.audit_log_max_mib == 0 || self.retention.audit_log_max_mib > 20 {
            return Err(CyroWallError::ConfigSafetyViolation(
                "audit_log_max_mib must be 1..=20".to_owned(),
            ));
        }

        if self.canary.canaries_per_root == 0
            || self.canary.canaries_per_root > MAX_CANARIES_PER_ROOT
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "canary.canaries_per_root must be 1..={MAX_CANARIES_PER_ROOT}"
            )));
        }

        if self.canary.max_total_canaries == 0
            || self.canary.max_total_canaries > MAX_TOTAL_CANARIES
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "canary.max_total_canaries must be 1..={MAX_TOTAL_CANARIES}"
            )));
        }

        if !(MIN_CANARY_SIZE_BYTES..=MAX_CANARY_SIZE_BYTES).contains(&self.canary.canary_size_bytes)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "canary.canary_size_bytes must be {MIN_CANARY_SIZE_BYTES}..={MAX_CANARY_SIZE_BYTES}"
            )));
        }

        if !(MIN_RECREATE_COOLDOWN_SECS..=MAX_RECREATE_COOLDOWN_SECS)
            .contains(&self.canary.recreate_cooldown_secs)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "canary.recreate_cooldown_secs must be {MIN_RECREATE_COOLDOWN_SECS}..={MAX_RECREATE_COOLDOWN_SECS}"
            )));
        }

        if !self.canary.metadata_dir.is_absolute()
            || self.canary.metadata_dir == std::path::Path::new("/")
        {
            return Err(CyroWallError::ConfigSafetyViolation(
                "canary.metadata_dir must be a non-root absolute path".to_owned(),
            ));
        }

        self.detection.validate()?;
        self.attribution.validate()?;
        self.response.validate()?;
        self.ebpf.validate()?;
        self.snapshot.validate(
            self.optional_features.btrfs_snapshots,
            &self.protected_roots,
        )?;
        self.llm
            .validate(self.optional_features.local_llm_explainer)?;

        Ok(())
    }
}

fn validate_canary_subdir(subdir: &std::path::Path, root_label: &str) -> Result<(), CyroWallError> {
    let raw = subdir.to_string_lossy();
    if raw.is_empty()
        || raw.len() > MAX_CANARY_SUBDIR_BYTES
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control() || c == '\x1b')
    {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "canary_subdir for root '{root_label}' must be 1..={MAX_CANARY_SUBDIR_BYTES} safe characters"
        )));
    }
    if subdir.is_absolute() {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "canary_subdir for root '{root_label}' must be relative to the protected root"
        )));
    }
    for comp in subdir.components() {
        match comp {
            std::path::Component::Normal(_) | std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "canary_subdir for root '{root_label}' cannot traverse outside protected root"
                )));
            }
        }
    }
    Ok(())
}

fn is_forbidden_system_root(path: &std::path::Path) -> bool {
    const FORBIDDEN: &[&str] = &[
        "/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/usr", "/var",
    ];
    FORBIDDEN
        .iter()
        .any(|prefix| path == std::path::Path::new(prefix))
}

/// Legacy v0 pre-MVP configuration structure supported for deterministic migration to v1.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyConfigV0 {
    schema_version: u16,
    #[serde(default)]
    mode: OperationMode,
    #[serde(default)]
    protected_roots: Vec<ProtectedRootConfig>,
}

/// Summary returned after parsing and migrating a TOML configuration document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigMigrationReport {
    pub original_version: u16,
    pub target_version: u16,
    pub migrated: bool,
    pub notes: Vec<String>,
}

/// Probe struct to inspect `schema_version` before strict typed deserialization.
#[derive(Debug, Deserialize)]
struct VersionProbe {
    schema_version: Option<u16>,
}

/// Parses a TOML configuration string, migrates supported older versions (`0 -> 1`)
/// without elevating enforcement mode, and validates all safety invariants.
pub fn parse_and_migrate_config(
    raw_toml: &str,
) -> Result<(CyroWallConfig, ConfigMigrationReport), CyroWallError> {
    if raw_toml.len() > 64 * 1024 {
        return Err(CyroWallError::ConfigSafetyViolation(
            "configuration file exceeds 64 KiB maximum size".to_owned(),
        ));
    }

    let probe: VersionProbe =
        toml::from_str(raw_toml).map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;

    let version = probe.schema_version.ok_or_else(|| {
        CyroWallError::ConfigParse("missing required integer field `schema_version`".to_owned())
    })?;

    match version {
        0 => {
            let legacy: LegacyConfigV0 =
                toml::from_str(raw_toml).map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            // Safety invariant: migration never elevates enforcement level.
            let migrated_mode = if legacy.mode.allows_intervention() {
                OperationMode::AlertOnly
            } else {
                legacy.mode
            };
            let mut notes = vec![
                "Migrated config schema_version 0 -> 1 with bounded default queues and retention."
                    .to_owned(),
            ];
            if legacy.mode.allows_intervention() {
                notes.push(
                    "Legacy SUSPEND mode downgraded to ALERT_ONLY during migration; explicit opt-in required."
                        .to_owned(),
                );
            }
            let config = CyroWallConfig {
                schema_version: CONFIG_SCHEMA_VERSION,
                mode: migrated_mode,
                protected_roots: legacy.protected_roots,
                ..CyroWallConfig::default()
            };
            config.validate()?;
            Ok((
                config,
                ConfigMigrationReport {
                    original_version: legacy.schema_version,
                    target_version: CONFIG_SCHEMA_VERSION,
                    migrated: true,
                    notes,
                },
            ))
        }
        CONFIG_SCHEMA_VERSION => {
            let config: CyroWallConfig =
                toml::from_str(raw_toml).map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            config.validate()?;
            Ok((
                config,
                ConfigMigrationReport {
                    original_version: CONFIG_SCHEMA_VERSION,
                    target_version: CONFIG_SCHEMA_VERSION,
                    migrated: false,
                    notes: Vec::new(),
                },
            ))
        }
        other => Err(CyroWallError::ConfigSchemaVersion {
            found: other,
            max_supported: CONFIG_SCHEMA_VERSION,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_strictly_alert_only_and_safe() {
        let cfg = CyroWallConfig::default();
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.mode, OperationMode::AlertOnly);
        assert!(!cfg.mode.allows_intervention());
        assert!(cfg.mode.is_non_blocking());
        assert!(cfg.protected_roots.is_empty());
        assert!(!cfg.optional_features.ebpf_telemetry);
        assert!(!cfg.optional_features.btrfs_snapshots);
        assert!(!cfg.optional_features.local_llm_explainer);
        assert!(!cfg.optional_features.permission_gating);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_suspend_without_protected_roots() {
        let raw = r#"
schema_version = 1
mode = "SUSPEND"
"#;
        let err = parse_and_migrate_config(raw).expect_err("must reject empty scope in SUSPEND");
        assert_eq!(err.code(), crate::error::ErrorCode::ConfigSafetyViolation);
    }

    #[test]
    fn rejects_permission_gating_in_alert_only() {
        let raw = r#"
schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
permission_gating = true
"#;
        let err = parse_and_migrate_config(raw)
            .expect_err("permission_gating must fail in non-blocking mode");
        assert_eq!(err.code(), crate::error::ErrorCode::ConfigSafetyViolation);
    }

    #[test]
    fn migrates_v0_to_v1_and_downgrades_legacy_suspend() {
        let raw = r#"
schema_version = 0
mode = "SUSPEND"

[[protected_roots]]
label = "Documents"
path = "/home/tester/Documents"
owner_uid = 1000
"#;
        let (cfg, report) = parse_and_migrate_config(raw).expect("v0 migration succeeds");
        assert!(report.migrated);
        assert_eq!(report.original_version, 0);
        assert_eq!(cfg.schema_version, 1);
        assert_eq!(cfg.mode, OperationMode::AlertOnly);
        assert_eq!(cfg.protected_roots.len(), 1);
    }

    #[test]
    fn rejects_root_slash_and_system_dirs() {
        let raw = r#"
schema_version = 1
mode = "ALERT_ONLY"

[[protected_roots]]
label = "Root"
path = "/"
owner_uid = 0
"#;
        let err = parse_and_migrate_config(raw).expect_err("root `/` must be rejected");
        assert_eq!(err.code(), crate::error::ErrorCode::ConfigSafetyViolation);
    }
}
