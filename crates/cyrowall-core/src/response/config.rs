//! Configuration for the policy-gated response controller (`Faz 07`, `SR-RESP-01..05`, `ADR-007`, `ADR-010`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::detection::config::is_interpreter_basename;
use crate::error::CyroWallError;

/// Default root-only directory for the append-only hash-chained incident journal (`SR-STORE-01`).
pub const DEFAULT_INCIDENT_DIR: &str = "/var/lib/cyrowall/incidents";

/// Hard upper cap on verified allowlist entries (`SR-DOS-01`).
pub const MAX_ALLOWLIST_ENTRIES: usize = 64;

/// Hard upper cap on active simultaneously suspended incidents tracked in memory.
pub const DEFAULT_MAX_ACTIVE_SUSPENDED: usize = 64;
pub const MAX_ACTIVE_SUSPENDED_CAP: usize = 256;

/// Hard upper cap on root-only sample paths stored per incident (`DATA_HANDLING.md` §3.1).
pub const DEFAULT_MAX_SAMPLE_PATHS: usize = 20;
pub const MAX_SAMPLE_PATHS_CAP: usize = 20;

/// Bounds for self-`SIGCONT` re-suspend policy (`ADR-010`).
pub const DEFAULT_MAX_RE_SUSPEND_ATTEMPTS: u8 = 2;
pub const MAX_RE_SUSPEND_ATTEMPTS_CAP: u8 = 5;

/// Bounds for active suspended-process evasion polling interval in milliseconds.
pub const DEFAULT_EVASION_POLL_INTERVAL_MS: u64 = 250;
pub const MIN_EVASION_POLL_INTERVAL_MS: u64 = 50;
pub const MAX_EVASION_POLL_INTERVAL_MS: u64 = 5000;

/// Verified executable allowlist entry (`SR-ATTR-01`, `SR-ATTR-03`).
///
/// Never matches on untrusted `comm` alone; requires an absolute on-disk executable path
/// (non-interpreter) and optionally pins its SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    /// Short human-readable label (e.g. `"borg-backup"`).
    pub label: String,
    /// Verified absolute executable path (never an interpreter like `python3` or `bash`).
    pub exe_path: PathBuf,
    /// Optional lowercase 64-hex SHA-256 digest of the executable binary.
    #[serde(default)]
    pub exe_sha256: Option<String>,
}

/// Configuration for `ResponseController` and persistent incident journal (`Faz 07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseConfig {
    /// Root-only directory for `journal.jsonl` (`root:root 0700/0600`).
    pub incident_dir: PathBuf,
    /// Explicit second-factor acknowledgment required whenever `mode = "SUSPEND"` (`SR-RESP-01`).
    /// Always defaults to `false`; CyroWall never enables suspension automatically.
    pub suspend_opt_in_confirmed: bool,
    /// MVP boundary: `Terminate` (`SIGTERM`/`SIGKILL`) is disabled in v1 (`README.md` §4 #4, §8).
    /// Setting this to `true` is rejected by validation in MVP.
    pub terminate_enabled: bool,
    /// MVP boundary: automatic parent/sibling process-tree suspension is forbidden in v1 (`SR-RESP-05`).
    /// Setting this to `true` is rejected by validation in MVP.
    pub allow_process_tree_suspend: bool,
    /// Whether to re-issue `SIGSTOP` (up to `max_re_suspend_attempts`) on same-UID self-`SIGCONT`
    /// evasion (`ADR-010`, `SR-RESP-04`). Never escalates to `SIGKILL`.
    pub re_suspend_on_self_sigcont: bool,
    /// Bounded re-`SIGSTOP` attempts upon unexpected self-`SIGCONT` (`0..=5`, default `2`).
    pub max_re_suspend_attempts: u8,
    /// Interval (ms) between active `/proc/<pid>/status` checks for suspended processes (`50..=5000`).
    pub evasion_poll_interval_ms: u64,
    /// Hard upper bound on concurrently tracked suspended incidents (`1..=256`, default `64`).
    pub max_active_suspended: usize,
    /// Maximum root-only sample file paths recorded per incident (`1..=20`, default `20`).
    pub max_sample_paths_per_incident: usize,
    /// User-approved verified executable allowlist (`<= 64` entries; never interpreters).
    pub allowlist: Vec<AllowlistEntry>,
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self {
            incident_dir: PathBuf::from(DEFAULT_INCIDENT_DIR),
            suspend_opt_in_confirmed: false,
            terminate_enabled: false,
            allow_process_tree_suspend: false,
            re_suspend_on_self_sigcont: true,
            max_re_suspend_attempts: DEFAULT_MAX_RE_SUSPEND_ATTEMPTS,
            evasion_poll_interval_ms: DEFAULT_EVASION_POLL_INTERVAL_MS,
            max_active_suspended: DEFAULT_MAX_ACTIVE_SUSPENDED,
            max_sample_paths_per_incident: DEFAULT_MAX_SAMPLE_PATHS,
            allowlist: Vec::new(),
        }
    }
}

impl ResponseConfig {
    /// Validates all response safety invariants, MVP boundaries, and hard caps.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if !self.incident_dir.is_absolute() || self.incident_dir == std::path::Path::new("/") {
            return Err(CyroWallError::ConfigSafetyViolation(
                "response.incident_dir must be a non-root absolute path".to_owned(),
            ));
        }

        if self.terminate_enabled {
            return Err(CyroWallError::ConfigSafetyViolation(
                "response.terminate_enabled is disabled in MVP (only reversible SIGSTOP/SIGCONT is supported)"
                    .to_owned(),
            ));
        }

        if self.allow_process_tree_suspend {
            return Err(CyroWallError::ConfigSafetyViolation(
                "response.allow_process_tree_suspend is forbidden in MVP (SR-RESP-05: single verified process only; lineage is context only)"
                    .to_owned(),
            ));
        }

        if self.max_re_suspend_attempts > MAX_RE_SUSPEND_ATTEMPTS_CAP {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "response.max_re_suspend_attempts must be 0..={MAX_RE_SUSPEND_ATTEMPTS_CAP}"
            )));
        }

        if !(MIN_EVASION_POLL_INTERVAL_MS..=MAX_EVASION_POLL_INTERVAL_MS)
            .contains(&self.evasion_poll_interval_ms)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "response.evasion_poll_interval_ms must be {MIN_EVASION_POLL_INTERVAL_MS}..={MAX_EVASION_POLL_INTERVAL_MS}"
            )));
        }

        if self.max_active_suspended == 0 || self.max_active_suspended > MAX_ACTIVE_SUSPENDED_CAP {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "response.max_active_suspended must be 1..={MAX_ACTIVE_SUSPENDED_CAP}"
            )));
        }

        if self.max_sample_paths_per_incident == 0
            || self.max_sample_paths_per_incident > MAX_SAMPLE_PATHS_CAP
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "response.max_sample_paths_per_incident must be 1..={MAX_SAMPLE_PATHS_CAP}"
            )));
        }

        if self.allowlist.len() > MAX_ALLOWLIST_ENTRIES {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "response.allowlist exceeds maximum {MAX_ALLOWLIST_ENTRIES} entries"
            )));
        }

        for entry in &self.allowlist {
            if entry.label.is_empty()
                || entry.label.len() > 64
                || entry.label.chars().any(|c| c.is_control() || c == '\x1b')
            {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "response.allowlist label must be 1..=64 safe printable characters".to_owned(),
                ));
            }
            if !entry.exe_path.is_absolute() {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "response.allowlist entry '{}' must specify an absolute exe_path (never comm-only)",
                    entry.label
                )));
            }
            if let Some(basename) = entry.exe_path.file_name().and_then(|s| s.to_str())
                && is_interpreter_basename(basename)
            {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "response.allowlist entry '{}' cannot allowlist general-purpose interpreter '{basename}' (SR-ATTR-03)",
                    entry.label
                )));
            }
            if let Some(ref hash) = entry.exe_sha256
                && (hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "response.allowlist entry '{}' exe_sha256 must be a 64-character hex digest",
                    entry.label
                )));
            }
        }

        Ok(())
    }
}
