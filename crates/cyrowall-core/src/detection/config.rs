//! Configurable scoring weights, risk thresholds, entropy budgets, and verified process policies
//! for the Phase 06 behavioral risk engine (`SR-ATTR-01..04`, `SR-DOS-01..02`, `docs/DETECTION_MODEL.md`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;

/// Hard bounds for entropy sampling budget (`SR-DOS-01`, `DH-01`).
pub const MIN_ENTROPY_SAMPLE_BYTES: usize = 512;
pub const DEFAULT_ENTROPY_SAMPLE_BYTES: usize = 4096;
pub const MAX_ENTROPY_SAMPLE_BYTES: usize = 16_384;

pub const DEFAULT_MAX_ENTROPY_SAMPLES_PER_WINDOW: u32 = 64;
pub const MAX_ENTROPY_SAMPLES_PER_WINDOW_CAP: u32 = 512;

pub const DEFAULT_MAX_ENTROPY_BYTES_PER_WINDOW: u64 = 262_144; // 256 KiB
pub const MAX_ENTROPY_BYTES_PER_WINDOW_CAP: u64 = 2 * 1024 * 1024; // 2 MiB

pub const DEFAULT_MAX_BASELINE_ENTRIES: usize = 1024;
pub const MAX_BASELINE_ENTRIES_CAP: usize = 8192;

/// Hard bounds for group-level sliding windows (`SR-RESP-05`, `SR-DOS-01`).
pub const DEFAULT_MAX_TRACKED_GROUPS: usize = 512;
pub const MAX_TRACKED_GROUPS_CAP: usize = 4096;

/// Hard cap on process-specific policy overrides in config.
pub const MAX_PROCESS_POLICIES: usize = 64;

/// Basis-point scaling unit (`1000 == 1.00x`).
pub const WEIGHT_SCALE_BPS_ONE: u16 = 1000;
pub const MAX_WEIGHT_SCALE_BPS: u16 = 2000;

/// Known interpreter executable basenames that MUST NOT be blindly allowlisted (`SR-ATTR-03`).
pub const INTERPRETER_BASENAMES: &[&str] = &[
    "sh", "dash", "bash", "zsh", "fish", "ksh", "csh", "tcsh", "python", "python2", "python3",
    "perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "pwsh", "awk", "gawk", "java",
];

/// Returns true if an executable basename corresponds to a general-purpose script interpreter.
pub fn is_interpreter_basename(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    if INTERPRETER_BASENAMES.iter().any(|&name| lower == name) {
        return true;
    }
    // Handle versioned interpreters like `python3.12`, `perl5.38`, `ruby3.3`, `php8.3`.
    for prefix in ["python", "perl", "ruby", "php", "lua", "node"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return true;
        }
    }
    false
}

/// Risk threshold boundaries derived from synthetic evaluation scenarios (`docs/DETECTION_MODEL.md`).
///
/// Strict ordering invariant: `0 < medium < high < critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskThresholds {
    /// Minimum score for [`crate::detection::RiskLevel::Medium`].
    pub medium: u32,
    /// Minimum score for [`crate::detection::RiskLevel::High`].
    pub high: u32,
    /// Minimum score for [`crate::detection::RiskLevel::Critical`].
    pub critical: u32,
}

impl Default for RiskThresholds {
    fn default() -> Self {
        Self {
            medium: 30,
            high: 60,
            critical: 90,
        }
    }
}

/// Configurable per-signal scoring weights (all bounded to prevent single-signal domination).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringWeights {
    /// Base points for a verified canary write/modify/rename/delete (strong, context-aware).
    pub canary_write_base: u32,
    /// Additional points when `>= 2` canary writes occur in window.
    pub canary_multi_bonus: u32,
    /// Points for canary read-only access (capped <= 15 per `SR-CAN-02`; never triggers SUSPEND).
    pub canary_read_only: u32,
    /// Maximum points contributed by write / `close_write` burst rate.
    pub write_burst_max: u32,
    /// Maximum points contributed by distinct modified files count.
    pub distinct_files_max: u32,
    /// Maximum points contributed by distinct modified directories count.
    pub distinct_dirs_max: u32,
    /// Maximum points contributed by rename/delete ratio.
    pub rename_delete_max: u32,
    /// Maximum points contributed by extension changes (never trusted alone).
    pub extension_change_max: u32,
    /// Maximum points contributed by contextual opaque high entropy.
    pub suspicious_entropy_max: u32,
    /// Additional points when known file magic bytes are overwritten with opaque high-entropy bytes.
    pub magic_destroyed_bonus: u32,
    /// Maximum points contributed by multi-process cgroup/session/parent fan-out correlation.
    pub group_correlation_max: u32,
    /// Hard ceiling when ONLY entropy/magic signals fired (enforces exit gate #2: entropy alone never triggers action).
    pub entropy_only_score_cap: u32,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            canary_write_base: 55,
            canary_multi_bonus: 10,
            canary_read_only: 5,
            write_burst_max: 30,
            distinct_files_max: 30,
            distinct_dirs_max: 24,
            rename_delete_max: 25,
            extension_change_max: 22,
            suspicious_entropy_max: 25,
            magic_destroyed_bonus: 10,
            group_correlation_max: 35,
            entropy_only_score_cap: 35,
        }
    }
}

/// File-type scaling weights in basis points (`1000 = 1.0x`, `0..=2000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileTypeWeightPolicy {
    pub plaintext_bps: u16,
    pub document_container_bps: u16,
    pub archive_compressed_bps: u16,
    pub media_compressed_bps: u16,
    pub encrypted_format_bps: u16,
    pub binary_or_db_bps: u16,
    pub unknown_opaque_bps: u16,
}

impl Default for FileTypeWeightPolicy {
    fn default() -> Self {
        Self {
            plaintext_bps: 1000,
            document_container_bps: 1000,
            archive_compressed_bps: 250,
            media_compressed_bps: 250,
            encrypted_format_bps: 300,
            binary_or_db_bps: 600,
            unknown_opaque_bps: 1200,
        }
    }
}

/// Strict CPU, size, and frequency caps for off-hot-path entropy sampling (`SR-DOS-01..02`, `DH-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntropyBudgetConfig {
    /// Enable bounded off-hot-path entropy & magic-byte sampling.
    pub enabled: bool,
    /// Maximum bytes sampled per file (`512..=16384`, default `4096`; never full file by default).
    pub max_sample_bytes_per_file: usize,
    /// Maximum files sampled per monotonic window (`1..=512`, default `64`).
    pub max_samples_per_window: u32,
    /// Maximum total bytes read across all samples in a monotonic window (`4096..=2 MiB`).
    pub max_total_bytes_per_window: u64,
    /// Hard cap on tracked before-state file baselines (`16..=8192`, default `1024`).
    pub max_baseline_entries: usize,
    /// Minimum Shannon entropy in milli-bits/byte (`7500 == 7.500 bits/byte`) to treat opaque bytes as high-entropy.
    pub high_entropy_threshold_mbits: u32,
    /// Minimum before->after entropy delta in milli-bits/byte (`1800 == +1.800 bits/byte`).
    pub entropy_delta_threshold_mbits: u32,
}

impl Default for EntropyBudgetConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_sample_bytes_per_file: DEFAULT_ENTROPY_SAMPLE_BYTES,
            max_samples_per_window: DEFAULT_MAX_ENTROPY_SAMPLES_PER_WINDOW,
            max_total_bytes_per_window: DEFAULT_MAX_ENTROPY_BYTES_PER_WINDOW,
            max_baseline_entries: DEFAULT_MAX_BASELINE_ENTRIES,
            high_entropy_threshold_mbits: 7500,
            entropy_delta_threshold_mbits: 1800,
        }
    }
}

/// Policy action for a verified executable path (+ optional SHA-256) (`SR-ATTR-01`, `SR-ATTR-03..04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessPolicyEffect {
    /// Scale non-canary behavioral scores by `weight_scale_bps` (e.g. `500` = 0.5x for `tar`/`git`).
    ScaleWeight,
    /// Verified allowlist: blocks automatic `SUSPEND`, but extreme anomalies or canary touches
    /// still emit an `ALERT_ONLY` audit record (`SR-ATTR-04`).
    VerifiedAllowlist,
}

/// User-configured policy override for a verified process executable.
///
/// Never matches on `untrusted_comm` alone (`SR-ATTR-01`). Interpreter binaries cannot use
/// [`ProcessPolicyEffect::VerifiedAllowlist`] (`SR-ATTR-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessPolicyOverride {
    /// Absolute canonical path to the executable binary (e.g., `/usr/bin/tar`).
    pub exe_path: PathBuf,
    /// Optional 64-char lowercase hex SHA-256 digest of the executable for strict pinning.
    #[serde(default)]
    pub exe_sha256: Option<String>,
    /// Policy effect applied when verified identity matches.
    pub effect: ProcessPolicyEffect,
    /// Score multiplier in basis points (`100..=2000`; `1000 = 1.0x`), used for `ScaleWeight`.
    #[serde(default = "default_scale_bps")]
    pub weight_scale_bps: u16,
}

const fn default_scale_bps() -> u16 {
    WEIGHT_SCALE_BPS_ONE
}

/// Top-level behavioral detection & risk scoring configuration (`schema_version = 1` extension).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectionConfig {
    /// Threshold boundaries for `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`.
    pub thresholds: RiskThresholds,
    /// Per-signal point weights.
    pub weights: ScoringWeights,
    /// Per-file-type scaling factors.
    pub file_type_weights: FileTypeWeightPolicy,
    /// Off-hot-path entropy sampling budget.
    pub entropy: EntropyBudgetConfig,
    /// Hard cap on tracked process-group (cgroup/session/parent) aggregation windows (`SR-RESP-05`).
    pub max_tracked_groups: usize,
    /// Verified executable policy overrides (never keyed on `comm` alone).
    pub process_policies: Vec<ProcessPolicyOverride>,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            thresholds: RiskThresholds::default(),
            weights: ScoringWeights::default(),
            file_type_weights: FileTypeWeightPolicy::default(),
            entropy: EntropyBudgetConfig::default(),
            max_tracked_groups: DEFAULT_MAX_TRACKED_GROUPS,
            process_policies: Vec::new(),
        }
    }
}

impl DetectionConfig {
    /// Validates all safety bounds, threshold ordering, entropy budgets, and allowlist rules.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.thresholds.medium == 0
            || self.thresholds.medium >= self.thresholds.high
            || self.thresholds.high >= self.thresholds.critical
        {
            return Err(CyroWallError::ConfigSafetyViolation(
                "detection.thresholds must satisfy 0 < medium < high < critical".to_owned(),
            ));
        }

        if self.weights.canary_read_only > 15 {
            return Err(CyroWallError::ConfigSafetyViolation(
                "detection.weights.canary_read_only cannot exceed 15 (SR-CAN-02)".to_owned(),
            ));
        }

        if self.weights.entropy_only_score_cap >= self.thresholds.high {
            return Err(CyroWallError::ConfigSafetyViolation(
                "detection.weights.entropy_only_score_cap must stay strictly below thresholds.high"
                    .to_owned(),
            ));
        }

        for (name, bps) in [
            ("plaintext_bps", self.file_type_weights.plaintext_bps),
            (
                "document_container_bps",
                self.file_type_weights.document_container_bps,
            ),
            (
                "archive_compressed_bps",
                self.file_type_weights.archive_compressed_bps,
            ),
            (
                "media_compressed_bps",
                self.file_type_weights.media_compressed_bps,
            ),
            (
                "encrypted_format_bps",
                self.file_type_weights.encrypted_format_bps,
            ),
            ("binary_or_db_bps", self.file_type_weights.binary_or_db_bps),
            (
                "unknown_opaque_bps",
                self.file_type_weights.unknown_opaque_bps,
            ),
        ] {
            if bps > MAX_WEIGHT_SCALE_BPS {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "detection.file_type_weights.{name} ({bps}) exceeds maximum {MAX_WEIGHT_SCALE_BPS}"
                )));
            }
        }

        if !(MIN_ENTROPY_SAMPLE_BYTES..=MAX_ENTROPY_SAMPLE_BYTES)
            .contains(&self.entropy.max_sample_bytes_per_file)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "detection.entropy.max_sample_bytes_per_file must be {MIN_ENTROPY_SAMPLE_BYTES}..={MAX_ENTROPY_SAMPLE_BYTES}"
            )));
        }

        if self.entropy.max_samples_per_window == 0
            || self.entropy.max_samples_per_window > MAX_ENTROPY_SAMPLES_PER_WINDOW_CAP
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "detection.entropy.max_samples_per_window must be 1..={MAX_ENTROPY_SAMPLES_PER_WINDOW_CAP}"
            )));
        }

        if self.entropy.max_total_bytes_per_window < MIN_ENTROPY_SAMPLE_BYTES as u64
            || self.entropy.max_total_bytes_per_window > MAX_ENTROPY_BYTES_PER_WINDOW_CAP
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "detection.entropy.max_total_bytes_per_window must be {MIN_ENTROPY_SAMPLE_BYTES}..={MAX_ENTROPY_BYTES_PER_WINDOW_CAP}"
            )));
        }

        if self.entropy.max_baseline_entries < 16
            || self.entropy.max_baseline_entries > MAX_BASELINE_ENTRIES_CAP
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "detection.entropy.max_baseline_entries must be 16..={MAX_BASELINE_ENTRIES_CAP}"
            )));
        }

        if !(5000..=8000).contains(&self.entropy.high_entropy_threshold_mbits) {
            return Err(CyroWallError::ConfigSafetyViolation(
                "detection.entropy.high_entropy_threshold_mbits must be 5000..=8000".to_owned(),
            ));
        }

        if !(500..=6000).contains(&self.entropy.entropy_delta_threshold_mbits) {
            return Err(CyroWallError::ConfigSafetyViolation(
                "detection.entropy.entropy_delta_threshold_mbits must be 500..=6000".to_owned(),
            ));
        }

        if self.max_tracked_groups == 0 || self.max_tracked_groups > MAX_TRACKED_GROUPS_CAP {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "detection.max_tracked_groups must be 1..={MAX_TRACKED_GROUPS_CAP}"
            )));
        }

        if self.process_policies.len() > MAX_PROCESS_POLICIES {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "detection.process_policies count {} exceeds maximum {MAX_PROCESS_POLICIES}",
                self.process_policies.len()
            )));
        }

        for policy in &self.process_policies {
            if !policy.exe_path.is_absolute() {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "detection.process_policies[].exe_path must be an absolute path".to_owned(),
                ));
            }
            if policy.weight_scale_bps > MAX_WEIGHT_SCALE_BPS {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "detection.process_policies[].weight_scale_bps exceeds {MAX_WEIGHT_SCALE_BPS}"
                )));
            }
            if let Some(ref digest) = policy.exe_sha256
                && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "detection.process_policies[].exe_sha256 must be a 64-character hex digest"
                        .to_owned(),
                ));
            }
            if policy.effect == ProcessPolicyEffect::VerifiedAllowlist
                && let Some(base) = policy.exe_path.file_name().and_then(|s| s.to_str())
                && is_interpreter_basename(base)
            {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "interpreter binary '{base}' cannot be added to VerifiedAllowlist (SR-ATTR-03)"
                )));
            }
        }

        Ok(())
    }
}
