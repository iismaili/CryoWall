//! Bounded configuration schema for the optional local LLM incident explainer (`Faz 11`, `SR-LLM-01..03`).
//!
//! Safety invariants:
//! - Strictly opt-in (`[optional_features] local_llm_explainer = false` by default).
//! - Only offline local CLI runtimes (`llama-cli` / custom offline CLI) are supported;
//!   zero HTTP clients, zero cloud endpoints, zero remote model downloads.
//! - Token caps (`<= 1024` input, `<= 256` output), timeout (`<= 15 s`), memory cap,
//!   bounded cache (`<= 64`), and rate limits are validated before activation.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;

/// Hard upper limit on input tokens per incident explanation (`SUCCESS_METRICS.md` §3.2).
pub const MAX_LLM_INPUT_TOKENS_CAP: u16 = 1024;
pub const MIN_LLM_INPUT_TOKENS_FLOOR: u16 = 128;
pub const DEFAULT_LLM_MAX_INPUT_TOKENS: u16 = 1024;

/// Hard upper limit on output tokens per incident explanation (`SUCCESS_METRICS.md` §3.2).
pub const MAX_LLM_OUTPUT_TOKENS_CAP: u16 = 256;
pub const MIN_LLM_OUTPUT_TOKENS_FLOOR: u16 = 32;
pub const DEFAULT_LLM_MAX_OUTPUT_TOKENS: u16 = 256;

/// Mandatory execution timeout bounds in milliseconds (`SR-LLM-03`).
pub const MIN_LLM_TIMEOUT_MS: u64 = 500;
pub const DEFAULT_LLM_TIMEOUT_MS: u64 = 5_000;
pub const MAX_LLM_TIMEOUT_MS: u64 = 15_000;

/// Memory cap bounds for the unprivileged local LLM child process (MiB).
pub const MIN_LLM_MEMORY_MIB: u32 = 256;
pub const DEFAULT_LLM_MEMORY_MIB: u32 = 2_048;
pub const MAX_LLM_MEMORY_MIB: u32 = 8_192;

/// Thread cap bounds to prevent starving the desktop or detection daemon.
pub const MIN_LLM_THREADS: u8 = 1;
pub const DEFAULT_LLM_THREADS: u8 = 2;
pub const MAX_LLM_THREADS: u8 = 8;

/// Hard cap on in-memory explanation cache entries keyed by incident digest hash.
pub const DEFAULT_LLM_CACHE_CAPACITY: usize = 64;
pub const MAX_LLM_CACHE_CAPACITY: usize = 64;

/// Rate-limit bounds for on-demand LLM calls.
pub const DEFAULT_LLM_RATE_LIMIT_CALLS: u16 = 4;
pub const MAX_LLM_RATE_LIMIT_CALLS: u16 = 10;
pub const MIN_LLM_RATE_LIMIT_WINDOW_SECS: u64 = 10;
pub const DEFAULT_LLM_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const MAX_LLM_RATE_LIMIT_WINDOW_SECS: u64 = 300;

/// Supported strictly-offline local CLI runtimes (`ADR-014`).
///
/// Networked HTTP APIs and cloud SDKs are intentionally absent from this enum.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalLlmRuntimeKind {
    /// Local `llama.cpp` `llama-cli` executable with a local `.gguf` file (`MIT` license).
    #[default]
    LlamaCli,
    /// User-supplied offline local CLI wrapper reading structured prompt on stdin and writing plain text to stdout.
    CustomLocalCli,
}

/// Configuration for the optional, on-demand, offline local LLM explainer (`[llm]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LocalLlmConfig {
    /// Local offline CLI runtime adapter kind.
    pub runtime: LocalLlmRuntimeKind,
    /// Absolute path to local runtime binary (e.g. `/usr/bin/llama-cli`). Required only when opt-in enabled.
    pub binary_path: Option<PathBuf>,
    /// Absolute path to local model weight file (e.g. `/var/lib/models/qwen2.5-1.5b-instruct-q4_k_m.gguf`).
    pub model_path: Option<PathBuf>,
    /// Fixed input token cap per incident (`128..=1024`).
    pub max_input_tokens: u16,
    /// Fixed output token cap per incident (`32..=256`).
    pub max_output_tokens: u16,
    /// Wall-clock deadline per invocation (`500..=15000` ms).
    pub timeout_ms: u64,
    /// Virtual/address-space memory cap hint for child process (`256..=8192` MiB).
    pub max_memory_mib: u32,
    /// CPU thread ceiling for child process (`1..=8`).
    pub max_threads: u8,
    /// Maximum cached explanations in memory (`1..=64`).
    pub cache_capacity: usize,
    /// Maximum LLM invocations allowed within `rate_limit_window_secs` (`1..=10`).
    pub rate_limit_max_calls: u16,
    /// Monotonic sliding window for rate limiting (`10..=300` s).
    pub rate_limit_window_secs: u64,
    /// Require Linux `unshare -r -n` empty network-namespace isolation around the child process.
    /// Defaults to `true` (fail-closed to deterministic fallback if unavailable).
    pub require_netns_isolation: bool,
}

impl Default for LocalLlmConfig {
    fn default() -> Self {
        Self {
            runtime: LocalLlmRuntimeKind::LlamaCli,
            binary_path: None,
            model_path: None,
            max_input_tokens: DEFAULT_LLM_MAX_INPUT_TOKENS,
            max_output_tokens: DEFAULT_LLM_MAX_OUTPUT_TOKENS,
            timeout_ms: DEFAULT_LLM_TIMEOUT_MS,
            max_memory_mib: DEFAULT_LLM_MEMORY_MIB,
            max_threads: DEFAULT_LLM_THREADS,
            cache_capacity: DEFAULT_LLM_CACHE_CAPACITY,
            rate_limit_max_calls: DEFAULT_LLM_RATE_LIMIT_CALLS,
            rate_limit_window_secs: DEFAULT_LLM_RATE_LIMIT_WINDOW_SECS,
            require_netns_isolation: true,
        }
    }
}

impl LocalLlmConfig {
    /// Validates all token, timeout, memory, cache, rate-limit, and offline path bounds.
    pub fn validate(&self, feature_enabled: bool) -> Result<(), CyroWallError> {
        if !(MIN_LLM_INPUT_TOKENS_FLOOR..=MAX_LLM_INPUT_TOKENS_CAP).contains(&self.max_input_tokens)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.max_input_tokens must be {MIN_LLM_INPUT_TOKENS_FLOOR}..={MAX_LLM_INPUT_TOKENS_CAP}"
            )));
        }

        if !(MIN_LLM_OUTPUT_TOKENS_FLOOR..=MAX_LLM_OUTPUT_TOKENS_CAP)
            .contains(&self.max_output_tokens)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.max_output_tokens must be {MIN_LLM_OUTPUT_TOKENS_FLOOR}..={MAX_LLM_OUTPUT_TOKENS_CAP}"
            )));
        }

        if !(MIN_LLM_TIMEOUT_MS..=MAX_LLM_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.timeout_ms must be {MIN_LLM_TIMEOUT_MS}..={MAX_LLM_TIMEOUT_MS}"
            )));
        }

        if !(MIN_LLM_MEMORY_MIB..=MAX_LLM_MEMORY_MIB).contains(&self.max_memory_mib) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.max_memory_mib must be {MIN_LLM_MEMORY_MIB}..={MAX_LLM_MEMORY_MIB}"
            )));
        }

        if !(MIN_LLM_THREADS..=MAX_LLM_THREADS).contains(&self.max_threads) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.max_threads must be {MIN_LLM_THREADS}..={MAX_LLM_THREADS}"
            )));
        }

        if self.cache_capacity == 0 || self.cache_capacity > MAX_LLM_CACHE_CAPACITY {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.cache_capacity must be 1..={MAX_LLM_CACHE_CAPACITY}"
            )));
        }

        if self.rate_limit_max_calls == 0 || self.rate_limit_max_calls > MAX_LLM_RATE_LIMIT_CALLS {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.rate_limit_max_calls must be 1..={MAX_LLM_RATE_LIMIT_CALLS}"
            )));
        }

        if !(MIN_LLM_RATE_LIMIT_WINDOW_SECS..=MAX_LLM_RATE_LIMIT_WINDOW_SECS)
            .contains(&self.rate_limit_window_secs)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "llm.rate_limit_window_secs must be {MIN_LLM_RATE_LIMIT_WINDOW_SECS}..={MAX_LLM_RATE_LIMIT_WINDOW_SECS}"
            )));
        }

        if let Some(ref bin) = self.binary_path {
            validate_offline_local_path(bin, "llm.binary_path")?;
        }
        if let Some(ref model) = self.model_path {
            validate_offline_local_path(model, "llm.model_path")?;
        }

        if feature_enabled {
            if self.binary_path.is_none() {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "optional_features.local_llm_explainer = true requires a local absolute `llm.binary_path`"
                        .to_owned(),
                ));
            }
            if self.model_path.is_none() {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "optional_features.local_llm_explainer = true requires a local absolute `llm.model_path`"
                        .to_owned(),
                ));
            }
        }

        Ok(())
    }
}

/// Validates that a configured binary or model path is strictly a clean, non-root, offline local path.
pub fn validate_offline_local_path(path: &Path, field: &str) -> Result<(), CyroWallError> {
    let raw = path.to_string_lossy();
    let lower = raw.to_ascii_lowercase();
    if raw.is_empty()
        || raw.len() > 512
        || raw.contains('\0')
        || raw.chars().any(|c| c.is_control() || c == '\x1b')
    {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "{field} must be 1..=512 safe non-control characters"
        )));
    }
    for forbidden_scheme in ["http://", "https://", "ftp://", "ssh://", "hf://", "s3://"] {
        if lower.contains(forbidden_scheme) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "{field} must be a local filesystem path; remote URI '{forbidden_scheme}' is forbidden (SR-LLM-02)"
            )));
        }
    }
    if !path.is_absolute() || path == Path::new("/") {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "{field} must be a non-root absolute local path"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "{field} must not contain parent-directory traversal (`..`)"
        )));
    }
    for forbidden_prefix in ["/proc", "/sys", "/dev"] {
        if path.starts_with(forbidden_prefix) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "{field} cannot reference pseudo-filesystem `{forbidden_prefix}`"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_llm_config_valid_when_feature_disabled() {
        let cfg = LocalLlmConfig::default();
        assert!(cfg.validate(false).is_ok());
        assert!(cfg.require_netns_isolation);
        assert_eq!(cfg.max_input_tokens, 1024);
        assert_eq!(cfg.max_output_tokens, 256);
    }

    #[test]
    fn enabled_llm_requires_local_paths_and_rejects_urls() {
        let mut cfg = LocalLlmConfig::default();
        assert!(cfg.validate(true).is_err());

        cfg.binary_path = Some(PathBuf::from("/usr/bin/llama-cli"));
        cfg.model_path = Some(PathBuf::from("https://example.com/model.gguf"));
        assert!(cfg.validate(true).is_err());

        cfg.model_path = Some(PathBuf::from("/opt/models/qwen2.5-1.5b.gguf"));
        assert!(cfg.validate(true).is_ok());
    }

    #[test]
    fn rejects_token_budget_above_hard_cap() {
        let cfg = LocalLlmConfig {
            max_input_tokens: 2048,
            ..LocalLlmConfig::default()
        };
        assert!(cfg.validate(false).is_err());

        let cfg2 = LocalLlmConfig {
            max_output_tokens: 512,
            ..LocalLlmConfig::default()
        };
        assert!(cfg2.validate(false).is_err());
    }
}
