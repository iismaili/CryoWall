#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Platform adapter traits and runtime capability probes (`ADR-001`, `ADR-002`, `SR-FAIL-04`).
//!
//! Platform-specific backends (`fanotify`, `ebpf`, `btrfs`) are gated behind Cargo feature flags
//! and always expose an explicit fallback state rather than failing silently.

pub mod attribution;
pub mod btrfs;
pub mod canary_probe;
pub mod ebpf;
pub mod fanotify;

pub use attribution::LinuxProcAttributionProvider;
pub use canary_probe::LinuxFileIdentityProbe;

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::fanotify::{FanotifyRuntimeProbe, probe_fanotify_runtime};

/// Runtime status of an optional platform capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterState {
    /// Compiled in and kernel/runtime prerequisites appear available.
    Available,
    /// Compiled out at build time via Cargo feature flag.
    FeatureDisabled,
    /// Compiled in, but runtime kernel/OS prerequisites are absent; using safe fallback.
    FallbackUnavailable,
}

/// Snapshot of non-invasive runtime Linux capability checks (`SR-FAIL-04`).
///
/// Never attempts to disable SELinux, Secure Boot, or kernel lockdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlatformCapabilities {
    pub os: &'static str,
    pub arch: &'static str,
    pub btf_vmlinux_present: bool,
    pub lockdown_mode: String,
    pub fanotify_feature_compiled: bool,
    pub ebpf_feature_compiled: bool,
    pub btrfs_feature_compiled: bool,
    pub fanotify_state: AdapterState,
    pub ebpf_state: AdapterState,
    pub btrfs_state: AdapterState,
    pub fanotify_probe: FanotifyRuntimeProbe,
}

/// Probes local kernel/platform readiness using read-only `/sys` checks.
pub fn probe_platform_capabilities() -> PlatformCapabilities {
    let btf_present = Path::new("/sys/kernel/btf/vmlinux").is_file();
    let lockdown_mode = read_lockdown_mode();

    let fanotify_compiled = cfg!(feature = "fanotify");
    let ebpf_compiled = cfg!(feature = "ebpf");
    let btrfs_compiled = cfg!(feature = "btrfs");

    let fanotify_probe = probe_fanotify_runtime();

    let fanotify_state = if !fanotify_compiled {
        AdapterState::FeatureDisabled
    } else if cfg!(target_os = "linux") && fanotify_probe.notif_dfid_name_supported {
        AdapterState::Available
    } else {
        AdapterState::FallbackUnavailable
    };

    let ebpf_state = if !ebpf_compiled {
        AdapterState::FeatureDisabled
    } else if cfg!(target_os = "linux") && btf_present {
        AdapterState::Available
    } else {
        AdapterState::FallbackUnavailable
    };

    let btrfs_state = if !btrfs_compiled {
        AdapterState::FeatureDisabled
    } else if cfg!(target_os = "linux") {
        AdapterState::Available
    } else {
        AdapterState::FallbackUnavailable
    };

    PlatformCapabilities {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        btf_vmlinux_present: btf_present,
        lockdown_mode,
        fanotify_feature_compiled: fanotify_compiled,
        ebpf_feature_compiled: ebpf_compiled,
        btrfs_feature_compiled: btrfs_compiled,
        fanotify_state,
        ebpf_state,
        btrfs_state,
        fanotify_probe,
    }
}

fn read_lockdown_mode() -> String {
    match fs::read_to_string("/sys/kernel/security/lockdown") {
        Ok(raw) => raw
            .split_whitespace()
            .find(|tok| tok.starts_with('[') && tok.ends_with(']'))
            .map(|tok| tok.trim_matches(|c| c == '[' || c == ']').to_owned())
            .unwrap_or_else(|| "unknown".to_owned()),
        Err(_) => "unreadable".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_build_keeps_optional_features_disabled_and_safe() {
        let caps = probe_platform_capabilities();
        assert!(!caps.os.is_empty());
        assert!(!caps.arch.is_empty());
        if !cfg!(feature = "ebpf") {
            assert_eq!(caps.ebpf_state, AdapterState::FeatureDisabled);
        }
        if !cfg!(feature = "btrfs") {
            assert_eq!(caps.btrfs_state, AdapterState::FeatureDisabled);
        }
        if !cfg!(feature = "fanotify") {
            assert_eq!(caps.fanotify_state, AdapterState::FeatureDisabled);
        }
    }
}
