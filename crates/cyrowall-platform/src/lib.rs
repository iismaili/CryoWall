#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Platform adapter traits and runtime capability probes (`ADR-001`, `ADR-002`, `SR-FAIL-04`).
//!
//! Platform-specific backends (`fanotify`, `ebpf`, `btrfs`) are gated behind Cargo feature flags
//! and always expose an explicit fallback state rather than failing silently.

pub mod attribution;
pub mod btrfs;
pub mod canary_probe;
pub mod dbus_notify;
pub mod ebpf;
pub mod fanotify;
pub mod ipc;
pub mod llm;
pub mod response;
pub mod systemd;

pub use attribution::LinuxProcAttributionProvider;
pub use btrfs::{
    BTRFS_SUBVOLUME_ROOT_INODE, BTRFS_SUPER_MAGIC, BtrfsFallbackReason, BtrfsFallbackStub,
    BtrfsMountEntry, BtrfsRuntimeProbe, BtrfsSnapshotAdapter, FilesystemKind,
    LinuxBtrfsSnapshotBackend, PathFilesystemProbe, SimulatedBtrfsBackend, SimulatedBtrfsState,
    SnapshotReceipt, inspect_directory_bounded, linux_statfs, parse_btrfs_subvolume_list_nested,
    parse_mountinfo_btrfs_mounts, probe_btrfs_runtime, probe_filesystem_path, read_linux_boot_id,
    scan_nested_subvolumes_readonly, verify_snapshot_root_isolation,
};
pub use canary_probe::LinuxFileIdentityProbe;
pub use dbus_notify::{
    DesktopEnvironment, FreedesktopDbusTransport, NotificationBackendCapabilities,
    NotificationTransport, build_gdbus_notify_args, format_gvariant_string,
    parse_gdbus_capabilities, parse_gdbus_notify_id,
};
pub use ebpf::{
    EbpfBackend, EbpfBackendPollResult, EbpfCollector, EbpfCollectorStatus, EbpfFallbackReason,
    EbpfFallbackStub, EbpfRuntimeProbe, EbpfTelemetryAdapter, EbpfUnloadReport, KernelVersion,
    LiveEbpfBackend, ProcessCapabilitiesProbe, SimulatedEbpfBackend, VerifiedBpfElf,
    build_synthetic_bpf_elf, evaluate_compat_from_inputs, probe_ebpf_runtime,
    try_start_live_ebpf_collector, verify_bpf_elf_license_and_sections,
};
pub use ipc::{
    DEFAULT_IPC_IO_TIMEOUT, DEFAULT_IPC_RATE_LIMIT_REQUESTS, DEFAULT_IPC_RATE_LIMIT_WINDOW_SECS,
    DEFAULT_IPC_SOCKET_PATH, IpcRateLimiter, IpcRequestHandler, LinuxPolkitAuthorizer,
    LocalIpcClient, LocalIpcServer, MAX_TRACKED_IPC_UIDS, PeerCredentials, PolkitAuthDecision,
    PolkitAuthorizer, SocketAccessPolicy, StaticPolkitAuthorizer, current_effective_uid,
    extract_peer_credentials, read_framed_ipc, verify_socket_endpoint, verify_socket_parent_dir,
    write_framed_ipc,
};
pub use llm::{
    LocalLlmRuntimeProbe, MAX_RAW_LLM_STDERR_BYTES, MAX_RAW_LLM_STDOUT_BYTES,
    OfflineSubprocessLlmBackend, probe_local_llm_runtime,
};
pub use response::{
    LinuxProcessControlOps, ParsedLiveProcStat, ParsedLiveProcStatus, parse_live_proc_stat,
    parse_live_proc_status,
};
pub use systemd::{
    ProcessNetworkSocketAudit, SdNotifyClient, SelinuxRuntimeMode, audit_process_inet_sockets,
    install_shutdown_signal_handlers, probe_selinux_from_root, probe_selinux_runtime_mode,
    reset_shutdown_flag, shutdown_requested,
};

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
    pub selinux_mode: String,
    pub fanotify_feature_compiled: bool,
    pub ebpf_feature_compiled: bool,
    pub btrfs_feature_compiled: bool,
    pub fanotify_state: AdapterState,
    pub ebpf_state: AdapterState,
    pub btrfs_state: AdapterState,
    pub pidfd_supported: bool,
    pub fanotify_probe: FanotifyRuntimeProbe,
    pub ebpf_probe: EbpfRuntimeProbe,
    pub btrfs_probe: BtrfsRuntimeProbe,
}

/// Probes local kernel/platform readiness using read-only `/sys` checks.
pub fn probe_platform_capabilities() -> PlatformCapabilities {
    let btf_present = Path::new("/sys/kernel/btf/vmlinux").is_file();
    let lockdown_mode = read_lockdown_mode();
    let selinux_mode = probe_selinux_runtime_mode().as_str().to_owned();

    let fanotify_compiled = cfg!(feature = "fanotify");
    let ebpf_compiled = cfg!(feature = "ebpf");
    let btrfs_compiled = cfg!(feature = "btrfs");

    let fanotify_probe = probe_fanotify_runtime();
    let ebpf_probe = probe_ebpf_runtime();
    let btrfs_probe = probe_btrfs_runtime();

    let fanotify_state = if !fanotify_compiled {
        AdapterState::FeatureDisabled
    } else if cfg!(target_os = "linux") && fanotify_probe.notif_dfid_name_supported {
        AdapterState::Available
    } else {
        AdapterState::FallbackUnavailable
    };

    let ebpf_state = if !ebpf_compiled {
        AdapterState::FeatureDisabled
    } else if cfg!(target_os = "linux") && ebpf_probe.ready_for_load {
        AdapterState::Available
    } else {
        AdapterState::FallbackUnavailable
    };

    let btrfs_state = if !btrfs_compiled {
        AdapterState::FeatureDisabled
    } else if cfg!(target_os = "linux") && btrfs_probe.ready_for_snapshots {
        AdapterState::Available
    } else {
        AdapterState::FallbackUnavailable
    };

    PlatformCapabilities {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        btf_vmlinux_present: btf_present,
        lockdown_mode,
        selinux_mode,
        fanotify_feature_compiled: fanotify_compiled,
        ebpf_feature_compiled: ebpf_compiled,
        btrfs_feature_compiled: btrfs_compiled,
        fanotify_state,
        ebpf_state,
        btrfs_state,
        pidfd_supported: LinuxProcessControlOps::probe_pidfd_runtime(),
        fanotify_probe,
        ebpf_probe,
        btrfs_probe,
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
