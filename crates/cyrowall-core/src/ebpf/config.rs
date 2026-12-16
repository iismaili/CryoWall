//! Bounded configuration for the optional eBPF telemetry layer (`ADR-001`, `ADR-002`, `ADR-012`).
//!
//! All optional eBPF extensions (`exec` argv summary, network `connect` metadata) default to
//! `false` and strictly carry fixed-size numeric/hashed metadata — never raw file contents,
//! raw command lines, or network payloads (`DH-01`, `DH-04`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;

/// Default compiled CO-RE eBPF ELF object path installed by Fedora packaging (Faz 13).
pub const DEFAULT_EBPF_OBJECT_PATH: &str = "/usr/lib/cyrowall/ebpf/cyrowall_telemetry.bpf.o";

/// Ring buffer capacity bounds (must be a power of two per `BPF_MAP_TYPE_RINGBUF`).
pub const MIN_EBPF_RINGBUF_BYTES: usize = 256 * 1024; // 256 KiB
pub const DEFAULT_EBPF_RINGBUF_BYTES: usize = 1024 * 1024; // 1 MiB (benchmarked default)
pub const MAX_EBPF_RINGBUF_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

/// Userspace bounded eBPF normalized event queue limits (`SR-DOS-01`).
pub const MIN_EBPF_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_EBPF_QUEUE_CAPACITY: usize = 4096;
pub const MAX_EBPF_QUEUE_CAPACITY: usize = 16_384;

/// Bounded deduplication table and monotonic collapse window (`fanotify` + `eBPF` overlap).
pub const MIN_DEDUP_WINDOW_MS: u64 = 1;
pub const DEFAULT_DEDUP_WINDOW_MS: u64 = 50;
pub const MAX_DEDUP_WINDOW_MS: u64 = 5_000;

pub const MIN_DEDUP_TABLE_CAPACITY: usize = 256;
pub const DEFAULT_DEDUP_TABLE_CAPACITY: usize = 4096;
pub const MAX_DEDUP_TABLE_CAPACITY: usize = 16_384;

/// Bounded short-lived process context cache (`fork`/`exec`/`exit` enrichment).
pub const MIN_PROCESS_CONTEXT_CACHE: usize = 256;
pub const DEFAULT_PROCESS_CONTEXT_CACHE: usize = 2048;
pub const MAX_PROCESS_CONTEXT_CACHE: usize = 16_384;

/// Maximum cgroup IDs passed to the kernel volume-filter map (`bpf/cyrowall_abi.h`).
pub const MAX_EBPF_CGROUP_FILTERS: usize = 8;

/// Maximum length of the kernel path-prefix volume filter hint (excluding NUL).
pub const MAX_EBPF_PATH_PREFIX_BYTES: usize = 15;

/// Hard cap on per-poll batch drain size.
pub const DEFAULT_EBPF_MAX_BATCH: usize = 256;
pub const MAX_EBPF_BATCH_LIMIT: usize = 4096;

/// Configuration for the optional eBPF telemetry collector (`[ebpf]` section in TOML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EbpfTelemetryConfig {
    /// Path to the prebuilt `Dual MIT/GPL` CO-RE ELF object (`ADR-002`, `ADR-009`).
    pub bpf_object_path: PathBuf,
    /// BPF ring buffer size in bytes (power of two, `256 KiB..=4 MiB`, default `1 MiB`).
    pub ringbuf_bytes: usize,
    /// Userspace bounded queue capacity for normalized eBPF events (`256..=16384`).
    pub userspace_queue_capacity: usize,
    /// Maximum records drained per poll batch (`1..=4096`).
    pub max_batch_events: usize,
    /// Monotonic deduplication window in milliseconds for `fanotify` + `eBPF` overlap (`1..=5000`).
    pub dedup_window_ms: u64,
    /// Bounded LRU capacity for event deduplication (`256..=16384`).
    pub dedup_table_capacity: usize,
    /// Bounded LRU capacity for short-lived process context cache (`256..=16384`).
    pub process_context_cache_capacity: usize,
    /// Enable optional `sys_enter_renameat2` tracepoint (default `true` when eBPF is enabled).
    pub enable_rename_hook: bool,
    /// Enable optional write-intent `sys_enter_openat2` tracepoint (default `false` to keep noise low).
    pub enable_open_write_hook: bool,
    /// Opt-in (`ADR-012`): collect bounded `argv` length + 64-bit hash on `exec` (NEVER raw argv).
    pub enable_exec_argv_summary: bool,
    /// Opt-in (`ADR-012`): collect `sa_family` + `dst_port` + `dst_ip_hash_64` on `connect` (NEVER payloads).
    pub enable_net_connect_metadata: bool,
    /// Exclude CyroWall daemon's own TGID in kernel volume filter (default `true`).
    pub exclude_self_pid: bool,
    /// Optional PID namespace inode volume filter (`None` = monitor all PID namespaces).
    pub filter_pid_ns_inum: Option<u32>,
    /// Optional cgroup v2 IDs (`<= 8`) for kernel-side volume filtering (never policy).
    pub filter_cgroup_ids: Vec<u64>,
    /// When `true` (default), `filter_cgroup_ids` acts as an exclude list; when `false`, include list.
    pub cgroup_filter_exclude_mode: bool,
    /// Optional bounded filename/path prefix volume filter (`<= 15` safe ASCII bytes).
    pub filter_path_prefix: Option<String>,
}

impl Default for EbpfTelemetryConfig {
    fn default() -> Self {
        Self {
            bpf_object_path: PathBuf::from(DEFAULT_EBPF_OBJECT_PATH),
            ringbuf_bytes: DEFAULT_EBPF_RINGBUF_BYTES,
            userspace_queue_capacity: DEFAULT_EBPF_QUEUE_CAPACITY,
            max_batch_events: DEFAULT_EBPF_MAX_BATCH,
            dedup_window_ms: DEFAULT_DEDUP_WINDOW_MS,
            dedup_table_capacity: DEFAULT_DEDUP_TABLE_CAPACITY,
            process_context_cache_capacity: DEFAULT_PROCESS_CONTEXT_CACHE,
            enable_rename_hook: true,
            enable_open_write_hook: false,
            enable_exec_argv_summary: false,
            enable_net_connect_metadata: false,
            exclude_self_pid: true,
            filter_pid_ns_inum: None,
            filter_cgroup_ids: Vec::new(),
            cgroup_filter_exclude_mode: true,
            filter_path_prefix: None,
        }
    }
}

impl EbpfTelemetryConfig {
    /// Validates all bounded resource caps, power-of-two ringbuf invariant, and safe filter inputs.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if !self.bpf_object_path.is_absolute() || self.bpf_object_path == std::path::Path::new("/")
        {
            return Err(CyroWallError::ConfigSafetyViolation(
                "ebpf.bpf_object_path must be a non-root absolute path".to_owned(),
            ));
        }

        if !(MIN_EBPF_RINGBUF_BYTES..=MAX_EBPF_RINGBUF_BYTES).contains(&self.ringbuf_bytes)
            || !self.ringbuf_bytes.is_power_of_two()
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.ringbuf_bytes must be a power of two within {MIN_EBPF_RINGBUF_BYTES}..={MAX_EBPF_RINGBUF_BYTES}"
            )));
        }

        if !(MIN_EBPF_QUEUE_CAPACITY..=MAX_EBPF_QUEUE_CAPACITY)
            .contains(&self.userspace_queue_capacity)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.userspace_queue_capacity must be {MIN_EBPF_QUEUE_CAPACITY}..={MAX_EBPF_QUEUE_CAPACITY}"
            )));
        }

        if self.max_batch_events == 0 || self.max_batch_events > MAX_EBPF_BATCH_LIMIT {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.max_batch_events must be 1..={MAX_EBPF_BATCH_LIMIT}"
            )));
        }

        if !(MIN_DEDUP_WINDOW_MS..=MAX_DEDUP_WINDOW_MS).contains(&self.dedup_window_ms) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.dedup_window_ms must be {MIN_DEDUP_WINDOW_MS}..={MAX_DEDUP_WINDOW_MS}"
            )));
        }

        if !(MIN_DEDUP_TABLE_CAPACITY..=MAX_DEDUP_TABLE_CAPACITY)
            .contains(&self.dedup_table_capacity)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.dedup_table_capacity must be {MIN_DEDUP_TABLE_CAPACITY}..={MAX_DEDUP_TABLE_CAPACITY}"
            )));
        }

        if !(MIN_PROCESS_CONTEXT_CACHE..=MAX_PROCESS_CONTEXT_CACHE)
            .contains(&self.process_context_cache_capacity)
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.process_context_cache_capacity must be {MIN_PROCESS_CONTEXT_CACHE}..={MAX_PROCESS_CONTEXT_CACHE}"
            )));
        }

        if self.filter_cgroup_ids.len() > MAX_EBPF_CGROUP_FILTERS {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.filter_cgroup_ids cannot exceed {MAX_EBPF_CGROUP_FILTERS} entries"
            )));
        }

        if let Some(ref prefix) = self.filter_path_prefix
            && (prefix.is_empty()
                || prefix.len() > MAX_EBPF_PATH_PREFIX_BYTES
                || prefix.contains('\0')
                || prefix.chars().any(|c| c.is_control() || c == '\x1b'))
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "ebpf.filter_path_prefix must be 1..={MAX_EBPF_PATH_PREFIX_BYTES} safe non-control bytes"
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ebpf_config_is_safe_and_minimal() {
        let cfg = EbpfTelemetryConfig::default();
        assert_eq!(cfg.ringbuf_bytes, DEFAULT_EBPF_RINGBUF_BYTES);
        assert!(!cfg.enable_exec_argv_summary);
        assert!(!cfg.enable_net_connect_metadata);
        assert!(!cfg.enable_open_write_hook);
        assert!(cfg.exclude_self_pid);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_non_power_of_two_ringbuf_and_oversized_filters() {
        let mut cfg = EbpfTelemetryConfig {
            ringbuf_bytes: 300_000,
            ..EbpfTelemetryConfig::default()
        };
        assert!(cfg.validate().is_err());

        cfg.ringbuf_bytes = 512 * 1024;
        cfg.filter_cgroup_ids = vec![1; MAX_EBPF_CGROUP_FILTERS + 1];
        assert!(cfg.validate().is_err());

        cfg.filter_cgroup_ids.clear();
        cfg.filter_path_prefix = Some("0123456789abcdef".to_owned()); // 16 > 15
        assert!(cfg.validate().is_err());
    }
}
