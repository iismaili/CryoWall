//! Linux `fanotify` file-event collection module (`ADR-001`, `ADR-004`, `ADR-008`, Faz 04).
//!
//! Architecture:
//! - [`NotificationEventStream`]: strictly asynchronous, non-blocking observation stream
//!   (`FAN_CLASS_NOTIF`). Guaranteed never to block user file I/O in `OBSERVE`/`ALERT_ONLY`.
//! - [`PermissionEventGate`]: completely separate opt-in synchronous decision interface
//!   enforcing hard response deadlines (`<= 50 ms`), concurrency bounds, fail-open (`FAN_ALLOW`),
//!   and circuit-breaker fallback.
//! - [`parser`]: 100% safe, zero-`unsafe` binary decoder for kernel `fanotify` event buffers.
//! - [`path_guard`]: untrusted path/symlink/traversal validator enforcing user-selected roots.
//! - [`process_cache`]: bounded LRU/TTL process identity cache with PID-reuse & namespace detection.
//! - [`failsafe`]: ADR-004/ADR-008 overflow downgrade, privilege fallback, and restart state machine.

pub mod failsafe;
pub mod parser;
pub mod path_guard;
pub mod permission;
pub mod process_cache;

#[cfg(all(target_os = "linux", feature = "fanotify"))]
pub mod adapter;
#[cfg(all(target_os = "linux", feature = "fanotify"))]
pub mod sys;

use std::path::PathBuf;

use cyrowall_core::{
    CyroWallConfig, CyroWallError, DEFAULT_MAX_BATCH_EVENTS, DEFAULT_READ_BUFFER_BYTES,
    OperationMode, ProtectedRootConfig,
};
use cyrowall_events::{EventEnvelope, ServiceHealth};
use serde::Serialize;

#[cfg(all(target_os = "linux", feature = "fanotify"))]
pub use adapter::LinuxFanotifyObserver;
pub use failsafe::{DegradedReason, FailSafeController};
pub use parser::{
    ALL_PERMISSION_MASK, CURATED_NOTIFY_MASK_FILESYSTEM, CURATED_NOTIFY_MASK_INODE,
    FAN_ACCESS_PERM, FAN_CLOSE_WRITE, FAN_CREATE, FAN_DELETE, FAN_EVENT_ON_CHILD, FAN_MODIFY,
    FAN_MOVED_FROM, FAN_MOVED_TO, FAN_ONDIR, FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FAN_Q_OVERFLOW,
    ParseBatchResult, ParsedFanotifyRecord, ParsedFidInfo, ParsedPidfd, contains_permission_bit,
    decode_event_kinds, encode_synthetic_record, parse_event_buffer, sanitize_notify_mask,
};
pub use path_guard::{CanonicalProtectedRoot, ExclusionReason, PathGuardOutcome, ProtectedScope};
pub use permission::{
    FailOpenReason, GuardedPermissionGate, PermissionDecision, PermissionEventGate,
    PermissionRequest,
};
pub use process_cache::{
    ProcProcessSnapshot, ProcessCacheStats, ProcessIdentityCache, ProcessInspector,
    ProcfsProcessInspector, classify_namespace, parse_proc_stat, parse_proc_status,
};

/// Active kernel mark granularity for protected roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkScope {
    /// Privileged `FAN_MARK_FILESYSTEM` (recursive across subdirectories & bind mounts).
    Filesystem,
    /// Fallback `FAN_MARK_INODE | FAN_MARK_ONLYDIR` (non-recursive; explicitly surfaced).
    InodeDirectory,
}

/// Active ignore-mask strategy for early volume reduction (`ADR-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreMarkMode {
    FanMarkIgnoreSurv,
    LegacyIgnoredMask,
    UserspaceOnly,
}

/// Runtime non-invasive `fanotify` capability probe summary (`cyrowalld --probe` / `cyrowallctl probe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FanotifyRuntimeProbe {
    pub compiled_in: bool,
    pub notif_dfid_name_supported: bool,
    pub report_pidfd_supported: bool,
    pub permission_class_supported: bool,
}

/// Probes local Linux `fanotify` readiness without modifying system or security settings.
pub fn probe_fanotify_runtime() -> FanotifyRuntimeProbe {
    #[cfg(all(target_os = "linux", feature = "fanotify"))]
    {
        let p = sys::probe_fanotify_init_flags();
        FanotifyRuntimeProbe {
            compiled_in: true,
            notif_dfid_name_supported: p.notif_dfid_name_ok,
            report_pidfd_supported: p.report_pidfd_ok,
            permission_class_supported: p.permission_class_ok,
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "fanotify")))]
    {
        FanotifyRuntimeProbe {
            compiled_in: false,
            notif_dfid_name_supported: false,
            report_pidfd_supported: false,
            permission_class_supported: false,
        }
    }
}

/// Configuration for initializing a [`NotificationEventStream`] observer.
#[derive(Debug, Clone)]
pub struct FanotifyAdapterConfig {
    pub mode: OperationMode,
    pub protected_roots: Vec<ProtectedRootConfig>,
    pub excluded_paths: Vec<PathBuf>,
    pub event_queue_capacity: usize,
    pub max_tracked_processes: usize,
    pub window_secs: u64,
    pub read_buffer_bytes: usize,
    pub max_batch_events: usize,
    pub prefer_pidfd: bool,
    pub prefer_filesystem_mark: bool,
    pub restarted_from_previous_session: bool,
}

impl FanotifyAdapterConfig {
    /// Derives adapter settings from a validated [`CyroWallConfig`].
    pub fn from_cyrowall_config(config: &CyroWallConfig) -> Result<Self, CyroWallError> {
        config.validate()?;
        Ok(Self {
            mode: config.mode,
            protected_roots: config.protected_roots.clone(),
            excluded_paths: config.excluded_paths.clone(),
            event_queue_capacity: config.queues.event_queue_capacity,
            max_tracked_processes: config.queues.max_tracked_processes,
            window_secs: config.queues.window_secs,
            read_buffer_bytes: config.queues.read_buffer_bytes,
            max_batch_events: config.queues.max_batch_events,
            prefer_pidfd: true,
            prefer_filesystem_mark: true,
            restarted_from_previous_session: false,
        })
    }

    /// Convenience builder for isolated sandbox tests (observe-only by default).
    pub fn for_sandbox(
        mode: OperationMode,
        protected_roots: Vec<ProtectedRootConfig>,
        excluded_paths: Vec<PathBuf>,
    ) -> Self {
        Self {
            mode,
            protected_roots,
            excluded_paths,
            event_queue_capacity: 4096,
            max_tracked_processes: 2048,
            window_secs: 30,
            read_buffer_bytes: DEFAULT_READ_BUFFER_BYTES,
            max_batch_events: DEFAULT_MAX_BATCH_EVENTS,
            prefer_pidfd: true,
            prefer_filesystem_mark: true,
            restarted_from_previous_session: false,
        }
    }
}

/// Monotonic counters exposing every drop, overflow, exclusion, and rejection transparently.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FanotifyCounters {
    pub raw_records_read: u64,
    pub normalized_events_emitted: u64,
    pub kernel_overflow_events: u64,
    pub userspace_dropped_events: u64,
    pub ignore_excluded_events: u64,
    pub outside_scope_filtered: u64,
    pub unsafe_path_rejected: u64,
    pub parse_errors: u64,
}

/// Serializable health snapshot surfaced to `cyrowalld`, `cyrowallctl`, and structured logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FanotifyHealthSnapshot {
    pub configured_mode: OperationMode,
    pub effective_mode: OperationMode,
    pub health: ServiceHealth,
    pub mark_scope: MarkScope,
    pub pidfd_enabled: bool,
    pub dfid_name_enabled: bool,
    pub ignore_mark_mode: IgnoreMarkMode,
    pub ignore_marks_installed: usize,
    pub counters: FanotifyCounters,
    pub degraded_reasons: Vec<String>,
    pub queue_len: usize,
    pub queue_capacity: usize,
    pub process_cache_len: usize,
}

/// Contract implemented by the Linux `fanotify` observer backend.
pub trait FanotifyObserver {
    /// Returns true if permission-gating marks are active.
    ///
    /// Must always return `false` in `OFF`, `OBSERVE`, and `ALERT_ONLY` modes (`SR-FAIL-01`).
    fn permission_gating_active(&self) -> bool;

    /// Returns cumulative kernel + user-space queue overflow drop count.
    fn dropped_events(&self) -> u64;
}

/// Asynchronous, strictly non-blocking filesystem notification stream (`ADR-001`, `ADR-008`).
///
/// Separate from [`PermissionEventGate`] so observation paths can never block file I/O.
pub trait NotificationEventStream: FanotifyObserver {
    /// Polls up to `timeout_ms` and drains a bounded batch into the internal ring queue.
    fn poll_batch(&mut self, timeout_ms: u32) -> Result<usize, CyroWallError>;

    /// Pops the oldest normalized [`EventEnvelope`] in O(1).
    fn pop_event(&mut self) -> Option<EventEnvelope>;

    /// Current health state (`Healthy`, `Degraded`, `ObserveFallback`).
    fn health(&self) -> ServiceHealth;

    /// Current monotonic telemetry and visibility counters.
    fn counters(&self) -> FanotifyCounters;
}

/// Compile-time/runtime fallback placeholder when built without `--features fanotify`.
#[derive(Debug, Default)]
pub struct FanotifyStub {
    mode: OperationMode,
}

impl FanotifyStub {
    pub fn new(mode: OperationMode) -> Result<Self, CyroWallError> {
        if !cfg!(feature = "fanotify") {
            return Err(CyroWallError::PlatformFeatureFallback(
                "fanotify feature not compiled in this build".to_owned(),
            ));
        }
        Ok(Self { mode })
    }

    pub const fn mode(&self) -> OperationMode {
        self.mode
    }
}

impl FanotifyObserver for FanotifyStub {
    fn permission_gating_active(&self) -> bool {
        // Never allow blocking permission marks in non-blocking modes (SR-FAIL-01).
        false
    }

    fn dropped_events(&self) -> u64 {
        0
    }
}
