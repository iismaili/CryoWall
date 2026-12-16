//! Optional eBPF telemetry-only collector (`ADR-001`, `ADR-002`, `ADR-009`, `ADR-012`).
//!
//! Architecture & safety invariants:
//! - Strictly telemetry-only: eBPF never signals processes, mutates files, or blocks I/O.
//! - Core protection (`fanotify`) works without eBPF; any missing kernel feature, lockdown
//!   restriction, missing capability, invalid license, or verifier error produces a visible
//!   diagnostic and falls back cleanly to `fanotify`-only mode (`SR-FAIL-04`).
//! - Ring-buffer drops and userspace queue drops are explicitly counted and surfaced.

pub mod compat;
pub mod elf_verify;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub mod libbpf_loader;

use std::collections::VecDeque;

use cyrowall_core::{
    CyroWallError, EBPF_CFG_ENABLE_EXEC_ARGV, EBPF_CFG_ENABLE_NET_CONNECT,
    EBPF_CFG_ENABLE_OPEN_WRITE, EBPF_CFG_ENABLE_RENAME, EBPF_CFG_EXCLUDE_CGROUPS,
    EBPF_RECORD_SIZE_V1, EbpfEventKind, EbpfPipelineHealth, EbpfProcessContext,
    EbpfTelemetryConfig, EbpfTelemetryPipeline, EbpfVolumeFilterConfig, NormalizedEbpfEvent,
    RawEbpfRecordV1,
};
use cyrowall_events::FileEvent;
use serde::{Deserialize, Serialize};

pub use compat::{
    EbpfFallbackReason, EbpfRuntimeProbe, KernelVersion, MIN_EBPF_KERNEL_MAJOR,
    MIN_EBPF_KERNEL_MINOR, ProcessCapabilitiesProbe, RawCompatInputs, evaluate_compat_from_inputs,
    parse_cap_eff_from_proc_status, parse_kernel_release, probe_ebpf_runtime,
};
pub use elf_verify::{
    MAX_BPF_ELF_BYTES, REQUIRED_ADR009_LICENSE, VerifiedBpfElf, build_synthetic_bpf_elf,
    verify_bpf_elf_license_and_sections,
};

/// Contract implemented by the optional `libbpf CO-RE` telemetry adapter (kept compatible
/// with Faz 03 trait surface).
pub trait EbpfTelemetryAdapter {
    /// Returns true when the ring-buffer consumer is attached and active.
    fn is_attached(&self) -> bool;

    /// Returns cumulative ring-buffer + userspace drop counter (never hidden — `SR-FAIL-04`).
    fn ringbuf_dropped_events(&self) -> u64;
}

/// Safe fallback adapter used when `ebpf` feature is disabled or kernel BTF/caps are unavailable.
#[derive(Debug, Default)]
pub struct EbpfFallbackStub;

impl EbpfFallbackStub {
    pub fn try_initialize() -> Result<Self, CyroWallError> {
        if !cfg!(feature = "ebpf") {
            return Err(CyroWallError::PlatformFeatureFallback(
                "eBPF telemetry feature disabled; falling back to fanotify-only mode".to_owned(),
            ));
        }
        Ok(Self)
    }
}

impl EbpfTelemetryAdapter for EbpfFallbackStub {
    fn is_attached(&self) -> bool {
        false
    }

    fn ringbuf_dropped_events(&self) -> u64 {
        0
    }
}

/// Raw batch drained from an eBPF backend ring buffer.
#[derive(Debug, Default)]
pub struct EbpfBackendPollResult {
    pub records: Vec<Vec<u8>>,
    pub kernel_drops_total: u64,
    pub kernel_filtered_total: u64,
    pub poll_error_errno: Option<i32>,
}

/// Low-level ringbuf/lifecycle backend implemented by both live `LibbpfCoreBackend` and
/// deterministic [`SimulatedEbpfBackend`].
pub trait EbpfBackend {
    fn poll_raw_records(&mut self, timeout_ms: u32) -> EbpfBackendPollResult;
    fn attached_hooks(&self) -> &[String];
    fn skipped_optional_hooks(&self) -> &[String];
    fn verified_license(&self) -> &str;
    fn detach_and_unload(&mut self);
}

/// Deterministic in-memory ring-buffer simulator mirroring kernel-side capacity, volume filters,
/// and per-CPU drop accounting for isolated unit tests and on/off benchmarks.
#[derive(Debug)]
pub struct SimulatedEbpfBackend {
    ringbuf_bytes: usize,
    ringbuf_used_bytes: usize,
    pending: VecDeque<Vec<u8>>,
    filter_cfg: EbpfVolumeFilterConfig,
    kernel_drops_total: u64,
    kernel_filtered_total: u64,
    attached_hooks: Vec<String>,
    skipped_optional_hooks: Vec<String>,
    license: String,
    attached: bool,
}

impl SimulatedEbpfBackend {
    /// Creates a simulated ring-buffer backend matching `config` bounds and volume filters.
    pub fn new(config: &EbpfTelemetryConfig, self_tgid: u32) -> Result<Self, CyroWallError> {
        config.validate()?;
        let mut hooks = vec![
            "handle_sched_process_fork".to_owned(),
            "handle_sched_process_exec".to_owned(),
            "handle_sched_process_exit".to_owned(),
        ];
        if config.enable_rename_hook {
            hooks.push("handle_sys_enter_renameat2".to_owned());
        }
        if config.enable_open_write_hook {
            hooks.push("handle_sys_enter_openat2".to_owned());
        }
        if config.enable_net_connect_metadata {
            hooks.push("handle_sys_enter_connect".to_owned());
        }

        Ok(Self {
            ringbuf_bytes: config.ringbuf_bytes,
            ringbuf_used_bytes: 0,
            pending: VecDeque::new(),
            filter_cfg: EbpfVolumeFilterConfig::from_config(config, self_tgid),
            kernel_drops_total: 0,
            kernel_filtered_total: 0,
            attached_hooks: hooks,
            skipped_optional_hooks: Vec::new(),
            license: REQUIRED_ADR009_LICENSE.to_owned(),
            attached: true,
        })
    }

    /// Simulates kernel-side hook execution: applies kernel volume filters (`exclude_self_tgid`,
    /// `pid_ns_inum`, `cgroup_ids`, `path_prefix`, hook toggles) and bounded `BPF_MAP_TYPE_RINGBUF`
    /// reservation (incrementing `kernel_drops_total` when full).
    pub fn push_kernel_record(&mut self, rec: &RawEbpfRecordV1) -> bool {
        if !self.attached {
            return false;
        }
        let kind = EbpfEventKind::from_raw(rec.kind);
        match kind {
            Some(EbpfEventKind::FileRename)
                if (self.filter_cfg.enable_flags & EBPF_CFG_ENABLE_RENAME) == 0 =>
            {
                return false;
            }
            Some(EbpfEventKind::FileOpenWrite)
                if (self.filter_cfg.enable_flags & EBPF_CFG_ENABLE_OPEN_WRITE) == 0 =>
            {
                return false;
            }
            Some(EbpfEventKind::NetConnect)
                if (self.filter_cfg.enable_flags & EBPF_CFG_ENABLE_NET_CONNECT) == 0 =>
            {
                return false;
            }
            _ => {}
        }

        // Mirror kernel-side volume filters (`bpf/cyrowall_telemetry.bpf.c::should_filter_out`).
        if self.filter_cfg.exclude_self_tgid != 0 && rec.tgid == self.filter_cfg.exclude_self_tgid {
            self.kernel_filtered_total = self.kernel_filtered_total.saturating_add(1);
            return false;
        }
        if self.filter_cfg.filter_pid_ns_inum != 0
            && rec.pid_ns_inum != self.filter_cfg.filter_pid_ns_inum
        {
            self.kernel_filtered_total = self.kernel_filtered_total.saturating_add(1);
            return false;
        }
        if self.filter_cfg.cgroup_filter_count > 0 {
            let count = (self.filter_cfg.cgroup_filter_count as usize).min(8);
            let matched = self.filter_cfg.cgroup_ids[..count].contains(&rec.cgroup_id);
            let exclude_mode = (self.filter_cfg.enable_flags & EBPF_CFG_EXCLUDE_CGROUPS) != 0;
            if (exclude_mode && matched) || (!exclude_mode && !matched) {
                self.kernel_filtered_total = self.kernel_filtered_total.saturating_add(1);
                return false;
            }
        }
        if self.filter_cfg.path_prefix_len > 0
            && matches!(
                kind,
                Some(EbpfEventKind::FileRename | EbpfEventKind::FileOpenWrite)
            )
        {
            let plen = (self.filter_cfg.path_prefix_len as usize).min(15);
            if rec.path_hint[..plen] != self.filter_cfg.path_prefix[..plen] {
                self.kernel_filtered_total = self.kernel_filtered_total.saturating_add(1);
                return false;
            }
        }

        let mut adjusted = *rec;
        if kind == Some(EbpfEventKind::ProcessExec)
            && (self.filter_cfg.enable_flags & EBPF_CFG_ENABLE_EXEC_ARGV) == 0
        {
            adjusted.flags &= !cyrowall_core::EBPF_FLAG_ARGV_SUMMARY_PRESENT;
            adjusted.aux_u64_a = 0;
            adjusted.aux_u32_a = 0;
            adjusted.aux_u32_b = 0;
        }

        // Kernel BPF_MAP_TYPE_RINGBUF adds an 8-byte record header per sample (rounded to 8 B).
        let sample_slot_bytes = EBPF_RECORD_SIZE_V1 + 8;
        if self.ringbuf_used_bytes.saturating_add(sample_slot_bytes) > self.ringbuf_bytes {
            self.kernel_drops_total = self.kernel_drops_total.saturating_add(1);
            return false;
        }
        self.ringbuf_used_bytes = self.ringbuf_used_bytes.saturating_add(sample_slot_bytes);
        self.pending.push_back(adjusted.to_le_bytes().to_vec());
        true
    }

    /// Injects raw unvalidated bytes directly into the simulated ring buffer (for fuzz/corruption tests).
    pub fn push_raw_bytes(&mut self, raw: Vec<u8>) {
        self.pending.push_back(raw);
    }

    pub const fn kernel_drops_total(&self) -> u64 {
        self.kernel_drops_total
    }

    pub const fn kernel_filtered_total(&self) -> u64 {
        self.kernel_filtered_total
    }

    pub const fn is_attached(&self) -> bool {
        self.attached
    }
}

impl EbpfBackend for SimulatedEbpfBackend {
    fn poll_raw_records(&mut self, _timeout_ms: u32) -> EbpfBackendPollResult {
        let mut records = Vec::with_capacity(self.pending.len().min(256));
        let sample_slot_bytes = EBPF_RECORD_SIZE_V1 + 8;
        for _ in 0..256 {
            let Some(item) = self.pending.pop_front() else {
                break;
            };
            self.ringbuf_used_bytes = self.ringbuf_used_bytes.saturating_sub(sample_slot_bytes);
            records.push(item);
        }
        EbpfBackendPollResult {
            records,
            kernel_drops_total: self.kernel_drops_total,
            kernel_filtered_total: self.kernel_filtered_total,
            poll_error_errno: None,
        }
    }

    fn attached_hooks(&self) -> &[String] {
        &self.attached_hooks
    }

    fn skipped_optional_hooks(&self) -> &[String] {
        &self.skipped_optional_hooks
    }

    fn verified_license(&self) -> &str {
        &self.license
    }

    fn detach_and_unload(&mut self) {
        self.attached = false;
        self.attached_hooks.clear();
        self.pending.clear();
        self.ringbuf_used_bytes = 0;
    }
}

/// Complete operator-visible status snapshot of the optional eBPF collector (`SR-FAIL-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfCollectorStatus {
    pub enabled_by_config: bool,
    pub attached: bool,
    pub fallback_to_fanotify_only: bool,
    pub fallback_reason: Option<EbpfFallbackReason>,
    pub diagnostic_message: String,
    pub verified_license: Option<String>,
    pub ringbuf_bytes: usize,
    pub attached_hooks: Vec<String>,
    pub skipped_optional_hooks: Vec<String>,
    pub pipeline_health: EbpfPipelineHealth,
    pub runtime_probe: EbpfRuntimeProbe,
}

/// Report returned upon graceful detach & unload of an attached eBPF collector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfUnloadReport {
    pub was_attached: bool,
    pub detached_hooks_count: usize,
    pub final_pipeline_health: EbpfPipelineHealth,
}

/// High-level optional eBPF telemetry collector wrapping a pluggable [`EbpfBackend`] and
/// [`EbpfTelemetryPipeline`].
pub struct EbpfCollector<B: EbpfBackend> {
    enabled_by_config: bool,
    ringbuf_bytes: usize,
    backend: Option<B>,
    pipeline: EbpfTelemetryPipeline,
    fallback_reason: Option<EbpfFallbackReason>,
    runtime_probe: EbpfRuntimeProbe,
}

impl<B: EbpfBackend + std::fmt::Debug> std::fmt::Debug for EbpfCollector<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfCollector")
            .field("enabled_by_config", &self.enabled_by_config)
            .field("attached", &self.backend.is_some())
            .field("fallback_reason", &self.fallback_reason)
            .finish()
    }
}

impl<B: EbpfBackend> EbpfCollector<B> {
    /// Wraps an already-attached backend (e.g. live libbpf or deterministic simulator).
    pub fn with_backend(
        config: &EbpfTelemetryConfig,
        backend: B,
        runtime_probe: EbpfRuntimeProbe,
        host_pid_ns_inum: Option<u32>,
    ) -> Result<Self, CyroWallError> {
        let pipeline = EbpfTelemetryPipeline::new(config, host_pid_ns_inum)?;
        Ok(Self {
            enabled_by_config: true,
            ringbuf_bytes: config.ringbuf_bytes,
            backend: Some(backend),
            pipeline,
            fallback_reason: None,
            runtime_probe,
        })
    }

    /// Constructs a safe `fanotify`-only fallback collector carrying an explicit diagnostic reason.
    pub fn fallback(
        config: &EbpfTelemetryConfig,
        enabled_by_config: bool,
        reason: EbpfFallbackReason,
        runtime_probe: EbpfRuntimeProbe,
    ) -> Result<Self, CyroWallError> {
        let pipeline = EbpfTelemetryPipeline::new(config, None)?;
        Ok(Self {
            enabled_by_config,
            ringbuf_bytes: config.ringbuf_bytes,
            backend: None,
            pipeline,
            fallback_reason: Some(reason),
            runtime_probe,
        })
    }

    /// Polls one bounded batch from the backend ringbuf into the normalization/dedup pipeline.
    pub fn poll_batch(
        &mut self,
        timeout_ms: u32,
        now_monotonic_ns: u64,
        now_wall_ms: u64,
    ) -> usize {
        let Some(ref mut backend) = self.backend else {
            return 0;
        };
        let res = backend.poll_raw_records(timeout_ms);
        self.pipeline.sync_kernel_counters(
            res.kernel_drops_total,
            res.kernel_filtered_total,
            now_monotonic_ns,
            now_wall_ms,
        );
        let mut ingested = 0usize;
        for raw in &res.records {
            let _ = self.pipeline.ingest_raw_record(raw, now_wall_ms);
            ingested = ingested.saturating_add(1);
        }
        ingested
    }

    /// Feeds a primary `fanotify` event into the deduplicator to avoid double-scoring.
    pub fn observe_fanotify_event(&mut self, event: &FileEvent) {
        self.pipeline.observe_fanotify_event(event);
    }

    /// Pops the next normalized eBPF telemetry event for the detection/attribution pipeline.
    pub fn pop_event(&mut self) -> Option<NormalizedEbpfEvent> {
        self.pipeline.pop_event()
    }

    /// Looks up cached eBPF short-lived process lifecycle/argv/connect context by host TGID.
    pub fn lookup_process_context(&mut self, tgid: u32) -> Option<EbpfProcessContext> {
        self.pipeline.lookup_process_context(tgid)
    }

    /// Exposes mutable reference to the inner backend (useful in tests/benchmarks).
    pub fn backend_mut(&mut self) -> Option<&mut B> {
        self.backend.as_mut()
    }

    /// Explicitly detaches all tracepoint links and unloads the eBPF object cleanly.
    pub fn unload(&mut self) -> EbpfUnloadReport {
        let (was_attached, detached_hooks_count) = match self.backend.take() {
            Some(mut b) => {
                let count = b.attached_hooks().len();
                b.detach_and_unload();
                (true, count)
            }
            None => (false, 0),
        };
        EbpfUnloadReport {
            was_attached,
            detached_hooks_count,
            final_pipeline_health: self.pipeline.health_snapshot(),
        }
    }

    /// Returns operator-facing status including fallback reason and drop counters.
    pub fn status_snapshot(&self) -> EbpfCollectorStatus {
        let attached = self.backend.is_some();
        let diagnostic_message = if attached {
            format!(
                "eBPF telemetry active ({} hooks attached, ringbuf={} KiB, license={}).",
                self.backend
                    .as_ref()
                    .map(|b| b.attached_hooks().len())
                    .unwrap_or(0),
                self.ringbuf_bytes / 1024,
                self.backend
                    .as_ref()
                    .map(EbpfBackend::verified_license)
                    .unwrap_or("unknown"),
            )
        } else if let Some(ref reason) = self.fallback_reason {
            reason.diagnostic_message()
        } else {
            "eBPF telemetry unloaded; continuing in fanotify-only mode.".to_owned()
        };

        EbpfCollectorStatus {
            enabled_by_config: self.enabled_by_config,
            attached,
            fallback_to_fanotify_only: !attached,
            fallback_reason: self.fallback_reason.clone(),
            diagnostic_message,
            verified_license: self
                .backend
                .as_ref()
                .map(|b| b.verified_license().to_owned()),
            ringbuf_bytes: self.ringbuf_bytes,
            attached_hooks: self
                .backend
                .as_ref()
                .map(|b| b.attached_hooks().to_vec())
                .unwrap_or_default(),
            skipped_optional_hooks: self
                .backend
                .as_ref()
                .map(|b| b.skipped_optional_hooks().to_vec())
                .unwrap_or_default(),
            pipeline_health: self.pipeline.health_snapshot(),
            runtime_probe: self.runtime_probe.clone(),
        }
    }
}

impl<B: EbpfBackend> EbpfTelemetryAdapter for EbpfCollector<B> {
    fn is_attached(&self) -> bool {
        self.backend.is_some()
    }

    fn ringbuf_dropped_events(&self) -> u64 {
        self.pipeline.health_snapshot().total_dropped_events
    }
}

/// Concrete type alias for the live daemon eBPF collector (uses `LibbpfCoreBackend` when
/// `--features ebpf` is compiled on Linux, or safe fallback stub otherwise).
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub type LiveEbpfBackend = libbpf_loader::LibbpfCoreBackend;

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
#[derive(Debug)]
pub struct LiveEbpfBackend;

#[cfg(not(all(target_os = "linux", feature = "ebpf")))]
impl EbpfBackend for LiveEbpfBackend {
    fn poll_raw_records(&mut self, _timeout_ms: u32) -> EbpfBackendPollResult {
        EbpfBackendPollResult::default()
    }
    fn attached_hooks(&self) -> &[String] {
        &[]
    }
    fn skipped_optional_hooks(&self) -> &[String] {
        &[]
    }
    fn verified_license(&self) -> &str {
        ""
    }
    fn detach_and_unload(&mut self) {}
}

/// Attempts to start the optional live eBPF telemetry collector; ALWAYS falls back safely to
/// `fanotify`-only mode with a clear diagnostic rather than aborting daemon startup (`SR-FAIL-04`).
pub fn try_start_live_ebpf_collector(
    enabled_by_config: bool,
    config: &EbpfTelemetryConfig,
    self_tgid: u32,
) -> Result<EbpfCollector<LiveEbpfBackend>, CyroWallError> {
    config.validate()?;
    let probe = probe_ebpf_runtime();

    if !enabled_by_config {
        return EbpfCollector::fallback(config, false, EbpfFallbackReason::DisabledByConfig, probe);
    }

    if let Some(blocker) = probe.primary_blocker.clone() {
        return EbpfCollector::fallback(config, true, blocker, probe);
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        match libbpf_loader::LibbpfCoreBackend::load_and_attach(config, self_tgid) {
            Ok(backend) => {
                let host_ns = read_self_pid_ns_inum();
                EbpfCollector::with_backend(config, backend, probe, host_ns)
            }
            Err(reason) => EbpfCollector::fallback(config, true, reason, probe),
        }
    }

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        let _ = self_tgid;
        EbpfCollector::fallback(config, true, EbpfFallbackReason::FeatureNotCompiled, probe)
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
fn read_self_pid_ns_inum() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self/ns/pid")
        .ok()
        .map(|m| m.ino() as u32)
}
