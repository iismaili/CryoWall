//! Separate off-hot-path, evidence-backed source attribution module
//! (`Faz 06`, `SR-ATTR-01..04`, `SR-ID-01..03`, `ADR-011`, `docs/ATTRIBUTION_MODEL.md`).
//!
//! Safety & privacy invariants:
//! - Runs strictly OFF the hot path via a bounded job queue (`BoundedRingQueue`) with explicit drop accounting.
//! - Treats `comm`, `argv`, paths, and filenames as untrusted input (`SR-ATTR-01`).
//! - Never guesses when evidence is missing, truncated, or contradictory (e.g., PID reuse mismatch,
//!   exited process, unresolved namespace): returns [`AttributionConfidence::Unknown`].
//! - Bounds exe SHA-256 hashing by file size (`<= 64 MiB`) and caches digests in a bounded LRU map.
//! - Redacts full paths, working directory, script paths, and secret tokens in
//!   [`RedactedAttributionSummary`] for general logs, notifications, and IPC (`DH-04`).

use std::path::{Path, PathBuf};

use cyrowall_events::{
    AttributionConfidence, MAX_COMM_BYTES, MAX_PATH_BYTES, NamespaceIsolation, ProcessIdentity,
    redact_cmdline_summary, sanitize_untrusted_text,
};
use serde::{Deserialize, Serialize};

use crate::bounded::{BoundedRingQueue, QueuePushOutcome};
use crate::detection::config::is_interpreter_basename;
use crate::detection::window::BoundedLruTable;
use crate::error::CyroWallError;
use crate::sha256::sha256_file_bounded;

/// Hard bounds for off-hot-path attribution module (`SR-DOS-01..02`, `ADR-011`).
pub const DEFAULT_ATTRIBUTION_QUEUE_CAPACITY: usize = 256;
pub const MAX_ATTRIBUTION_QUEUE_CAPACITY: usize = 2048;

pub const DEFAULT_EXE_HASH_CACHE_CAPACITY: usize = 512;
pub const MAX_EXE_HASH_CACHE_CAPACITY: usize = 4096;

pub const DEFAULT_MAX_EXE_HASH_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const MAX_EXE_HASH_BYTES_CAP: u64 = 64 * 1024 * 1024; // 64 MiB

pub const DEFAULT_MAX_LINEAGE_DEPTH: u8 = 4;
pub const MAX_LINEAGE_DEPTH_CAP: u8 = 5;

pub const DEFAULT_PACKAGE_LOOKUP_TIMEOUT_MS: u64 = 250;
pub const MAX_PACKAGE_LOOKUP_TIMEOUT_MS: u64 = 1000;

/// Configuration for the off-hot-path source attribution module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AttributionConfig {
    /// Bounded off-hot-path job queue capacity (`16..=2048`).
    pub queue_capacity: usize,
    /// Bounded LRU cache capacity for executable SHA-256 digests (`16..=4096`).
    pub hash_cache_capacity: usize,
    /// Whether to compute size-bounded SHA-256 of on-disk executables off the hot path.
    pub enable_exe_sha256: bool,
    /// Maximum executable binary size eligible for SHA-256 hashing (`1 MiB..=64 MiB`).
    pub max_exe_hash_bytes: u64,
    /// Maximum parent lineage chain depth (`1..=5`, default `4`).
    pub max_lineage_depth: u8,
    /// Whether to query OS package ownership (e.g., `rpm -qf`) off the hot path with timeout.
    pub enable_package_lookup: bool,
    /// Strict timeout for package ownership queries in milliseconds (`50..=1000`).
    pub package_lookup_timeout_ms: u64,
}

impl Default for AttributionConfig {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_ATTRIBUTION_QUEUE_CAPACITY,
            hash_cache_capacity: DEFAULT_EXE_HASH_CACHE_CAPACITY,
            enable_exe_sha256: true,
            max_exe_hash_bytes: DEFAULT_MAX_EXE_HASH_BYTES,
            max_lineage_depth: DEFAULT_MAX_LINEAGE_DEPTH,
            enable_package_lookup: true,
            package_lookup_timeout_ms: DEFAULT_PACKAGE_LOOKUP_TIMEOUT_MS,
        }
    }
}

impl AttributionConfig {
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.queue_capacity < 16 || self.queue_capacity > MAX_ATTRIBUTION_QUEUE_CAPACITY {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "attribution.queue_capacity must be 16..={MAX_ATTRIBUTION_QUEUE_CAPACITY}"
            )));
        }
        if self.hash_cache_capacity < 16 || self.hash_cache_capacity > MAX_EXE_HASH_CACHE_CAPACITY {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "attribution.hash_cache_capacity must be 16..={MAX_EXE_HASH_CACHE_CAPACITY}"
            )));
        }
        if self.max_exe_hash_bytes < 1024 * 1024 || self.max_exe_hash_bytes > MAX_EXE_HASH_BYTES_CAP
        {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "attribution.max_exe_hash_bytes must be 1 MiB..={MAX_EXE_HASH_BYTES_CAP}"
            )));
        }
        if self.max_lineage_depth == 0 || self.max_lineage_depth > MAX_LINEAGE_DEPTH_CAP {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "attribution.max_lineage_depth must be 1..={MAX_LINEAGE_DEPTH_CAP}"
            )));
        }
        if !(50..=MAX_PACKAGE_LOOKUP_TIMEOUT_MS).contains(&self.package_lookup_timeout_ms) {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "attribution.package_lookup_timeout_ms must be 50..={MAX_PACKAGE_LOOKUP_TIMEOUT_MS}"
            )));
        }
        Ok(())
    }
}

/// Package manager ownership result (computed off hot path with strict timeout).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageOwnership {
    /// Executable path belongs to an installed OS package (e.g., Fedora RPM).
    Packaged { manager: String, package: String },
    /// Query succeeded and executable is not owned by any system package.
    Unpackaged,
    /// Query exceeded configured timeout (`ADR-011`).
    TimedOut,
    /// Package lookup disabled or package tool unavailable.
    #[default]
    Unavailable,
}

/// Evidence-backed launch context hint (never guessed when evidence is absent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchHint {
    ExecutableInTmp,
    ExecutableInDevShm,
    ExecutableInDownloads,
    ScriptInTmp,
    ScriptInDevShm,
    ScriptInDownloads,
    CwdInTmpOrShm,
    CwdInDownloads,
    ParentBrowser,
    ParentMailClient,
    ParentInteractiveTerminal,
    ParentFileManager,
    ParentSystemdUserService,
}

/// Category of an individual attribution evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionEvidenceKind {
    VerifiedIdentity,
    ExecutableVerified,
    ExecutableHashComputed,
    ExecutableDeletedOrMemfd,
    CommSpoofingIndicator,
    InterpreterScriptDetected,
    LineageCollected,
    LineageTruncated,
    SessionAndCgroupContext,
    NamespaceIsolationDetected,
    LaunchHintObserved,
    LdPreloadDetected,
    PackageOwnershipResolved,
    ContradictionDetected,
    MissingEvidence,
}

/// Single structured evidence entry justifying the computed [`AttributionConfidence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionEvidence {
    pub kind: AttributionEvidenceKind,
    pub detail: String,
}

/// Bounded summary of an ancestor process (context only; never auto-suspended in MVP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentSummary {
    pub pid: u32,
    pub start_time_ticks: Option<u64>,
    pub uid: Option<u32>,
    pub untrusted_comm: String,
    pub exe_basename: Option<String>,
    /// Full parent exe path — root-only incident journal (`DH-04`).
    pub exe_path_root_only: Option<String>,
    pub exe_deleted: bool,
}

/// Structured interpreter context when the executable is a known script interpreter (`SR-ATTR-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpreterContext {
    pub interpreter_name: String,
    /// Root-only script path if identifiable from argv; omitted in redacted views.
    pub script_path_root_only: Option<String>,
    /// Safe basename of the script (sanitized, control characters stripped).
    pub script_basename: Option<String>,
    /// Secret-masked, bounded summary of argv (`redact_cmdline_summary`).
    pub redacted_cmdline_summary: String,
}

/// Raw parent snapshot returned by an [`AttributionProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawParentSnapshot {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub start_time_ticks: Option<u64>,
    pub uid: Option<u32>,
    pub comm: Option<String>,
    pub exe_path: Option<PathBuf>,
    pub exe_deleted: bool,
}

/// Raw process inspection snapshot gathered off the hot path from `/proc` (or mock in tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawAttributionSnapshot {
    pub live_pid: u32,
    pub live_start_time_ticks: Option<u64>,
    pub live_uid: Option<u32>,
    pub live_gid: Option<u32>,
    pub live_comm: Option<String>,
    pub exe_path: Option<PathBuf>,
    pub exe_deleted: bool,
    pub exe_memfd: bool,
    pub exe_dev_ino: Option<(u64, u64)>,
    pub exe_mtime_ns: Option<i64>,
    pub exe_size_bytes: Option<u64>,
    /// Optional precomputed SHA-256 (for deterministic synthetic tests without disk files).
    pub precomputed_exe_sha256: Option<String>,
    /// Untrusted argv vector; never stored raw in redacted output.
    pub cmdline_args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub cgroup_raw: Option<String>,
    pub session_id: Option<u32>,
    pub nspid_depth: usize,
    pub namespace_isolation: NamespaceIsolation,
    pub ld_preload_present: bool,
    pub parents: Vec<RawParentSnapshot>,
    pub lineage_truncated: bool,
}

/// Platform abstraction for off-hot-path `/proc` & package inspection (enables deterministic testing).
pub trait AttributionProvider {
    /// Collects raw process & bounded parent lineage metadata for `pid`.
    fn inspect_process(&self, pid: u32, max_lineage_depth: u8) -> Option<RawAttributionSnapshot>;

    /// Computes optional size-bounded SHA-256 of an on-disk regular executable file.
    fn hash_executable(&self, exe_path: &Path, max_bytes: u64) -> Option<String> {
        sha256_file_bounded(exe_path, max_bytes)
            .ok()
            .map(|(hex, _)| hex)
    }

    /// Queries OS package ownership off the hot path with a strict timeout.
    fn query_package_owner(&self, _exe_path: &Path, _timeout_ms: u64) -> PackageOwnership {
        PackageOwnership::Unavailable
    }
}

/// Full root-only source attribution result (`DH-03`, `ADR-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAttribution {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time_ticks: Option<u64>,
    pub pidfd_verified: bool,
    pub untrusted_comm: String,
    pub exe_path_root_only: Option<String>,
    pub exe_basename: Option<String>,
    pub exe_sha256: Option<String>,
    pub exe_deleted: bool,
    pub exe_memfd: bool,
    pub comm_spoofed: bool,
    pub interpreter: Option<InterpreterContext>,
    pub lineage: Vec<ParentSummary>,
    pub cgroup_path: Option<String>,
    pub systemd_unit: Option<String>,
    pub session_id: Option<u32>,
    pub cwd_root_only: Option<String>,
    pub namespace_isolation: NamespaceIsolation,
    pub launch_hints: Vec<LaunchHint>,
    pub ld_preload_detected: bool,
    pub package_owner: PackageOwnership,
    pub confidence: AttributionConfidence,
    pub evidence: Vec<AttributionEvidence>,
}

/// Redacted attribution view safe for general logs, notifications, CLI, and IPC (`DH-04`).
///
/// Guarantees: zero full user file paths, zero `cwd`, zero script full paths, zero raw `argv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedAttributionSummary {
    pub pid: u32,
    pub uid: u32,
    pub start_time_ticks: Option<u64>,
    pub pidfd_verified: bool,
    pub untrusted_comm: String,
    pub exe_basename: Option<String>,
    pub exe_sha256_prefix: Option<String>,
    pub exe_deleted: bool,
    pub exe_memfd: bool,
    pub comm_spoofed: bool,
    pub interpreter_name: Option<String>,
    pub script_basename: Option<String>,
    pub lineage_basenames: Vec<String>,
    pub systemd_unit: Option<String>,
    pub session_id: Option<u32>,
    pub namespace_isolation: NamespaceIsolation,
    pub launch_hints: Vec<LaunchHint>,
    pub ld_preload_detected: bool,
    pub package_owner: PackageOwnership,
    pub confidence: AttributionConfidence,
    pub evidence_count: usize,
}

impl SourceAttribution {
    /// Projects this root-only attribution record into a redacted summary safe for user-session IPC/logs.
    pub fn to_redacted_summary(&self) -> RedactedAttributionSummary {
        RedactedAttributionSummary {
            pid: self.pid,
            uid: self.uid,
            start_time_ticks: self.start_time_ticks,
            pidfd_verified: self.pidfd_verified,
            untrusted_comm: sanitize_untrusted_text(&self.untrusted_comm, MAX_COMM_BYTES),
            exe_basename: self.exe_basename.clone(),
            exe_sha256_prefix: self
                .exe_sha256
                .as_deref()
                .map(|h| h.chars().take(16).collect()),
            exe_deleted: self.exe_deleted,
            exe_memfd: self.exe_memfd,
            comm_spoofed: self.comm_spoofed,
            interpreter_name: self
                .interpreter
                .as_ref()
                .map(|i| i.interpreter_name.clone()),
            script_basename: self
                .interpreter
                .as_ref()
                .and_then(|i| i.script_basename.clone()),
            lineage_basenames: self
                .lineage
                .iter()
                .map(|p| {
                    p.exe_basename
                        .clone()
                        .unwrap_or_else(|| p.untrusted_comm.clone())
                })
                .collect(),
            systemd_unit: self.systemd_unit.clone(),
            session_id: self.session_id,
            namespace_isolation: self.namespace_isolation,
            launch_hints: self.launch_hints.clone(),
            ld_preload_detected: self.ld_preload_detected,
            package_owner: self.package_owner.clone(),
            confidence: self.confidence,
            evidence_count: self.evidence.len(),
        }
    }
}

/// Queued off-hot-path attribution request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionRequest {
    pub event_identity: ProcessIdentity,
    pub requested_monotonic_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExeHashCacheKey {
    dev: u64,
    ino: u64,
    mtime_ns: i64,
    size_bytes: u64,
}

/// Operational counters for the off-hot-path attribution engine.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionEngineStats {
    pub requests_enqueued: u64,
    pub requests_dropped_overflow: u64,
    pub requests_processed: u64,
    pub hash_cache_hits: u64,
    pub hash_cache_misses: u64,
    pub unknown_results: u64,
    pub spoofing_indicators_seen: u64,
    pub pid_reuse_contradictions: u64,
}

/// Bounded off-hot-path source attribution engine (`ADR-011`, `SR-ATTR-01..04`).
#[derive(Debug)]
pub struct SourceAttributionEngine<P> {
    config: AttributionConfig,
    provider: P,
    queue: BoundedRingQueue<AttributionRequest>,
    hash_cache: BoundedLruTable<ExeHashCacheKey, String>,
    stats: AttributionEngineStats,
}

impl<P: AttributionProvider> SourceAttributionEngine<P> {
    /// Creates a new bounded attribution engine backed by `provider`.
    pub fn new(config: AttributionConfig, provider: P) -> Result<Self, CyroWallError> {
        config.validate()?;
        let queue = BoundedRingQueue::with_capacity(config.queue_capacity);
        // Hash cache TTL = 10 minutes monotonic (safe because key includes dev+ino+mtime+size)
        let hash_cache = BoundedLruTable::new(config.hash_cache_capacity, 600_000_000_000);
        Ok(Self {
            config,
            provider,
            queue,
            hash_cache,
            stats: AttributionEngineStats::default(),
        })
    }

    /// Enqueues an off-hot-path attribution job in O(1) without blocking the hot path.
    pub fn enqueue(
        &mut self,
        event_identity: ProcessIdentity,
        now_monotonic_ns: u64,
    ) -> QueuePushOutcome {
        let outcome = self.queue.try_push(AttributionRequest {
            event_identity,
            requested_monotonic_ns: now_monotonic_ns,
        });
        match outcome {
            QueuePushOutcome::Enqueued => {
                self.stats.requests_enqueued = self.stats.requests_enqueued.saturating_add(1);
            }
            QueuePushOutcome::DroppedOverflow { .. } => {
                self.stats.requests_dropped_overflow =
                    self.stats.requests_dropped_overflow.saturating_add(1);
            }
        }
        outcome
    }

    /// Drains and resolves up to `max_jobs` queued off-hot-path attribution requests.
    pub fn process_pending(
        &mut self,
        max_jobs: usize,
        now_monotonic_ns: u64,
    ) -> Vec<SourceAttribution> {
        let mut results = Vec::with_capacity(max_jobs.min(self.queue.len()));
        for _ in 0..max_jobs {
            let Some(req) = self.queue.pop() else {
                break;
            };
            results.push(self.attribute_now(&req.event_identity, now_monotonic_ns));
        }
        results
    }

    /// Resolves full evidence-backed source attribution for `event_identity` off the hot path.
    pub fn attribute_now(
        &mut self,
        event_identity: &ProcessIdentity,
        now_monotonic_ns: u64,
    ) -> SourceAttribution {
        self.stats.requests_processed = self.stats.requests_processed.saturating_add(1);
        let mut evidence: Vec<AttributionEvidence> = Vec::with_capacity(12);

        // Guard 1: Event identity itself is invalid/unresolved/missing start_time_ticks -> UNKNOWN
        if event_identity.pid == 0
            || event_identity.start_time_ticks.is_none()
            || matches!(
                event_identity.namespace_isolation,
                NamespaceIsolation::Unresolved
            )
            || event_identity.confidence == AttributionConfidence::Unknown
        {
            self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::MissingEvidence,
                detail: "Event-time process identity is missing start_time_ticks or unresolved; refusing to guess".to_owned(),
            });
            return build_unknown_attribution(event_identity, evidence);
        }

        // Guard 2: Inspect live /proc (or test provider)
        let Some(snap) = self
            .provider
            .inspect_process(event_identity.pid, self.config.max_lineage_depth)
        else {
            self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::MissingEvidence,
                detail: format!(
                    "Process PID {} exited or became unreadable before off-hot-path attribution completed",
                    event_identity.pid
                ),
            });
            return build_unknown_attribution(event_identity, evidence);
        };

        // Guard 3: Contradiction check — PID reuse / UID mismatch (`SR-ID-02`, `ADR-011`)
        if snap.live_pid != event_identity.pid {
            self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
            self.stats.pid_reuse_contradictions =
                self.stats.pid_reuse_contradictions.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::ContradictionDetected,
                detail: "Inspected PID did not match event-time PID; returning UNKNOWN".to_owned(),
            });
            return build_unknown_attribution(event_identity, evidence);
        }

        if let Some(live_start) = snap.live_start_time_ticks {
            if Some(live_start) != event_identity.start_time_ticks {
                self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
                self.stats.pid_reuse_contradictions =
                    self.stats.pid_reuse_contradictions.saturating_add(1);
                evidence.push(AttributionEvidence {
                    kind: AttributionEvidenceKind::ContradictionDetected,
                    detail: format!(
                        "PID {} reuse detected: event start_time_ticks={:?} != live start_time_ticks={live_start}; returning UNKNOWN",
                        event_identity.pid, event_identity.start_time_ticks
                    ),
                });
                return build_unknown_attribution(event_identity, evidence);
            }
        } else {
            self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::MissingEvidence,
                detail:
                    "Live process snapshot lacked start_time_ticks; cannot verify against PID reuse"
                        .to_owned(),
            });
            return build_unknown_attribution(event_identity, evidence);
        }

        if let Some(live_uid) = snap.live_uid
            && live_uid != event_identity.uid
        {
            self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::ContradictionDetected,
                detail: format!(
                    "UID contradiction for PID {}: event uid={} != live uid={live_uid}; returning UNKNOWN",
                    event_identity.pid, event_identity.uid
                ),
            });
            return build_unknown_attribution(event_identity, evidence);
        }

        evidence.push(AttributionEvidence {
            kind: AttributionEvidenceKind::VerifiedIdentity,
            detail: format!(
                "Verified PID {} start_time_ticks={:?} uid={} pidfd_verified={}",
                event_identity.pid,
                event_identity.start_time_ticks,
                event_identity.uid,
                event_identity.pidfd_verified
            ),
        });

        let untrusted_comm = sanitize_untrusted_text(
            snap.live_comm
                .as_deref()
                .unwrap_or(&event_identity.untrusted_comm),
            MAX_COMM_BYTES,
        );

        let exe_path_str = snap
            .exe_path
            .as_ref()
            .map(|p| sanitize_untrusted_text(&p.to_string_lossy(), MAX_PATH_BYTES));
        let exe_basename = snap.exe_path.as_ref().and_then(|p| clean_exe_basename(p));

        let exe_deleted = snap.exe_deleted
            || exe_path_str
                .as_deref()
                .is_some_and(|s| s.ends_with(" (deleted)"));
        let exe_memfd = snap.exe_memfd
            || exe_path_str
                .as_deref()
                .is_some_and(|s| s.starts_with("/memfd:") || s.starts_with("memfd:"));

        // Detect comm spoofing (`SR-ATTR-01`): untrusted comm disagrees with resolved exe basename
        let comm_spoofed =
            detect_comm_spoofing(&untrusted_comm, exe_basename.as_deref(), exe_memfd);
        if comm_spoofed {
            self.stats.spoofing_indicators_seen =
                self.stats.spoofing_indicators_seen.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::CommSpoofingIndicator,
                detail: format!(
                    "Untrusted comm '{}' disagrees with resolved exe basename '{}'",
                    untrusted_comm,
                    exe_basename.as_deref().unwrap_or("none")
                ),
            });
        }

        if exe_deleted || exe_memfd {
            self.stats.spoofing_indicators_seen =
                self.stats.spoofing_indicators_seen.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::ExecutableDeletedOrMemfd,
                detail: format!(
                    "Executable marked deleted={exe_deleted} memfd={exe_memfd}; confidence capped at LOW"
                ),
            });
        } else if let Some(ref base) = exe_basename {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::ExecutableVerified,
                detail: format!("Resolved on-disk executable basename '{base}'"),
            });
        } else {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::MissingEvidence,
                detail: "Could not resolve /proc/<pid>/exe path".to_owned(),
            });
        }

        // Size-bounded, LRU-cached executable SHA-256 (off hot path)
        let exe_sha256 = self.resolve_exe_sha256(&snap, exe_deleted, exe_memfd, now_monotonic_ns);
        if let Some(ref digest) = exe_sha256 {
            let prefix: String = digest.chars().take(16).collect();
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::ExecutableHashComputed,
                detail: format!("Bounded executable SHA-256 prefix={prefix}..."),
            });
        }

        // Interpreter + script path extraction (`SR-ATTR-03`) with secret masking (`DH-04`)
        let interpreter = extract_interpreter_context(exe_basename.as_deref(), &snap.cmdline_args);
        if let Some(ref interp) = interpreter {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::InterpreterScriptDetected,
                detail: format!(
                    "Interpreter '{}' executing script basename '{}'",
                    interp.interpreter_name,
                    interp
                        .script_basename
                        .as_deref()
                        .unwrap_or("inline/unknown")
                ),
            });
        }

        // Bounded parent lineage chain (context only — `SR-RESP-05`)
        let max_depth = usize::from(self.config.max_lineage_depth);
        let lineage: Vec<ParentSummary> = snap
            .parents
            .iter()
            .take(max_depth)
            .map(|p| {
                let comm =
                    sanitize_untrusted_text(p.comm.as_deref().unwrap_or("unknown"), MAX_COMM_BYTES);
                let p_base = p.exe_path.as_ref().and_then(|ep| clean_exe_basename(ep));
                let p_path = p
                    .exe_path
                    .as_ref()
                    .map(|ep| sanitize_untrusted_text(&ep.to_string_lossy(), MAX_PATH_BYTES));
                ParentSummary {
                    pid: p.pid,
                    start_time_ticks: p.start_time_ticks,
                    uid: p.uid,
                    untrusted_comm: comm,
                    exe_basename: p_base,
                    exe_path_root_only: p_path,
                    exe_deleted: p.exe_deleted,
                }
            })
            .collect();

        if !lineage.is_empty() {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::LineageCollected,
                detail: format!(
                    "Collected {} parent ancestor(s) (context only)",
                    lineage.len()
                ),
            });
        }
        if snap.lineage_truncated {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::LineageTruncated,
                detail: "Parent lineage chain truncated or ancestor exited".to_owned(),
            });
        }

        // Cgroup / systemd unit / session / namespace context
        let cgroup_path = snap
            .cgroup_raw
            .as_deref()
            .and_then(extract_primary_cgroup_path);
        let systemd_unit = cgroup_path.as_deref().and_then(extract_systemd_unit);

        if cgroup_path.is_some() || snap.session_id.is_some() {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::SessionAndCgroupContext,
                detail: format!(
                    "systemd_unit={} session_id={:?}",
                    systemd_unit.as_deref().unwrap_or("none"),
                    snap.session_id
                ),
            });
        }

        let namespace_isolation = if snap.namespace_isolation != NamespaceIsolation::Host {
            snap.namespace_isolation
        } else if snap.nspid_depth > 1 {
            NamespaceIsolation::NestedPidNamespace
        } else {
            event_identity.namespace_isolation
        };

        if namespace_isolation != NamespaceIsolation::Host {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::NamespaceIsolationDetected,
                detail: format!("Process runs inside isolated namespace: {namespace_isolation:?}"),
            });
        }

        // Injection awareness (`SR-ATTR-04`)
        if snap.ld_preload_present {
            self.stats.spoofing_indicators_seen =
                self.stats.spoofing_indicators_seen.saturating_add(1);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::LdPreloadDetected,
                detail: "Non-empty LD_PRELOAD environment variable present (SR-ATTR-04)".to_owned(),
            });
        }

        // Evidence-backed launch hints
        let cwd_root_only = snap
            .cwd
            .as_ref()
            .map(|p| sanitize_untrusted_text(&p.to_string_lossy(), MAX_PATH_BYTES));
        let launch_hints = collect_launch_hints(
            exe_path_str.as_deref(),
            interpreter
                .as_ref()
                .and_then(|i| i.script_path_root_only.as_deref()),
            cwd_root_only.as_deref(),
            &lineage,
            systemd_unit.as_deref(),
        );
        if !launch_hints.is_empty() {
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::LaunchHintObserved,
                detail: format!(
                    "Derived {} evidence-backed launch hint(s)",
                    launch_hints.len()
                ),
            });
        }

        // Optional off-hot-path package ownership lookup (timeout-bounded)
        let package_owner = if self.config.enable_package_lookup
            && !exe_deleted
            && !exe_memfd
            && namespace_isolation == NamespaceIsolation::Host
            && let Some(ref exe_path) = snap.exe_path
        {
            let owner = self
                .provider
                .query_package_owner(exe_path, self.config.package_lookup_timeout_ms);
            evidence.push(AttributionEvidence {
                kind: AttributionEvidenceKind::PackageOwnershipResolved,
                detail: format!("Package ownership lookup result: {owner:?}"),
            });
            owner
        } else {
            PackageOwnership::Unavailable
        };

        // Compute evidence-based confidence (`docs/SUCCESS_METRICS.md` §4.2, `ADR-011`)
        let confidence = compute_attribution_confidence(
            event_identity.pidfd_verified,
            exe_basename.is_some(),
            exe_deleted || exe_memfd,
            namespace_isolation,
            cgroup_path.is_some() || snap.session_id.is_some(),
            !lineage.is_empty() && !snap.lineage_truncated,
            interpreter.is_some(),
            snap.ld_preload_present,
        );

        if confidence == AttributionConfidence::Unknown {
            self.stats.unknown_results = self.stats.unknown_results.saturating_add(1);
        }

        SourceAttribution {
            pid: event_identity.pid,
            uid: event_identity.uid,
            gid: event_identity.gid,
            start_time_ticks: event_identity.start_time_ticks,
            pidfd_verified: event_identity.pidfd_verified,
            untrusted_comm,
            exe_path_root_only: exe_path_str,
            exe_basename,
            exe_sha256,
            exe_deleted,
            exe_memfd,
            comm_spoofed,
            interpreter,
            lineage,
            cgroup_path,
            systemd_unit,
            session_id: snap.session_id,
            cwd_root_only,
            namespace_isolation,
            launch_hints,
            ld_preload_detected: snap.ld_preload_present,
            package_owner,
            confidence,
            evidence,
        }
    }

    fn resolve_exe_sha256(
        &mut self,
        snap: &RawAttributionSnapshot,
        exe_deleted: bool,
        exe_memfd: bool,
        now_monotonic_ns: u64,
    ) -> Option<String> {
        if !self.config.enable_exe_sha256 || exe_deleted || exe_memfd {
            return None;
        }
        if let Some(size) = snap.exe_size_bytes
            && size > self.config.max_exe_hash_bytes
        {
            return None;
        }
        if let Some(ref pre) = snap.precomputed_exe_sha256 {
            return Some(pre.clone());
        }
        let exe_path = snap.exe_path.as_ref()?;

        if let (Some((dev, ino)), Some(mtime_ns), Some(size_bytes)) =
            (snap.exe_dev_ino, snap.exe_mtime_ns, snap.exe_size_bytes)
        {
            let key = ExeHashCacheKey {
                dev,
                ino,
                mtime_ns,
                size_bytes,
            };
            let mut computed = false;
            let provider = &self.provider;
            let max_bytes = self.config.max_exe_hash_bytes;
            let cached = self
                .hash_cache
                .get_or_insert_with(key, now_monotonic_ns, || {
                    computed = true;
                    provider
                        .hash_executable(exe_path, max_bytes)
                        .unwrap_or_default()
                });
            if computed {
                self.stats.hash_cache_misses = self.stats.hash_cache_misses.saturating_add(1);
            } else {
                self.stats.hash_cache_hits = self.stats.hash_cache_hits.saturating_add(1);
            }
            if cached.is_empty() {
                return None;
            }
            return Some(cached.clone());
        }

        self.stats.hash_cache_misses = self.stats.hash_cache_misses.saturating_add(1);
        self.provider
            .hash_executable(exe_path, self.config.max_exe_hash_bytes)
    }

    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    pub fn hash_cache_len(&self) -> usize {
        self.hash_cache.len()
    }

    pub const fn stats(&self) -> AttributionEngineStats {
        self.stats
    }
}

fn build_unknown_attribution(
    event_identity: &ProcessIdentity,
    evidence: Vec<AttributionEvidence>,
) -> SourceAttribution {
    SourceAttribution {
        pid: event_identity.pid,
        uid: event_identity.uid,
        gid: event_identity.gid,
        start_time_ticks: event_identity.start_time_ticks,
        pidfd_verified: event_identity.pidfd_verified,
        untrusted_comm: sanitize_untrusted_text(&event_identity.untrusted_comm, MAX_COMM_BYTES),
        exe_path_root_only: None,
        exe_basename: None,
        exe_sha256: None,
        exe_deleted: false,
        exe_memfd: false,
        comm_spoofed: false,
        interpreter: None,
        lineage: Vec::new(),
        cgroup_path: None,
        systemd_unit: None,
        session_id: None,
        cwd_root_only: None,
        namespace_isolation: event_identity.namespace_isolation,
        launch_hints: Vec::new(),
        ld_preload_detected: false,
        package_owner: PackageOwnership::Unavailable,
        confidence: AttributionConfidence::Unknown,
        evidence,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_attribution_confidence(
    pidfd_verified: bool,
    has_exe: bool,
    exe_deleted_or_memfd: bool,
    namespace_isolation: NamespaceIsolation,
    has_session_or_cgroup: bool,
    has_complete_lineage: bool,
    is_interpreter: bool,
    ld_preload_present: bool,
) -> AttributionConfidence {
    if matches!(namespace_isolation, NamespaceIsolation::Unresolved) {
        return AttributionConfidence::Unknown;
    }
    if !has_exe || exe_deleted_or_memfd {
        return AttributionConfidence::Low;
    }
    if namespace_isolation != NamespaceIsolation::Host {
        return AttributionConfidence::Medium;
    }
    if ld_preload_present {
        return AttributionConfidence::Medium;
    }
    if pidfd_verified && has_session_or_cgroup && (has_complete_lineage || !is_interpreter) {
        AttributionConfidence::High
    } else if has_exe {
        AttributionConfidence::Medium
    } else {
        AttributionConfidence::Low
    }
}

fn clean_exe_basename(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
    let base = Path::new(stripped).file_name()?.to_str()?;
    let clean = sanitize_untrusted_text(base, MAX_COMM_BYTES);
    if clean.is_empty() { None } else { Some(clean) }
}

fn detect_comm_spoofing(comm: &str, exe_basename: Option<&str>, exe_memfd: bool) -> bool {
    if exe_memfd {
        return true;
    }
    let Some(base) = exe_basename else {
        return false;
    };
    if comm.is_empty() || comm == "unknown" {
        return false;
    }
    // Linux `comm` is truncated to 15 bytes (TASK_COMM_LEN - 1).
    // Compare case-insensitively against the first 15 chars of exe_basename.
    let base_prefix: String = base.chars().take(15).collect();
    !comm.eq_ignore_ascii_case(base) && !comm.eq_ignore_ascii_case(&base_prefix)
}

fn extract_interpreter_context(
    exe_basename: Option<&str>,
    cmdline_args: &[String],
) -> Option<InterpreterContext> {
    let base = exe_basename?;
    if !is_interpreter_basename(base) {
        return None;
    }
    let script_path = find_script_arg(cmdline_args);
    let script_basename = script_path.as_deref().and_then(|s| {
        Path::new(s)
            .file_name()
            .and_then(|f| f.to_str())
            .map(|f| sanitize_untrusted_text(f, 128))
    });
    let joined = cmdline_args.join(" ");
    let redacted = redact_cmdline_summary(&joined);

    Some(InterpreterContext {
        interpreter_name: base.to_owned(),
        script_path_root_only: script_path,
        script_basename,
        redacted_cmdline_summary: redacted,
    })
}

/// Extracts the first positional script argument after interpreter flags (e.g., `python3 -u /tmp/a.py`).
fn find_script_arg(args: &[String]) -> Option<String> {
    let mut skip_next = false;
    for arg in args.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            continue;
        }
        if arg == "-c" || arg == "-e" || arg == "-m" {
            // Inline code or module flag, not a script file path
            return None;
        }
        if matches!(arg.as_str(), "-W" | "-X" | "-I" | "-o") {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        let cleaned = sanitize_untrusted_text(arg, MAX_PATH_BYTES);
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

/// Extracts the unified cgroup v2 path (`0::/user.slice/...`) or first non-empty cgroup path.
pub fn extract_primary_cgroup_path(cgroup_raw: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for line in cgroup_raw.lines() {
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next().unwrap_or_default();
        let _controllers = parts.next().unwrap_or_default();
        let path = parts.next().unwrap_or_default().trim();
        if path.is_empty() {
            continue;
        }
        let sanitized = sanitize_untrusted_text(path, 512);
        if hierarchy == "0" {
            return Some(sanitized);
        }
        if fallback.is_none() {
            fallback = Some(sanitized);
        }
    }
    fallback
}

/// Extracts the most specific systemd `.service` / `.scope` unit name from a cgroup path.
pub fn extract_systemd_unit(cgroup_path: &str) -> Option<String> {
    cgroup_path
        .rsplit('/')
        .find(|seg| seg.ends_with(".service") || seg.ends_with(".scope"))
        .map(|s| sanitize_untrusted_text(s, 128))
}

fn collect_launch_hints(
    exe_path: Option<&str>,
    script_path: Option<&str>,
    cwd: Option<&str>,
    lineage: &[ParentSummary],
    systemd_unit: Option<&str>,
) -> Vec<LaunchHint> {
    let mut hints = Vec::new();
    let push_unique = |list: &mut Vec<LaunchHint>, hint: LaunchHint| {
        if !list.contains(&hint) {
            list.push(hint);
        }
    };

    if let Some(ep) = exe_path {
        if ep.starts_with("/tmp/") || ep.starts_with("/var/tmp/") {
            push_unique(&mut hints, LaunchHint::ExecutableInTmp);
        } else if ep.starts_with("/dev/shm/") {
            push_unique(&mut hints, LaunchHint::ExecutableInDevShm);
        } else if is_downloads_path(ep) {
            push_unique(&mut hints, LaunchHint::ExecutableInDownloads);
        }
    }

    if let Some(sp) = script_path {
        if sp.starts_with("/tmp/") || sp.starts_with("/var/tmp/") {
            push_unique(&mut hints, LaunchHint::ScriptInTmp);
        } else if sp.starts_with("/dev/shm/") {
            push_unique(&mut hints, LaunchHint::ScriptInDevShm);
        } else if is_downloads_path(sp) {
            push_unique(&mut hints, LaunchHint::ScriptInDownloads);
        }
    }

    if let Some(c) = cwd {
        if c == "/tmp" || c.starts_with("/tmp/") || c == "/dev/shm" || c.starts_with("/dev/shm/") {
            push_unique(&mut hints, LaunchHint::CwdInTmpOrShm);
        } else if is_downloads_path(c) {
            push_unique(&mut hints, LaunchHint::CwdInDownloads);
        }
    }

    for parent in lineage {
        let name = parent
            .exe_basename
            .as_deref()
            .unwrap_or(&parent.untrusted_comm)
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "firefox" | "firefox-bin" | "chromium" | "chrome" | "brave" | "vivaldi" | "epiphany"
        ) {
            push_unique(&mut hints, LaunchHint::ParentBrowser);
        } else if matches!(
            name.as_str(),
            "thunderbird" | "kmail" | "evolution" | "geary"
        ) {
            push_unique(&mut hints, LaunchHint::ParentMailClient);
        } else if matches!(
            name.as_str(),
            "konsole"
                | "gnome-terminal"
                | "alacritty"
                | "kitty"
                | "wezterm"
                | "xterm"
                | "tmux"
                | "sshd"
        ) {
            push_unique(&mut hints, LaunchHint::ParentInteractiveTerminal);
        } else if matches!(name.as_str(), "dolphin" | "nautilus" | "thunar" | "nemo") {
            push_unique(&mut hints, LaunchHint::ParentFileManager);
        }
    }

    if let Some(unit) = systemd_unit
        && (unit.starts_with("user@") || unit.ends_with(".service"))
        && hints.is_empty()
    {
        push_unique(&mut hints, LaunchHint::ParentSystemdUserService);
    }

    hints
}

fn is_downloads_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/downloads/")
        || lower.ends_with("/downloads")
        || lower.contains("/indirilenler/")
        || lower.ends_with("/indirilenler")
}
