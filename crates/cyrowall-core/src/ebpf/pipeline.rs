//! eBPF telemetry normalization, cross-source deduplication, short-lived process context cache,
//! and backpressure/drop accounting (`ADR-001`, `ADR-004`, `ADR-012`, `SR-FAIL-04`).
//!
//! Safety invariants:
//! - Strictly telemetry-only: NEVER sends signals or modifies files.
//! - Every cache and queue has a hard upper bound (`BoundedRingQueue`, `BoundedLruTable`).
//! - Kernel ringbuf drops AND userspace queue drops are tracked separately and visibly surfaced.
//! - Duplicate events observed by both `fanotify` and `eBPF` within `dedup_window_ms` are collapsed
//!   so behavioral risk scoring (`DetectionEngine`) never double-counts the same mutation.

use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, NamespaceIsolation,
    ProcessIdentity,
};
use serde::{Deserialize, Serialize};

use crate::bounded::{BoundedRingQueue, QueuePushOutcome};
use crate::detection::GroupContext;
use crate::detection::window::{BoundedLruTable, fnv1a_64};
use crate::ebpf::abi::{
    EbpfEventKind, ExecArgvSummary, NetConnectMetadata, ParsedEbpfRecord, parse_raw_ebpf_record,
};
use crate::ebpf::config::EbpfTelemetryConfig;
use crate::error::CyroWallError;

/// Redacted root label assigned to kernel-wide eBPF lifecycle/syscall telemetry events.
pub const EBPF_TELEMETRY_ROOT_LABEL: &str = "ebpf-telemetry";

/// Dedup category aligning `fanotify` and `eBPF` overlapping operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DedupCategory {
    Rename,
    FileWriteIntent,
    ProcessExec,
    ProcessExit,
    ProcessFork,
    NetConnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DedupKey {
    tgid: u32,
    category: DedupCategory,
    discriminator: u64,
}

/// Bounded monotonic deduplicator collapsing overlapping `fanotify` + `eBPF` events.
#[derive(Debug)]
pub struct EventDeduplicator {
    window_ns: u64,
    seen: BoundedLruTable<DedupKey, u64>,
    collapsed_total: u64,
}

impl EventDeduplicator {
    pub fn new(window_ms: u64, capacity: usize) -> Self {
        let window_ns = window_ms.saturating_mul(1_000_000);
        Self {
            window_ns,
            seen: BoundedLruTable::new(capacity.max(16), window_ns),
            collapsed_total: 0,
        }
    }

    /// Registers a primary `fanotify` event so a subsequent duplicate eBPF syscall event for the
    /// same `(tgid, category, discriminator)` within `window_ns` is suppressed.
    pub fn record_primary_fanotify(&mut self, event: &FileEvent) {
        let Some(ref proc_id) = event.process else {
            return;
        };
        let category = match event.kind {
            EventKind::MovedFrom | EventKind::MovedTo => DedupCategory::Rename,
            EventKind::Create | EventKind::Modify | EventKind::CloseWrite => {
                DedupCategory::FileWriteIntent
            }
            _ => return,
        };
        let disc = fanotify_path_hint_hash(event.relative_path_root_only.as_deref());
        let key = DedupKey {
            tgid: proc_id.pid,
            category,
            discriminator: disc,
        };
        let slot = self
            .seen
            .get_or_insert_with(key, event.monotonic_ns, || event.monotonic_ns);
        *slot = event.monotonic_ns;
    }

    /// Checks whether an incoming eBPF event duplicates a recent event within `window_ns`.
    /// Returns `true` if duplicate (suppressed), `false` if unique (and records it).
    pub fn check_and_record_ebpf(&mut self, rec: &ParsedEbpfRecord) -> bool {
        let (category, disc) = match rec.kind {
            EbpfEventKind::FileRename => (
                DedupCategory::Rename,
                ebpf_hint_hash(rec.sanitized_path_hint.as_deref()),
            ),
            EbpfEventKind::FileOpenWrite => (
                DedupCategory::FileWriteIntent,
                ebpf_hint_hash(rec.sanitized_path_hint.as_deref()),
            ),
            EbpfEventKind::ProcessExec => (DedupCategory::ProcessExec, rec.aux_u64_a),
            EbpfEventKind::ProcessExit => (DedupCategory::ProcessExit, rec.aux_u64_a),
            EbpfEventKind::ProcessFork => (DedupCategory::ProcessFork, u64::from(rec.aux_u32_a)),
            EbpfEventKind::NetConnect => (
                DedupCategory::NetConnect,
                rec.aux_u64_a ^ u64::from(rec.aux_u32_b),
            ),
        };

        let exact_key = DedupKey {
            tgid: rec.tgid,
            category,
            discriminator: disc,
        };

        if let Some(&prev_ns) = self.seen.peek(&exact_key)
            && rec.monotonic_ns.saturating_sub(prev_ns) <= self.window_ns
        {
            self.collapsed_total = self.collapsed_total.saturating_add(1);
            return true;
        }

        // For rename/open overlap with fanotify, also check the coarse `(tgid, category, 0)` key
        // so path-prefix truncation in eBPF still collapses against the primary fanotify event.
        if matches!(
            category,
            DedupCategory::Rename | DedupCategory::FileWriteIntent
        ) && disc != 0
        {
            let coarse_key = DedupKey {
                tgid: rec.tgid,
                category,
                discriminator: 0,
            };
            if let Some(&prev_ns) = self.seen.peek(&coarse_key)
                && rec.monotonic_ns.saturating_sub(prev_ns) <= self.window_ns
            {
                self.collapsed_total = self.collapsed_total.saturating_add(1);
                return true;
            }
        }

        let slot = self
            .seen
            .get_or_insert_with(exact_key, rec.monotonic_ns, || rec.monotonic_ns);
        *slot = rec.monotonic_ns;
        false
    }

    pub const fn collapsed_total(&self) -> u64 {
        self.collapsed_total
    }

    pub fn tracked_entries(&self) -> usize {
        self.seen.len()
    }
}

fn fanotify_path_hint_hash(rel_path: Option<&str>) -> u64 {
    let Some(p) = rel_path else {
        return 0;
    };
    let basename = p.rsplit('/').next().unwrap_or(p);
    let prefix = if basename.len() > 15 {
        &basename.as_bytes()[..15]
    } else {
        basename.as_bytes()
    };
    if prefix.is_empty() {
        0
    } else {
        fnv1a_64(prefix)
    }
}

fn ebpf_hint_hash(hint: Option<&str>) -> u64 {
    let Some(h) = hint else {
        return 0;
    };
    let basename = h.rsplit('/').next().unwrap_or(h);
    let prefix = if basename.len() > 15 {
        &basename.as_bytes()[..15]
    } else {
        basename.as_bytes()
    };
    if prefix.is_empty() {
        0
    } else {
        fnv1a_64(prefix)
    }
}

/// Bounded short-lived process lifecycle context captured from eBPF `fork`/`exec`/`exit`/`connect`.
///
/// Used as supplemental attribution/group context when `/proc/<pid>` is already gone.
/// Never carries raw command lines or network payloads (`ADR-012`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfProcessContext {
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub pid_ns_inum: u32,
    pub cgroup_id: u64,
    pub untrusted_comm: String,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub exec_seen: bool,
    pub exited: bool,
    pub exit_code: Option<u32>,
    pub exec_argv_summary: Option<ExecArgvSummary>,
    pub net_connect_count: u32,
    pub last_net_connect: Option<NetConnectMetadata>,
}

impl EbpfProcessContext {
    /// Builds a `GroupContext` suitable for `DetectionEngine::evaluate` fan-out correlation.
    pub fn to_group_context(&self) -> GroupContext {
        GroupContext {
            cgroup_path: if self.cgroup_id != 0 {
                Some(format!("cgroup-id:{}", self.cgroup_id))
            } else {
                None
            },
            session_id: None,
            parent_pid: if self.ppid > 1 { Some(self.ppid) } else { None },
            parent_start_time_ticks: None,
        }
    }
}

/// Outcome of ingesting a single raw eBPF record into [`EbpfTelemetryPipeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfIngestOutcome {
    /// Record was validated, normalized, and queued for detection/attribution.
    Queued,
    /// Record updated process context only (or was collapsed by deduplicator).
    Deduplicated,
    /// Record was valid, but userspace queue was full (explicitly counted & degraded).
    DroppedUserspaceQueueFull,
    /// Record failed ABI/bounds validation (counted in `parse_errors`).
    RejectedInvalid,
}

/// Snapshot of eBPF telemetry pipeline counters and backpressure/degraded state (`SR-FAIL-04`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfPipelineHealth {
    pub records_received_total: u64,
    pub records_queued_total: u64,
    pub deduplicated_events_total: u64,
    pub parse_errors_total: u64,
    pub kernel_ringbuf_drops_total: u64,
    pub kernel_filtered_events_total: u64,
    pub userspace_queue_drops_total: u64,
    pub total_dropped_events: u64,
    pub telemetry_degraded: bool,
    pub active_process_contexts: usize,
    pub dedup_table_entries: usize,
    pub userspace_queue_depth: usize,
    pub userspace_queue_capacity: usize,
}

/// Normalized eBPF telemetry output paired with optional process group context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEbpfEvent {
    pub envelope: EventEnvelope,
    pub group_context: Option<GroupContext>,
}

/// Pure-Rust eBPF telemetry normalizer, deduplicator, and bounded process-context cache.
#[derive(Debug)]
pub struct EbpfTelemetryPipeline {
    queue: BoundedRingQueue<NormalizedEbpfEvent>,
    dedup: EventDeduplicator,
    process_contexts: BoundedLruTable<u32, EbpfProcessContext>,
    host_pid_ns_inum: Option<u32>,
    next_sequence_id: u64,
    records_received_total: u64,
    records_queued_total: u64,
    parse_errors_total: u64,
    kernel_ringbuf_drops_total: u64,
    kernel_filtered_events_total: u64,
    userspace_queue_drops_total: u64,
    unreported_drop_delta: u64,
}

impl EbpfTelemetryPipeline {
    /// Creates a bounded telemetry pipeline from validated [`EbpfTelemetryConfig`].
    pub fn new(
        config: &EbpfTelemetryConfig,
        host_pid_ns_inum: Option<u32>,
    ) -> Result<Self, CyroWallError> {
        config.validate()?;
        Ok(Self {
            queue: BoundedRingQueue::with_capacity(config.userspace_queue_capacity),
            dedup: EventDeduplicator::new(config.dedup_window_ms, config.dedup_table_capacity),
            // Keep short-lived process context for 60 s monotonic TTL (or until LRU capacity eviction).
            process_contexts: BoundedLruTable::new(
                config.process_context_cache_capacity,
                60_000_000_000,
            ),
            host_pid_ns_inum,
            next_sequence_id: 1,
            records_received_total: 0,
            records_queued_total: 0,
            parse_errors_total: 0,
            kernel_ringbuf_drops_total: 0,
            kernel_filtered_events_total: 0,
            userspace_queue_drops_total: 0,
            unreported_drop_delta: 0,
        })
    }

    /// Feeds a primary `fanotify` event into the deduplicator so overlapping eBPF rename/open
    /// syscall events within `dedup_window_ms` do not double-score in `DetectionEngine`.
    pub fn observe_fanotify_event(&mut self, event: &FileEvent) {
        self.dedup.record_primary_fanotify(event);
    }

    /// Updates cumulative kernel per-CPU drop and volume-filter counters read from BPF maps.
    ///
    /// If `kernel_drops` increased since the last poll, marks backpressure/degraded state and
    /// enqueues a visible `EventKind::QueueOverflow` marker (`SR-FAIL-04`).
    pub fn sync_kernel_counters(
        &mut self,
        kernel_drops_total: u64,
        kernel_filtered_total: u64,
        now_monotonic_ns: u64,
        now_wall_ms: u64,
    ) {
        self.kernel_filtered_events_total =
            self.kernel_filtered_events_total.max(kernel_filtered_total);
        if kernel_drops_total > self.kernel_ringbuf_drops_total {
            let delta = kernel_drops_total - self.kernel_ringbuf_drops_total;
            self.kernel_ringbuf_drops_total = kernel_drops_total;
            self.unreported_drop_delta = self.unreported_drop_delta.saturating_add(delta);
            self.push_overflow_marker(delta, now_monotonic_ns, now_wall_ms);
        }
    }

    /// Parses and ingests a raw 96-byte ring-buffer sample from `bpf/cyrowall_telemetry.bpf.c`.
    pub fn ingest_raw_record(&mut self, raw: &[u8], now_wall_ms: u64) -> EbpfIngestOutcome {
        match parse_raw_ebpf_record(raw) {
            Ok(parsed) => self.ingest_parsed(parsed, now_wall_ms),
            Err(_) => {
                self.parse_errors_total = self.parse_errors_total.saturating_add(1);
                EbpfIngestOutcome::RejectedInvalid
            }
        }
    }

    /// Ingests an already-parsed eBPF record, updating process context, deduplication, and queue.
    pub fn ingest_parsed(&mut self, rec: ParsedEbpfRecord, now_wall_ms: u64) -> EbpfIngestOutcome {
        self.records_received_total = self.records_received_total.saturating_add(1);
        let group_ctx = self.update_process_context(&rec);

        if self.dedup.check_and_record_ebpf(&rec) {
            return EbpfIngestOutcome::Deduplicated;
        }

        let Some(envelope) = self.normalize_record(&rec, now_wall_ms) else {
            self.parse_errors_total = self.parse_errors_total.saturating_add(1);
            return EbpfIngestOutcome::RejectedInvalid;
        };

        let item = NormalizedEbpfEvent {
            envelope,
            group_context: Some(group_ctx),
        };
        match self.queue.try_push(item) {
            QueuePushOutcome::Enqueued => {
                self.records_queued_total = self.records_queued_total.saturating_add(1);
                EbpfIngestOutcome::Queued
            }
            QueuePushOutcome::DroppedOverflow { .. } => {
                self.userspace_queue_drops_total =
                    self.userspace_queue_drops_total.saturating_add(1);
                self.unreported_drop_delta = self.unreported_drop_delta.saturating_add(1);
                EbpfIngestOutcome::DroppedUserspaceQueueFull
            }
        }
    }

    /// Pops the next normalized eBPF telemetry event for the detection/attribution pipeline.
    pub fn pop_event(&mut self) -> Option<NormalizedEbpfEvent> {
        self.queue.pop()
    }

    /// Looks up cached eBPF lifecycle/argv/connect context for a PID (e.g. short-lived process).
    pub fn lookup_process_context(&self, tgid: u32) -> Option<EbpfProcessContext> {
        self.process_contexts.peek(&tgid).cloned()
    }

    /// Returns current pipeline counters and explicit drop/degraded status.
    pub fn health_snapshot(&self) -> EbpfPipelineHealth {
        let total_drops = self
            .kernel_ringbuf_drops_total
            .saturating_add(self.userspace_queue_drops_total);
        EbpfPipelineHealth {
            records_received_total: self.records_received_total,
            records_queued_total: self.records_queued_total,
            deduplicated_events_total: self.dedup.collapsed_total(),
            parse_errors_total: self.parse_errors_total,
            kernel_ringbuf_drops_total: self.kernel_ringbuf_drops_total,
            kernel_filtered_events_total: self.kernel_filtered_events_total,
            userspace_queue_drops_total: self.userspace_queue_drops_total,
            total_dropped_events: total_drops,
            telemetry_degraded: total_drops > 0,
            active_process_contexts: self.process_contexts.len(),
            dedup_table_entries: self.dedup.tracked_entries(),
            userspace_queue_depth: self.queue.len(),
            userspace_queue_capacity: self.queue.capacity(),
        }
    }

    fn update_process_context(&mut self, rec: &ParsedEbpfRecord) -> GroupContext {
        let already_present = self.process_contexts.peek(&rec.tgid).is_some();
        let entry = self
            .process_contexts
            .get_or_insert_with(rec.tgid, rec.monotonic_ns, || EbpfProcessContext {
                tgid: rec.tgid,
                ppid: rec.ppid,
                uid: rec.uid,
                gid: rec.gid,
                pid_ns_inum: rec.pid_ns_inum,
                cgroup_id: rec.cgroup_id,
                untrusted_comm: rec.sanitized_comm.clone(),
                first_seen_ns: rec.monotonic_ns,
                last_seen_ns: rec.monotonic_ns,
                exec_seen: false,
                exited: false,
                exit_code: None,
                exec_argv_summary: None,
                net_connect_count: 0,
                last_net_connect: None,
            });

        if already_present {
            entry.last_seen_ns = rec.monotonic_ns;
            if rec.ppid > 0 {
                entry.ppid = rec.ppid;
            }
            if rec.cgroup_id != 0 {
                entry.cgroup_id = rec.cgroup_id;
            }
            if rec.pid_ns_inum != 0 {
                entry.pid_ns_inum = rec.pid_ns_inum;
            }
            if !rec.sanitized_comm.is_empty() {
                entry.untrusted_comm.clone_from(&rec.sanitized_comm);
            }
        }
        match rec.kind {
            EbpfEventKind::ProcessExec => {
                entry.exec_seen = true;
                if rec.exec_argv_summary.is_some() {
                    entry.exec_argv_summary = rec.exec_argv_summary;
                }
            }
            EbpfEventKind::ProcessExit => {
                entry.exited = true;
                entry.exit_code = Some((rec.aux_u64_a & 0xFFFF_FFFF) as u32);
            }
            EbpfEventKind::NetConnect => {
                entry.net_connect_count = entry.net_connect_count.saturating_add(1);
                if rec.net_connect.is_some() {
                    entry.last_net_connect = rec.net_connect;
                }
            }
            _ => {}
        }
        let group = entry.to_group_context();

        // On fork, also seed a lightweight child context entry with verified parent TGID.
        if rec.kind == EbpfEventKind::ProcessFork && rec.aux_u32_a > 1 {
            let child_tgid = rec.aux_u32_a;
            if self.process_contexts.peek(&child_tgid).is_none() {
                let _ =
                    self.process_contexts
                        .get_or_insert_with(child_tgid, rec.monotonic_ns, || EbpfProcessContext {
                            tgid: child_tgid,
                            ppid: rec.tgid,
                            uid: rec.uid,
                            gid: rec.gid,
                            pid_ns_inum: rec.pid_ns_inum,
                            cgroup_id: rec.cgroup_id,
                            untrusted_comm: rec.sanitized_comm.clone(),
                            first_seen_ns: rec.monotonic_ns,
                            last_seen_ns: rec.monotonic_ns,
                            exec_seen: false,
                            exited: false,
                            exit_code: None,
                            exec_argv_summary: None,
                            net_connect_count: 0,
                            last_net_connect: None,
                        });
            }
        }

        group
    }

    fn normalize_record(
        &mut self,
        rec: &ParsedEbpfRecord,
        now_wall_ms: u64,
    ) -> Option<EventEnvelope> {
        let kind = match rec.kind {
            EbpfEventKind::ProcessFork => EventKind::ProcessFork,
            EbpfEventKind::ProcessExec => EventKind::ProcessExec,
            EbpfEventKind::ProcessExit => EventKind::ProcessExit,
            EbpfEventKind::FileRename => EventKind::MovedTo,
            EbpfEventKind::FileOpenWrite => EventKind::Modify,
            EbpfEventKind::NetConnect => EventKind::NetworkConnect,
        };

        let namespace_isolation = match (self.host_pid_ns_inum, rec.pid_ns_inum) {
            (_, 0) => NamespaceIsolation::Unresolved,
            (Some(host), inum) if host != inum => NamespaceIsolation::NestedPidNamespace,
            _ => NamespaceIsolation::Host,
        };

        // Safety invariant (`SR-ID-01..03`, `ADR-001`): eBPF telemetry alone does NOT provide
        // a verified `pidfd` or `/proc` `start_time_ticks`, so confidence is strictly `Low`
        // (making standalone eBPF records ineligible for automatic `SUSPEND`).
        let proc_identity = if rec.tgid > 0 {
            Some(ProcessIdentity {
                pid: rec.tgid,
                uid: rec.uid,
                gid: rec.gid,
                start_time_ticks: None,
                pidfd_verified: false,
                untrusted_comm: if rec.sanitized_comm.is_empty() {
                    "unknown".to_owned()
                } else {
                    rec.sanitized_comm.clone()
                },
                confidence: AttributionConfidence::Low,
                namespace_isolation,
            })
        } else {
            None
        };

        let dropped_before = self.unreported_drop_delta;
        self.unreported_drop_delta = 0;

        let event = FileEvent {
            monotonic_ns: rec.monotonic_ns,
            wall_time_ms: now_wall_ms,
            source: EventSource::EbpfTelemetry,
            kind,
            protected_root_label: EBPF_TELEMETRY_ROOT_LABEL.to_owned(),
            device_id: None,
            inode: None,
            relative_path_root_only: rec.sanitized_path_hint.clone(),
            process: proc_identity,
            is_canary: false,
            canary_id: None,
            dropped_before,
        };

        let seq = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);
        EventEnvelope::new(seq, event).ok()
    }

    fn push_overflow_marker(&mut self, dropped: u64, monotonic_ns: u64, wall_time_ms: u64) {
        let ev = FileEvent {
            monotonic_ns,
            wall_time_ms,
            source: EventSource::EbpfTelemetry,
            kind: EventKind::QueueOverflow,
            protected_root_label: EBPF_TELEMETRY_ROOT_LABEL.to_owned(),
            device_id: None,
            inode: None,
            relative_path_root_only: None,
            process: None,
            is_canary: false,
            canary_id: None,
            dropped_before: dropped,
        };
        let seq = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);
        if let Ok(env) = EventEnvelope::new(seq, ev) {
            let _ = self.queue.try_push(NormalizedEbpfEvent {
                envelope: env,
                group_context: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::abi::{
        EBPF_ABI_VERSION, EBPF_COMM_LEN, EBPF_FLAG_ARGV_SUMMARY_PRESENT, EBPF_PATH_HINT_LEN,
        RawEbpfRecordV1,
    };

    fn make_raw(kind: EbpfEventKind, tgid: u32, ts_ns: u64, hint: &str) -> [u8; 96] {
        let mut comm = [0u8; EBPF_COMM_LEN];
        comm[..6].copy_from_slice(b"worker");
        let mut path_hint = [0u8; EBPF_PATH_HINT_LEN];
        let hlen = hint.len().min(EBPF_PATH_HINT_LEN - 1);
        path_hint[..hlen].copy_from_slice(&hint.as_bytes()[..hlen]);
        RawEbpfRecordV1 {
            abi_version: EBPF_ABI_VERSION,
            kind: kind as u16,
            flags: if kind == EbpfEventKind::ProcessExec {
                EBPF_FLAG_ARGV_SUMMARY_PRESENT
            } else {
                0
            },
            ts_ns,
            pid: tgid,
            tgid,
            ppid: 500,
            uid: 1000,
            gid: 1000,
            pid_ns_inum: 4026531836,
            cgroup_id: 9001,
            aux_u64_a: 0x1122_3344,
            aux_u32_a: 42,
            aux_u32_b: 3,
            comm,
            path_hint,
        }
        .to_le_bytes()
    }

    #[test]
    fn deduplicates_fanotify_and_ebpf_rename_overlap() {
        let cfg = EbpfTelemetryConfig::default();
        let mut pipe = EbpfTelemetryPipeline::new(&cfg, Some(4026531836)).expect("pipeline");

        // Fanotify observes rename of `doc1.pdf.enc` at t=100ms
        let fan_ev = FileEvent {
            monotonic_ns: 100_000_000,
            wall_time_ms: 1000,
            source: EventSource::FanotifyNotify,
            kind: EventKind::MovedTo,
            protected_root_label: "Documents".to_owned(),
            device_id: Some(1),
            inode: Some(2),
            relative_path_root_only: Some("sub/doc1.pdf.enc".to_owned()),
            process: Some(ProcessIdentity {
                pid: 4242,
                uid: 1000,
                gid: 1000,
                start_time_ticks: Some(100),
                pidfd_verified: true,
                untrusted_comm: "worker".to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: NamespaceIsolation::Host,
            }),
            is_canary: false,
            canary_id: None,
            dropped_before: 0,
        };
        pipe.observe_fanotify_event(&fan_ev);

        // eBPF reports rename of same file 5ms later -> collapsed
        let raw_dup = make_raw(EbpfEventKind::FileRename, 4242, 105_000_000, "doc1.pdf.enc");
        assert_eq!(
            pipe.ingest_raw_record(&raw_dup, 1005),
            EbpfIngestOutcome::Deduplicated
        );

        // Different file at 106ms -> queued
        let raw_new = make_raw(EbpfEventKind::FileRename, 4242, 106_000_000, "doc2.pdf.enc");
        assert_eq!(
            pipe.ingest_raw_record(&raw_new, 1006),
            EbpfIngestOutcome::Queued
        );

        let health = pipe.health_snapshot();
        assert_eq!(health.deduplicated_events_total, 1);
        assert_eq!(health.records_queued_total, 1);
    }

    #[test]
    fn tracks_kernel_and_userspace_drops_visibly_and_never_elevates_action_eligibility() {
        let cfg = EbpfTelemetryConfig {
            userspace_queue_capacity: 256,
            ..EbpfTelemetryConfig::default()
        };
        let mut pipe = EbpfTelemetryPipeline::new(&cfg, Some(4026531836)).expect("pipeline");

        // Trigger kernel drop counter update
        pipe.sync_kernel_counters(17, 500, 1_000_000, 1000);
        let overflow = pipe.pop_event().expect("overflow marker");
        assert_eq!(overflow.envelope.event.kind, EventKind::QueueOverflow);
        assert_eq!(overflow.envelope.event.dropped_before, 17);

        // Ingest exec event -> verify standalone eBPF record is NOT action_eligible
        let raw_exec = make_raw(EbpfEventKind::ProcessExec, 7777, 2_000_000, "");
        assert_eq!(
            pipe.ingest_raw_record(&raw_exec, 1002),
            EbpfIngestOutcome::Queued
        );
        let ev = pipe.pop_event().expect("exec event");
        let proc_id = ev.envelope.event.process.expect("process identity");
        assert_eq!(proc_id.confidence, AttributionConfidence::Low);
        assert!(!proc_id.is_action_eligible());

        // Short-lived process context cached
        let ctx = pipe.lookup_process_context(7777).expect("cached context");
        assert_eq!(ctx.ppid, 500);
        assert_eq!(ctx.cgroup_id, 9001);
        assert!(ctx.exec_seen);
        assert!(ctx.exec_argv_summary.is_some());

        let health = pipe.health_snapshot();
        assert!(health.telemetry_degraded);
        assert_eq!(health.kernel_ringbuf_drops_total, 17);
        assert_eq!(health.kernel_filtered_events_total, 500);
    }
}
