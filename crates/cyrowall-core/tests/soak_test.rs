#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

use cyrowall_core::{BoundedProcessMap, BoundedRingQueue, QueuePushOutcome, RedactedAuditRecord};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, ProcessIdentity,
};

fn count_open_fds() -> Option<usize> {
    fs::read_dir("/proc/self/fd").ok().map(|iter| iter.count())
}

fn read_vm_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

/// Bounded-memory and zero-FD-leak soak test under sustained synthetic event flood (`testing.md`).
#[test]
fn soak_bounded_queue_and_map_stability() {
    const TOTAL_EVENTS: u64 = 50_000;
    const QUEUE_CAP: usize = 1024;
    const MAP_CAP: usize = 512;

    let fds_before = count_open_fds();
    let rss_before_kib = read_vm_rss_kib();

    let mut queue: BoundedRingQueue<EventEnvelope> = BoundedRingQueue::with_capacity(QUEUE_CAP);
    let mut map: BoundedProcessMap<u32, u64> = BoundedProcessMap::new(MAP_CAP, 30_000_000_000);
    let mut processed: u64 = 0;

    for seq in 0..TOTAL_EVENTS {
        let pid = 10_000 + (seq % 2_000) as u32;
        let now_ns = seq * 1_000_000; // deterministic monotonic clock
        let ev = FileEvent {
            monotonic_ns: now_ns,
            wall_time_ms: 1_765_000_000_000 + seq,
            source: EventSource::SyntheticTest,
            kind: EventKind::CloseWrite,
            protected_root_label: "SyntheticSoak".to_owned(),
            device_id: Some(1),
            inode: Some(seq),
            relative_path_root_only: Some(format!("file_{seq}.dat")),
            process: Some(ProcessIdentity {
                pid,
                uid: 1000,
                gid: 1000,
                start_time_ticks: Some(42),
                pidfd_verified: true,
                untrusted_comm: "soak_worker".to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: cyrowall_events::NamespaceIsolation::Host,
            }),
            is_canary: false,
            canary_id: None,
            dropped_before: queue.dropped_total(),
        };
        let env = EventEnvelope::new(seq, ev).expect("valid synthetic event");

        // Burst enqueue, draining every 64 events to also exercise bounded behavior.
        if let QueuePushOutcome::Enqueued = queue.try_push(env)
            && seq % 64 == 0
        {
            while let Some(item) = queue.pop() {
                let _redacted = RedactedAuditRecord::from_envelope(&item);
                if let Some(p) = &item.event.process {
                    map.upsert(p.pid, item.sequence_id, item.event.monotonic_ns);
                }
                processed += 1;
            }
        }
    }

    while let Some(item) = queue.pop() {
        let _redacted = RedactedAuditRecord::from_envelope(&item);
        if let Some(p) = &item.event.process {
            map.upsert(p.pid, item.sequence_id, item.event.monotonic_ns);
        }
        processed += 1;
    }

    assert_eq!(processed + queue.dropped_total(), TOTAL_EVENTS);
    assert!(map.len() <= MAP_CAP, "map exceeded hard cap");
    assert!(queue.is_empty());

    let fds_after = count_open_fds();
    if let (Some(before), Some(after)) = (fds_before, fds_after) {
        assert!(
            after <= before + 2,
            "unexpected FD growth during soak: before={before}, after={after}"
        );
    }

    let rss_after_kib = read_vm_rss_kib();
    if let (Some(before), Some(after)) = (rss_before_kib, rss_after_kib) {
        let delta_kib = after.saturating_sub(before);
        assert!(
            delta_kib < 16 * 1024,
            "unexpected RSS growth during soak: delta={delta_kib} KiB"
        );
    }
}

/// Phase 06 memory-growth soak test: floods `DetectionEngine` and `EntropySampler` with
/// 100,000 events across 20,000 unique PIDs and 2,000 cgroups (`06-DAVRANIS-ANALIZI/TODO.md`, `performance.md`).
#[test]
fn soak_detection_engine_and_entropy_memory_bounds() {
    use cyrowall_core::{
        DetectionEngine, EntropyBudgetConfig, EntropySampler, GroupContext, OperationMode,
        RiskDetectionConfig,
    };

    const TOTAL_EVENTS: u64 = 100_000;
    const MAX_PROCS: usize = 512;
    const MAX_GROUPS: usize = 128;
    const MAX_BASELINES: usize = 256;

    let fds_before = count_open_fds();
    let rss_before_kib = read_vm_rss_kib();

    let cfg = RiskDetectionConfig {
        max_tracked_groups: MAX_GROUPS,
        ..RiskDetectionConfig::default()
    };
    let mut engine = DetectionEngine::new(cfg, OperationMode::AlertOnly, MAX_PROCS, 30)
        .expect("detection engine");

    let mut sampler = EntropySampler::new(
        EntropyBudgetConfig {
            max_baseline_entries: MAX_BASELINES,
            max_samples_per_window: 512,
            max_total_bytes_per_window: 2 * 1024 * 1024,
            ..EntropyBudgetConfig::default()
        },
        30_000_000_000,
    );

    let sample_buf = vec![b'A'; 4096];

    for seq in 0..TOTAL_EVENTS {
        let pid = 20_000 + (seq % 20_000) as u32;
        let now_ns = seq * 500_000; // 0.5 ms per event -> 50 seconds total
        let ev = FileEvent {
            monotonic_ns: now_ns,
            wall_time_ms: 1_765_000_000_000 + seq,
            source: EventSource::SyntheticTest,
            kind: EventKind::CloseWrite,
            protected_root_label: "SyntheticSoak".to_owned(),
            device_id: Some(2049),
            inode: Some(seq),
            relative_path_root_only: Some(format!("d{}/f{}.txt", seq % 32, seq % 1024)),
            process: Some(ProcessIdentity {
                pid,
                uid: 1000,
                gid: 1000,
                start_time_ticks: Some(seq + 100),
                pidfd_verified: true,
                untrusted_comm: "flood_proc".to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: cyrowall_events::NamespaceIsolation::Host,
            }),
            is_canary: false,
            canary_id: None,
            dropped_before: 0,
        };
        let grp = GroupContext {
            cgroup_path: Some(format!("/user.slice/flood-{}.scope", seq % 2000)),
            session_id: Some((seq % 64) as u32),
            parent_pid: Some(1000 + (seq % 500) as u32),
            parent_start_time_ticks: Some(500),
        };
        let _assessment = engine.evaluate(&ev, None, Some(&grp), None);

        if seq % 100 == 0 {
            let _ = sampler.analyze_bytes(Some((2049, seq)), &sample_buf, Some("txt"), now_ns);
        }
    }

    let stats = engine.stats();
    assert_eq!(stats.events_processed, TOTAL_EVENTS);
    assert!(
        stats.tracked_processes <= MAX_PROCS,
        "tracked_processes {} exceeded hard cap {}",
        stats.tracked_processes,
        MAX_PROCS
    );
    assert!(
        stats.tracked_groups <= MAX_GROUPS,
        "tracked_groups {} exceeded hard cap {}",
        stats.tracked_groups,
        MAX_GROUPS
    );
    assert!(
        stats.process_evictions_capacity + stats.process_evictions_expired > 0,
        "expected bounded evictions under 20k-PID flood"
    );
    assert!(
        stats.group_evictions_capacity + stats.group_evictions_expired > 0,
        "expected bounded group evictions under 2k-group flood"
    );
    assert!(
        sampler.baseline_len() <= MAX_BASELINES,
        "entropy baseline cache {} exceeded cap {}",
        sampler.baseline_len(),
        MAX_BASELINES
    );

    let fds_after = count_open_fds();
    if let (Some(before), Some(after)) = (fds_before, fds_after) {
        assert!(
            after <= before + 2,
            "unexpected FD growth during detection soak: before={before}, after={after}"
        );
    }

    let rss_after_kib = read_vm_rss_kib();
    if let (Some(before), Some(after)) = (rss_before_kib, rss_after_kib) {
        let delta_kib = after.saturating_sub(before);
        assert!(
            delta_kib < 16 * 1024,
            "unexpected RSS growth during detection soak: delta={delta_kib} KiB"
        );
    }
}
