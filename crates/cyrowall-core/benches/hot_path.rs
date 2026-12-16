#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use cyrowall_core::{
    BoundedProcessMap, BoundedRingQueue, DetectionEngine, OperationMode, RedactedAuditRecord,
    RiskDetectionConfig,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, ProcessIdentity,
};

fn sample_envelope_json() -> Vec<u8> {
    let ev = FileEvent {
        monotonic_ns: 1_000_000,
        wall_time_ms: 1_765_000_000_000,
        source: EventSource::SyntheticTest,
        kind: EventKind::CloseWrite,
        protected_root_label: "SyntheticDocs".to_owned(),
        device_id: Some(2049),
        inode: Some(5000),
        relative_path_root_only: Some("doc_0001.txt".to_owned()),
        process: Some(ProcessIdentity {
            pid: 12345,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(8888),
            pidfd_verified: true,
            untrusted_comm: "bench_writer".to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: cyrowall_events::NamespaceIsolation::Host,
        }),
        is_canary: false,
        canary_id: None,
        dropped_before: 0,
    };
    let env = EventEnvelope::new(1, ev).expect("valid");
    serde_json::to_vec(&env).expect("serialize")
}

fn bench_hot_path(c: &mut Criterion) {
    let payload = sample_envelope_json();
    let env = EventEnvelope::from_json_bytes(&payload).expect("valid");

    c.bench_function("event_parse_and_validate", |b| {
        b.iter(|| EventEnvelope::from_json_bytes(black_box(&payload)).expect("valid"));
    });

    c.bench_function("redacted_audit_projection", |b| {
        b.iter(|| RedactedAuditRecord::from_envelope(black_box(&env)));
    });

    c.bench_function("bounded_queue_and_map_step", |b| {
        let mut q: BoundedRingQueue<u64> = BoundedRingQueue::with_capacity(4096);
        let mut map: BoundedProcessMap<u32, u64> = BoundedProcessMap::new(2048, 30_000_000_000);
        let mut seq = 0u64;
        b.iter(|| {
            seq = seq.wrapping_add(1);
            let _ = q.try_push(black_box(seq));
            if let Some(v) = q.pop() {
                map.upsert((v % 1024) as u32, v, v.saturating_mul(1000));
            }
        });
    });

    c.bench_function("detection_engine_evaluate", |b| {
        let mut engine = DetectionEngine::new(
            RiskDetectionConfig::default(),
            OperationMode::AlertOnly,
            2048,
            30,
        )
        .expect("engine");
        let mut seq = 0u64;
        b.iter(|| {
            seq = seq.wrapping_add(1);
            let mut ev = env.event.clone();
            ev.monotonic_ns = seq.saturating_mul(100_000);
            ev.inode = Some(seq % 256);
            black_box(engine.evaluate(black_box(&ev), None, None, None));
        });
    });
}

criterion_group!(benches, bench_hot_path);
criterion_main!(benches);
