#![allow(clippy::unwrap_used, clippy::expect_used)]

//! System-level synthetic event benchmark & soak smoke harness (`performance.md`, Faz 03 TODO).
//!
//! Measures per-event p50/p95/p99 latency, sustained throughput (events/s), RSS (KiB),
//! open FD delta, CPU time (user+sys), and explicit drop count. Fails non-zero if
//! optional CI smoke regression thresholds are exceeded.

use std::env;
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

use cyrowall_core::{BoundedProcessMap, BoundedRingQueue, QueuePushOutcome, RedactedAuditRecord};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, ProcessIdentity,
};

fn read_vm_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn count_open_fds() -> Option<usize> {
    fs::read_dir("/proc/self/fd").ok().map(|it| it.count())
}

fn read_cpu_ticks() -> Option<u64> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
    // fields[11] = utime (field 14), fields[12] = stime (field 15)
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    Some(utime.saturating_add(stime))
}

fn parse_arg_u64(args: &[String], flag: &str, default: u64) -> u64 {
    args.windows(2)
        .find(|w| w[0] == flag)
        .and_then(|w| w[1].parse::<u64>().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let total_events = parse_arg_u64(&args, "--events", 50_000);
    let max_p95_us = parse_arg_u64(&args, "--max-p95-us", 500);
    let min_eps = parse_arg_u64(&args, "--min-eps", 5_000);

    let rss_before = read_vm_rss_kib().unwrap_or(0);
    let fds_before = count_open_fds().unwrap_or(0);
    let cpu_before = read_cpu_ticks().unwrap_or(0);

    let mut queue: BoundedRingQueue<EventEnvelope> = BoundedRingQueue::with_capacity(4096);
    let mut map: BoundedProcessMap<u32, u64> = BoundedProcessMap::new(2048, 30_000_000_000);
    let mut latencies_ns = Vec::with_capacity(total_events as usize);

    let sample_ev = FileEvent {
        monotonic_ns: 1_000_000,
        wall_time_ms: 1_765_000_000_000,
        source: EventSource::SyntheticTest,
        kind: EventKind::CloseWrite,
        protected_root_label: "SyntheticBench".to_owned(),
        device_id: Some(2049),
        inode: Some(777),
        relative_path_root_only: Some("bench_0001.dat".to_owned()),
        process: Some(ProcessIdentity {
            pid: 22222,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(100),
            pidfd_verified: true,
            untrusted_comm: "bench_gen".to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: cyrowall_events::NamespaceIsolation::Host,
        }),
        is_canary: false,
        canary_id: None,
        dropped_before: 0,
    };
    let sample_env = EventEnvelope::new(1, sample_ev).expect("valid");
    let wire_bytes = serde_json::to_vec(&sample_env).expect("serialize");

    let start = Instant::now();
    for seq in 0..total_events {
        let t0 = Instant::now();
        let parsed = EventEnvelope::from_json_bytes(&wire_bytes).expect("parse");
        if let QueuePushOutcome::Enqueued = queue.try_push(parsed)
            && let Some(ev) = queue.pop()
        {
            let _audit = RedactedAuditRecord::from_envelope(&ev);
            if let Some(p) = &ev.event.process {
                map.upsert(
                    p.pid.wrapping_add((seq % 1024) as u32),
                    seq,
                    seq.saturating_mul(1000),
                );
            }
        }
        latencies_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let elapsed = start.elapsed();

    latencies_ns.sort_unstable();
    let p50_ns = percentile(&latencies_ns, 0.50);
    let p95_ns = percentile(&latencies_ns, 0.95);
    let p99_ns = percentile(&latencies_ns, 0.99);

    let rss_after = read_vm_rss_kib().unwrap_or(0);
    let fds_after = count_open_fds().unwrap_or(0);
    let cpu_after = read_cpu_ticks().unwrap_or(0);
    let eps = if elapsed.as_secs_f64() > 0.0 {
        (total_events as f64 / elapsed.as_secs_f64()) as u64
    } else {
        0
    };

    println!(
        "{{\"events\":{total_events},\"elapsed_ms\":{:.2},\"events_per_sec\":{eps},\"p50_ns\":{p50_ns},\"p95_ns\":{p95_ns},\"p99_ns\":{p99_ns},\"dropped\":{},\"rss_before_kib\":{rss_before},\"rss_after_kib\":{rss_after},\"fds_before\":{fds_before},\"fds_after\":{fds_after},\"cpu_ticks_delta\":{}}}",
        elapsed.as_secs_f64() * 1000.0,
        queue.dropped_total(),
        cpu_after.saturating_sub(cpu_before)
    );

    let p95_us = p95_ns / 1_000;
    if p95_us > max_p95_us {
        eprintln!("REGRESSION: p95 latency {p95_us} us exceeded smoke budget {max_p95_us} us");
        return ExitCode::FAILURE;
    }
    if eps < min_eps {
        eprintln!("REGRESSION: throughput {eps} events/s below smoke floor {min_eps} events/s");
        return ExitCode::FAILURE;
    }
    if fds_after > fds_before + 2 {
        eprintln!("REGRESSION: open FDs grew from {fds_before} to {fds_after}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
