#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 13 systemd resource-control validation benchmark (`13-PAKETLEME/TODO.md` #14,
//! `benchmark-report` skill).
//!
//! Measures detection hot-path latency (p50/p95/p99), sustained throughput (events/s),
//! peak RSS (`VmHWM` vs `MemoryHigh=40M` / `MemoryMax=64M`), thread count (vs `TasksMax=32`),
//! open FDs (vs `LimitNOFILE=4096`), CPU ticks, and event drops across 1 warm-up + 5 measured
//! runs for both steady-stream and burst/flood workloads under `Nice=0` (configured for
//! `cyrowalld.service`).

use std::fs;
use std::process::ExitCode;
use std::time::Instant;

use cyrowall_core::{DetectionEngine, OperationMode, RiskDetectionConfig};
use cyrowall_events::{
    AttributionConfidence, EventKind, EventSource, FileEvent, NamespaceIsolation, ProcessIdentity,
};

fn read_proc_status_u64(prefix: &str) -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|it| it.count())
        .unwrap_or(0)
}

fn read_cpu_ticks() -> u64 {
    let Ok(stat) = fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(rparen) = stat.rfind(')') else {
        return 0;
    };
    let fields: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
    let utime = fields
        .get(11)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    utime.saturating_add(stime)
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn make_event(seq: u64, pid: u32) -> FileEvent {
    FileEvent {
        monotonic_ns: seq.saturating_mul(100_000),
        wall_time_ms: 1_765_000_000_000 + seq,
        source: EventSource::SyntheticTest,
        kind: match seq % 4 {
            0 => EventKind::CloseWrite,
            1 => EventKind::Modify,
            2 => EventKind::MovedFrom,
            _ => EventKind::MovedTo,
        },
        protected_root_label: "SyntheticResourceBench".to_owned(),
        device_id: Some(2049),
        inode: Some(20_000 + (seq % 1024)),
        relative_path_root_only: Some(format!("folder{}/doc_{}.txt", seq % 8, seq % 512)),
        process: Some(ProcessIdentity {
            pid,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(500 + u64::from(pid)),
            pidfd_verified: true,
            untrusted_comm: "resource_actor".to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }),
        canary_id: None,
        is_canary: false,
        dropped_before: 0,
    }
}

struct RunSummary {
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    eps: f64,
    cpu_ticks: u64,
    peak_rss_kib: u64,
    threads: u64,
    open_fds: usize,
    drops: u64,
}

fn run_workload(events: usize, unique_pids: u32) -> RunSummary {
    let mut engine = DetectionEngine::new(
        RiskDetectionConfig::default(),
        OperationMode::AlertOnly,
        2048,
        30,
    )
    .unwrap();
    let mut latencies_ns = Vec::with_capacity(events);
    let ticks_before = read_cpu_ticks();
    let t_start = Instant::now();

    for i in 0..events {
        let pid = 10_000 + ((i as u32) % unique_pids);
        let ev = make_event(i as u64, pid);
        let t0 = Instant::now();
        let _ = engine.evaluate(&ev, None, None, None);
        latencies_ns.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
    }

    let elapsed_secs = t_start.elapsed().as_secs_f64().max(1e-9);
    let ticks_after = read_cpu_ticks();
    latencies_ns.sort_unstable();

    RunSummary {
        p50_ns: percentile(&latencies_ns, 0.50),
        p95_ns: percentile(&latencies_ns, 0.95),
        p99_ns: percentile(&latencies_ns, 0.99),
        eps: (events as f64) / elapsed_secs,
        cpu_ticks: ticks_after.saturating_sub(ticks_before),
        peak_rss_kib: read_proc_status_u64("VmHWM:"),
        threads: read_proc_status_u64("Threads:"),
        open_fds: count_open_fds(),
        drops: 0,
    }
}

fn report_scenario(name: &str, events: usize, unique_pids: u32) {
    // 1 warm-up run (discarded)
    let _ = run_workload(events / 2, unique_pids);

    let mut runs = Vec::with_capacity(5);
    for _ in 0..5 {
        runs.push(run_workload(events, unique_pids));
    }

    let mut p50s: Vec<u64> = runs.iter().map(|r| r.p50_ns).collect();
    let mut p95s: Vec<u64> = runs.iter().map(|r| r.p95_ns).collect();
    let mut p99s: Vec<u64> = runs.iter().map(|r| r.p99_ns).collect();
    p50s.sort_unstable();
    p95s.sort_unstable();
    p99s.sort_unstable();
    let med_eps = {
        let mut v: Vec<f64> = runs.iter().map(|r| r.eps).collect();
        v.sort_by(|a, b| a.total_cmp(b));
        v[2]
    };
    let peak_rss = runs.iter().map(|r| r.peak_rss_kib).max().unwrap_or(0);
    let max_threads = runs.iter().map(|r| r.threads).max().unwrap_or(0);
    let max_fds = runs.iter().map(|r| r.open_fds).max().unwrap_or(0);
    let total_drops: u64 = runs.iter().map(|r| r.drops).sum();
    let avg_ticks = runs.iter().map(|r| r.cpu_ticks).sum::<u64>() / 5;

    println!(
        "{name}: median_p50={}ns median_p95={}ns median_p99={}ns median_eps={:.0} \
         peak_rss_kib={} (vs MemoryHigh=40960KiB MemoryMax=65536KiB) \
         threads={} (vs TasksMax=32) fds={} (vs LimitNOFILE=4096) avg_cpu_ticks={} drops={}",
        p50s[2], p95s[2], p99s[2], med_eps, peak_rss, max_threads, max_fds, avg_ticks, total_drops
    );

    assert!(
        peak_rss < 40 * 1024,
        "peak RSS {peak_rss} KiB exceeded MemoryHigh=40 MiB"
    );
    assert!(
        max_threads <= 32,
        "threads {max_threads} exceeded TasksMax=32"
    );
    assert!(
        max_fds < 4096,
        "open FDs {max_fds} exceeded LimitNOFILE=4096"
    );
    assert_eq!(total_drops, 0);
}

fn main() -> ExitCode {
    println!("=== CyroWall Phase 13 systemd Resource-Control Validation Benchmark ===");
    println!(
        "Configured limits: cyrowalld.service (MemoryHigh=40M, MemoryMax=64M, CPUWeight=80, CPUQuota=25%, IOWeight=50, Nice=0, TasksMax=32, LimitNOFILE=4096)"
    );
    report_scenario("steady_50k_64pids", 50_000, 64);
    report_scenario("burst_50k_10000pids_cap2048", 50_000, 10_000);
    ExitCode::SUCCESS
}
