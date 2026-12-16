#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 06 reproducible benchmark harness (`benchmark-report` skill, `performance.md`).
//!
//! Runs 1 warmup + 5 measured runs across:
//! 1. Hot-path `DetectionEngine::evaluate` steady stream (50,000 events/run across 64 active PIDs)
//! 2. Hot-path `DetectionEngine::evaluate` PID flood (50,000 events/run across 10,000 unique PIDs, cap=2048)
//! 3. Off-hot-path bounded `EntropySampler::analyze_bytes` (4,096 B/sample)
//! 4. Synthetic FP/FN replay evaluation across all fixtures in `tests/fixtures/detection/`
//!
//! Outputs p50/p95/p99 latency, throughput (events/s), `VmHWM` peak RSS, open FD delta, CPU ticks,
//! evictions, and FP/FN counts.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use cyrowall_core::{
    DetectionEngine, EntropyBudgetConfig, EntropySampler, GroupContext, OperationMode,
    ReplayScenario, RiskDetectionConfig, RiskLevel,
};
use cyrowall_events::{
    AttributionConfidence, EventKind, EventSource, FileEvent, NamespaceIsolation, ProcessIdentity,
};

fn read_proc_status_kib(prefix: &str) -> u64 {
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
        monotonic_ns: seq.saturating_mul(100_000), // 10k events/s simulated clock
        wall_time_ms: 1_765_000_000_000 + seq,
        source: EventSource::SyntheticTest,
        kind: match seq % 4 {
            0 => EventKind::CloseWrite,
            1 => EventKind::Modify,
            2 => EventKind::MovedFrom,
            _ => EventKind::MovedTo,
        },
        protected_root_label: "SyntheticBench".to_owned(),
        device_id: Some(2049),
        inode: Some(10_000 + (seq % 512)),
        relative_path_root_only: Some(format!("dir{}/doc_{}.txt", seq % 8, seq % 256)),
        process: Some(ProcessIdentity {
            pid,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(1_000 + u64::from(pid)),
            pidfd_verified: true,
            untrusted_comm: "bench_actor".to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }),
        is_canary: false,
        canary_id: None,
        dropped_before: 0,
    }
}

fn run_hot_path_bench(label: &str, events_per_run: u64, pid_cardinality: u32) {
    println!(
        "=== {label} (1 warmup + 5 runs, {events_per_run} events/run, {pid_cardinality} PIDs) ==="
    );
    let grp = GroupContext {
        cgroup_path: Some("/user.slice/user-1000.slice/app.slice/bench.scope".to_owned()),
        session_id: Some(1),
        parent_pid: Some(900),
        parent_start_time_ticks: Some(900),
    };

    let mut latencies = Vec::with_capacity(events_per_run as usize);
    for run_idx in 0..6 {
        let mut engine = DetectionEngine::new(
            RiskDetectionConfig::default(),
            OperationMode::AlertOnly,
            2048,
            30,
        )
        .expect("engine");
        latencies.clear();
        let fds_before = count_open_fds();
        let cpu_before = read_cpu_ticks();
        let t_wall = Instant::now();

        for seq in 0..events_per_run {
            let pid = 10_000 + (seq as u32 % pid_cardinality);
            let ev = make_event(seq, pid);
            let t0 = Instant::now();
            let _res = engine.evaluate(&ev, None, Some(&grp), None);
            latencies.push(t0.elapsed().as_nanos() as u64);
        }

        let elapsed = t_wall.elapsed();
        let cpu_delta = read_cpu_ticks().saturating_sub(cpu_before);
        let fds_after = count_open_fds();
        let rss_kib = read_proc_status_kib("VmRSS:");
        let hwm_kib = read_proc_status_kib("VmHWM:");
        let stats = engine.stats();

        if run_idx == 0 {
            continue; // discard warm-up run
        }

        latencies.sort_unstable();
        let p50 = percentile(&latencies, 0.50);
        let p95 = percentile(&latencies, 0.95);
        let p99 = percentile(&latencies, 0.99);
        let eps = (events_per_run as f64 / elapsed.as_secs_f64()) as u64;

        println!(
            "run={run_idx} eps={eps} p50_ns={p50} p95_ns={p95} p99_ns={p99} cpu_ticks={cpu_delta} rss_kib={rss_kib} hwm_kib={hwm_kib} fd={fds_before}->{fds_after} tracked_procs={} evict_cap={} evict_exp={}",
            stats.tracked_processes,
            stats.process_evictions_capacity,
            stats.process_evictions_expired
        );
    }
}

fn run_entropy_bench() {
    println!("=== off_hot_path_entropy_4kib (1 warmup + 5 runs, 512 samples/run) ===");
    let mut x = 0x1234_5678_9abc_def1_u64;
    let mut sample = vec![0u8; 4096];
    for b in &mut sample {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
    }

    let mut latencies = Vec::with_capacity(512);
    for run_idx in 0..6 {
        let mut sampler = EntropySampler::new(
            EntropyBudgetConfig {
                max_samples_per_window: 512,
                max_total_bytes_per_window: 2 * 1024 * 1024,
                ..EntropyBudgetConfig::default()
            },
            30_000_000_000,
        );
        latencies.clear();
        for i in 0..512u64 {
            let t0 = Instant::now();
            let _ = sampler.analyze_bytes(Some((2049, i)), &sample, Some("bin"), 1_000 + i);
            latencies.push(t0.elapsed().as_nanos() as u64);
        }
        if run_idx == 0 {
            continue;
        }
        latencies.sort_unstable();
        println!(
            "run={run_idx} p50_ns={} p95_ns={} p99_ns={} bytes_total={}",
            percentile(&latencies, 0.50),
            percentile(&latencies, 0.95),
            percentile(&latencies, 0.99),
            sampler.stats().bytes_sampled_total
        );
    }
}

fn run_replay_summary() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures/detection");
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("fixtures dir")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();

    println!(
        "=== synthetic_fp_fn_replay_summary ({} fixtures) ===",
        paths.len()
    );
    for p in paths {
        let bytes = fs::read(&p).expect("read");
        let scenario = ReplayScenario::from_json_bytes(&bytes).expect("parse");
        let res = scenario.run().expect("run");
        println!(
            "fixture={} category={} steps={} peak_score={} peak_level={:?} first_critical_step={:?} action_eligible={} degraded={} allowlist_audit={}",
            res.scenario_name,
            res.category,
            res.steps_evaluated,
            res.peak_score,
            res.peak_level,
            res.first_critical_step,
            res.any_action_eligible,
            res.any_telemetry_degraded,
            res.any_allowlist_anomaly_audit
        );
        if scenario.category == "false_positive" {
            assert_ne!(res.peak_level, RiskLevel::Critical);
            assert!(!res.any_action_eligible);
        }
    }
}

fn main() -> ExitCode {
    run_hot_path_bench("hot_path_steady_64_pids", 50_000, 64);
    run_hot_path_bench("hot_path_pid_flood_10000_pids", 50_000, 10_000);
    run_entropy_bench();
    run_replay_summary();
    ExitCode::SUCCESS
}
