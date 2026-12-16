#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Reproducible Phase 04 Linux `fanotify` adapter benchmark (`benchmark-report` skill).
//!
//! Runs 1 discarded warmup + 5 measured runs per read-buffer size (4 KiB, 16 KiB, 32 KiB)
//! strictly inside an isolated `SandboxRoot` temporary directory.

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
fn main() {
    eprintln!("Build with `--features fanotify` on Linux to run fanotify_bench.");
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn main() {
    use std::fs::{self, File};
    use std::io::Write;
    use std::time::Instant;

    use cyrowall_core::{OperationMode, ProtectedRootConfig, SandboxRoot};
    use cyrowall_platform::fanotify::{
        FanotifyAdapterConfig, LinuxFanotifyObserver, NotificationEventStream,
    };

    fn read_vm_hwm_kib() -> u64 {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                return rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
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

    let fds_start = count_open_fds();
    let files_per_run = 2_000usize;
    let payload = b"cyrowall-phase04-bench-payload";

    for &buf_bytes in &[4_096usize, 16_384, 32_768] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
        let watched = sandbox.root().join("bench");
        fs::create_dir_all(&watched).expect("mkdir");

        let mut cfg = FanotifyAdapterConfig::for_sandbox(
            OperationMode::Observe,
            vec![ProtectedRootConfig {
                label: "BenchRoot".to_owned(),
                path: watched.clone(),
                owner_uid: 1000,
                canary_subdir: None,
            }],
            vec![],
        );
        cfg.read_buffer_bytes = buf_bytes;
        cfg.max_batch_events = 512;
        cfg.event_queue_capacity = 16_384;

        let mut obs = LinuxFanotifyObserver::new(cfg).expect("observer");

        println!("=== Buffer {buf_bytes} B (1 warmup + 5 runs, {files_per_run} files/run) ===");

        for run in 0..=5 {
            let mut per_event_ns: Vec<u64> = Vec::with_capacity(files_per_run);
            let mut total_events = 0u64;
            let mut drain_time_ns = 0u64;
            let drops_before =
                obs.counters().kernel_overflow_events + obs.counters().userspace_dropped_events;
            let cpu_before = read_cpu_ticks();
            let wall_start = Instant::now();

            for i in 0..files_per_run {
                let p = watched.join(format!("b_{run}_{i:04}.dat"));
                {
                    let mut f = File::create(&p).expect("create");
                    f.write_all(payload).expect("write");
                }
                fs::remove_file(&p).expect("unlink");

                if (i & 31) == 31 {
                    let t0 = Instant::now();
                    let _ = obs.poll_batch(0).expect("poll");
                    let mut batch_cnt = 0u64;
                    while obs.pop_event().is_some() {
                        batch_cnt += 1;
                    }
                    let dt = t0.elapsed().as_nanos() as u64;
                    if batch_cnt > 0 {
                        drain_time_ns += dt;
                        total_events += batch_cnt;
                        per_event_ns.push(dt / batch_cnt);
                    }
                }
            }

            // Final drain
            loop {
                let t0 = Instant::now();
                let n = obs.poll_batch(25).expect("final poll");
                let mut batch_cnt = 0u64;
                while obs.pop_event().is_some() {
                    batch_cnt += 1;
                }
                let dt = t0.elapsed().as_nanos() as u64;
                if batch_cnt > 0 {
                    drain_time_ns += dt;
                    total_events += batch_cnt;
                    per_event_ns.push(dt / batch_cnt);
                }
                if n == 0 {
                    break;
                }
            }

            let wall_elapsed = wall_start.elapsed();
            let cpu_delta = read_cpu_ticks().saturating_sub(cpu_before);
            let drops_after =
                obs.counters().kernel_overflow_events + obs.counters().userspace_dropped_events;
            let run_drops = drops_after.saturating_sub(drops_before);

            if run == 0 {
                println!("  warmup: events={total_events} drops={run_drops} (discarded)");
                continue;
            }

            per_event_ns.sort_unstable();
            let p50 = percentile(&per_event_ns, 0.50);
            let p95 = percentile(&per_event_ns, 0.95);
            let p99 = percentile(&per_event_ns, 0.99);
            let wall_eps = (total_events as f64 / wall_elapsed.as_secs_f64()) as u64;
            let drain_eps = if drain_time_ns > 0 {
                ((total_events as f64) / (drain_time_ns as f64 / 1e9)) as u64
            } else {
                0
            };
            let hwm = read_vm_hwm_kib();
            let cache_stats = obs.process_cache_stats();
            let fds_now = count_open_fds();

            println!(
                "  run {run}: events={total_events} wall_eps={wall_eps} adapter_eps={drain_eps} p50={p50}ns p95={p95}ns p99={p99}ns cpu_ticks={cpu_delta} rss_hwm_kib={hwm} drops={run_drops} cache_hits={} cache_misses={} fds={fds_now}",
                cache_stats.hits, cache_stats.misses
            );
        }
    }

    let fds_end = count_open_fds();
    println!("fd_check: start={fds_start} end={fds_end}");
}
