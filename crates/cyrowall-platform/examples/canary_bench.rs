#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Reproducible Phase 05 Canary Management cost & hot-path benchmark (`benchmark-report` skill).
//!
//! Measures:
//! 1. Disk & metadata footprint (1 root / 2 canaries and 16 roots / 32 canaries).
//! 2. Creation & steady-state reconciliation I/O latency and rewrite churn (`0 B` in steady state).
//! 3. Hot-path `CanaryLookupIndex::lookup` latency (`p50`/`p95`/`p99`) with 32 active canaries.
//! 4. Live Linux `fanotify` observer overhead with canary index attached (1 warmup + 5 runs).
//!
//! Strictly operates inside isolated `SandboxRoot` temporary directories.

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
fn main() {
    eprintln!("Build with `--features fanotify` on Linux to run canary_bench.");
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn main() {
    use std::fs::{self, File};
    use std::io::Write;
    use std::time::Instant;

    use cyrowall_core::{
        CanaryConfig, CanaryEvaluation, CanaryManager, OperationMode, ProtectedRootConfig,
        SandboxRoot, SelfProcessIdentity,
    };
    use cyrowall_platform::LinuxFileIdentityProbe;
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

    fn percentile(sorted: &[u64], pct: f64) -> u64 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    let fds_start = count_open_fds();

    // --- Part 1: Disk footprint, creation cost, and steady-state reconcile (0 B churn) ---
    println!(
        "=== Part 1: Canary Disk/IO & Steady-State Reconcile (16 roots x 2 = 32 canaries, 1 warmup + 5 runs) ==="
    );
    let tmp1 = tempfile::tempdir().expect("tempdir");
    let sandbox1 = SandboxRoot::open(tmp1.path()).expect("sandbox1");

    let mut roots16 = Vec::with_capacity(16);
    for i in 0..16 {
        let dir = sandbox1.root().join(format!("root_{i:02}"));
        fs::create_dir_all(&dir).expect("mkdir");
        roots16.push(ProtectedRootConfig {
            label: format!("Root{i:02}"),
            path: dir,
            owner_uid: 1000,
            canary_subdir: None,
        });
    }

    let meta_dir1 = sandbox1.root().join("meta");
    let mut mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 2,
            max_total_canaries: 32,
            canary_size_bytes: 2048,
            metadata_dir: meta_dir1.clone(),
            ..CanaryConfig::default()
        },
        roots16,
        LinuxFileIdentityProbe,
        SelfProcessIdentity::capture_current(),
        Some([0x42; 32]),
    )
    .expect("open mgr");

    let t_init = Instant::now();
    let init_report = mgr.ensure_initialized(1_000).expect("init 32 canaries");
    let init_us = t_init.elapsed().as_micros();
    let reg_bytes = fs::metadata(meta_dir1.join("canary_registry.json"))
        .map(|m| m.len())
        .unwrap_or(0);
    let handles_captured = mgr
        .records()
        .iter()
        .filter(|r| r.file_handle.is_some())
        .count();
    println!(
        "init: created={} disk_bytes={} registry_json_bytes={} handles_captured={}/{} init_time_us={}",
        init_report.created_count,
        init_report.bytes_written,
        reg_bytes,
        handles_captured,
        mgr.records().len(),
        init_us
    );

    let mut reconcile_us_runs = Vec::with_capacity(5);
    let mut total_steady_churn_bytes = 0u64;
    for run in 0..=5 {
        let t0 = Instant::now();
        let rec = mgr
            .reconcile_on_startup((run as u64 + 2) * 1_000_000)
            .expect("reconcile");
        let elapsed_us = t0.elapsed().as_micros() as u64;
        assert_eq!(rec.verified_healthy, 32);
        assert_eq!(rec.missing_count, 0);
        assert_eq!(rec.tampered_count, 0);
        if run > 0 {
            reconcile_us_runs.push(elapsed_us);
            total_steady_churn_bytes = total_steady_churn_bytes.saturating_add(rec.bytes_written);
        }
    }
    reconcile_us_runs.sort_unstable();
    println!(
        "reconcile (32 canaries, 5 runs): p50={} us, p95={} us, max={} us, steady_state_churn_bytes={}",
        percentile(&reconcile_us_runs, 0.50),
        percentile(&reconcile_us_runs, 0.95),
        reconcile_us_runs.last().copied().unwrap_or(0),
        total_steady_churn_bytes
    );

    // --- Part 2: Hot-path CanaryLookupIndex::lookup latency (50,000 misses + hits) ---
    println!(
        "=== Part 2: Hot-Path CanaryLookupIndex::lookup (32 canaries, 50,000 lookups/run x 5) ==="
    );
    let index = mgr.lookup_index();
    let sample_canary = mgr.records()[15].clone();
    for run in 0..=5 {
        let mut lats_ns = Vec::with_capacity(50_000);
        let mut hits = 0u64;
        for i in 0..50_000u64 {
            let t0 = Instant::now();
            let res = if (i & 1023) == 0 {
                index.lookup(
                    &sample_canary.root_label,
                    Some(&sample_canary.relative_path_root_only),
                    Some(sample_canary.device_id),
                    Some(sample_canary.inode),
                    sample_canary.file_handle.as_ref().map(|h| h.fingerprint),
                )
            } else {
                index.lookup(
                    "Root00",
                    Some("normal_user_file.txt"),
                    Some(999),
                    Some(1_000_000 + i),
                    None,
                )
            };
            let ns = t0.elapsed().as_nanos() as u64;
            if res.is_some() {
                hits += 1;
            }
            lats_ns.push(ns);
        }
        lats_ns.sort_unstable();
        if run > 0 {
            println!(
                "lookup_run={run}: p50={} ns, p95={} ns, p99={} ns, hits={hits}",
                percentile(&lats_ns, 0.50),
                percentile(&lats_ns, 0.95),
                percentile(&lats_ns, 0.99)
            );
        }
    }

    // --- Part 3: Live Linux fanotify with canary index attached (1 warmup + 5 runs) ---
    println!(
        "=== Part 3: Live Linux fanotify + Canary Index (16 KiB buffer, 1 warmup + 5 runs, 2000 files/run) ==="
    );
    let tmp3 = tempfile::tempdir().expect("tempdir");
    let sandbox3 = SandboxRoot::open(tmp3.path()).expect("sandbox3");
    let watched = sandbox3.root().join("bench");
    fs::create_dir_all(&watched).expect("mkdir");
    let roots_live = vec![ProtectedRootConfig {
        label: "BenchRoot".to_owned(),
        path: watched.clone(),
        owner_uid: 1000,
        canary_subdir: None,
    }];

    let mut live_mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 2,
            max_total_canaries: 32,
            canary_size_bytes: 2048,
            metadata_dir: sandbox3.root().join("meta"),
            ..CanaryConfig::default()
        },
        roots_live.clone(),
        LinuxFileIdentityProbe,
        SelfProcessIdentity::capture_current(),
        Some([0x77; 32]),
    )
    .expect("open live_mgr");
    live_mgr.ensure_initialized(1_000).expect("init live");
    let live_paths = live_mgr.active_canary_paths();

    let mut cfg = FanotifyAdapterConfig::for_sandbox(OperationMode::AlertOnly, roots_live, vec![]);
    cfg.read_buffer_bytes = 16_384;
    cfg.max_batch_events = 512;
    cfg.event_queue_capacity = 16_384;

    let mut obs = LinuxFanotifyObserver::new(cfg).expect("observer");
    let attached_marks = obs.attach_canary_index(live_mgr.lookup_index(), &live_paths, false);
    println!("attached_canary_inode_marks={attached_marks}");

    let files_per_run = 2_000usize;
    let payload = b"cyrowall-phase05-canary-bench-payload";

    for run in 0..=5 {
        let mut per_event_ns = Vec::with_capacity(files_per_run);
        let mut total_events = 0u64;
        let mut drain_ns = 0u64;
        let mut fp_alerts = 0u64;
        let drops_before =
            obs.counters().kernel_overflow_events + obs.counters().userspace_dropped_events;
        let wall_start = Instant::now();

        for i in 0..files_per_run {
            let p = watched.join(format!("u_{run}_{i:04}.dat"));
            {
                let mut f = File::create(&p).expect("create");
                f.write_all(payload).expect("write");
            }
            fs::remove_file(&p).expect("unlink");

            if (i & 31) == 31 {
                let t0 = Instant::now();
                let _ = obs.poll_batch(0).expect("poll");
                let mut popped = 0u64;
                while let Some(mut env) = obs.pop_event() {
                    if matches!(
                        live_mgr.evaluate_event(&mut env.event),
                        CanaryEvaluation::Alert(_)
                    ) {
                        fp_alerts += 1;
                    }
                    popped += 1;
                }
                let dt = t0.elapsed().as_nanos() as u64;
                if popped > 0 {
                    drain_ns += dt;
                    total_events += popped;
                    per_event_ns.push(dt / popped);
                }
            }
        }

        for _ in 0..10 {
            let t0 = Instant::now();
            let _ = obs.poll_batch(5).expect("drain");
            let mut popped = 0u64;
            while let Some(mut env) = obs.pop_event() {
                if matches!(
                    live_mgr.evaluate_event(&mut env.event),
                    CanaryEvaluation::Alert(_)
                ) {
                    fp_alerts += 1;
                }
                popped += 1;
            }
            let dt = t0.elapsed().as_nanos() as u64;
            if popped > 0 {
                drain_ns += dt;
                total_events += popped;
                per_event_ns.push(dt / popped);
            } else {
                break;
            }
        }

        let wall_s = wall_start.elapsed().as_secs_f64();
        let drops_after =
            obs.counters().kernel_overflow_events + obs.counters().userspace_dropped_events;
        per_event_ns.sort_unstable();

        if run > 0 {
            let wall_eps = (total_events as f64) / wall_s.max(1e-9);
            let adapter_eps = (total_events as f64) / ((drain_ns as f64) / 1e9).max(1e-9);
            println!(
                "live_run={run}: events={total_events} wall_eps={wall_eps:.0} adapter_eps={adapter_eps:.0} p50={:.2}us p95={:.2}us p99={:.2}us drops={} fp_alerts={} vm_hwm_kib={}",
                percentile(&per_event_ns, 0.50) as f64 / 1000.0,
                percentile(&per_event_ns, 0.95) as f64 / 1000.0,
                percentile(&per_event_ns, 0.99) as f64 / 1000.0,
                drops_after - drops_before,
                fp_alerts,
                read_vm_hwm_kib()
            );
        }
    }

    drop(obs);
    let fds_end = count_open_fds();
    println!(
        "summary: fds_start={fds_start} fds_end={fds_end} fd_delta={} vm_hwm_kib={}",
        fds_end.saturating_sub(fds_start),
        read_vm_hwm_kib()
    );
}
