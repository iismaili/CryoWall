#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Reproducible Phase 12 Hardening, Primary-Metrics, Resource-Limit & Accelerated Soak Benchmark
//! (`12-SERTLESTIRME-TEST/TODO.md` #13, #17, #20, #23; `.agents/skills/benchmark-report/SKILL.md`).
//!
//! Safety:
//! - Operates strictly on generated synthetic dummy files inside isolated `SandboxRoot` (`tempfile`).
//! - Self-re-executes (`--worker`) for live `pidfd` `SIGSTOP`/`SIGCONT` `files-lost-before-stop`
//!   measurements; zero host files touched.

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
fn main() {
    eprintln!("phase12_hardening_bench requires Linux and `--features fanotify`.");
    std::process::exit(1);
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--worker") {
        let dir = std::path::PathBuf::from(&args[2]);
        let mode = args[3].as_str();
        let sleep_ms: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(2);
        run_synthetic_worker(&dir, mode, sleep_ms);
        return;
    }

    let mode = args
        .windows(2)
        .find(|w| w[0] == "--mode")
        .map(|w| w[1].as_str())
        .unwrap_or("full");

    match mode {
        "soak-epoch" => bench::run_accelerated_soak(1),
        "vm-limits" => bench::run_resource_pressure_suite(),
        _ => bench::run_full_suite(),
    }
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn run_synthetic_worker(dir: &std::path::Path, mode: &str, sleep_ms: u64) {
    use std::fs;
    use std::thread;
    use std::time::Duration;

    let _sandbox = cyrowall_core::SandboxRoot::open(dir).expect("sandbox guard");
    let go_marker = dir.join(".bench_go");
    while !go_marker.exists() {
        thread::sleep(Duration::from_millis(1));
    }

    let mut entries: Vec<std::path::PathBuf> = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| !n.starts_with('.'))
                {
                    entries.push(p);
                }
            }
        }
    }
    entries.sort();

    let mut payload = vec![0u8; 4096];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut payload {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xff) as u8;
    }

    for path in entries {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        if mode == "canary-avoiding" && !name.starts_with("doc_") {
            continue;
        }
        if fs::write(&path, &payload).is_ok() {
            let locked = path.with_extension("pdf.locked");
            let _ = fs::rename(&path, &locked);
        }
        if sleep_ms > 0 {
            thread::sleep(Duration::from_millis(sleep_ms));
        }
    }
    thread::sleep(Duration::from_secs(5));
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
mod bench {
    use std::collections::HashMap;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::{Duration, Instant};

    use cyrowall_core::{
        AttributionConfig, AttributionProvider, CanaryConfig, CanaryManager, CyroWallConfig,
        DetectionEngine, EntropyBudgetConfig, EntropySampler, GroupContext, IncidentJournal,
        OperationMode, ProcessControlOps, ProtectedRootConfig, RawAttributionSnapshot,
        RedactedAuditRecord, ReplayScenario, ResponseContext, ResponseController, ResponseDecision,
        ResumeExecutionRequest, RiskDetectionConfig, RiskLevel, SandboxRoot, SelfProcessIdentity,
        SourceAttributionEngine,
    };
    use cyrowall_events::{
        AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent,
        NamespaceIsolation, ProcessIdentity,
    };
    use cyrowall_platform::fanotify::{
        FanotifyAdapterConfig, LinuxFanotifyObserver, NotificationEventStream,
    };
    use cyrowall_platform::{LinuxFileIdentityProbe, LinuxProcessControlOps};
    use tempfile::tempdir;

    fn read_proc_status_kib(key: &str) -> u64 {
        let Ok(raw) = fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix(key)
                && let Some(val) = rest.split_whitespace().next()
                && let Ok(n) = val.parse::<u64>()
            {
                return n;
            }
        }
        0
    }

    fn read_cpu_ticks() -> u64 {
        let Ok(raw) = fs::read_to_string("/proc/self/stat") else {
            return 0;
        };
        let Some(rparen) = raw.rfind(')') else {
            return 0;
        };
        let fields: Vec<&str> = raw[rparen + 2..].split_whitespace().collect();
        let utime: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
        let stime: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
        utime.saturating_add(stime)
    }

    fn count_open_fds() -> usize {
        fs::read_dir("/proc/self/fd").map_or(0, |it| it.count())
    }

    fn pct_us(sorted_ns: &[u64], pct: f64) -> f64 {
        if sorted_ns.is_empty() {
            return 0.0;
        }
        let idx = (((sorted_ns.len() - 1) as f64) * pct).round() as usize;
        sorted_ns[idx.min(sorted_ns.len() - 1)] as f64 / 1_000.0
    }

    fn pct_u32(sorted: &[u32], pct: f64) -> u32 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    pub fn run_full_suite() {
        let ops = LinuxProcessControlOps::new();
        println!("=== CyroWall Phase 12 Comprehensive Hardening & Evaluation Benchmark ===");
        println!(
            "pidfd_supported={} euid={} warmup=1 measured_runs=5 fds_start={} VmRSS={}KiB",
            ops.pidfd_supported(),
            ops.current_euid(),
            count_open_fds(),
            read_proc_status_kib("VmRSS:")
        );

        run_idle_suite();
        run_steady_and_flood_suite();
        run_files_lost_suite();
        run_attribution_accuracy_suite();
        run_fp_fn_fixture_suite();
        run_resource_pressure_suite();
        run_accelerated_soak(5);

        println!(
            "\n=== Summary Footer: fds_end={} VmRSS={}KiB VmHWM={}KiB ===",
            count_open_fds(),
            read_proc_status_kib("VmRSS:"),
            read_proc_status_kib("VmHWM:")
        );
    }

    fn run_idle_suite() {
        println!(
            "\n--- [A] Idle Fanotify + Engine Baseline (500ms/run, 1 warmup + 5 measured) ---"
        );
        let dir = tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let _sb = SandboxRoot::open(dir.path()).unwrap();
        let root_dir = dir.path().join("Docs");
        fs::create_dir_all(&root_dir).unwrap();

        let mut cfg = CyroWallConfig::default();
        cfg.protected_roots.push(ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_dir,
            owner_uid: LinuxProcessControlOps::new().current_euid(),
            canary_subdir: None,
        });
        let adapter_cfg = FanotifyAdapterConfig::from_cyrowall_config(&cfg).unwrap();
        let mut obs = LinuxFanotifyObserver::new(adapter_cfg).unwrap();

        let mut tick_deltas = Vec::new();
        for run in 0..6 {
            let t0 = read_cpu_ticks();
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(500) {
                let _ = obs.poll_batch(50).unwrap();
            }
            let dt = read_cpu_ticks().saturating_sub(t0);
            if run > 0 {
                tick_deltas.push(dt);
                println!(
                    "  idle run {run}: cpu_ticks={dt} (~{:.2}% of 500ms), VmRSS={}KiB, VmHWM={}KiB, FDs={}",
                    (dt as f64 * 10.0) / 5.0,
                    read_proc_status_kib("VmRSS:"),
                    read_proc_status_kib("VmHWM:"),
                    count_open_fds()
                );
            }
        }
        let max_ticks = tick_deltas.iter().copied().max().unwrap_or(0);
        println!(
            "  IDLE_SUMMARY: max_cpu_ticks={max_ticks} (~{:.2}%), VmRSS={}KiB",
            (max_ticks as f64 * 10.0) / 5.0,
            read_proc_status_kib("VmRSS:")
        );
    }

    fn run_steady_and_flood_suite() {
        println!("\n--- [B/C] Steady Stream (10k events) & Flood (50k events / 10k PIDs) ---");
        for (label, total_events, unique_pids) in [
            ("steady_10k_64pid", 10_000u64, 64u64),
            ("flood_50k_10kpid", 50_000u64, 10_000u64),
        ] {
            let mut p50s = Vec::new();
            let mut p95s = Vec::new();
            let mut p99s = Vec::new();
            let mut epss = Vec::new();
            let mut evicts = 0u64;

            for run in 0..6 {
                let mut engine = DetectionEngine::new(
                    RiskDetectionConfig::default(),
                    OperationMode::AlertOnly,
                    2048,
                    30,
                )
                .unwrap();
                let mut lats = Vec::with_capacity(total_events as usize);
                let wall_start = Instant::now();
                let ticks0 = read_cpu_ticks();
                for seq in 0..total_events {
                    let ev = FileEvent {
                        monotonic_ns: seq * 200_000,
                        wall_time_ms: 1_765_000_000_000 + seq,
                        source: EventSource::SyntheticTest,
                        kind: EventKind::CloseWrite,
                        protected_root_label: "Docs".to_owned(),
                        device_id: Some(2049),
                        inode: Some(seq),
                        relative_path_root_only: Some(format!("d{}/f{}.txt", seq % 8, seq % 512)),
                        process: Some(ProcessIdentity {
                            pid: 10_000 + (seq % unique_pids) as u32,
                            uid: 1000,
                            gid: 1000,
                            start_time_ticks: Some(seq % unique_pids + 100),
                            pidfd_verified: true,
                            untrusted_comm: "bench_w".to_owned(),
                            confidence: AttributionConfidence::High,
                            namespace_isolation: NamespaceIsolation::Host,
                        }),
                        is_canary: false,
                        canary_id: None,
                        dropped_before: 0,
                    };
                    let t0 = Instant::now();
                    let _ = engine.evaluate(&ev, None, None, None);
                    if let Ok(env) = EventEnvelope::new(seq, ev) {
                        let _ = RedactedAuditRecord::from_envelope(&env);
                    }
                    lats.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
                }
                let elapsed = wall_start.elapsed().as_secs_f64();
                let dt = read_cpu_ticks().saturating_sub(ticks0);
                lats.sort_unstable();
                if run > 0 {
                    let p50 = pct_us(&lats, 0.50);
                    let p95 = pct_us(&lats, 0.95);
                    let p99 = pct_us(&lats, 0.99);
                    let eps = total_events as f64 / elapsed;
                    p50s.push(p50);
                    p95s.push(p95);
                    p99s.push(p99);
                    epss.push(eps);
                    evicts = engine.stats().process_evictions_capacity;
                    println!(
                        "  {label} run {run}: eps={eps:.0} p50={p50:.2}us p95={p95:.2}us p99={p99:.2}us cpu_ticks={dt} evict={evicts} VmHWM={}KiB",
                        read_proc_status_kib("VmHWM:")
                    );
                }
            }
            p50s.sort_by(|a, b| a.total_cmp(b));
            p95s.sort_by(|a, b| a.total_cmp(b));
            p99s.sort_by(|a, b| a.total_cmp(b));
            epss.sort_by(|a, b| a.total_cmp(b));
            println!(
                "  SUMMARY[{label}]: eps={:.0}..{:.0} p50={:.2}..{:.2}us p95={:.2}..{:.2}us p99={:.2}..{:.2}us evict={evicts}",
                epss[0], epss[4], p50s[0], p50s[4], p95s[0], p95s[4], p99s[0], p99s[4]
            );
        }
    }

    fn run_files_lost_suite() {
        println!(
            "\n--- [D] PRIMARY METRIC #1: files-lost-before-stop across write rates (50/200/500 files/s) ---"
        );
        let exe = std::env::current_exe().expect("current exe");
        let ops = LinuxProcessControlOps::new();
        let euid = ops.current_euid();

        let matrix = [
            ("canary_triggered_50fps", "canary-triggered", 20u64),
            ("canary_triggered_200fps", "canary-triggered", 5u64),
            ("canary_triggered_500fps", "canary-triggered", 2u64),
            ("canary_avoiding_50fps", "canary-avoiding", 20u64),
            ("canary_avoiding_200fps", "canary-avoiding", 5u64),
            ("canary_avoiding_500fps", "canary-avoiding", 2u64),
        ];

        for (label, worker_mode, sleep_ms) in matrix {
            let mut detect_ms_list = Vec::new();
            let mut files_lost_list = Vec::new();
            let mut total_drops = 0u64;

            for run_idx in 0..6 {
                let tmp = tempdir().unwrap();
                fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
                let _sb = SandboxRoot::open(tmp.path()).unwrap();
                let docs = tmp.path().join("Documents");
                let meta_dir = tmp.path().join("canary_meta");
                let inc_dir = tmp.path().join("incidents");
                fs::create_dir_all(&docs).unwrap();

                let plain_pdf = "%PDF-1.4\nSynthetic Phase 12 benchmark document.\n".repeat(90);
                for i in 0..100u32 {
                    let p = docs.join(format!("doc_{i:04}.pdf"));
                    fs::write(&p, plain_pdf.as_bytes()).unwrap();
                }

                let cfg = CyroWallConfig {
                    mode: OperationMode::Suspend,
                    protected_roots: vec![ProtectedRootConfig {
                        label: "Documents".to_owned(),
                        path: docs.clone(),
                        owner_uid: euid,
                        canary_subdir: None,
                    }],
                    canary: CanaryConfig {
                        enabled: true,
                        canaries_per_root: 2,
                        metadata_dir: meta_dir,
                        ..CanaryConfig::default()
                    },
                    response: cyrowall_core::ResponseConfig {
                        incident_dir: inc_dir.clone(),
                        suspend_opt_in_confirmed: true,
                        ..cyrowall_core::ResponseConfig::default()
                    },
                    ..CyroWallConfig::default()
                };

                let mut canary_mgr = CanaryManager::open_with_probe(
                    cfg.canary.clone(),
                    cfg.protected_roots.clone(),
                    LinuxFileIdentityProbe,
                    SelfProcessIdentity::capture_current(),
                    Some([0x12u8; 32]),
                )
                .unwrap();
                canary_mgr.ensure_initialized(0).unwrap();

                let adapter_cfg = FanotifyAdapterConfig::from_cyrowall_config(&cfg).unwrap();
                let mut observer = LinuxFanotifyObserver::new(adapter_cfg).unwrap();
                let cpaths = canary_mgr.active_canary_paths();
                let _ = observer.attach_canary_index(canary_mgr.lookup_index(), &cpaths, false);

                let mut det =
                    DetectionEngine::new(cfg.detection.clone(), OperationMode::Suspend, 1024, 30)
                        .unwrap();
                let mut entropy = EntropySampler::new(cfg.detection.entropy, 30_000_000_000);
                for i in 0..100u32 {
                    let p = docs.join(format!("doc_{i:04}.pdf"));
                    if let Ok(meta) = fs::metadata(&p) {
                        use std::os::unix::fs::MetadataExt;
                        entropy.seed_baseline(
                            (meta.dev(), meta.ino()),
                            cyrowall_core::classify_magic_bytes(plain_pdf.as_bytes(), Some("pdf")),
                            4500,
                            0,
                        );
                    }
                }
                let journal = IncidentJournal::open_in_dir(&inc_dir, 10).unwrap();
                let mut ctrl = ResponseController::new(
                    cfg.response.clone(),
                    OperationMode::Suspend,
                    journal,
                    ops,
                    SelfProcessIdentity::capture_current(),
                )
                .unwrap();

                let mut child = Command::new(&exe)
                    .args([
                        "--worker",
                        docs.to_str().unwrap(),
                        worker_mode,
                        &sleep_ms.to_string(),
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn worker");
                let cpid = child.id();
                let csnap = ops.inspect_live(cpid).expect("inspect child");
                let child_id = ProcessIdentity {
                    pid: cpid,
                    uid: csnap.uid,
                    gid: csnap.gid,
                    start_time_ticks: Some(csnap.start_time_ticks),
                    pidfd_verified: true,
                    untrusted_comm: csnap.untrusted_comm.clone(),
                    confidence: AttributionConfidence::High,
                    namespace_isolation: NamespaceIsolation::Host,
                };

                // Release worker and drain parent `.bench_go` event
                let t_start = Instant::now();
                fs::write(docs.join(".bench_go"), b"go").unwrap();
                let _ = observer.poll_batch(2);
                while observer.pop_event().is_some() {}

                let mut first_ev_t: Option<Instant> = None;
                let mut stopped_inc: Option<String> = None;

                while t_start.elapsed() < Duration::from_secs(6) && stopped_inc.is_none() {
                    let _ = observer.poll_batch(2).unwrap();
                    while let Some(mut env) = observer.pop_event() {
                        if env
                            .event
                            .relative_path_root_only
                            .as_deref()
                            .is_some_and(|p| p.starts_with('.'))
                        {
                            continue;
                        }
                        let ev_pid = env.event.process.as_ref().map_or(0, |p| p.pid);
                        if ev_pid == std::process::id() {
                            continue;
                        }
                        if ev_pid == 0 {
                            env.event.process = Some(child_id.clone());
                        } else if ev_pid != cpid {
                            continue;
                        }
                        if first_ev_t.is_none() {
                            first_ev_t = Some(Instant::now());
                        }
                        let _ = canary_mgr.evaluate_event(&mut env.event);
                        let ent_sample =
                            env.event
                                .relative_path_root_only
                                .as_deref()
                                .and_then(|rel| {
                                    let full = docs.join(rel);
                                    match entropy.sample_regular_file(&full, env.event.monotonic_ns)
                                    {
                                        Ok(cyrowall_core::SampleOutcome::Sampled(obs)) => Some(obs),
                                        _ => None,
                                    }
                                });
                        if worker_mode == "canary-avoiding"
                            && let Some(ref rel) = env.event.relative_path_root_only
                            && let Some(num_str) =
                                rel.strip_prefix("doc_").and_then(|s| s.split('.').next())
                            && let Ok(num) = num_str.parse::<u32>()
                        {
                            env.event.relative_path_root_only =
                                Some(format!("sub_{}/{rel}", num % 4));
                        }
                        let assessment = det.evaluate(&env.event, ent_sample.as_ref(), None, None);
                        if assessment.level >= RiskLevel::Critical && assessment.action_eligible {
                            let ctx = ResponseContext {
                                protected_root_label: "Documents".to_owned(),
                                affected_file_count: assessment.metrics.distinct_files,
                                first_suspicious_event_ns: Some(0),
                                sample_paths_root_only: Vec::new(),
                                group_label: None,
                            };
                            let dec = ctrl.handle_assessment(
                                &assessment,
                                &ctx,
                                None,
                                1_765_000_000_000,
                                t_start.elapsed().as_nanos() as u64,
                            );
                            if let ResponseDecision::Suspended { incident_id, .. } = dec {
                                stopped_inc = Some(incident_id);
                                break;
                            }
                        }
                    }
                }

                let detect_ms = first_ev_t
                    .map(|t| t.elapsed().as_secs_f64() * 1000.0)
                    .unwrap_or(0.0);

                // Count actually locked/corrupted files in sandbox while child is stopped
                let mut locked_count = 0u32;
                if let Ok(rd) = fs::read_dir(&docs) {
                    for e in rd.flatten() {
                        if e.file_name().to_string_lossy().ends_with(".locked") {
                            locked_count += 1;
                        }
                    }
                }

                if let Some(inc_id) = stopped_inc {
                    let _ = ctrl.resume_incident(
                        &inc_id,
                        ResumeExecutionRequest {
                            actor_uid: euid,
                            via_emergency_cli: false,
                            user_confirmed: true,
                            confirm_ambiguous: false,
                            wall_time_ms: 1_765_000_000_100,
                            monotonic_ns: 100,
                        },
                    );
                }
                let _ = child.kill();
                let _ = child.wait();
                let health = observer.health_snapshot();
                if run_idx > 0 {
                    total_drops += health.counters.userspace_dropped_events
                        + health.counters.kernel_overflow_events;
                    detect_ms_list.push(detect_ms);
                    files_lost_list.push(locked_count);
                }
            }
            detect_ms_list.sort_by(|a, b| a.total_cmp(b));
            files_lost_list.sort_unstable();
            println!(
                "  SUMMARY[{label}]: detect_to_stop(min/p50/max)={:.2}/{:.2}/{:.2}ms  files_lost(min/p50/max)={}/{}/{}  drops={total_drops}",
                detect_ms_list[0],
                detect_ms_list[2],
                detect_ms_list[4],
                files_lost_list[0],
                pct_u32(&files_lost_list, 0.50),
                files_lost_list[4]
            );
        }
    }

    struct BenchAttrProvider {
        snaps: HashMap<u32, RawAttributionSnapshot>,
    }

    impl AttributionProvider for BenchAttrProvider {
        fn inspect_process(&self, pid: u32, _: u8) -> Option<RawAttributionSnapshot> {
            self.snaps.get(&pid).cloned()
        }
        fn hash_executable(&self, _: &Path, _: u64) -> Option<String> {
            Some("d".repeat(64))
        }
    }

    fn run_attribution_accuracy_suite() {
        println!(
            "\n--- [E] PRIMARY METRIC #2: source-attribution-accuracy & false_attribution_rate ---"
        );
        let mut snaps = HashMap::new();
        let make = |pid: u32,
                    start: u64,
                    comm: &str,
                    exe: Option<&str>,
                    del: bool,
                    memfd: bool,
                    ns: NamespaceIsolation,
                    args: Vec<&str>| RawAttributionSnapshot {
            live_pid: pid,
            live_start_time_ticks: Some(start),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some(comm.to_owned()),
            exe_path: exe.map(PathBuf::from),
            exe_deleted: del,
            exe_memfd: memfd,
            exe_dev_ino: if del || memfd {
                None
            } else {
                Some((1, u64::from(pid)))
            },
            exe_mtime_ns: Some(100),
            exe_size_bytes: Some(8192),
            precomputed_exe_sha256: None,
            cmdline_args: args.into_iter().map(String::from).collect(),
            cwd: Some(PathBuf::from("/tmp")),
            cgroup_raw: Some("0::/user.slice/user-1000.slice/session-1.scope\n".to_owned()),
            session_id: Some(1),
            nspid_depth: if ns == NamespaceIsolation::Host { 1 } else { 2 },
            namespace_isolation: ns,
            ld_preload_present: false,
            parents: Vec::new(),
            lineage_truncated: false,
        };

        snaps.insert(
            101,
            make(
                101,
                1001,
                "valid_app",
                Some("/usr/bin/valid_app"),
                false,
                false,
                NamespaceIsolation::Host,
                vec!["/usr/bin/valid_app"],
            ),
        );
        snaps.insert(
            102,
            make(
                102,
                1002,
                "systemd",
                Some("/tmp/spoof_sim"),
                false,
                false,
                NamespaceIsolation::Host,
                vec!["/tmp/spoof_sim"],
            ),
        );
        snaps.insert(
            103,
            make(
                103,
                1003,
                "del_sim",
                Some("/tmp/del_sim (deleted)"),
                true,
                false,
                NamespaceIsolation::Host,
                vec!["./del_sim"],
            ),
        );
        snaps.insert(
            104,
            make(
                104,
                1004,
                "mem_sim",
                Some("/memfd:sim (deleted)"),
                true,
                true,
                NamespaceIsolation::Host,
                vec!["mem_sim"],
            ),
        );
        snaps.insert(
            105,
            make(
                105,
                1005,
                "python3",
                Some("/usr/bin/python3.13"),
                false,
                false,
                NamespaceIsolation::Host,
                vec!["python3", "/tmp/run.py"],
            ),
        );
        snaps.insert(
            106,
            make(
                106,
                1006,
                "fp_app",
                Some("/app/bin/fp_app"),
                false,
                false,
                NamespaceIsolation::Flatpak,
                vec!["/app/bin/fp_app"],
            ),
        );
        snaps.insert(
            107,
            make(
                107,
                99999,
                "innocent_kate",
                Some("/usr/bin/kate"),
                false,
                false,
                NamespaceIsolation::Host,
                vec!["/usr/bin/kate"],
            ),
        );

        let mut engine =
            SourceAttributionEngine::new(AttributionConfig::default(), BenchAttrProvider { snaps })
                .unwrap();

        let inputs = [
            (101, 1001, "valid_app"),
            (102, 1002, "systemd"),
            (103, 1003, "del_sim"),
            (104, 1004, "mem_sim"),
            (105, 1005, "python3"),
            (106, 1006, "fp_app"),
            (107, 1007, "reused_old"),  // PID reuse
            (108, 1008, "exited_fast"), // missing
        ];
        for (i, (pid, st, comm)) in inputs.iter().enumerate() {
            let _ = engine.enqueue(
                ProcessIdentity {
                    pid: *pid,
                    uid: 1000,
                    gid: 1000,
                    start_time_ticks: Some(*st),
                    pidfd_verified: true,
                    untrusted_comm: (*comm).to_owned(),
                    confidence: AttributionConfidence::High,
                    namespace_isolation: NamespaceIsolation::Host,
                },
                (i as u64 + 1) * 1000,
            );
        }
        let out = engine.process_pending(16, 100_000);
        let by_pid: HashMap<u32, _> = out.into_iter().map(|a| (a.pid, a)).collect();

        let mut correct = 0u32;
        let mut false_attributions = 0u32;

        if by_pid[&101].confidence == AttributionConfidence::High
            && by_pid[&101].to_redacted_summary().exe_basename.as_deref() == Some("valid_app")
        {
            correct += 1;
        }
        if by_pid[&102].comm_spoofed
            && by_pid[&102].to_redacted_summary().exe_basename.as_deref() == Some("spoof_sim")
        {
            correct += 1;
        } else {
            false_attributions += 1;
        }
        if by_pid[&103].exe_deleted
            && matches!(
                by_pid[&103].confidence,
                AttributionConfidence::Low | AttributionConfidence::Unknown
            )
        {
            correct += 1;
        }
        if by_pid[&104].exe_memfd
            && matches!(
                by_pid[&104].confidence,
                AttributionConfidence::Low | AttributionConfidence::Unknown
            )
        {
            correct += 1;
        }
        if by_pid[&105].interpreter.is_some() {
            correct += 1;
        }
        if by_pid[&106].namespace_isolation == NamespaceIsolation::Flatpak {
            correct += 1;
        }
        if by_pid[&107].confidence == AttributionConfidence::Unknown
            && by_pid[&107].exe_path_root_only.is_none()
        {
            correct += 1;
        } else {
            false_attributions += 1;
        }
        if by_pid[&108].confidence == AttributionConfidence::Unknown
            && by_pid[&108].exe_path_root_only.is_none()
        {
            correct += 1;
        } else {
            false_attributions += 1;
        }

        println!(
            "  SUMMARY[attribution]: correct={correct}/8 ({:.1}%), false_attributions={false_attributions}/8 ({:.1}%)",
            (f64::from(correct) / 8.0) * 100.0,
            (f64::from(false_attributions) / 8.0) * 100.0
        );
    }

    fn run_fp_fn_fixture_suite() {
        println!("\n--- [F] Synthetic FP/FN Replay Matrix (`tests/fixtures/detection/`) ---");
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/detection");
        let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        paths.sort();

        let (mut fp_total, mut fp_suspend, mut fp_high, mut fn_total, mut fn_detected) =
            (0u32, 0u32, 0u32, 0u32, 0u32);
        for p in &paths {
            let sc = ReplayScenario::from_json_bytes(&fs::read(p).unwrap()).unwrap();
            let res = sc.run().unwrap();
            match sc.category.as_str() {
                "false_positive" => {
                    fp_total += 1;
                    if res.any_action_eligible || res.peak_level == RiskLevel::Critical {
                        fp_suspend += 1;
                    }
                    if res.peak_level >= RiskLevel::High {
                        fp_high += 1;
                    }
                }
                "synthetic_attack" => {
                    fn_total += 1;
                    if res.peak_level == RiskLevel::Critical && res.any_action_eligible {
                        fn_detected += 1;
                    }
                }
                _ => {}
            }
            println!(
                "  fixture {:38} cat={:16} peak={:?}({}) action={}",
                sc.name, sc.category, res.peak_level, res.peak_score, res.any_action_eligible
            );
        }
        println!(
            "  SUMMARY[fp_fn]: fp_auto_suspend={fp_suspend}/{fp_total} (fp_high_alert={fp_high}/{fp_total}), attacks_detected={fn_detected}/{fn_total}"
        );
    }

    pub fn run_resource_pressure_suite() {
        println!(
            "\n--- [G] Resource-Pressure Detection Latency & Desktop Foreground I/O (1 warmup + 5 runs) ---"
        );
        let tmp = tempdir().unwrap();
        let _sb = SandboxRoot::open(tmp.path()).unwrap();
        let fg_file = tmp.path().join("desktop_fg.dat");
        let block = vec![0x5Au8; 4096];

        for (label, with_load) in [
            ("baseline_unloaded", false),
            ("under_cpu_io_pressure", true),
        ] {
            let stop = Arc::new(AtomicBool::new(false));
            let mut workers = Vec::new();
            if with_load {
                for _ in 0..2 {
                    let s = Arc::clone(&stop);
                    workers.push(thread::spawn(move || {
                        let mut acc: u64 = 1;
                        while !s.load(Ordering::Relaxed) {
                            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                            std::hint::black_box(acc);
                        }
                    }));
                }
            }

            let mut det_p95s = Vec::new();
            let mut det_p99s = Vec::new();
            let mut io_p95s = Vec::new();

            for run in 0..6 {
                let mut engine = DetectionEngine::new(
                    RiskDetectionConfig::default(),
                    OperationMode::AlertOnly,
                    2048,
                    30,
                )
                .unwrap();
                let mut det_lats = Vec::with_capacity(5000);
                for seq in 0..5000u64 {
                    let ev = FileEvent {
                        monotonic_ns: seq * 100_000,
                        wall_time_ms: 1_765_000_000_000 + seq,
                        source: EventSource::SyntheticTest,
                        kind: EventKind::CloseWrite,
                        protected_root_label: "Docs".to_owned(),
                        device_id: Some(2049),
                        inode: Some(seq),
                        relative_path_root_only: Some(format!("d{}/f{}.txt", seq % 4, seq % 256)),
                        process: Some(ProcessIdentity {
                            pid: 20_000 + (seq % 16) as u32,
                            uid: 1000,
                            gid: 1000,
                            start_time_ticks: Some(500),
                            pidfd_verified: true,
                            untrusted_comm: "w".to_owned(),
                            confidence: AttributionConfidence::High,
                            namespace_isolation: NamespaceIsolation::Host,
                        }),
                        is_canary: false,
                        canary_id: None,
                        dropped_before: 0,
                    };
                    let t0 = Instant::now();
                    let _ = engine.evaluate(&ev, None, None, None);
                    det_lats.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
                }

                let mut io_lats = Vec::with_capacity(128);
                let mut rbuf = vec![0u8; 4096];
                for _ in 0..128 {
                    let t0 = Instant::now();
                    let mut f = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&fg_file)
                        .unwrap();
                    f.write_all(&block).unwrap();
                    f.sync_data().unwrap();
                    drop(f);
                    let mut rf = OpenOptions::new().read(true).open(&fg_file).unwrap();
                    let _ = rf.read(&mut rbuf).unwrap();
                    io_lats.push(t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
                }

                det_lats.sort_unstable();
                io_lats.sort_unstable();
                if run > 0 {
                    det_p95s.push(pct_us(&det_lats, 0.95));
                    det_p99s.push(pct_us(&det_lats, 0.99));
                    io_p95s.push(pct_us(&io_lats, 0.95));
                }
            }

            stop.store(true, Ordering::Relaxed);
            for h in workers {
                let _ = h.join();
            }
            det_p95s.sort_by(|a, b| a.total_cmp(b));
            det_p99s.sort_by(|a, b| a.total_cmp(b));
            io_p95s.sort_by(|a, b| a.total_cmp(b));
            println!(
                "  SUMMARY[{label}]: det_p95={:.2}..{:.2}us det_p99={:.2}..{:.2}us desktop_fg_io_p95={:.2}..{:.2}us VmRSS={}KiB",
                det_p95s[0],
                det_p95s[4],
                det_p99s[0],
                det_p99s[4],
                io_p95s[0],
                io_p95s[4],
                read_proc_status_kib("VmRSS:")
            );
        }
    }

    pub fn run_accelerated_soak(epochs: usize) {
        println!(
            "\n--- [H] Accelerated Sandbox Soak ({epochs} epochs x 50,000 events = {} events, 20k PIDs, 2k cgroups) ---",
            epochs * 50_000
        );
        let mut engine = DetectionEngine::new(
            RiskDetectionConfig {
                max_tracked_groups: 256,
                ..RiskDetectionConfig::default()
            },
            OperationMode::AlertOnly,
            2048,
            30,
        )
        .unwrap();
        let mut sampler = EntropySampler::new(EntropyBudgetConfig::default(), 30_000_000_000);
        let sample_buf = vec![b'S'; 4096];

        let mut seq_global = 0u64;
        for epoch in 1..=epochs {
            let mut lats = Vec::with_capacity(50_000);
            let t0_ticks = read_cpu_ticks();
            for _ in 0..50_000 {
                let seq = seq_global;
                seq_global += 1;
                let now_ns = seq * 500_000;
                let ev = FileEvent {
                    monotonic_ns: now_ns,
                    wall_time_ms: 1_765_000_000_000 + seq,
                    source: EventSource::SyntheticTest,
                    kind: EventKind::CloseWrite,
                    protected_root_label: "Soak".to_owned(),
                    device_id: Some(2049),
                    inode: Some(seq),
                    relative_path_root_only: Some(format!("d{}/f{}.txt", seq % 16, seq % 1024)),
                    process: Some(ProcessIdentity {
                        pid: 30_000 + (seq % 20_000) as u32,
                        uid: 1000,
                        gid: 1000,
                        start_time_ticks: Some(seq + 100),
                        pidfd_verified: true,
                        untrusted_comm: "soak".to_owned(),
                        confidence: AttributionConfidence::High,
                        namespace_isolation: NamespaceIsolation::Host,
                    }),
                    is_canary: false,
                    canary_id: None,
                    dropped_before: 0,
                };
                let grp = GroupContext {
                    cgroup_path: Some(format!("/user.slice/soak-{}.scope", seq % 2_000)),
                    session_id: Some((seq % 32) as u32),
                    parent_pid: Some(1000),
                    parent_start_time_ticks: Some(500),
                };
                let ts = Instant::now();
                let _ = engine.evaluate(&ev, None, Some(&grp), None);
                lats.push(ts.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
                if seq.is_multiple_of(200) {
                    let _ =
                        sampler.analyze_bytes(Some((2049, seq)), &sample_buf, Some("txt"), now_ns);
                }
            }
            let dt = read_cpu_ticks().saturating_sub(t0_ticks);
            lats.sort_unstable();
            let st = engine.stats();
            println!(
                "  soak epoch {epoch}/{epochs}: p50={:.2}us p95={:.2}us p99={:.2}us cpu_ticks={dt} procs={}/2048 groups={}/256 VmRSS={}KiB VmHWM={}KiB FDs={}",
                pct_us(&lats, 0.50),
                pct_us(&lats, 0.95),
                pct_us(&lats, 0.99),
                st.tracked_processes,
                st.tracked_groups,
                read_proc_status_kib("VmRSS:"),
                read_proc_status_kib("VmHWM:"),
                count_open_fds()
            );
        }
    }
}
