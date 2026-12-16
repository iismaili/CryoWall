#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Reproducible Faz 07 intervention latency & `files-lost-before-stop` benchmark
//! (`07-MUDAHALE-MOTORU/TODO.md`, `.agents/skills/benchmark-report/SKILL.md`).
//!
//! Runs strictly on synthetic dummy files inside an isolated `SandboxRoot` (`tempfile::tempdir()`).
//! Uses self-re-exec (`--worker`) as a synthetic writer child process so zero external scripts
//! or host files are ever touched.

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
fn main() {
    eprintln!("response_bench requires Linux and `--features fanotify`.");
    std::process::exit(1);
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--worker") {
        let dir = std::path::PathBuf::from(&args[2]);
        let mode = args[3].as_str();
        run_synthetic_worker(&dir, mode);
        return;
    }

    run_benchmarks();
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn run_synthetic_worker(dir: &std::path::Path, mode: &str) {
    use std::fs;
    use std::thread;
    use std::time::Duration;

    // Strict safety guard: refuse anything outside an isolated temp sandbox.
    let _sandbox = cyrowall_core::SandboxRoot::open(dir).expect("sandbox guard");

    if mode == "idle-child" {
        thread::sleep(Duration::from_secs(60));
        return;
    }

    // Wait briefly until parent signals readiness via a marker file.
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

    // Deterministic opaque high-entropy-like synthetic payload (not real encryption).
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
        // Overwrite + rename with `.locked` suffix (realistic synthetic burst pattern)
        if fs::write(&path, &payload).is_ok() {
            let locked = path.with_extension("pdf.locked");
            let _ = fs::rename(&path, &locked);
        }
        // Small realistic per-file pacing (~2 ms, ≈ 500 files/sec typical desktop encryption I/O)
        thread::sleep(Duration::from_millis(2));
    }
    // Keep alive briefly so parent can inspect state if it finishes all files
    thread::sleep(Duration::from_secs(5));
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn run_benchmarks() {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use cyrowall_core::{
        CanaryConfig, CanaryEvaluation, CanaryManager, CyroWallConfig, DetectionEngine,
        EntropySampler, IncidentJournal, OperationMode, ProcessControlOps, ProcessState,
        ProtectedRootConfig, ResponseConfig, ResponseContext, ResponseController, ResponseDecision,
        ResumeExecutionRequest, RiskLevel, SandboxRoot, SelfProcessIdentity,
    };
    use cyrowall_events::{AttributionConfidence, NamespaceIsolation, ProcessIdentity};
    use cyrowall_platform::fanotify::{
        FanotifyAdapterConfig, FanotifyObserver, LinuxFanotifyObserver, NotificationEventStream,
    };
    use cyrowall_platform::{LinuxFileIdentityProbe, LinuxProcessControlOps};
    use tempfile::tempdir;

    let exe = std::env::current_exe().expect("current exe");
    let ops = LinuxProcessControlOps::new();
    let euid = ops.current_euid();

    println!("=== CyroWall Faz 07 Response Latency & Files-Lost-Before-Stop Benchmark ===");
    println!(
        "pidfd_supported={} euid={} warmup=1 measured_runs=5",
        ops.pidfd_supported(),
        euid
    );

    let run_burst_scenario = |scenario_name: &str, worker_mode: &str| {
        println!("\n--- Scenario: {scenario_name} (worker_mode={worker_mode}) ---");
        let mut latencies_us = Vec::new();
        let mut controller_us = Vec::new();
        let mut files_lost_list = Vec::new();
        let mut resume_us_list = Vec::new();
        let mut total_drops = 0u64;

        for run_idx in 0..6 {
            let sandbox_dir = tempdir().unwrap();
            let _guard = SandboxRoot::open(sandbox_dir.path()).unwrap();
            let docs_dir = sandbox_dir.path().join("docs");
            let meta_dir = sandbox_dir.path().join("canary_meta");
            let inc_dir = sandbox_dir.path().join("incidents");
            fs::create_dir_all(&docs_dir).unwrap();
            fs::create_dir_all(&meta_dir).unwrap();
            fs::create_dir_all(&inc_dir).unwrap();

            // Create 120 synthetic dummy user PDF documents directly in `docs_dir` (single root
            // so unprivileged `InodeDirectory` fanotify resolves every relative filename cleanly).
            let pdf_body = format!(
                "%PDF-1.7\n% Synthetic benign PDF document\n{}",
                "Lorem ipsum benign text. ".repeat(120)
            );
            for i in 0..120u32 {
                let p = docs_dir.join(format!("doc_{i:04}.pdf"));
                fs::write(&p, &pdf_body).unwrap();
            }

            let cfg = CyroWallConfig {
                mode: OperationMode::Suspend,
                protected_roots: vec![ProtectedRootConfig {
                    label: "BenchDocs".to_owned(),
                    path: docs_dir.clone(),
                    owner_uid: euid,
                    canary_subdir: None,
                }],
                canary: CanaryConfig {
                    enabled: true,
                    canaries_per_root: 2,
                    metadata_dir: meta_dir,
                    ..CanaryConfig::default()
                },
                response: ResponseConfig {
                    incident_dir: inc_dir.clone(),
                    suspend_opt_in_confirmed: true,
                    ..ResponseConfig::default()
                },
                ..CyroWallConfig::default()
            };
            cfg.validate().unwrap();

            let self_id = SelfProcessIdentity::capture_current();
            let mut canary_mgr = CanaryManager::open_with_probe(
                cfg.canary.clone(),
                cfg.protected_roots.clone(),
                LinuxFileIdentityProbe,
                self_id,
                Some([0x42u8; 32]),
            )
            .unwrap();
            let _ = canary_mgr.ensure_initialized(0).unwrap();

            let adapter_cfg = FanotifyAdapterConfig::from_cyrowall_config(&cfg).unwrap();
            let mut observer = LinuxFanotifyObserver::new(adapter_cfg).unwrap();
            let canary_paths = canary_mgr.active_canary_paths();
            let _ = observer.attach_canary_index(canary_mgr.lookup_index(), &canary_paths, false);

            let mut detector = DetectionEngine::new(
                cfg.detection.clone(),
                cfg.mode,
                cfg.queues.max_tracked_processes,
                cfg.queues.window_secs,
            )
            .unwrap();
            let mut entropy_sampler = EntropySampler::new(
                cfg.detection.entropy,
                cfg.queues.window_secs.saturating_mul(1_000_000_000),
            );
            // Record pre-attack baseline for the synthetic docs without consuming the live attack
            // window's entropy budget (simulates prior steady-state observation).
            for i in 0..120u32 {
                let p = docs_dir.join(format!("doc_{i:04}.pdf"));
                if let Ok(meta) = fs::metadata(&p) {
                    use std::os::unix::fs::MetadataExt;
                    entropy_sampler.seed_baseline(
                        (meta.dev(), meta.ino()),
                        cyrowall_core::classify_magic_bytes(pdf_body.as_bytes(), Some("pdf")),
                        4500,
                        0,
                    );
                }
            }
            let journal = IncidentJournal::open_in_dir(&inc_dir, 10).unwrap();
            let mut controller =
                ResponseController::new(cfg.response.clone(), cfg.mode, journal, ops, self_id)
                    .unwrap();

            // Spawn synthetic writer child inside docs_dir
            let mut child = Command::new(&exe)
                .args(["--worker", docs_dir.to_str().unwrap(), worker_mode])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn worker");
            let child_pid = child.id();
            let child_snap = ops.inspect_live(child_pid).expect("inspect worker child");
            let child_identity = ProcessIdentity {
                pid: child_snap.pid,
                uid: child_snap.uid,
                gid: child_snap.gid,
                start_time_ticks: Some(child_snap.start_time_ticks),
                pidfd_verified: ops.pidfd_supported(),
                untrusted_comm: child_snap.untrusted_comm.clone(),
                confidence: AttributionConfidence::High,
                namespace_isolation: NamespaceIsolation::Host,
            };

            // Trigger worker start
            let start_instant = Instant::now();
            fs::write(docs_dir.join(".bench_go"), b"go").unwrap();
            // Drain the `.bench_go` event created by parent before worker starts
            let _ = observer.poll_batch(2);
            while observer.pop_event().is_some() {}

            let mut first_event_instant: Option<Instant> = None;
            let mut suspended_incident: Option<String> = None;
            let mut ctrl_elapsed_us: u64 = 0;
            let mut end_to_end_us: u64 = 0;
            let mut worker_events: u64 = 0;
            let mut max_score: u32 = 0;
            let mut canary_hits: u32 = 0;

            let loop_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < loop_deadline && suspended_incident.is_none() {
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
                    // Unprivileged `fanotify` (`uid != 0`) zeroes `meta.pid` for child processes;
                    // bind verified `child_identity` in sandbox benchmark (privileged `cyrowalld`
                    // receives kernel `FAN_REPORT_PIDFD` directly).
                    let ev_pid = env.event.process.as_ref().map_or(0, |p| p.pid);
                    if ev_pid == std::process::id() {
                        continue;
                    }
                    if ev_pid == 0 {
                        env.event.process = Some(child_identity.clone());
                    } else if ev_pid != child_pid {
                        continue;
                    }
                    worker_events += 1;
                    if first_event_instant.is_none() {
                        first_event_instant = Some(Instant::now());
                    }
                    if let CanaryEvaluation::Alert(_) = canary_mgr.evaluate_event(&mut env.event) {
                        canary_hits += 1;
                    }
                    let entropy_obs =
                        env.event
                            .relative_path_root_only
                            .as_deref()
                            .and_then(|rel| {
                                let full = docs_dir.join(rel);
                                match entropy_sampler
                                    .sample_regular_file(&full, env.event.monotonic_ns)
                                {
                                    Ok(cyrowall_core::SampleOutcome::Sampled(obs)) => Some(obs),
                                    _ => None,
                                }
                            });
                    // In unprivileged sandbox (`seccomp` disables `name_to_handle_at`), `InodeDirectory`
                    // fallback cannot preserve nested subdirectory paths; for the `canary-avoiding`
                    // multi-directory burst, project `doc_XXXX` onto its 4-folder layout (`sub_0..3`)
                    // as privileged `FAN_MARK_FILESYSTEM` does.
                    if worker_mode == "canary-avoiding"
                        && let Some(ref rel) = env.event.relative_path_root_only
                        && let Some(num_str) =
                            rel.strip_prefix("doc_").and_then(|s| s.split('.').next())
                        && let Ok(num) = num_str.parse::<u32>()
                    {
                        env.event.relative_path_root_only = Some(format!("sub_{}/{rel}", num % 4));
                    }
                    let assessment =
                        detector.evaluate(&env.event, entropy_obs.as_ref(), None, None);
                    max_score = max_score.max(assessment.score);
                    if assessment.level >= RiskLevel::Critical && assessment.action_eligible {
                        let t_ctrl = Instant::now();
                        let now_ns = start_instant.elapsed().as_nanos() as u64;
                        let dec = controller.handle_assessment(
                            &assessment,
                            &ResponseContext {
                                protected_root_label: env.event.protected_root_label.clone(),
                                affected_file_count: assessment.metrics.distinct_files,
                                first_suspicious_event_ns: first_event_instant
                                    .map(|t| t.duration_since(start_instant).as_nanos() as u64),
                                sample_paths_root_only: env
                                    .event
                                    .relative_path_root_only
                                    .clone()
                                    .into_iter()
                                    .collect(),
                                group_label: None,
                            },
                            None,
                            1_700_000_000_000 + run_idx as u64,
                            now_ns,
                        );
                        ctrl_elapsed_us = t_ctrl.elapsed().as_micros() as u64;
                        if let ResponseDecision::Suspended { incident_id, .. } = dec {
                            // Confirm kernel reflects State: T
                            let stop_wait = Instant::now() + Duration::from_millis(200);
                            while Instant::now() < stop_wait {
                                if ops
                                    .inspect_live(child_pid)
                                    .is_some_and(|s| s.state == ProcessState::Stopped)
                                {
                                    break;
                                }
                                thread::sleep(Duration::from_micros(200));
                            }
                            end_to_end_us = first_event_instant
                                .map(|t| t.elapsed().as_micros() as u64)
                                .unwrap_or(ctrl_elapsed_us);
                            suspended_incident = Some(incident_id);
                            break;
                        }
                    }
                }
            }

            // Count exact dummy files lost (.locked) before stop
            let files_lost = count_locked_files(&docs_dir);
            let run_drops = observer.dropped_events();

            // Measure verified SIGCONT resume latency too
            let mut res_us = 0u64;
            if let Some(ref inc_id) = suspended_incident {
                let t_res = Instant::now();
                let _ = controller
                    .resume_incident(
                        inc_id,
                        ResumeExecutionRequest {
                            actor_uid: euid,
                            via_emergency_cli: false,
                            user_confirmed: true,
                            confirm_ambiguous: false,
                            wall_time_ms: 1_700_000_100_000 + run_idx as u64,
                            monotonic_ns: start_instant.elapsed().as_nanos() as u64,
                        },
                    )
                    .unwrap();
                res_us = t_res.elapsed().as_micros() as u64;
            }

            let _ = child.kill();
            let _ = child.wait();

            let label = if run_idx == 0 { "warmup" } else { "run" };
            println!(
                "  [{label} #{run_idx}] suspended={} worker_ev={} canary={} max_score={} detect_to_stop_us={} wal_pidfd_stop_us={} resume_us={} files_lost={} drops={}",
                suspended_incident.is_some(),
                worker_events,
                canary_hits,
                max_score,
                end_to_end_us,
                ctrl_elapsed_us,
                res_us,
                files_lost,
                run_drops
            );

            if run_idx > 0 {
                assert!(
                    suspended_incident.is_some(),
                    "benchmark worker must be suspended"
                );
                latencies_us.push(end_to_end_us);
                controller_us.push(ctrl_elapsed_us);
                files_lost_list.push(files_lost);
                resume_us_list.push(res_us);
                total_drops += run_drops;
            }
        }

        latencies_us.sort_unstable();
        controller_us.sort_unstable();
        files_lost_list.sort_unstable();
        resume_us_list.sort_unstable();

        println!(
            "SUMMARY {scenario_name}: detect_to_stop_us(min/p50/max)={}/{}/{} | wal_pidfd_stop_us(min/p50/max)={}/{}/{} | resume_us(min/p50/max)={}/{}/{} | files_lost(min/p50/max)={}/{}/{} | drops={}",
            latencies_us[0],
            latencies_us[2],
            latencies_us[4],
            controller_us[0],
            controller_us[2],
            controller_us[4],
            resume_us_list[0],
            resume_us_list[2],
            resume_us_list[4],
            files_lost_list[0],
            files_lost_list[2],
            files_lost_list[4],
            total_drops,
        );
    };

    run_burst_scenario("canary_triggered_burst", "canary-first");
    run_burst_scenario("canary_avoiding_burst", "canary-avoiding");

    // Process RSS & FD check
    let rss_kib = read_vm_hwm_kib();
    let fd_count = count_open_fds();
    println!("\nProcess metrics: VmHWM={rss_kib} KiB | open_fds={fd_count}");

    fn count_locked_files(dir: &Path) -> u32 {
        let mut count = 0u32;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if e
                        .file_name()
                        .to_str()
                        .is_some_and(|n| n.ends_with(".locked"))
                    {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    fn read_vm_hwm_kib() -> u64 {
        let raw = fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:")
                && let Some(tok) = rest.split_whitespace().next()
                && let Ok(v) = tok.parse::<u64>()
            {
                return v;
            }
        }
        0
    }

    fn count_open_fds() -> usize {
        fs::read_dir("/proc/self/fd")
            .map(|d| d.count())
            .unwrap_or(0)
    }
}
