#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Reproducible Phase 09 benchmark (`benchmark-report` skill):
//! 1. Critical-path non-blocking verification: compares `DetectionEngine` + `ResponseController`
//!    latency (`p50/p95/p99`) with `AsyncSnapshotWorker` OFF vs ON under concurrent slow/failing
//!    snapshot jobs (1 warmup + 5 measured runs).
//! 2. Desktop foreground I/O latency impact: measures interactive small-file foreground I/O
//!    (`4 KiB` write + read + `sync_data`, 128 ops/run × 5 runs) in an isolated `SandboxRoot`:
//!    - Baseline (no background snapshot I/O)
//!    - Unthrottled normal-priority background I/O burst (16 MiB sequential write + sync)
//!    - Low-priority `ionice -c 3` (Idle) background I/O burst (same 16 MiB write + sync)
//!
//! Operates strictly inside an isolated `SandboxRoot` in `/tmp` using synthetic data only.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    AsyncSnapshotWorker, ConfiguredSubvolume, CreationHealth, DetectionEngine, IncidentJournal,
    OperationMode, ResponseConfig, ResponseContext, ResponseController, RiskDetectionConfig,
    RiskLevel, SandboxRoot, SelfProcessIdentity, SnapshotConfig, SnapshotIoPriority,
    SnapshotJobRequest, SnapshotKind,
};
use cyrowall_events::{
    AttributionConfidence, EventKind, EventSource, FileEvent, NamespaceIsolation, ProcessIdentity,
};
use cyrowall_platform::btrfs::find_trusted_binary;
use cyrowall_platform::{LinuxProcessControlOps, SimulatedBtrfsBackend, SimulatedBtrfsState};

const WARMUP_RUNS: usize = 1;
const MEASURED_RUNS: usize = 5;
const CRITICAL_EVENTS_PER_RUN: u64 = 2_000;
const FOREGROUND_IO_OPS: usize = 128;

fn read_proc_vmhwm_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn read_proc_cpu_ticks() -> u64 {
    fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let after_comm = s.rsplit_once(')')?.1;
            let fields: Vec<&str> = after_comm.split_whitespace().collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some(utime.saturating_add(stime))
        })
        .unwrap_or(0)
}

fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|rd| rd.count())
        .unwrap_or(0)
}

fn percentile_ns(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct / 100.0).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1_000.0 // µs
}

#[derive(Debug, Clone)]
struct CriticalRunMetrics {
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    enqueue_max_us: f64,
    cpu_ticks: u64,
    vmhwm_kib: u64,
    fd_before: usize,
    fd_after: usize,
    queue_full_drops: u64,
}

fn run_critical_path_once(with_snapshot_worker: bool) -> CriticalRunMetrics {
    let _tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(_tmp.path()).expect("sandbox");
    let subvol_dir = sandbox
        .resolve_child(Path::new("subvol_home"))
        .expect("subvol");
    let snap_root = sandbox
        .resolve_child(Path::new("snap_root"))
        .expect("snap_root");
    let meta_dir = sandbox
        .resolve_child(Path::new("snap_meta"))
        .expect("meta_dir");
    let journal_dir = sandbox
        .resolve_child(Path::new("incidents"))
        .expect("journal");

    fs::create_dir_all(&subvol_dir).expect("mkdir subvol");
    fs::write(subvol_dir.join("doc.txt"), b"synthetic-baseline").expect("write");
    fs::create_dir_all(&snap_root).expect("mkdir snap_root");
    fs::set_permissions(&snap_root, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let fd_before = count_open_fds();
    let cpu_before = read_proc_cpu_ticks();

    let worker = if with_snapshot_worker {
        let cfg = SnapshotConfig {
            snapshot_root: snap_root,
            metadata_dir: meta_dir,
            subvolumes: vec![ConfiguredSubvolume {
                label: "Home".to_owned(),
                subvolume_path: subvol_dir,
                owner_uid: 1000,
                periodic_enabled: true,
                post_incident_enabled: true,
                known_nested_subvolumes: Vec::new(),
            }],
            queue_capacity: 4,
            job_timeout_secs: 5,
            io_priority: SnapshotIoPriority::Idle,
            acknowledged_not_a_backup: true,
            ..SnapshotConfig::default()
        };
        let backend = SimulatedBtrfsBackend::new(SimulatedBtrfsState {
            artificial_delay: Duration::from_millis(50),
            ..SimulatedBtrfsState::default()
        });
        AsyncSnapshotWorker::spawn(cfg, backend).expect("spawn worker")
    } else {
        AsyncSnapshotWorker::disabled()
    };

    let mut detection = DetectionEngine::new(
        RiskDetectionConfig::default(),
        OperationMode::AlertOnly,
        256,
        30,
    )
    .expect("detection");
    let journal = IncidentJournal::open_in_dir(&journal_dir, 10).expect("journal");
    let mut controller = ResponseController::new(
        ResponseConfig::default(),
        OperationMode::AlertOnly,
        journal,
        LinuxProcessControlOps::new(),
        SelfProcessIdentity::capture_current(),
    )
    .expect("controller");

    let mut latencies_ns = Vec::with_capacity(CRITICAL_EVENTS_PER_RUN as usize);
    let mut max_enqueue_ns: u64 = 0;

    for i in 0..CRITICAL_EVENTS_PER_RUN {
        let ev = FileEvent {
            monotonic_ns: (i + 1) * 500_000,
            wall_time_ms: 10_000_000 + i,
            source: EventSource::FanotifyNotify,
            kind: EventKind::CloseWrite,
            protected_root_label: "Home".to_owned(),
            relative_path_root_only: Some(format!("file_{i}.pdf")),
            device_id: Some(1),
            inode: Some(5000 + i),
            process: Some(ProcessIdentity {
                pid: 9001,
                start_time_ticks: Some(777),
                uid: 1000,
                gid: 1000,
                pidfd_verified: true,
                untrusted_comm: "sim_proc".to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: NamespaceIsolation::Host,
            }),
            is_canary: i % 500 == 10,
            canary_id: if i % 500 == 10 {
                Some("cnr-bench-0001".to_owned())
            } else {
                None
            },
            dropped_before: 0,
        };

        let t0 = Instant::now();
        let assessment = detection.evaluate(&ev, None, None, None);
        if assessment.level >= RiskLevel::High {
            let ctx = ResponseContext {
                protected_root_label: "Home".to_owned(),
                affected_file_count: assessment.metrics.distinct_files,
                first_suspicious_event_ns: Some(500_000),
                sample_paths_root_only: vec![format!("file_{i}.pdf")],
                group_label: None,
            };
            let _ = controller.handle_assessment(
                &assessment,
                &ctx,
                None,
                ev.wall_time_ms,
                ev.monotonic_ns,
            );
        }
        let elapsed_ns = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        latencies_ns.push(elapsed_ns);

        if with_snapshot_worker && i % 250 == 0 {
            let te = Instant::now();
            let _ = worker.try_enqueue(SnapshotJobRequest {
                subvolume_label: "Home".to_owned(),
                kind: SnapshotKind::PostIncidentDiagnostic,
                wall_time_ms: ev.wall_time_ms,
                monotonic_ns: Some(ev.monotonic_ns),
                boot_id: None,
                health_at_creation: CreationHealth::ActiveIncidentPresent,
                correlated_incident_id: Some(format!("inc-{i}")),
            });
            let enq_ns = te.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            max_enqueue_ns = max_enqueue_ns.max(enq_ns);
        }
    }

    let stats = worker.stats();
    worker.shutdown();

    let cpu_after = read_proc_cpu_ticks();
    let fd_after = count_open_fds();
    latencies_ns.sort_unstable();

    CriticalRunMetrics {
        p50_us: percentile_ns(&latencies_ns, 50.0),
        p95_us: percentile_ns(&latencies_ns, 95.0),
        p99_us: percentile_ns(&latencies_ns, 99.0),
        enqueue_max_us: max_enqueue_ns as f64 / 1_000.0,
        cpu_ticks: cpu_after.saturating_sub(cpu_before),
        vmhwm_kib: read_proc_vmhwm_kib(),
        fd_before,
        fd_after,
        queue_full_drops: stats.queue_full_dropped,
    }
}

#[derive(Debug, Clone, Copy)]
enum BackgroundIoMode {
    None,
    NormalPriority,
    IoniceIdle,
}

#[derive(Debug, Clone)]
struct DesktopIoMetrics {
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    vmhwm_kib: u64,
}

fn spawn_background_io_load(
    bg_file: &Path,
    mode: BackgroundIoMode,
    stop_flag: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    match mode {
        BackgroundIoMode::None => None,
        BackgroundIoMode::NormalPriority => {
            let p = bg_file.to_path_buf();
            let dd = find_trusted_binary(&["/usr/bin/dd", "/bin/dd"]);
            Some(thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    if let Some(dd_bin) = dd.as_ref() {
                        let _ = Command::new(dd_bin)
                            .args([
                                "if=/dev/zero",
                                "bs=64K",
                                "count=64",
                                "conv=fdatasync",
                                "status=none",
                            ])
                            .arg(format!("of={}", p.display()))
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }))
        }
        BackgroundIoMode::IoniceIdle => {
            let p = bg_file.to_path_buf();
            let ionice = find_trusted_binary(&["/usr/bin/ionice", "/bin/ionice"]);
            let dd = find_trusted_binary(&["/usr/bin/dd", "/bin/dd"]);
            Some(thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    if let (Some(ionice_bin), Some(dd_bin)) = (ionice.as_ref(), dd.as_ref()) {
                        let _ = Command::new(ionice_bin)
                            .args(["-c", "3"])
                            .arg(dd_bin)
                            .args([
                                "if=/dev/zero",
                                "bs=64K",
                                "count=64",
                                "conv=fdatasync",
                                "status=none",
                            ])
                            .arg(format!("of={}", p.display()))
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            }))
        }
    }
}

fn run_desktop_io_once(mode: BackgroundIoMode) -> DesktopIoMetrics {
    let _tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(_tmp.path()).expect("sandbox");
    let fg_dir = sandbox.resolve_child(Path::new("desktop_fg")).expect("fg");
    let bg_file = sandbox
        .resolve_child(Path::new("bg_snapshot_io.bin"))
        .expect("bg");
    fs::create_dir_all(&fg_dir).expect("mkdir fg");

    let stop = Arc::new(AtomicBool::new(false));
    let bg_handle = spawn_background_io_load(&bg_file, mode, Arc::clone(&stop));
    // Give background I/O a brief moment to start.
    if bg_handle.is_some() {
        thread::sleep(Duration::from_millis(10));
    }

    let payload = [0xA5u8; 4096];
    let mut read_buf = [0u8; 4096];
    let mut latencies_ns = Vec::with_capacity(FOREGROUND_IO_OPS);

    for i in 0..FOREGROUND_IO_OPS {
        let fpath = fg_dir.join(format!("doc_{i:04}.txt"));
        let t0 = Instant::now();
        {
            let mut f = File::create(&fpath).expect("create fg");
            f.write_all(&payload).expect("write fg");
            f.sync_data().expect("sync fg");
        }
        {
            let mut f = File::open(&fpath).expect("open fg");
            f.read_exact(&mut read_buf).expect("read fg");
        }
        let elapsed_ns = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        latencies_ns.push(elapsed_ns);
    }

    stop.store(true, Ordering::Relaxed);
    if let Some(h) = bg_handle {
        let _ = h.join();
    }

    latencies_ns.sort_unstable();
    DesktopIoMetrics {
        p50_us: percentile_ns(&latencies_ns, 50.0),
        p95_us: percentile_ns(&latencies_ns, 95.0),
        p99_us: percentile_ns(&latencies_ns, 99.0),
        vmhwm_kib: read_proc_vmhwm_kib(),
    }
}

fn main() {
    println!("=== CyroWall Phase 09 Snapshot Non-Blocking & Desktop I/O Impact Benchmark ===");
    println!(
        "Runs: {WARMUP_RUNS} warmup + {MEASURED_RUNS} measured | Critical events/run: {CRITICAL_EVENTS_PER_RUN} | Foreground I/O ops/run: {FOREGROUND_IO_OPS}"
    );
    println!(
        "Note: Sandbox /tmp is tmpfs; real NVMe/Btrfs disk contention is additionally verified via scripts/run_vm_btrfs_tests.sh."
    );
    println!();

    for (label, enabled) in [
        ("CRITICAL_PATH_SNAPSHOT_OFF", false),
        ("CRITICAL_PATH_SNAPSHOT_ON_ASYNC_50MS", true),
    ] {
        for _ in 0..WARMUP_RUNS {
            let _ = run_critical_path_once(enabled);
        }
        println!("--- {label} ---");
        for run in 1..=MEASURED_RUNS {
            let m = run_critical_path_once(enabled);
            println!(
                "  run={run}: p50={:.2} us | p95={:.2} us | p99={:.2} us | max_enqueue={:.2} us | cpu_ticks={} | VmHWM={} KiB | FD={}->{} | q_drops={}",
                m.p50_us,
                m.p95_us,
                m.p99_us,
                m.enqueue_max_us,
                m.cpu_ticks,
                m.vmhwm_kib,
                m.fd_before,
                m.fd_after,
                m.queue_full_drops
            );
        }
    }

    println!();
    for (label, mode) in [
        ("DESKTOP_FG_IO_BASELINE", BackgroundIoMode::None),
        (
            "DESKTOP_FG_IO_WITH_NORMAL_BG_IO",
            BackgroundIoMode::NormalPriority,
        ),
        (
            "DESKTOP_FG_IO_WITH_IONICE_IDLE_BG_IO",
            BackgroundIoMode::IoniceIdle,
        ),
    ] {
        for _ in 0..WARMUP_RUNS {
            let _ = run_desktop_io_once(mode);
        }
        println!("--- {label} ---");
        for run in 1..=MEASURED_RUNS {
            let m = run_desktop_io_once(mode);
            println!(
                "  run={run}: p50={:.2} us | p95={:.2} us | p99={:.2} us | VmHWM={} KiB",
                m.p50_us, m.p95_us, m.p99_us, m.vmhwm_kib
            );
        }
    }
}
