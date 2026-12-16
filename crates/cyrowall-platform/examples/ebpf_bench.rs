#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 08 reproducible benchmark harness (`benchmark-report` skill).
//!
//! Compares:
//! 1. `fanotify`-only (eBPF OFF) vs `fanotify` + eBPF telemetry pipeline (eBPF ON)
//!    across 1 warmup + 5 measured runs (p50/p95/p99 latency, throughput, CPU ticks,
//!    RSS `VmHWM`, FD delta, drops, deduplication).
//! 2. BPF ring-buffer capacity sizing (`256 KiB` vs `512 KiB` vs `1 MiB` vs `2 MiB`)
//!    under a 10,000-record unpolled burst to empirically determine the default `1 MiB` ringbuf.
//! 3. Fixed-size 96-byte ABI parser + ADR-009 ELF verifier throughput.
//!
//! Operates strictly inside an isolated `SandboxRoot` (`tmpfs` under `/tmp`).

use std::fs;
use std::time::Instant;

use cyrowall_core::{
    EBPF_ABI_VERSION, EBPF_COMM_LEN, EBPF_FLAG_ARGV_SUMMARY_PRESENT, EBPF_PATH_HINT_LEN,
    EbpfEventKind, EbpfTelemetryConfig, RawEbpfRecordV1, parse_raw_ebpf_record,
};
use cyrowall_platform::{
    EbpfCollector, SimulatedEbpfBackend, build_synthetic_bpf_elf, probe_ebpf_runtime,
    verify_bpf_elf_license_and_sections,
};

#[cfg(all(target_os = "linux", feature = "fanotify"))]
use cyrowall_core::{
    DetectionEngine, OperationMode, ProtectedRootConfig, RiskDetectionConfig, SandboxRoot,
};
#[cfg(all(target_os = "linux", feature = "fanotify"))]
use cyrowall_platform::fanotify::{
    FanotifyAdapterConfig, FanotifyObserver, LinuxFanotifyObserver, NotificationEventStream,
};

const WARMUP_RUNS: usize = 1;
const MEASURED_RUNS: usize = 5;
#[cfg(all(target_os = "linux", feature = "fanotify"))]
const FILES_PER_RUN: usize = 1000;

fn read_vm_hwm_kib() -> u64 {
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

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|d| d.count())
        .unwrap_or(0)
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn read_self_cpu_ticks() -> u64 {
    fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|s| {
            let after_comm = s.rsplit_once(')')?.1;
            let fields: Vec<&str> = after_comm.split_whitespace().collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some(utime + stime)
        })
        .unwrap_or(0)
}

fn percentile_ns(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1000.0 // µs
}

fn make_raw(kind: EbpfEventKind, tgid: u32, ts_ns: u64, hint: &str) -> RawEbpfRecordV1 {
    let mut comm = [0u8; EBPF_COMM_LEN];
    comm[..6].copy_from_slice(b"benchw");
    let mut path_hint = [0u8; EBPF_PATH_HINT_LEN];
    let hlen = hint.len().min(EBPF_PATH_HINT_LEN - 1);
    path_hint[..hlen].copy_from_slice(&hint.as_bytes()[..hlen]);
    RawEbpfRecordV1 {
        abi_version: EBPF_ABI_VERSION,
        kind: kind as u16,
        flags: if kind == EbpfEventKind::ProcessExec {
            EBPF_FLAG_ARGV_SUMMARY_PRESENT
        } else {
            0
        },
        ts_ns,
        pid: tgid,
        tgid,
        ppid: 100,
        uid: 1000,
        gid: 1000,
        pid_ns_inum: 4026531836,
        cgroup_id: 5555,
        aux_u64_a: 0x1234_5678_9ABC_DEF0,
        aux_u32_a: 48,
        aux_u32_b: 3,
        comm,
        path_hint,
    }
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn run_fanotify_mode_bench(ebpf_enabled: bool) {
    let label = if ebpf_enabled {
        "eBPF ON (fanotify + eBPF pipeline + dedup + detection)"
    } else {
        "eBPF OFF (fanotify-only + detection)"
    };
    println!(
        "\n=== Scenario: {label} ({FILES_PER_RUN} files/run, {WARMUP_RUNS} warmup + {MEASURED_RUNS} runs) ==="
    );

    for run in 0..(WARMUP_RUNS + MEASURED_RUNS) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
        let root_dir = sandbox.root().join("Docs");
        fs::create_dir_all(&root_dir).expect("docs");

        let obs_cfg = FanotifyAdapterConfig {
            mode: OperationMode::AlertOnly,
            protected_roots: vec![ProtectedRootConfig {
                label: "Docs".to_owned(),
                path: root_dir.clone(),
                owner_uid: 1000,
                canary_subdir: None,
            }],
            excluded_paths: Vec::new(),
            read_buffer_bytes: 16_384,
            max_batch_events: 256,
            event_queue_capacity: 8192,
            max_tracked_processes: 2048,
            window_secs: 30,
            prefer_pidfd: false,
            prefer_filesystem_mark: false,
            restarted_from_previous_session: false,
        };
        let mut observer = LinuxFanotifyObserver::new(obs_cfg).expect("observer");
        let mut detector = DetectionEngine::new(
            RiskDetectionConfig::default(),
            OperationMode::AlertOnly,
            2048,
            30,
        )
        .expect("detector");

        let ebpf_cfg = EbpfTelemetryConfig::default();
        let mut ebpf = if ebpf_enabled {
            let sim = SimulatedEbpfBackend::new(&ebpf_cfg, 1).expect("sim");
            Some(
                EbpfCollector::with_backend(&ebpf_cfg, sim, probe_ebpf_runtime(), Some(4026531836))
                    .expect("collector"),
            )
        } else {
            None
        };

        let fd_before = count_open_fds();
        let cpu_before = read_self_cpu_ticks();
        let wall_start = Instant::now();
        let mut latencies_ns: Vec<u64> = Vec::with_capacity(FILES_PER_RUN * 6);
        let mut total_events: u64 = 0;

        for i in 0..FILES_PER_RUN {
            let p1 = root_dir.join(format!("doc_{i:04}.txt"));
            let p2 = root_dir.join(format!("doc_{i:04}.dat"));
            fs::write(&p1, b"synthetic-cyrowall-payload-data").expect("write");
            fs::rename(&p1, &p2).expect("rename");

            if let Some(ref mut col) = ebpf
                && let Some(b) = col.backend_mut()
            {
                let ts = wall_start.elapsed().as_nanos() as u64;
                // Simulate realistic kernel telemetry: 1 rename + periodic fork/exec/exit
                b.push_kernel_record(&make_raw(
                    EbpfEventKind::FileRename,
                    std::process::id(),
                    ts,
                    &format!("doc_{i:04}.dat"),
                ));
                if i % 20 == 0 {
                    b.push_kernel_record(&make_raw(
                        EbpfEventKind::ProcessExec,
                        (20_000 + i) as u32,
                        ts + 100,
                        "",
                    ));
                }
            }

            if i % 32 == 31 || i + 1 == FILES_PER_RUN {
                let _ = observer.poll_batch(0).expect("poll");
                while let Some(env) = observer.pop_event() {
                    let t0 = Instant::now();
                    let group_ctx = if let Some(ref mut col) = ebpf {
                        col.observe_fanotify_event(&env.event);
                        env.event
                            .process
                            .as_ref()
                            .and_then(|p| col.lookup_process_context(p.pid))
                            .map(|c| c.to_group_context())
                    } else {
                        None
                    };
                    let _ = detector.evaluate(&env.event, None, group_ctx.as_ref(), None);
                    latencies_ns.push(t0.elapsed().as_nanos() as u64);
                    total_events += 1;
                }
                if let Some(ref mut col) = ebpf {
                    let ts = wall_start.elapsed().as_nanos() as u64;
                    let _ = col.poll_batch(0, ts, 1000);
                    while let Some(norm) = col.pop_event() {
                        let t0 = Instant::now();
                        let _ = detector.evaluate(
                            &norm.envelope.event,
                            None,
                            norm.group_context.as_ref(),
                            None,
                        );
                        latencies_ns.push(t0.elapsed().as_nanos() as u64);
                        total_events += 1;
                    }
                }
            }
        }

        // Final drain
        let _ = observer.poll_batch(0).expect("final poll");
        while let Some(env) = observer.pop_event() {
            let t0 = Instant::now();
            if let Some(ref mut col) = ebpf {
                col.observe_fanotify_event(&env.event);
            }
            let _ = detector.evaluate(&env.event, None, None, None);
            latencies_ns.push(t0.elapsed().as_nanos() as u64);
            total_events += 1;
        }
        if let Some(ref mut col) = ebpf {
            let ts = wall_start.elapsed().as_nanos() as u64;
            while col.poll_batch(0, ts, 1000) > 0 {
                while let Some(norm) = col.pop_event() {
                    let t0 = Instant::now();
                    let _ = detector.evaluate(
                        &norm.envelope.event,
                        None,
                        norm.group_context.as_ref(),
                        None,
                    );
                    latencies_ns.push(t0.elapsed().as_nanos() as u64);
                    total_events += 1;
                }
            }
        }

        let elapsed_s = wall_start.elapsed().as_secs_f64();
        let cpu_delta = read_self_cpu_ticks().saturating_sub(cpu_before);
        let fan_drops = observer.dropped_events();
        let (ebpf_drops, ebpf_dedup) = ebpf
            .as_ref()
            .map(|c| {
                let h = c.status_snapshot().pipeline_health;
                (h.total_dropped_events, h.deduplicated_events_total)
            })
            .unwrap_or((0, 0));
        if let Some(ref mut col) = ebpf {
            let _ = col.unload();
        }
        drop(observer);
        let fd_after = count_open_fds();
        let hwm = read_vm_hwm_kib();

        latencies_ns.sort_unstable();
        if run >= WARMUP_RUNS {
            let eps = (total_events as f64) / elapsed_s.max(1e-9);
            println!(
                "  run={}: events={} wall_eps={:.0} p50={:.2}us p95={:.2}us p99={:.2}us cpu_ticks={} VmHWM={}KiB fd={}->{} fan_drops={} ebpf_drops={} dedup={}",
                run - WARMUP_RUNS + 1,
                total_events,
                eps,
                percentile_ns(&latencies_ns, 0.50),
                percentile_ns(&latencies_ns, 0.95),
                percentile_ns(&latencies_ns, 0.99),
                cpu_delta,
                hwm,
                fd_before,
                fd_after,
                fan_drops,
                ebpf_drops,
                ebpf_dedup
            );
        }
    }
}

fn run_ringbuf_sizing_bench() {
    println!(
        "\n=== Scenario: Ring Buffer Capacity Sizing (10,000-record unpolled burst, 96B+8B/slot) ==="
    );
    for &ring_bytes in &[256 * 1024usize, 512 * 1024, 1024 * 1024, 2 * 1024 * 1024] {
        let cfg = EbpfTelemetryConfig {
            ringbuf_bytes: ring_bytes,
            userspace_queue_capacity: 16_384,
            ..EbpfTelemetryConfig::default()
        };
        let mut sim = SimulatedEbpfBackend::new(&cfg, 1).expect("sim");

        let t0 = Instant::now();
        let mut accepted = 0u64;
        for i in 0..10_000u64 {
            let rec = make_raw(
                EbpfEventKind::ProcessExec,
                (1000 + (i % 4096)) as u32,
                100,
                "",
            );
            if sim.push_kernel_record(&rec) {
                accepted += 1;
            }
        }
        let burst_drops = sim.kernel_drops_total();
        let mut collector =
            EbpfCollector::with_backend(&cfg, sim, probe_ebpf_runtime(), Some(4026531836))
                .expect("collector");
        let mut drained = 0usize;
        while collector.poll_batch(0, 1_000_000, 1000) > 0 {
            while collector.pop_event().is_some() {
                drained += 1;
            }
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        println!(
            "  ringbuf={}KiB: accepted={}/10000 kernel_drops={} drained={} elapsed={:.2}ms VmHWM={}KiB",
            ring_bytes / 1024,
            accepted,
            burst_drops,
            drained,
            elapsed_ms,
            read_vm_hwm_kib()
        );
    }
}

fn run_abi_and_elf_parser_bench() {
    println!(
        "\n=== Scenario: 96-byte ABI Parser & ADR-009 ELF Verifier (50,000 records/run x 5) ==="
    );
    let sample = make_raw(EbpfEventKind::ProcessExec, 4242, 1_234_567, "doc.pdf").to_le_bytes();
    let elf = build_synthetic_bpf_elf(
        Some("Dual MIT/GPL"),
        &[
            "tp/sched/sched_process_fork",
            "tp/sched/sched_process_exec",
            "tp/sched/sched_process_exit",
            "tp/syscalls/sys_enter_renameat2",
        ],
    );

    for run in 0..(WARMUP_RUNS + MEASURED_RUNS) {
        let mut lats = Vec::with_capacity(50_000);
        let start = Instant::now();
        for _ in 0..50_000 {
            let t0 = Instant::now();
            let parsed = parse_raw_ebpf_record(&sample).expect("parse");
            std::hint::black_box(parsed);
            lats.push(t0.elapsed().as_nanos() as u64);
        }
        let elapsed_s = start.elapsed().as_secs_f64();
        let elf_t0 = Instant::now();
        for _ in 0..1000 {
            let v = verify_bpf_elf_license_and_sections(&elf).expect("elf");
            std::hint::black_box(v);
        }
        let elf_us_avg = (elf_t0.elapsed().as_nanos() as f64) / 1_000_000.0;
        lats.sort_unstable();
        if run >= WARMUP_RUNS {
            println!(
                "  run={}: parse_eps={:.0} p50={:.2}us p95={:.2}us p99={:.2}us elf_verify_avg={:.2}us VmHWM={}KiB",
                run - WARMUP_RUNS + 1,
                50_000.0 / elapsed_s.max(1e-9),
                percentile_ns(&lats, 0.50),
                percentile_ns(&lats, 0.95),
                percentile_ns(&lats, 0.99),
                elf_us_avg,
                read_vm_hwm_kib()
            );
        }
    }
}

fn main() {
    println!("CyroWall Phase 08 eBPF Telemetry Benchmark");
    println!("Runtime probe: {:?}", probe_ebpf_runtime().kernel_version);
    #[cfg(all(target_os = "linux", feature = "fanotify"))]
    {
        run_fanotify_mode_bench(false);
        run_fanotify_mode_bench(true);
    }
    run_ringbuf_sizing_bench();
    run_abi_and_elf_parser_bench();
}
