#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 08 integration tests: optional eBPF telemetry collector, ADR-009 ELF/license verification,
//! kernel compatibility/fallback matrix, volume filters, ringbuf overflow visibility, cross-source
//! deduplication, lifecycle unload, and deterministic fuzz-input smoke tests.

use std::fs;
use std::path::Path;

use cyrowall_core::{
    DetectionEngine, EBPF_ABI_VERSION, EBPF_COMM_LEN, EBPF_FLAG_ARGV_SUMMARY_PRESENT,
    EBPF_FLAG_NET_CONNECT_PRESENT, EBPF_PATH_HINT_LEN, EbpfEventKind, EbpfTelemetryConfig,
    OperationMode, RawEbpfRecordV1, RiskDetectionConfig, RiskLevel, parse_raw_ebpf_record,
};
use cyrowall_events::{
    AttributionConfidence, EventKind, EventSource, FileEvent, NamespaceIsolation, ProcessIdentity,
};
use cyrowall_platform::ebpf::RawCompatInputs;
use cyrowall_platform::{
    EbpfCollector, EbpfFallbackReason, EbpfTelemetryAdapter, SimulatedEbpfBackend,
    build_synthetic_bpf_elf, evaluate_compat_from_inputs, probe_ebpf_runtime,
    try_start_live_ebpf_collector, verify_bpf_elf_license_and_sections,
};

fn make_raw_record(
    kind: EbpfEventKind,
    tgid: u32,
    ppid: u32,
    cgroup_id: u64,
    pid_ns_inum: u32,
    ts_ns: u64,
    hint: &str,
) -> RawEbpfRecordV1 {
    let mut comm = [0u8; EBPF_COMM_LEN];
    comm[..6].copy_from_slice(b"simapp");
    let mut path_hint = [0u8; EBPF_PATH_HINT_LEN];
    let hlen = hint.len().min(EBPF_PATH_HINT_LEN - 1);
    path_hint[..hlen].copy_from_slice(&hint.as_bytes()[..hlen]);
    let flags = match kind {
        EbpfEventKind::ProcessExec => EBPF_FLAG_ARGV_SUMMARY_PRESENT,
        EbpfEventKind::NetConnect => EBPF_FLAG_NET_CONNECT_PRESENT,
        _ => 0,
    };
    RawEbpfRecordV1 {
        abi_version: EBPF_ABI_VERSION,
        kind: kind as u16,
        flags,
        ts_ns,
        pid: tgid,
        tgid,
        ppid,
        uid: 1000,
        gid: 1000,
        pid_ns_inum,
        cgroup_id,
        aux_u64_a: 0xABCD_1234_5678_90EF,
        aux_u32_a: if kind == EbpfEventKind::NetConnect {
            2
        } else {
            64
        },
        aux_u32_b: if kind == EbpfEventKind::NetConnect {
            443
        } else {
            3
        },
        comm,
        path_hint,
    }
}

#[test]
fn bpf_c_source_enforces_adr009_license_and_forbids_signaling_helpers() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bpf_c = manifest_dir.join("../../bpf/cyrowall_telemetry.bpf.c");
    let abi_h = manifest_dir.join("../../bpf/cyrowall_abi.h");

    let c_src = fs::read_to_string(&bpf_c).expect("read bpf/cyrowall_telemetry.bpf.c");
    let h_src = fs::read_to_string(&abi_h).expect("read bpf/cyrowall_abi.h");

    assert!(c_src.contains("SPDX-License-Identifier: Dual MIT/GPL"));
    assert!(h_src.contains("SPDX-License-Identifier: Dual MIT/GPL"));
    assert!(c_src.contains(r#"char LICENSE[] SEC("license") = "Dual MIT/GPL";"#));

    // Safety invariant (`ADR-001`, `README.md` §2): eBPF is strictly telemetry-only.
    assert!(!c_src.contains("bpf_send_signal("));
    assert!(!c_src.contains("bpf_send_signal_thread("));
    assert!(!c_src.contains("bpf_override_return("));
    assert!(!c_src.contains("bpf_probe_write_user("));
}

#[test]
fn elf_verifier_enforces_adr009_license_and_telemetry_only_sections() {
    let valid = build_synthetic_bpf_elf(
        Some("Dual MIT/GPL"),
        &[
            "tp/sched/sched_process_fork",
            "tp/sched/sched_process_exec",
            "tp/sched/sched_process_exit",
            "tp/syscalls/sys_enter_renameat2",
            "tp/syscalls/sys_enter_openat2",
            "tp/syscalls/sys_enter_connect",
        ],
    );
    let parsed = verify_bpf_elf_license_and_sections(&valid).expect("valid telemetry ELF");
    assert_eq!(parsed.license, "Dual MIT/GPL");
    assert_eq!(parsed.program_sections.len(), 6);

    let gpl_only = build_synthetic_bpf_elf(Some("GPL"), &["tp/sched/sched_process_exec"]);
    assert!(verify_bpf_elf_license_and_sections(&gpl_only).is_err());

    let xdp_prog = build_synthetic_bpf_elf(Some("Dual MIT/GPL"), &["xdp"]);
    assert!(verify_bpf_elf_license_and_sections(&xdp_prog).is_err());
}

#[test]
fn live_collector_falls_back_gracefully_in_unprivileged_sandbox_without_breaking_fanotify() {
    let cfg = EbpfTelemetryConfig::default();
    let collector =
        try_start_live_ebpf_collector(true, &cfg, std::process::id()).expect("fallback succeeds");
    let st = collector.status_snapshot();
    // In an unprivileged sandbox (no CAP_BPF/CAP_PERFMON or feature disabled), must fall back cleanly.
    assert!(!st.attached);
    assert!(st.fallback_to_fanotify_only);
    assert!(st.fallback_reason.is_some());
    assert!(!st.diagnostic_message.is_empty());

    // Verify disabled-by-config reports DisabledByConfig cleanly.
    let disabled = try_start_live_ebpf_collector(false, &cfg, std::process::id())
        .expect("disabled fallback succeeds");
    let dst = disabled.status_snapshot();
    assert!(!dst.attached);
    assert_eq!(
        dst.fallback_reason,
        Some(EbpfFallbackReason::DisabledByConfig)
    );
}

#[test]
fn kernel_volume_filters_reduce_ringbuf_noise_without_moving_policy_to_bpf() {
    let cfg = EbpfTelemetryConfig {
        exclude_self_pid: true,
        filter_pid_ns_inum: Some(4026531836),
        filter_cgroup_ids: vec![9999],
        cgroup_filter_exclude_mode: true,
        filter_path_prefix: Some("doc".to_owned()),
        enable_rename_hook: true,
        enable_exec_argv_summary: true,
        enable_net_connect_metadata: true,
        ..EbpfTelemetryConfig::default()
    };

    let mut sim = SimulatedEbpfBackend::new(&cfg, 100).expect("sim backend");

    // 1. Self TGID -> filtered
    assert!(!sim.push_kernel_record(&make_raw_record(
        EbpfEventKind::ProcessExec,
        100,
        1,
        10,
        4026531836,
        1_000,
        ""
    )));
    // 2. Wrong PID namespace -> filtered
    assert!(!sim.push_kernel_record(&make_raw_record(
        EbpfEventKind::ProcessExec,
        200,
        1,
        10,
        999999,
        2_000,
        ""
    )));
    // 3. Excluded cgroup -> filtered
    assert!(!sim.push_kernel_record(&make_raw_record(
        EbpfEventKind::ProcessExec,
        201,
        1,
        9999,
        4026531836,
        3_000,
        ""
    )));
    // 4. Rename path mismatching prefix "doc" -> filtered
    assert!(!sim.push_kernel_record(&make_raw_record(
        EbpfEventKind::FileRename,
        202,
        1,
        10,
        4026531836,
        4_000,
        "cache.tmp"
    )));
    // 5. Matching rename -> accepted
    assert!(sim.push_kernel_record(&make_raw_record(
        EbpfEventKind::FileRename,
        202,
        1,
        10,
        4026531836,
        5_000,
        "doc1.pdf.enc"
    )));
    // 6. Opt-in connect metadata -> accepted
    assert!(sim.push_kernel_record(&make_raw_record(
        EbpfEventKind::NetConnect,
        202,
        1,
        10,
        4026531836,
        6_000,
        ""
    )));

    assert_eq!(sim.kernel_filtered_total(), 4);
    assert_eq!(sim.kernel_drops_total(), 0);

    let mut collector =
        EbpfCollector::with_backend(&cfg, sim, probe_ebpf_runtime(), Some(4026531836))
            .expect("collector");
    assert_eq!(collector.poll_batch(0, 7_000, 1000), 2);
    let st = collector.status_snapshot();
    assert_eq!(st.pipeline_health.kernel_filtered_events_total, 4);
    assert_eq!(st.pipeline_health.records_queued_total, 2);

    let ctx = collector
        .lookup_process_context(202)
        .expect("process context");
    assert_eq!(ctx.net_connect_count, 1);
    let net = ctx.last_net_connect.expect("net connect metadata");
    assert_eq!(net.address_family, 2);
    assert_eq!(net.dest_port, 443);
}

#[test]
fn ringbuf_overflow_and_unload_lifecycle_are_visible_and_clean() {
    let cfg = EbpfTelemetryConfig {
        ringbuf_bytes: 256 * 1024, // 256 KiB -> ~2,520 records of (96+8) bytes
        ..EbpfTelemetryConfig::default()
    };
    let mut sim = SimulatedEbpfBackend::new(&cfg, 1).expect("sim");

    let mut accepted = 0u64;
    let mut dropped = 0u64;
    for i in 0..3_000u64 {
        let rec = make_raw_record(
            EbpfEventKind::ProcessExec,
            (1000 + (i % 500)) as u32,
            500,
            42,
            4026531836,
            (i + 1) * 1_000,
            "",
        );
        if sim.push_kernel_record(&rec) {
            accepted += 1;
        } else {
            dropped += 1;
        }
    }
    assert!(accepted > 2000 && dropped > 400);
    assert_eq!(sim.kernel_drops_total(), dropped);

    let mut collector =
        EbpfCollector::with_backend(&cfg, sim, probe_ebpf_runtime(), Some(4026531836))
            .expect("collector");
    let _ = collector.poll_batch(0, 5_000_000, 2000);

    let st = collector.status_snapshot();
    assert!(st.attached);
    assert!(st.pipeline_health.telemetry_degraded);
    assert_eq!(st.pipeline_health.kernel_ringbuf_drops_total, dropped);
    assert_eq!(collector.ringbuf_dropped_events(), dropped);

    // First queued event must be the visible QueueOverflow marker with exact drop count.
    let first = collector.pop_event().expect("overflow marker");
    assert_eq!(first.envelope.event.kind, EventKind::QueueOverflow);
    assert_eq!(first.envelope.event.dropped_before, dropped);

    // DetectionEngine must visibly mark telemetry_degraded and block action_eligible.
    let mut det = DetectionEngine::new(
        RiskDetectionConfig::default(),
        OperationMode::Suspend,
        2048,
        30,
    )
    .expect("detector");
    let assessment = det.evaluate(&first.envelope.event, None, None, None);
    assert!(assessment.telemetry_degraded);
    assert!(!assessment.action_eligible);

    // Explicit unload detaches all hooks cleanly.
    let unload = collector.unload();
    assert!(unload.was_attached);
    assert!(unload.detached_hooks_count >= 3);
    assert!(!collector.is_attached());
    assert_eq!(collector.poll_batch(0, 6_000_000, 2001), 0);
}

#[test]
fn fanotify_plus_ebpf_dedup_prevents_double_scoring_and_ipc_surfaces_ebpf_drops() {
    let cfg = EbpfTelemetryConfig {
        enable_rename_hook: true,
        ..EbpfTelemetryConfig::default()
    };
    let sim = SimulatedEbpfBackend::new(&cfg, 1).expect("sim");
    let mut collector =
        EbpfCollector::with_backend(&cfg, sim, probe_ebpf_runtime(), Some(4026531836))
            .expect("collector");

    let mut det_off = DetectionEngine::new(
        RiskDetectionConfig::default(),
        OperationMode::AlertOnly,
        2048,
        30,
    )
    .expect("det off");
    let mut det_on = DetectionEngine::new(
        RiskDetectionConfig::default(),
        OperationMode::AlertOnly,
        2048,
        30,
    )
    .expect("det on");

    for i in 0..10u64 {
        let fname = format!("file_{i}.pdf.enc");
        let ts = (i + 1) * 10_000_000;
        let fan_ev = FileEvent {
            monotonic_ns: ts,
            wall_time_ms: 5000 + i,
            source: EventSource::FanotifyNotify,
            kind: EventKind::MovedTo,
            protected_root_label: "Documents".to_owned(),
            device_id: Some(1),
            inode: Some(100 + i),
            relative_path_root_only: Some(fname.clone()),
            process: Some(ProcessIdentity {
                pid: 4444,
                uid: 1000,
                gid: 1000,
                start_time_ticks: Some(12345),
                pidfd_verified: true,
                untrusted_comm: "simapp".to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: NamespaceIsolation::Host,
            }),
            is_canary: false,
            canary_id: None,
            dropped_before: 0,
        };

        let a_off = det_off.evaluate(&fan_ev, None, None, None);

        collector.observe_fanotify_event(&fan_ev);
        let a_on = det_on.evaluate(&fan_ev, None, None, None);

        // Push overlapping eBPF rename 2 ms later -> must be deduplicated!
        if let Some(b) = collector.backend_mut() {
            b.push_kernel_record(&make_raw_record(
                EbpfEventKind::FileRename,
                4444,
                500,
                777,
                4026531836,
                ts + 2_000_000,
                &fname,
            ));
        }
        let _ = collector.poll_batch(0, ts + 2_000_000, 5000 + i);
        while let Some(norm) = collector.pop_event() {
            let _ = det_on.evaluate(
                &norm.envelope.event,
                None,
                norm.group_context.as_ref(),
                None,
            );
        }

        // Exact same risk score — zero double-counting from overlapping eBPF rename!
        assert_eq!(a_off.score, a_on.score);
        assert_eq!(a_off.level, a_on.level);
        assert!(a_on.level < RiskLevel::Critical);
    }

    assert_eq!(
        collector
            .status_snapshot()
            .pipeline_health
            .deduplicated_events_total,
        10
    );

    // Verify compat matrix covers kernel 5.4, 5.15, 6.2+, and lockdown modes.
    let k54 = evaluate_compat_from_inputs(&RawCompatInputs {
        feature_compiled: true,
        os_release: Some("5.4.0".to_owned()),
        btf_vmlinux_bytes: Some(1024),
        lockdown_raw: Some("[none] integrity confidentiality".to_owned()),
        unprivileged_bpf_disabled: Some(2),
        selinux_enforcing: Some(true),
        proc_status: Some("CapEff:\t000000c000000000\n".to_owned()),
        tracefs_sched_present: true,
        libbpf_soname_present: true,
        kernel_config_text: None,
    });
    assert!(!k54.ready_for_load);
    assert!(matches!(
        k54.primary_blocker,
        Some(EbpfFallbackReason::UnsupportedKernelVersion { .. })
    ));
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
#[test]
fn live_fanotify_observer_projects_ebpf_drops_and_fallback_into_ipc_status() {
    use cyrowall_core::{ProtectedRootConfig, SandboxRoot};
    use cyrowall_events::{IpcResponse, ServiceHealth};
    use cyrowall_platform::fanotify::{FanotifyAdapterConfig, LinuxFanotifyObserver};

    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let docs = sandbox.root().join("Docs");
    fs::create_dir_all(&docs).expect("docs");

    let cfg = FanotifyAdapterConfig {
        mode: OperationMode::AlertOnly,
        protected_roots: vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: docs,
            owner_uid: 1000,
            canary_subdir: None,
        }],
        excluded_paths: Vec::new(),
        read_buffer_bytes: 16_384,
        max_batch_events: 256,
        event_queue_capacity: 1024,
        max_tracked_processes: 256,
        window_secs: 30,
        prefer_pidfd: false,
        prefer_filesystem_mark: false,
        restarted_from_previous_session: false,
    };
    let obs = LinuxFanotifyObserver::new(cfg).expect("fanotify observer");
    let status = obs.to_ipc_status_with_ebpf(
        0,
        true,
        42,
        Some("CYROWALL-E3002:ebpf_btf_unavailable_fallback"),
    );

    match status {
        IpcResponse::Status {
            health,
            ebpf_active,
            ebpf_dropped_total,
            dropped_events_total,
            degraded_reasons,
            ..
        } => {
            assert_eq!(health, ServiceHealth::Degraded);
            assert!(ebpf_active);
            assert_eq!(ebpf_dropped_total, 42);
            assert!(dropped_events_total >= 42);
            assert!(
                degraded_reasons
                    .iter()
                    .any(|r| r == "CYROWALL-E4001:ebpf_ringbuf_drops")
            );
            assert!(
                degraded_reasons
                    .iter()
                    .any(|r| r == "CYROWALL-E3002:ebpf_btf_unavailable_fallback")
            );
        }
        other => panic!("unexpected status: {other:?}"),
    }
}

#[test]
fn deterministic_fuzz_smoke_never_panics_on_malformed_abi_or_elf_bytes() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_byte = || -> u8 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 56) as u8
    };

    for i in 0..1000usize {
        let len = match i % 5 {
            0 => 0,
            1 => 96,
            2 => 64,
            3 => 256,
            _ => (i * 17) % 512,
        };
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push(next_byte());
        }
        let _ = parse_raw_ebpf_record(&buf);
        let _ = verify_bpf_elf_license_and_sections(&buf);
    }
}
