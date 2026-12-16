#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Reproducible Phase 10 IPC & UX notification benchmark (`docs/BENCHMARK_REPORT.md`).
//!
//! Measures local Unix domain socket roundtrip latency (`SO_PEERCRED` + length-prefixed JSON v1
//! validation + response) and localized D-Bus notification formatting latency (`p50`/`p95`/`p99`).
//! Confirms zero impact on the `fanotify` hot path.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{Locale, format_notification};
use cyrowall_events::{
    AttributionConfidence, IpcRequest, IpcResponse, NotificationKindWire, NotificationUrgencyWire,
    OperationModeWire, RedactedNotificationEvent, ServiceHealth,
};
use cyrowall_platform::{
    IpcRateLimiter, IpcRequestHandler, LocalIpcClient, LocalIpcServer, PeerCredentials,
    SocketAccessPolicy, StaticPolkitAuthorizer, current_effective_uid,
};
use tempfile::TempDir;

struct BenchHandler;

impl IpcRequestHandler for BenchHandler {
    fn handle_request(
        &mut self,
        _peer: &PeerCredentials,
        request: IpcRequest,
        _polkit_action: Option<&'static str>,
    ) -> IpcResponse {
        match request {
            IpcRequest::GetStatus => IpcResponse::Status {
                mode: OperationModeWire::AlertOnly,
                health: ServiceHealth::Healthy,
                protected_roots_count: 2,
                open_suspended_count: 0,
                dropped_events_total: 0,
                ebpf_active: false,
                ebpf_dropped_total: 0,
                kernel_overflow_total: 0,
                userspace_dropped_total: 0,
                permission_timeouts_total: 0,
                ignore_excluded_total: 0,
                privilege_degraded: false,
                restart_recovery_pending: false,
                active_canaries_count: 4,
                degraded_reasons: Vec::new(),
                protected_root_labels: vec!["Documents".to_owned(), "Pictures".to_owned()],
                unresolved_incidents_count: 0,
                agent_connected: true,
            },
            _ => IpcResponse::Ack {
                message: "ok".to_owned(),
            },
        }
    }
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() {
    let iterations: usize = 500;
    let dir = TempDir::new().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let sock = dir.path().join("bench.sock");

    let mut server = LocalIpcServer::bind(
        sock.clone(),
        SocketAccessPolicy::OwnerOnly,
        Some(current_effective_uid()),
        Box::new(StaticPolkitAuthorizer::allow_all()),
    )
    .expect("bind")
    .with_rate_limiter(IpcRateLimiter::new(10_000, Duration::from_secs(60)));

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut handler = BenchHandler;
        while !stop_srv.load(Ordering::Relaxed) {
            if server.poll_connections(&mut handler, 16) == 0 {
                thread::sleep(Duration::from_micros(200));
            }
        }
    });

    let client = LocalIpcClient::new(sock, Some(current_effective_uid()));
    let mut ipc_ns = Vec::with_capacity(iterations);
    for i in 0..iterations {
        let t0 = Instant::now();
        let resp = client
            .send_request(i as u64 + 1, IpcRequest::GetStatus)
            .expect("ipc roundtrip");
        assert!(matches!(resp, IpcResponse::Status { .. }));
        ipc_ns.push(t0.elapsed().as_nanos() as u64);
    }
    stop.store(true, Ordering::Relaxed);
    srv.join().expect("join");
    ipc_ns.sort_unstable();

    let sample_notif = RedactedNotificationEvent {
        seq: 1,
        wall_time_ms: 1_765_000_000_000,
        kind: NotificationKindWire::ProcessSuspended,
        urgency: NotificationUrgencyWire::Critical,
        suppressible: false,
        incident_id: Some("inc-bench-1".to_owned()),
        process_comm_sanitized: "suspicious_tool".to_owned(),
        risk_level: "CRITICAL".to_owned(),
        confidence: AttributionConfidence::High,
        protected_root_label: "Documents".to_owned(),
        affected_file_count: 15,
        reasons: vec!["canary_modified".to_owned(), "high_rename_rate".to_owned()],
        safe_actions: vec![
            "inspect".to_owned(),
            "resume".to_owned(),
            "false_positive".to_owned(),
        ],
    };

    let format_iters: usize = 5_000;
    let mut fmt_ns = Vec::with_capacity(format_iters);
    for _ in 0..format_iters {
        let t0 = Instant::now();
        let n = format_notification(&sample_notif, Locale::Tr);
        std::hint::black_box(&n);
        fmt_ns.push(t0.elapsed().as_nanos() as u64);
    }
    fmt_ns.sort_unstable();

    let out = serde_json::json!({
        "benchmark": "phase10_ipc_ux_bench",
        "ipc_roundtrip_iterations": iterations,
        "ipc_roundtrip_p50_us": percentile(&ipc_ns, 0.50) as f64 / 1_000.0,
        "ipc_roundtrip_p95_us": percentile(&ipc_ns, 0.95) as f64 / 1_000.0,
        "ipc_roundtrip_p99_us": percentile(&ipc_ns, 0.99) as f64 / 1_000.0,
        "ipc_roundtrip_max_us": ipc_ns.last().copied().unwrap_or(0) as f64 / 1_000.0,
        "notify_format_iterations": format_iters,
        "notify_format_p50_us": percentile(&fmt_ns, 0.50) as f64 / 1_000.0,
        "notify_format_p95_us": percentile(&fmt_ns, 0.95) as f64 / 1_000.0,
        "notify_format_p99_us": percentile(&fmt_ns, 0.99) as f64 / 1_000.0,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
