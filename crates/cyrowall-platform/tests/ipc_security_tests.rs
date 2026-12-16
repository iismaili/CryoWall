#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration tests for local Unix domain socket IPC security (`ADR-003`, `Faz 10`):
//! `SO_PEERCRED`, socket/parent permission verification, symlink refusal, fail-closed `polkit`,
//! bounded frame size (`<= 4096 B`), and per-UID rate limiting.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::ErrorCode;
use cyrowall_events::{
    IPC_SCHEMA_VERSION, IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES, OperationModeWire,
    ServiceHealth,
};
use cyrowall_platform::{
    IpcRateLimiter, IpcRequestHandler, LocalIpcClient, LocalIpcServer, PeerCredentials,
    SocketAccessPolicy, StaticPolkitAuthorizer, current_effective_uid, verify_socket_endpoint,
    verify_socket_parent_dir,
};
use tempfile::TempDir;

struct TestHandler {
    denials: Arc<AtomicUsize>,
    handled: Arc<AtomicUsize>,
}

impl IpcRequestHandler for TestHandler {
    fn handle_request(
        &mut self,
        peer: &PeerCredentials,
        request: IpcRequest,
        polkit_action: Option<&'static str>,
    ) -> IpcResponse {
        self.handled.fetch_add(1, Ordering::SeqCst);
        assert!(peer.pid > 0);
        assert_eq!(peer.uid, current_effective_uid());
        assert!(peer.start_time_ticks.is_some());
        match request {
            IpcRequest::GetStatus => IpcResponse::Status {
                mode: OperationModeWire::AlertOnly,
                health: ServiceHealth::Healthy,
                protected_roots_count: 1,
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
                active_canaries_count: 2,
                degraded_reasons: Vec::new(),
                protected_root_labels: vec!["Documents".to_owned()],
                unresolved_incidents_count: 0,
                agent_connected: false,
            },
            IpcRequest::ProtectRoot { label, .. } => {
                assert_eq!(polkit_action, Some("org.cyrowall.manage-scope"));
                IpcResponse::Ack {
                    message: format!("protected {label}"),
                }
            }
            _ => IpcResponse::Ack {
                message: "ok".to_owned(),
            },
        }
    }

    fn record_auth_denial(
        &mut self,
        _peer: &PeerCredentials,
        _action_id: &'static str,
        _reason: &str,
    ) {
        self.denials.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn rejects_world_writable_socket_dir_and_symlinks() {
    let dir = TempDir::new().expect("tempdir");
    let unsafe_dir = dir.path().join("world_writable");
    fs::create_dir(&unsafe_dir).expect("mkdir");
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).expect("chmod 777");

    let sock = unsafe_dir.join("cyrowalld.sock");
    let err = verify_socket_parent_dir(&sock, None).expect_err("must reject 0777 dir");
    assert_eq!(err.code(), ErrorCode::PlatformPermissionDenied);

    let safe_dir = dir.path().join("safe");
    fs::create_dir(&safe_dir).expect("mkdir");
    fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o700)).expect("chmod 700");

    let regular = safe_dir.join("fake.sock");
    fs::write(&regular, b"not a socket").expect("write");
    let err2 = verify_socket_endpoint(&regular, None).expect_err("must reject regular file");
    assert_eq!(err2.code(), ErrorCode::PlatformPermissionDenied);

    let link = safe_dir.join("link.sock");
    symlink(&regular, &link).expect("symlink");
    let err3 = verify_socket_endpoint(&link, None).expect_err("must reject symlink");
    assert_eq!(err3.code(), ErrorCode::PlatformPermissionDenied);
}

#[test]
fn enforces_polkit_denial_and_fail_closed_for_privileged_ipc() {
    let dir = TempDir::new().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let sock = dir.path().join("cyrowalld.sock");

    let denials = Arc::new(AtomicUsize::new(0));
    let handled = Arc::new(AtomicUsize::new(0));
    let mut server = LocalIpcServer::bind(
        sock.clone(),
        SocketAccessPolicy::OwnerOnly,
        Some(current_effective_uid()),
        Box::new(StaticPolkitAuthorizer::deny_all("polkit denied test")),
    )
    .expect("bind");

    let d_clone = Arc::clone(&denials);
    let h_clone = Arc::clone(&handled);
    let srv = thread::spawn(move || {
        let mut handler = TestHandler {
            denials: d_clone,
            handled: h_clone,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut served = 0;
        while Instant::now() < deadline && served < 3 {
            served += server.poll_connections(&mut handler, 4);
            thread::sleep(Duration::from_millis(5));
        }
    });

    let client = LocalIpcClient::new(sock, Some(current_effective_uid()));

    // 1. Read-only GetStatus succeeds without polkit prompt.
    let st = client
        .send_request(1, IpcRequest::GetStatus)
        .expect("status");
    assert!(matches!(st, IpcResponse::Status { .. }));

    // 2. Privileged ProtectRoot is denied by polkit before handler runs.
    let resp = client
        .send_request(
            2,
            IpcRequest::ProtectRoot {
                label: "Docs".to_owned(),
                path: "/tmp/docs".to_owned(),
                user_confirmed: true,
            },
        )
        .expect("error response");
    match resp {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::PlatformPermissionDenied.as_str());
            assert!(message.contains("polkit denied"));
        }
        other => panic!("expected Error response, got {other:?}"),
    }

    // 3. Privileged RequestResume is also denied by polkit.
    let resp2 = client
        .send_request(
            3,
            IpcRequest::RequestResume {
                incident_id: "inc-1".to_owned(),
                user_confirmed: true,
                confirm_ambiguous: false,
            },
        )
        .expect("error response");
    assert!(matches!(resp2, IpcResponse::Error { .. }));

    srv.join().expect("join");
    assert_eq!(handled.load(Ordering::SeqCst), 1);
    assert_eq!(denials.load(Ordering::SeqCst), 2);
}

#[test]
fn rejects_oversized_frame_and_enforces_rate_limiter() {
    let dir = TempDir::new().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let sock = dir.path().join("cyrowalld.sock");

    let denials = Arc::new(AtomicUsize::new(0));
    let handled = Arc::new(AtomicUsize::new(0));
    let mut server = LocalIpcServer::bind(
        sock.clone(),
        SocketAccessPolicy::OwnerOnly,
        Some(current_effective_uid()),
        Box::new(StaticPolkitAuthorizer::allow_all()),
    )
    .expect("bind")
    .with_rate_limiter(IpcRateLimiter::new(2, Duration::from_secs(10)));

    let d_clone = Arc::clone(&denials);
    let h_clone = Arc::clone(&handled);
    let srv = thread::spawn(move || {
        let mut handler = TestHandler {
            denials: d_clone,
            handled: h_clone,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut served = 0;
        while Instant::now() < deadline && served < 3 {
            served += server.poll_connections(&mut handler, 4);
            thread::sleep(Duration::from_millis(5));
        }
    });

    // 1. Send an oversized length header (> 4096 B) directly over raw socket.
    {
        let mut raw = UnixStream::connect(&sock).expect("connect");
        raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let bad_len = ((MAX_IPC_FRAME_BYTES + 10) as u32).to_be_bytes();
        raw.write_all(&bad_len).expect("write bad header");
        let resp = cyrowall_platform::read_framed_ipc(&mut raw).expect("error frame");
        assert_eq!(resp.schema_version, IPC_SCHEMA_VERSION);
        assert!(matches!(
            resp.body,
            cyrowall_events::ipc::IpcBody::Response(IpcResponse::Error { .. })
        ));
    }

    // 2. Second request succeeds (count = 2 of 2).
    let client = LocalIpcClient::new(sock, Some(current_effective_uid()));
    let ok = client.send_request(10, IpcRequest::GetStatus).expect("ok");
    assert!(matches!(ok, IpcResponse::Status { .. }));

    // 3. Third request within window hits rate limit.
    let throttled = client
        .send_request(11, IpcRequest::GetStatus)
        .expect("throttled response");
    match throttled {
        IpcResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::IpcInvalid.as_str());
            assert!(message.contains("rate limit"));
        }
        other => panic!("expected rate-limit Error, got {other:?}"),
    }

    srv.join().expect("join");
    assert_eq!(handled.load(Ordering::SeqCst), 1);
}
