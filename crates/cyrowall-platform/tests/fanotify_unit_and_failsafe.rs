#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Deterministic unit, fuzz-smoke, fail-safe matrix, path-guard, process-cache, and
//! permission-gate integration tests (runs with default features AND `--all-features`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use cyrowall_core::{OperationMode, ProtectedRootConfig, SandboxRoot};
use cyrowall_events::{
    AttributionConfidence, EventKind, IpcFrame, NamespaceIsolation, ServiceHealth,
};
use cyrowall_platform::fanotify::{
    CURATED_NOTIFY_MASK_FILESYSTEM, DegradedReason, ExclusionReason, FAN_ACCESS_PERM,
    FAN_CLOSE_WRITE, FAN_CREATE, FAN_DELETE, FAN_MODIFY, FAN_MOVED_FROM, FAN_MOVED_TO,
    FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FAN_Q_OVERFLOW, FailOpenReason, FailSafeController,
    GuardedPermissionGate, PathGuardOutcome, PermissionDecision, PermissionEventGate,
    PermissionRequest, ProcProcessSnapshot, ProcessIdentityCache, ProcessInspector, ProtectedScope,
    contains_permission_bit, decode_event_kinds, encode_synthetic_record, parse_event_buffer,
    sanitize_notify_mask,
};

struct MapInspector(RefCell<HashMap<u32, ProcProcessSnapshot>>);

impl ProcessInspector for MapInspector {
    fn inspect_pid(&self, pid: u32) -> Option<ProcProcessSnapshot> {
        self.0.borrow().get(&pid).cloned()
    }
}

#[test]
fn fanotify_binary_parser_fuzz_smoke_never_panics() {
    let valid_multi = [
        encode_synthetic_record(
            FAN_CREATE | FAN_MODIFY | FAN_CLOSE_WRITE,
            -1,
            1001,
            Some(9),
            Some(([1, 2], b"\xaa\xbb\xcc\xdd", b"doc.txt")),
        ),
        encode_synthetic_record(FAN_Q_OVERFLOW, -1, 0, None, None),
        encode_synthetic_record(
            FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE,
            -1,
            2002,
            Some(-1),
            Some(([3, 4], b"\x01\x02", b"bad\x1b[31m\xffname")),
        ),
    ]
    .concat();

    let batch = parse_event_buffer(&valid_multi);
    assert_eq!(batch.parse_errors, 0);
    assert_eq!(batch.records.len(), 3);
    assert_eq!(
        decode_event_kinds(batch.records[1].mask, false).as_slice(),
        &[EventKind::QueueOverflow]
    );

    // Adversarial slices: every prefix truncation, garbage, oversized header, zero info_len
    for cut in 0..valid_multi.len() {
        let _ = parse_event_buffer(&valid_multi[..cut]);
    }
    let bad_info_zero_len: [u8; 32] = [
        32, 0, 0, 0, 3, 0, 24, 0, // header: event_len=32, vers=3, meta_len=24
        8, 0, 0, 0, 0, 0, 0, 0, // mask=FAN_CLOSE_WRITE
        255, 255, 255, 255, // fd=-1
        42, 0, 0, 0, // pid=42
        2, 0, 0, 0, // info_type=DFID_NAME, info_len=0 (must terminate loop, never hang!)
        0, 0, 0, 0,
    ];
    let res = parse_event_buffer(&bad_info_zero_len);
    assert!(res.parse_errors >= 1);
    assert_eq!(res.records.len(), 1);

    // Huge handle_bytes claiming 1_000_000 bytes
    let mut bad_handle = vec![0u8; 64];
    bad_handle[0..4].copy_from_slice(&64u32.to_ne_bytes());
    bad_handle[4] = 3;
    bad_handle[6..8].copy_from_slice(&24u16.to_ne_bytes());
    bad_handle[24] = 2; // DFID_NAME
    bad_handle[26..28].copy_from_slice(&40u16.to_ne_bytes());
    bad_handle[36..40].copy_from_slice(&1_000_000u32.to_ne_bytes());
    let res2 = parse_event_buffer(&bad_handle);
    assert!(res2.parse_errors >= 1);
}

#[test]
fn notify_stream_masks_never_include_permission_bits() {
    let polluted =
        CURATED_NOTIFY_MASK_FILESYSTEM | FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM;
    assert!(contains_permission_bit(polluted));
    let sanitized = sanitize_notify_mask(polluted);
    assert!(!contains_permission_bit(sanitized));
    assert!(decode_event_kinds(FAN_OPEN_PERM, false).is_empty());
    assert_eq!(
        decode_event_kinds(FAN_OPEN_PERM, true).as_slice(),
        &[EventKind::OpenPerm]
    );
}

#[test]
fn path_guard_blocks_traversal_symlink_escape_and_counts_exclusions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_a = sandbox.root().join("docs");
    let cache_dir = root_a.join(".build_cache");
    let outside = sandbox.root().join("outside");
    fs::create_dir_all(&cache_dir).expect("mkdir");
    fs::create_dir_all(&outside).expect("mkdir");
    fs::write(root_a.join("safe.txt"), b"hello").expect("write");

    let scope = ProtectedScope::from_configs(
        &[ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_a.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        std::slice::from_ref(&cache_dir),
    )
    .expect("scope");

    let canon_root = fs::canonicalize(&root_a).expect("canon");

    assert_eq!(
        scope.evaluate_dfid_name(&canon_root, b"safe.txt"),
        PathGuardOutcome::InScope {
            root_label: "Docs".to_owned(),
            relative_path_root_only: "safe.txt".to_owned(),
            was_deleted: false,
        }
    );
    assert_eq!(
        scope.evaluate_dfid_name(&canon_root, b"../../etc/shadow"),
        PathGuardOutcome::TraversalRejected
    );
    assert_eq!(
        scope.evaluate_full_path(b"/var/lib/cyrowall/incidents/0001.jsonl"),
        PathGuardOutcome::Excluded {
            reason: ExclusionReason::CyroWallInternal
        }
    );
    assert_eq!(
        scope.evaluate_full_path(format!("{}/obj.o", cache_dir.display()).as_bytes()),
        PathGuardOutcome::Excluded {
            reason: ExclusionReason::UserExcluded
        }
    );

    #[cfg(unix)]
    {
        let evil_link = canon_root.join("symlink_out");
        std::os::unix::fs::symlink(&outside, &evil_link).expect("symlink");
        assert_eq!(
            scope.evaluate_dfid_name(&canon_root, b"symlink_out"),
            PathGuardOutcome::SymlinkEscapeRejected
        );
    }
}

#[test]
fn process_cache_handles_containers_flatpak_unknown_and_lru_cap() {
    let mut map = HashMap::new();
    map.insert(
        501,
        ProcProcessSnapshot {
            pid: 501,
            uid: 1000,
            gid: 1000,
            start_time_ticks: 10,
            untrusted_comm: "firefox".to_owned(),
            exe_path: Some(PathBuf::from("/app/lib/firefox/firefox")),
            exe_deleted: false,
            namespace_isolation: NamespaceIsolation::Flatpak,
        },
    );
    map.insert(
        502,
        ProcProcessSnapshot {
            pid: 502,
            uid: 1000,
            gid: 1000,
            start_time_ticks: 20,
            untrusted_comm: "podman-worker".to_owned(),
            exe_path: Some(PathBuf::from("/usr/bin/python3")),
            exe_deleted: false,
            namespace_isolation: NamespaceIsolation::Container,
        },
    );
    map.insert(
        503,
        ProcProcessSnapshot {
            pid: 503,
            uid: 1000,
            gid: 1000,
            start_time_ticks: 30,
            untrusted_comm: "nested-ns".to_owned(),
            exe_path: Some(PathBuf::from("/usr/bin/sh")),
            exe_deleted: false,
            namespace_isolation: NamespaceIsolation::NestedPidNamespace,
        },
    );

    let mut cache = ProcessIdentityCache::new(MapInspector(RefCell::new(map)), 2, 10_000);

    // Unresolvable / negative / zero PIDs -> Unknown & action-ineligible
    let p_zero = cache.resolve(0, false, 1);
    assert_eq!(p_zero.confidence, AttributionConfidence::Unknown);
    assert!(!p_zero.is_action_eligible());

    let p_missing = cache.resolve(99999, true, 2);
    assert_eq!(p_missing.confidence, AttributionConfidence::Unknown);
    assert_eq!(
        p_missing.namespace_isolation,
        NamespaceIsolation::Unresolved
    );
    assert!(!p_missing.is_action_eligible());

    // Flatpak + Container + Nested PID NS are explicitly tagged and bounded to max_entries=2
    let p501 = cache.resolve(501, true, 10);
    assert_eq!(p501.namespace_isolation, NamespaceIsolation::Flatpak);
    assert_eq!(p501.confidence, AttributionConfidence::Medium);

    let p502 = cache.resolve(502, true, 20);
    assert_eq!(p502.namespace_isolation, NamespaceIsolation::Container);

    let p503 = cache.resolve(503, true, 30);
    assert_eq!(
        p503.namespace_isolation,
        NamespaceIsolation::NestedPidNamespace
    );
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.stats().evictions_capacity, 1);
    assert_eq!(cache.stats().namespace_isolated_events, 3);
}

#[test]
fn failsafe_matrix_projects_valid_ipc_status_for_overflow_privilege_and_restart() {
    let mut fs =
        FailSafeController::new(OperationMode::Suspend).with_overflow_cooldown_ns(1_000_000_000);
    fs.record_daemon_restart();
    fs.record_kernel_overflow(100);
    fs.record_userspace_drop(200, 7);
    fs.record_excluded_event();
    fs.record_privilege_degradation(DegradedReason::PrivilegeDegradedInodeFallback);

    assert_eq!(fs.effective_mode(), OperationMode::AlertOnly);
    assert_eq!(fs.health(), ServiceHealth::Degraded);
    assert_eq!(fs.total_dropped_events(), 8);
    assert!(fs.privilege_degraded());
    assert!(fs.restart_recovery_pending());

    let status = fs.to_ipc_status(1, 0, false);
    let frame = IpcFrame::response(1, status).expect("valid IPC status frame");
    let wire = serde_json::to_vec(&frame).expect("serialize");
    let decoded = IpcFrame::from_json_bytes(&wire).expect("roundtrip");
    assert_eq!(frame, decoded);
}

#[test]
fn permission_gate_enforces_deadline_concurrency_and_circuit_breaker() {
    let mut gate =
        GuardedPermissionGate::new(OperationMode::Suspend, true, 10, 2).expect("opt-in suspend");
    let req = PermissionRequest {
        event_fd: 11,
        pid: 4242,
        monotonic_received_ns: 1_000,
        protected_root_label: Some("Docs".to_owned()),
    };

    // Fast allow & deny within deadline
    assert_eq!(
        gate.evaluate(&req, 1_000, |_| Ok(true)),
        PermissionDecision::Allow
    );
    assert_eq!(
        gate.evaluate(&req, 2_000, |_| Ok(false)),
        PermissionDecision::Deny
    );

    // Error -> fail open
    assert_eq!(
        gate.evaluate(&req, 3_000, |_| Err(
            cyrowall_core::CyroWallError::ProcessIdentityUnverified("unverified".to_owned())
        )),
        PermissionDecision::AllowFailOpen {
            reason: FailOpenReason::EvaluatorFallback
        }
    );

    // Concurrency saturation -> fail open without blocking
    let _g1 = gate.try_acquire_slot().expect("slot 1");
    let _g2 = gate.try_acquire_slot().expect("slot 2");
    assert_eq!(
        gate.evaluate(&req, 100_000_000, |_| Ok(false)),
        PermissionDecision::AllowFailOpen {
            reason: FailOpenReason::ConcurrencySaturated
        }
    );
    drop(_g1);
    drop(_g2);

    // Two slow evaluations -> total 3 timeouts in 5s trips circuit breaker
    let d2 = gate.evaluate(&req, 200_000_000, |_| {
        std::thread::sleep(Duration::from_millis(15));
        Ok(false)
    });
    assert!(d2.is_allow());
    let d3 = gate.evaluate(&req, 300_000_000, |_| {
        std::thread::sleep(Duration::from_millis(15));
        Ok(false)
    });
    assert!(d3.is_allow());
    assert!(!gate.is_armed());
    assert!(gate.failsafe().permission_circuit_open());
}
