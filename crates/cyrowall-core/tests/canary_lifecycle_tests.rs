#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Deterministic unit & integration tests for Faz 05 canary lifecycle management (`ADR-005`, `SR-CAN-01..03`).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use cyrowall_core::{
    CanaryAlertKind, CanaryConfig, CanaryEvaluation, CanaryManager, CanaryMatchBasis,
    CanaryRegistry, CanaryState, ErrorCode, ProtectedRootConfig, RecreateOutcome,
    RedactedAuditRecord, SandboxRoot, SelfProcessIdentity, StdFileIdentityProbe, sha256_hex,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, NamespaceIsolation,
    ProcessIdentity,
};

fn test_proc(pid: u32, start_ticks: Option<u64>, comm: &str) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        uid: 1000,
        gid: 1000,
        start_time_ticks: start_ticks,
        pidfd_verified: start_ticks.is_some(),
        untrusted_comm: comm.to_owned(),
        confidence: if start_ticks.is_some() {
            AttributionConfidence::High
        } else {
            AttributionConfidence::Unknown
        },
        namespace_isolation: NamespaceIsolation::Host,
    }
}

fn make_event(
    root_label: &str,
    rel: &str,
    dev: Option<u64>,
    ino: Option<u64>,
    kind: EventKind,
    proc_id: Option<ProcessIdentity>,
    now_ns: u64,
) -> FileEvent {
    FileEvent {
        monotonic_ns: now_ns,
        wall_time_ms: 1_765_000_000_000,
        source: EventSource::SyntheticTest,
        kind,
        protected_root_label: root_label.to_owned(),
        device_id: dev,
        inode: ino,
        relative_path_root_only: Some(rel.to_owned()),
        process: proc_id,
        is_canary: false,
        canary_id: None,
        dropped_before: 0,
    }
}

#[test]
fn unpredictable_naming_bounded_caps_and_traversal_order_heuristic() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_a = sandbox.root().join("docs_a");
    let root_b = sandbox.root().join("docs_b");
    fs::create_dir_all(&root_a).expect("mkdir");
    fs::create_dir_all(&root_b).expect("mkdir");

    // Populate typical user files in root_a
    for name in [
        "budget_2026.xlsx",
        "invoice_march.pdf",
        "notes.txt",
        "report.docx",
    ] {
        fs::write(root_a.join(name), b"synthetic user content").expect("write user file");
    }

    let cfg_a = CanaryConfig {
        canaries_per_root: 2,
        max_total_canaries: 4,
        canary_size_bytes: 2048,
        metadata_dir: sandbox.root().join("meta_a"),
        ..CanaryConfig::default()
    };
    let mut mgr_a = CanaryManager::open_with_probe(
        cfg_a,
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_a.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        StdFileIdentityProbe,
        SelfProcessIdentity::new(5000, Some(99999)),
        Some([0x11; 32]),
    )
    .expect("open mgr_a");

    let init_a = mgr_a.ensure_initialized(1_000).expect("init_a");
    assert_eq!(init_a.created_count, 2);
    assert_eq!(init_a.bytes_written, 4096);
    assert!(!init_a.cap_reached);

    // Calling ensure_initialized again writes 0 bytes (zero steady-state churn).
    let init_a2 = mgr_a.ensure_initialized(2_000).expect("init_a2");
    assert_eq!(init_a2.created_count, 0);
    assert_eq!(init_a2.existing_intact_count, 2);
    assert_eq!(init_a2.bytes_written, 0);

    // Verify ascending & descending directory traversal bracketing heuristic.
    let mut listing: Vec<String> = fs::read_dir(&root_a)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    listing.sort();

    let early_name = mgr_a.records()[0].relative_path_root_only.clone();
    let late_name = mgr_a.records()[1].relative_path_root_only.clone();
    assert_eq!(listing.first(), Some(&early_name));
    assert_eq!(listing.last(), Some(&late_name));

    // Different installation seed generates completely distinct names (`SR-CAN-01`).
    let cfg_b = CanaryConfig {
        canaries_per_root: 2,
        max_total_canaries: 4,
        canary_size_bytes: 2048,
        metadata_dir: sandbox.root().join("meta_b"),
        ..CanaryConfig::default()
    };
    let mut mgr_b = CanaryManager::open_with_probe(
        cfg_b,
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_b.clone(),
            owner_uid: 1000,
            canary_subdir: Some(PathBuf::from("archive_refs")),
        }],
        StdFileIdentityProbe,
        SelfProcessIdentity::new(5000, Some(99999)),
        Some([0x22; 32]),
    )
    .expect("open mgr_b");
    let init_b = mgr_b.ensure_initialized(1_000).expect("init_b");
    assert_eq!(init_b.created_count, 2);
    assert_ne!(
        mgr_a.records()[0].relative_path_root_only,
        mgr_b.records()[0].relative_path_root_only
    );
    assert!(
        mgr_b.records()[0]
            .relative_path_root_only
            .starts_with("archive_refs/")
    );
}

#[test]
fn verifies_write_rename_delete_inode_swap_and_configurable_read() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_dir = sandbox.root().join("docs");
    fs::create_dir_all(&root_dir).expect("mkdir");

    let cfg = CanaryConfig {
        canaries_per_root: 2,
        alert_on_read: false,
        metadata_dir: sandbox.root().join("meta"),
        ..CanaryConfig::default()
    };
    let cyrowall_self = SelfProcessIdentity::new(7777, Some(54321));
    let mut mgr = CanaryManager::open_with_probe(
        cfg,
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_dir.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        StdFileIdentityProbe,
        cyrowall_self,
        Some([0x33; 32]),
    )
    .expect("open");
    mgr.ensure_initialized(100).expect("init");

    let rec0 = mgr.records()[0].clone();
    let rec1 = mgr.records()[1].clone();
    let attacker = Some(test_proc(9001, Some(88888), "synthetic_enc"));

    // 1. Non-canary file produces NotCanary.
    let mut normal_ev = make_event(
        "Docs",
        "regular_user.txt",
        Some(rec0.device_id),
        Some(rec0.inode + 9999),
        EventKind::CloseWrite,
        attacker.clone(),
        200,
    );
    assert_eq!(
        mgr.evaluate_event(&mut normal_ev),
        CanaryEvaluation::NotCanary
    );
    assert!(!normal_ev.is_canary);

    // 2. Read-only event with default alert_on_read=false is ignored (`SR-CAN-02`).
    let mut read_ev = make_event(
        "Docs",
        &rec0.relative_path_root_only,
        Some(rec0.device_id),
        Some(rec0.inode),
        EventKind::ReadAccess,
        attacker.clone(),
        300,
    );
    assert!(matches!(
        mgr.evaluate_event(&mut read_ev),
        CanaryEvaluation::IgnoredReadOnly { .. }
    ));
    assert_eq!(mgr.stats().read_only_ignored, 1);
    assert_eq!(mgr.stats().high_weight_alerts, 0);

    // 3. Rename matched by (device_id, inode) even with an altered filename (`SR-CAN-03`).
    let mut rename_ev = make_event(
        "Docs",
        "renamed_to_something_else.locked",
        Some(rec0.device_id),
        Some(rec0.inode),
        EventKind::MovedTo,
        attacker.clone(),
        400,
    );
    match mgr.evaluate_event(&mut rename_ev) {
        CanaryEvaluation::Alert(alert) => {
            assert_eq!(alert.kind, CanaryAlertKind::Renamed);
            assert!(alert.high_weight);
            assert_eq!(alert.match_basis, CanaryMatchBasis::InodeAndDevice);
            assert_eq!(alert.canary_id, rec0.canary_id);
        }
        other => panic!("expected rename alert, got {other:?}"),
    }

    // 4. Inode swap at canary #1 path (attacker unlinks + creates new file at same path).
    let path1 = root_dir.join(&rec1.relative_path_root_only);
    fs::remove_file(&path1).expect("unlink");
    fs::write(&path1, b"attacker replacement content").expect("recreate");
    let new_meta = fs::symlink_metadata(&path1).expect("stat");

    let mut swap_ev = make_event(
        "Docs",
        &rec1.relative_path_root_only,
        Some(new_meta.dev()),
        Some(new_meta.ino()),
        EventKind::CloseWrite,
        attacker.clone(),
        500,
    );
    match mgr.evaluate_event(&mut swap_ev) {
        CanaryEvaluation::Alert(alert) => {
            assert_eq!(alert.kind, CanaryAlertKind::InodeReplaced);
            assert!(alert.high_weight);
            assert_eq!(alert.match_basis, CanaryMatchBasis::PathWithInodeMismatch);
        }
        other => panic!("expected InodeReplaced alert, got {other:?}"),
    }

    // 5. Configurable alert_on_read=true emits low-weight ReadOnlyAccess (`high_weight: false`).
    let cfg_read = CanaryConfig {
        canaries_per_root: 1,
        alert_on_read: true,
        metadata_dir: sandbox.root().join("meta_read"),
        ..CanaryConfig::default()
    };
    let root_read = sandbox.root().join("docs_read");
    fs::create_dir_all(&root_read).expect("mkdir");
    let mut mgr_read = CanaryManager::open_with_probe(
        cfg_read,
        vec![ProtectedRootConfig {
            label: "DocsRead".to_owned(),
            path: root_read,
            owner_uid: 1000,
            canary_subdir: None,
        }],
        StdFileIdentityProbe,
        cyrowall_self,
        Some([0x44; 32]),
    )
    .expect("open read mgr");
    mgr_read.ensure_initialized(100).expect("init");
    let rec_r = mgr_read.records()[0].clone();

    let mut read_ev2 = make_event(
        "DocsRead",
        &rec_r.relative_path_root_only,
        Some(rec_r.device_id),
        Some(rec_r.inode),
        EventKind::ReadAccess,
        attacker,
        600,
    );
    match mgr_read.evaluate_event(&mut read_ev2) {
        CanaryEvaluation::Alert(alert) => {
            assert_eq!(alert.kind, CanaryAlertKind::ReadOnlyAccess);
            assert!(
                !alert.high_weight,
                "SR-CAN-02: read-only must NEVER be high_weight"
            );
        }
        other => panic!("expected low-weight read notice, got {other:?}"),
    }
}

#[test]
fn self_trigger_suppression_blocks_pid_reuse_spoofing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_dir = sandbox.root().join("docs");
    fs::create_dir_all(&root_dir).expect("mkdir");

    let cyrowall_self = SelfProcessIdentity::new(4242, Some(100_000));
    let mut mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 1,
            metadata_dir: sandbox.root().join("meta"),
            ..CanaryConfig::default()
        },
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_dir,
            owner_uid: 1000,
            canary_subdir: None,
        }],
        StdFileIdentityProbe,
        cyrowall_self,
        Some([0x55; 32]),
    )
    .expect("open");
    mgr.ensure_initialized(1_000).expect("init");
    let rec = mgr.records()[0].clone();

    // Verified CyroWall self-action -> suppressed cleanly.
    let mut self_ev = make_event(
        "Docs",
        &rec.relative_path_root_only,
        Some(rec.device_id),
        Some(rec.inode),
        EventKind::CloseWrite,
        Some(test_proc(4242, Some(100_000), "cyrowalld")),
        1_500,
    );
    assert!(matches!(
        mgr.evaluate_event(&mut self_ev),
        CanaryEvaluation::SuppressedSelfAction { .. }
    ));
    assert_eq!(mgr.stats().self_events_suppressed, 1);
    assert_eq!(mgr.stats().high_weight_alerts, 0);

    // Same PID but DIFFERENT start_time_ticks (PID reuse!) -> MUST NOT suppress!
    let mut reused_ev = make_event(
        "Docs",
        &rec.relative_path_root_only,
        Some(rec.device_id),
        Some(rec.inode),
        EventKind::Modify,
        Some(test_proc(4242, Some(999_999), "cyrowalld")),
        1_600,
    );
    assert!(matches!(
        mgr.evaluate_event(&mut reused_ev),
        CanaryEvaluation::Alert(a) if a.kind == CanaryAlertKind::Modified && a.high_weight
    ));

    // Re-initialize fresh canary to test unverified start_time=None (must NOT suppress).
    let mut mgr2 = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 1,
            metadata_dir: sandbox.root().join("meta2"),
            ..CanaryConfig::default()
        },
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: sandbox.root().join("docs"),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        StdFileIdentityProbe,
        cyrowall_self,
        Some([0x56; 32]),
    )
    .expect("open2");
    mgr2.ensure_initialized(1_000).expect("init2");
    let rec2 = mgr2.records()[0].clone();

    let mut unverified_ev = make_event(
        "Docs",
        &rec2.relative_path_root_only,
        Some(rec2.device_id),
        Some(rec2.inode),
        EventKind::Delete,
        Some(test_proc(4242, None, "cyrowalld")),
        1_700,
    );
    assert!(matches!(
        mgr2.evaluate_event(&mut unverified_ev),
        CanaryEvaluation::Alert(a) if a.kind == CanaryAlertKind::Deleted && a.high_weight
    ));
}

#[test]
fn unauthorized_delete_recreation_respects_cooldown_and_crash_restart_reconcile() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_dir = sandbox.root().join("docs");
    let meta_dir = sandbox.root().join("meta");
    fs::create_dir_all(&root_dir).expect("mkdir");

    let cfg = CanaryConfig {
        canaries_per_root: 2,
        recreate_cooldown_secs: 60,
        metadata_dir: meta_dir.clone(),
        ..CanaryConfig::default()
    };
    let roots = vec![ProtectedRootConfig {
        label: "Docs".to_owned(),
        path: root_dir.clone(),
        owner_uid: 1000,
        canary_subdir: None,
    }];

    // 1. Initial boot & placement.
    let mut mgr = CanaryManager::open_with_probe(
        cfg.clone(),
        roots.clone(),
        StdFileIdentityProbe,
        SelfProcessIdentity::new(1000, Some(1)),
        Some([0x66; 32]),
    )
    .expect("open");
    mgr.ensure_initialized(1_000_000_000).expect("init");
    let rec0 = mgr.records()[0].clone();
    let rec1 = mgr.records()[1].clone();

    // 2. Simulate clean crash (stale .tmp left behind) + intact restart reconciliation.
    fs::write(meta_dir.join("canary_registry.json.tmp"), b"{partial").expect("write stale tmp");
    drop(mgr);

    let mut mgr_restarted = CanaryManager::open_with_probe(
        cfg.clone(),
        roots.clone(),
        StdFileIdentityProbe,
        SelfProcessIdentity::new(1001, Some(2)),
        None,
    )
    .expect("reopen after crash");
    let rec_report = mgr_restarted
        .reconcile_on_startup(2_000_000_000)
        .expect("reconcile intact");
    assert_eq!(rec_report.verified_healthy, 2);
    assert_eq!(rec_report.missing_count, 0);
    assert_eq!(rec_report.tampered_count, 0);
    assert_eq!(
        rec_report.bytes_written, 0,
        "intact reconcile must write 0 bytes"
    );

    // 3. Offline unauthorized delete on canary 0 + content tamper on canary 1.
    drop(mgr_restarted);
    fs::remove_file(root_dir.join(&rec0.relative_path_root_only)).expect("attacker delete");
    fs::write(
        root_dir.join(&rec1.relative_path_root_only),
        vec![b'X'; rec1.size_bytes as usize],
    )
    .expect("attacker overwrite");

    let mut mgr_after_attack = CanaryManager::open_with_probe(
        cfg,
        roots,
        StdFileIdentityProbe,
        SelfProcessIdentity::new(1002, Some(3)),
        None,
    )
    .expect("reopen after offline attack");
    let attack_report = mgr_after_attack
        .reconcile_on_startup(10_000_000_000)
        .expect("reconcile attack");
    assert_eq!(attack_report.verified_healthy, 0);
    assert_eq!(attack_report.missing_count, 1);
    assert_eq!(attack_report.tampered_count, 1);
    assert_eq!(attack_report.findings.len(), 2);

    // 4. Cooldown-gated recreation for missing canary 0.
    let t0 = 100_000_000_000u64;
    let first = mgr_after_attack
        .recreate_if_allowed(&rec0.canary_id, t0)
        .expect("recreate 1");
    let new_id = match first {
        RecreateOutcome::Recreated {
            old_canary_id,
            new_canary_id,
            bytes_written,
        } => {
            assert_eq!(old_canary_id, rec0.canary_id);
            assert_ne!(new_canary_id, rec0.canary_id);
            assert_eq!(bytes_written, 2048);
            new_canary_id
        }
        other => panic!("expected Recreated, got {other:?}"),
    };

    // Immediate second recreation within 60s cooldown must be rate-limited.
    let second = mgr_after_attack
        .recreate_if_allowed(&new_id, t0 + 5_000_000_000)
        .expect("cooldown check");
    assert!(matches!(
        second,
        RecreateOutcome::CooldownActive { retry_after_secs } if retry_after_secs >= 55
    ));

    // After 61s cooldown elapses, recreation succeeds again.
    let third = mgr_after_attack
        .recreate_if_allowed(&new_id, t0 + 61_000_000_000)
        .expect("recreate after cooldown");
    assert!(matches!(third, RecreateOutcome::Recreated { .. }));
}

#[test]
fn verified_removal_never_deletes_user_files_and_redaction_hides_paths() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_dir = sandbox.root().join("docs");
    fs::create_dir_all(&root_dir).expect("mkdir");

    let user_file = root_dir.join("real_tax_return_2026.txt");
    let user_bytes = b"important user document that CyroWall must never modify or delete";
    fs::write(&user_file, user_bytes).expect("write user file");
    let user_hash_before = sha256_hex(user_bytes);

    let mut mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 2,
            metadata_dir: sandbox.root().join("meta"),
            ..CanaryConfig::default()
        },
        vec![ProtectedRootConfig {
            label: "PersonalDocs".to_owned(),
            path: root_dir.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        StdFileIdentityProbe,
        SelfProcessIdentity::new(3000, Some(10)),
        Some([0x88; 32]),
    )
    .expect("open");
    mgr.ensure_initialized(1_000).expect("init");

    let rec0 = mgr.records()[0].clone();
    let rec1 = mgr.records()[1].clone();

    // Golden redaction check: general audit logs carry canary_id, NEVER canary filename or full path.
    let mut ev = make_event(
        "PersonalDocs",
        &rec0.relative_path_root_only,
        Some(rec0.device_id),
        Some(rec0.inode),
        EventKind::Modify,
        Some(test_proc(9999, Some(222), "evil")),
        2_000,
    );
    let eval = mgr.evaluate_event(&mut ev);
    assert!(matches!(eval, CanaryEvaluation::Alert(_)));
    let env = EventEnvelope::new(1, ev).expect("envelope");
    let audit = RedactedAuditRecord::from_envelope(&env);
    let audit_json = serde_json::to_string(&audit).expect("serialize");
    assert!(audit_json.contains(&rec0.canary_id));
    assert!(audit_json.contains("<root:PersonalDocs>"));
    assert!(!audit_json.contains(&rec0.relative_path_root_only));
    assert!(!audit_json.contains(&root_dir.to_string_lossy().to_string()));

    // Simulate user/attacker replacing canary #1 with real user content before removal.
    let swapped_path = root_dir.join(&rec1.relative_path_root_only);
    fs::remove_file(&swapped_path).expect("remove canary1");
    fs::write(&swapped_path, b"user data placed at old canary filename").expect("write user data");

    // Reset canary #0 state to Active in memory? No — remove_all verifies on-disk identity & hash directly!
    let remove_report = mgr.remove_all(3_000).expect("remove_all");
    assert_eq!(remove_report.removed_verified, 1);
    assert_eq!(remove_report.skipped_unverified, 1);
    assert!(!root_dir.join(&rec0.relative_path_root_only).exists());
    assert!(
        swapped_path.exists(),
        "file with mismatched hash/inode MUST NOT be deleted"
    );
    assert_eq!(
        fs::read(&swapped_path).expect("read swapped"),
        b"user data placed at old canary filename"
    );

    // Original user file is completely untouched.
    assert_eq!(
        sha256_hex(&fs::read(&user_file).expect("read user file")),
        user_hash_before
    );
    assert_eq!(mgr.stats().active_count, 0);
    assert!(mgr.records().is_empty());

    // Corrupt registry JSON check returns CYROWALL-E5003 without panicking.
    let err = CanaryRegistry::from_json_bytes(b"{not-valid-json").expect_err("corrupt");
    assert_eq!(err.code(), ErrorCode::CanaryLifecycleFailure);
    assert_eq!(err.code().as_str(), "CYROWALL-E5003");
}

#[test]
fn refuses_symlink_canary_subdir_and_preserves_existing_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_dir = sandbox.root().join("docs");
    let outside_dir = sandbox.root().join("outside");
    fs::create_dir_all(&root_dir).expect("mkdir");
    fs::create_dir_all(&outside_dir).expect("mkdir");

    std::os::unix::fs::symlink(&outside_dir, root_dir.join("evil_link")).expect("symlink");

    let mut mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 1,
            metadata_dir: sandbox.root().join("meta"),
            ..CanaryConfig::default()
        },
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_dir,
            owner_uid: 1000,
            canary_subdir: Some(PathBuf::from("evil_link")),
        }],
        StdFileIdentityProbe,
        SelfProcessIdentity::new(1000, Some(1)),
        Some([0x99; 32]),
    )
    .expect("open");

    let err = mgr
        .ensure_initialized(1_000)
        .expect_err("symlink subdir must fail");
    assert_eq!(err.code(), ErrorCode::CanaryLifecycleFailure);
    assert!(
        fs::read_dir(&outside_dir)
            .expect("read outside")
            .next()
            .is_none(),
        "zero files may be written outside protected root"
    );
    assert_eq!(mgr.stats().active_count, 0);
    assert!(mgr.records().is_empty());
    assert!(mgr.redacted_statuses().is_empty());
    let _ = CanaryState::Active;
}

#[test]
fn verifies_mount_id_and_file_handle_matching_and_mismatch_detection() {
    use cyrowall_core::{FileHandleIdentity, FileIdentityProbe, LiveFileIdentity};
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    struct MockHandleProbe {
        handle_hex: Arc<Mutex<String>>,
    }

    impl FileIdentityProbe for MockHandleProbe {
        fn probe_regular_file(
            &self,
            path: &std::path::Path,
        ) -> Result<LiveFileIdentity, cyrowall_core::CyroWallError> {
            let meta = fs::symlink_metadata(path)?;
            let hex = self.handle_hex.lock().expect("lock").clone();
            Ok(LiveFileIdentity {
                device_id: meta.dev(),
                inode: meta.ino(),
                size_bytes: meta.len(),
                file_handle: Some(FileHandleIdentity {
                    mount_id: Some(77),
                    handle_type: 1,
                    handle_hex: hex,
                    fingerprint: 0xDEAD_BEEF_CAFE_0001,
                }),
            })
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let root_dir = sandbox.root().join("docs");
    fs::create_dir_all(&root_dir).expect("mkdir");

    let handle_state = Arc::new(Mutex::new("0102030405060708".to_owned()));
    let probe = MockHandleProbe {
        handle_hex: Arc::clone(&handle_state),
    };

    let mut mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 1,
            metadata_dir: sandbox.root().join("meta"),
            ..CanaryConfig::default()
        },
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: root_dir,
            owner_uid: 1000,
            canary_subdir: None,
        }],
        probe,
        SelfProcessIdentity::new(1000, Some(1)),
        Some([0xAB; 32]),
    )
    .expect("open");
    mgr.ensure_initialized(1_000).expect("init");
    assert_eq!(
        mgr.records()[0]
            .file_handle
            .as_ref()
            .and_then(|h| h.mount_id),
        Some(77)
    );

    // Match solely by kernel file_handle fingerprint (even with different filename and unknown dev).
    let mut fid_ev = make_event(
        "OtherLabel",
        "renamed_elsewhere.bin",
        None,
        Some(0xDEAD_BEEF_CAFE_0001),
        EventKind::Modify,
        Some(test_proc(8080, Some(444), "enc")),
        2_000,
    );
    match mgr.evaluate_event(&mut fid_ev) {
        CanaryEvaluation::Alert(alert) => {
            assert_eq!(alert.match_basis, CanaryMatchBasis::FileHandle);
            assert_eq!(alert.kind, CanaryAlertKind::Modified);
            assert!(alert.high_weight);
        }
        other => panic!("expected FileHandle alert, got {other:?}"),
    }

    // Mutate live kernel file handle -> startup reconciliation detects tampering!
    *handle_state.lock().expect("lock") = "ffeeddccbbaa9988".to_owned();
    let rec = mgr.reconcile_on_startup(3_000).expect("reconcile");
    assert_eq!(rec.tampered_count, 1);
    assert!(rec.findings[0].detail.contains("file_handle mismatch"));
}
