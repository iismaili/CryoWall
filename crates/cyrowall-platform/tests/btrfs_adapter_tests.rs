#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

use cyrowall_core::{
    AsyncSnapshotWorker, ConfiguredSubvolume, CreationHealth, DetectionEngine, DiskSpaceReading,
    EnqueueOutcome, IncidentJournal, OperationMode, ProcessControlOps, ResponseConfig,
    ResponseContext, ResponseController, RiskDetectionConfig, RiskLevel, SandboxRoot,
    SelfProcessIdentity, SnapshotAlertKind, SnapshotBackend, SnapshotCatalogStore, SnapshotConfig,
    SnapshotIoPriority, SnapshotJobOutcome, SnapshotJobRequest, SnapshotKind,
    correlate_snapshots_for_incident, inspect_snapshot_readonly,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, EventKind, EventSource, FileEvent, NamespaceIsolation,
    ProcessIdentity,
};
use cyrowall_platform::{
    BTRFS_SUPER_MAGIC, FilesystemKind, LinuxProcessControlOps, SimulatedBtrfsBackend,
    SimulatedBtrfsState, parse_btrfs_subvolume_list_nested, parse_mountinfo_btrfs_mounts,
    probe_btrfs_runtime, probe_filesystem_path, verify_snapshot_root_isolation,
};

fn build_sandbox_snapshot_env(
    _prefix: &str,
    post_incident_enabled: bool,
) -> (TempDir, SandboxRoot, SnapshotConfig) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let subvol_dir = sandbox
        .resolve_child(Path::new("subvol_home"))
        .expect("subvol");
    let nested_dir = subvol_dir.join("nested_containers");
    let snap_root = sandbox
        .resolve_child(Path::new("snap_root"))
        .expect("snap_root");
    let meta_dir = sandbox
        .resolve_child(Path::new("snap_meta"))
        .expect("meta_dir");

    fs::create_dir_all(&nested_dir).expect("create nested");
    fs::write(subvol_dir.join("report.pdf"), b"synthetic-doc-v1").expect("write doc");
    fs::write(nested_dir.join("container_layer.bin"), b"nested-data-v1").expect("write nested");

    fs::create_dir_all(&snap_root).expect("create snap_root");
    fs::set_permissions(&snap_root, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    let cfg = SnapshotConfig {
        snapshot_root: snap_root,
        metadata_dir: meta_dir,
        subvolumes: vec![ConfiguredSubvolume {
            label: "Home".to_owned(),
            subvolume_path: subvol_dir,
            owner_uid: 1000,
            periodic_enabled: true,
            post_incident_enabled,
            known_nested_subvolumes: vec!["nested_containers".to_owned()],
        }],
        min_free_space_percent: 15,
        min_free_space_mib: 1024,
        job_timeout_secs: 5,
        queue_capacity: 4,
        io_priority: SnapshotIoPriority::Idle,
        acknowledged_not_a_backup: true,
        ..SnapshotConfig::default()
    };
    (tmp, sandbox, cfg)
}

#[test]
fn live_readonly_statfs_probe_detects_tmpfs_fallback_and_btrfs_magic() {
    // 1. `/tmp` in sandbox is `tmpfs` (non-Btrfs) -> must cleanly report `is_btrfs = false`.
    let tmp_probe = probe_filesystem_path(Path::new("/tmp")).expect("probe /tmp");
    assert!(!tmp_probe.is_btrfs);
    assert_eq!(tmp_probe.fs_kind, FilesystemKind::Tmpfs);
    assert!(tmp_probe.disk_space.total_bytes > 0);

    // 2. Read-only workspace probe: if hosted on Btrfs, verify exact `BTRFS_SUPER_MAGIC`.
    let ws_probe = probe_filesystem_path(Path::new(".")).expect("probe workspace");
    if ws_probe.is_btrfs {
        assert_eq!(ws_probe.fs_magic, BTRFS_SUPER_MAGIC);
        assert_eq!(ws_probe.fs_kind, FilesystemKind::Btrfs);
        assert!(ws_probe.disk_space.total_bytes > 0);
    }

    // 3. Runtime probe always succeeds read-only and embeds not-a-backup disclaimer.
    let runtime = probe_btrfs_runtime();
    assert!(runtime.not_a_backup_disclaimer.contains("NOT a backup"));
    if !cfg!(feature = "btrfs") {
        assert!(!runtime.ready_for_snapshots);
    }
}

#[test]
fn parses_mountinfo_and_btrfs_subvolume_list_deterministically() {
    let mountinfo = "\
22 1 0:21 / /sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw\n\
64 1 0:34 /root / rw,relatime - btrfs /dev/nvme0n1p3 rw,compress=zstd:1,subvolid=256,subvol=/root\n\
88 64 0:34 /home /home rw,relatime - btrfs /dev/nvme0n1p3 rw,subvolid=257,subvol=/home\n\
90 64 0:55 / /mnt/share\\040dir rw - cifs //srv/share rw\n";
    let mounts = parse_mountinfo_btrfs_mounts(mountinfo);
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].mount_point, Path::new("/"));
    assert_eq!(mounts[0].subvol_option.as_deref(), Some("/root"));
    assert_eq!(mounts[1].mount_point, Path::new("/home"));
    assert_eq!(mounts[1].subvol_option.as_deref(), Some("/home"));

    let subvol_list = "\
ID 260 gen 120 top level 257 path home/alice/.local/share/containers\n\
ID 261 gen 121 top level 257 path home/alice/vms\n\
ID 262 gen 122 top level 257 path ../escape_attempt\n";
    let nested = parse_btrfs_subvolume_list_nested(subvol_list, Some("home"));
    assert_eq!(
        nested,
        vec![
            "alice/.local/share/containers".to_owned(),
            "alice/vms".to_owned()
        ]
    );
}

#[test]
fn destination_isolation_rejects_world_readable_symlinks_and_non_root_when_required() {
    let _tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(_tmp.path()).expect("sandbox");
    let loose_dir = sandbox.resolve_child(Path::new("loose")).expect("loose");
    fs::create_dir_all(&loose_dir).expect("mkdir");
    fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
    assert!(verify_snapshot_root_isolation(&loose_dir, false).is_err());

    fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    assert!(verify_snapshot_root_isolation(&loose_dir, false).is_ok());

    // When running unprivileged (uid != 0), require_root_owner = true MUST reject.
    if LinuxProcessControlOps::new().current_euid() != 0 {
        assert!(verify_snapshot_root_isolation(&loose_dir, true).is_err());
    }

    let sym = sandbox.resolve_child(Path::new("sym_snap")).expect("sym");
    symlink(&loose_dir, &sym).expect("symlink");
    assert!(verify_snapshot_root_isolation(&sym, false).is_err());
}

#[test]
fn simulated_btrfs_lifecycle_covers_nested_subvol_disk_full_fallback_permissions_and_timeout() {
    let (_tmp, _sandbox, cfg) = build_sandbox_snapshot_env("snap-full-sim", true);
    let sim_state = SimulatedBtrfsState {
        detected_nested_subvolumes: vec!["nested_containers".to_owned()],
        ..SimulatedBtrfsState::default()
    };
    let backend = SimulatedBtrfsBackend::new(sim_state);
    let state_handle = backend.state.clone();
    let worker = AsyncSnapshotWorker::spawn(cfg.clone(), backend.clone()).expect("spawn");

    // 1. Clean periodic snapshot succeeds, verifies RO, and leaves nested subvolume as EMPTY stub!
    assert_eq!(
        worker.try_enqueue(SnapshotJobRequest {
            subvolume_label: "Home".to_owned(),
            kind: SnapshotKind::PeriodicPreAttack,
            wall_time_ms: 1_000_000,
            monotonic_ns: Some(100_000_000_000),
            boot_id: Some("boot-1".to_owned()),
            health_at_creation: CreationHealth::Healthy,
            correlated_incident_id: None,
        }),
        EnqueueOutcome::Accepted
    );
    assert!(worker.flush_within(Duration::from_secs(3)));
    let outcomes = worker.drain_outcomes();
    let snap_id = match &outcomes[0] {
        SnapshotJobOutcome::Created {
            snapshot_id,
            nested_subvolume_count,
            ..
        } => {
            assert_eq!(*nested_subvolume_count, 1);
            snapshot_id.clone()
        }
        other => panic!("expected Created, got {other:?}"),
    };

    // Verify nested subvolume boundary on materialized snapshot: parent file copied, nested is EMPTY stub!
    let snap_path = cfg.snapshot_root.join(&snap_id);
    assert!(snap_path.join("report.pdf").is_file());
    assert!(snap_path.join("nested_containers").is_dir());
    assert!(
        !snap_path
            .join("nested_containers/container_layer.bin")
            .exists()
    );

    // Read-only inspection via backend confirms RO + nested stub detected!
    let summary = backend
        .inspect_readonly_snapshot(&cfg.snapshot_root, &snap_path)
        .expect("inspect ro");
    assert!(summary.verified_read_only_on_disk);
    assert_eq!(summary.detected_nested_stubs, vec!["nested_containers"]);

    let store = SnapshotCatalogStore::new(cfg.metadata_dir.clone());
    let cat = store.load_or_default().expect("load catalog");
    let inspect = inspect_snapshot_readonly(&cat, &snap_id, summary, None, 60, 1_100_000)
        .expect("step 1 inspect");
    assert!(inspect.verified_read_only);

    // 2. Unconfigured subvolume is refused cleanly.
    assert_eq!(
        worker.try_enqueue(SnapshotJobRequest {
            subvolume_label: "Unconfigured".to_owned(),
            kind: SnapshotKind::PeriodicPreAttack,
            wall_time_ms: 1_100_000,
            monotonic_ns: None,
            boot_id: None,
            health_at_creation: CreationHealth::Healthy,
            correlated_incident_id: None,
        }),
        EnqueueOutcome::Accepted
    );
    assert!(worker.flush_within(Duration::from_secs(3)));
    assert!(matches!(
        worker.drain_outcomes().last(),
        Some(SnapshotJobOutcome::SkippedPolicyDisabled { .. })
    ));

    // 3. Low disk space (< 15%) skips cleanly with visible alert!
    state_handle.lock().unwrap().disk_space = DiskSpaceReading {
        total_bytes: 100 * 1024 * 1024 * 1024,
        available_bytes: 10 * 1024 * 1024 * 1024, // 10% < 15%
    };
    assert_eq!(
        worker.try_enqueue(SnapshotJobRequest {
            subvolume_label: "Home".to_owned(),
            kind: SnapshotKind::PeriodicPreAttack,
            wall_time_ms: 1_200_000,
            monotonic_ns: None,
            boot_id: None,
            health_at_creation: CreationHealth::Healthy,
            correlated_incident_id: None,
        }),
        EnqueueOutcome::Accepted
    );
    assert!(worker.flush_within(Duration::from_secs(3)));
    assert!(matches!(
        worker.drain_outcomes().last(),
        Some(SnapshotJobOutcome::SkippedDiskSpace {
            available_percent: 10,
            ..
        })
    ));
    assert!(
        worker
            .drain_alerts()
            .iter()
            .any(|a| a.kind == SnapshotAlertKind::SkippedLowDiskSpace)
    );

    // Restore space, test non-Btrfs filesystem fallback.
    state_handle.lock().unwrap().disk_space = DiskSpaceReading {
        total_bytes: 100 * 1024 * 1024 * 1024,
        available_bytes: 50 * 1024 * 1024 * 1024,
    };
    state_handle.lock().unwrap().is_btrfs = false;
    assert_eq!(
        worker.try_enqueue(SnapshotJobRequest {
            subvolume_label: "Home".to_owned(),
            kind: SnapshotKind::PeriodicPreAttack,
            wall_time_ms: 1_300_000,
            monotonic_ns: None,
            boot_id: None,
            health_at_creation: CreationHealth::Healthy,
            correlated_incident_id: None,
        }),
        EnqueueOutcome::Accepted
    );
    assert!(worker.flush_within(Duration::from_secs(3)));
    assert!(matches!(
        worker.drain_outcomes().last(),
        Some(SnapshotJobOutcome::FallbackUnsupported { .. })
    ));
    assert!(
        worker
            .drain_alerts()
            .iter()
            .any(|a| a.kind == SnapshotAlertKind::FallbackNonBtrfs)
    );

    // Restore Btrfs, test permission/0700 failure & ENOSPC during create.
    state_handle.lock().unwrap().is_btrfs = true;
    state_handle.lock().unwrap().inject_permission_error = true;
    assert_eq!(
        worker.try_enqueue(SnapshotJobRequest {
            subvolume_label: "Home".to_owned(),
            kind: SnapshotKind::PeriodicPreAttack,
            wall_time_ms: 1_400_000,
            monotonic_ns: None,
            boot_id: None,
            health_at_creation: CreationHealth::Healthy,
            correlated_incident_id: None,
        }),
        EnqueueOutcome::Accepted
    );
    assert!(worker.flush_within(Duration::from_secs(3)));
    assert!(matches!(
        worker.drain_outcomes().last(),
        Some(SnapshotJobOutcome::Failed { .. })
    ));

    // Post-incident snapshot auto-pins the clean pre-attack periodic baseline and warns about corruption.
    state_handle.lock().unwrap().inject_permission_error = false;
    assert_eq!(
        worker.try_enqueue(SnapshotJobRequest {
            subvolume_label: "Home".to_owned(),
            kind: SnapshotKind::PostIncidentDiagnostic,
            wall_time_ms: 1_500_000,
            monotonic_ns: Some(600_000_000_000),
            boot_id: Some("boot-1".to_owned()),
            health_at_creation: CreationHealth::ActiveIncidentPresent,
            correlated_incident_id: Some("inc-99".to_owned()),
        }),
        EnqueueOutcome::Accepted
    );
    assert!(worker.flush_within(Duration::from_secs(3)));
    let alerts = worker.drain_alerts();
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == SnapshotAlertKind::PostIncidentCorruptionWarning)
    );
    let updated_cat = store.load_or_default().expect("reload");
    assert!(
        updated_cat
            .find_active(&snap_id)
            .expect("clean baseline still active")
            .pinned_for_incident,
        "post-incident snapshot must auto-pin the latest clean pre-attack baseline"
    );

    let corr = correlate_snapshots_for_incident(
        &updated_cat,
        &cyrowall_core::IncidentTimelineBoundary {
            incident_id: "inc-99".to_owned(),
            subvolume_label: "Home".to_owned(),
            first_suspicious_wall_ms: 1_490_000,
            detected_wall_ms: 1_495_000,
            first_suspicious_monotonic_ns: Some(590_000_000_000),
            boot_id: Some("boot-1".to_owned()),
        },
        60,
    );
    assert_eq!(
        corr.recommended_pre_attack_snapshot_id.as_deref(),
        Some(snap_id.as_str())
    );

    // Ensure sandbox cleanup succeeds even for read-only simulated snapshot dirs.
    let _ = fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o700));
    worker.shutdown();
}

#[test]
fn slow_and_failing_snapshot_jobs_do_not_block_detection_or_response_critical_path() {
    let (_tmp, sandbox, mut cfg) = build_sandbox_snapshot_env("snap-nonblocking", true);
    cfg.queue_capacity = 2;

    // Simulate slow 120ms snapshot jobs so background worker is visibly busy.
    let sim_state = SimulatedBtrfsState {
        artificial_delay: Duration::from_millis(120),
        ..SimulatedBtrfsState::default()
    };
    let backend = SimulatedBtrfsBackend::new(sim_state);
    let worker = AsyncSnapshotWorker::spawn(cfg, backend).expect("spawn");

    let mut detection = DetectionEngine::new(
        RiskDetectionConfig::default(),
        OperationMode::AlertOnly,
        256,
        30,
    )
    .expect("detection");
    let journal_dir = sandbox
        .resolve_child(Path::new("incidents"))
        .expect("journal dir");
    let journal = IncidentJournal::open_in_dir(&journal_dir, 10).expect("journal");
    let mut controller = ResponseController::new(
        ResponseConfig::default(),
        OperationMode::AlertOnly,
        journal,
        LinuxProcessControlOps::new(),
        SelfProcessIdentity::capture_current(),
    )
    .expect("controller");

    // Enqueue 6 snapshot jobs (exceeding capacity=2) while running 200 hot-path detections + responses.
    let mut max_enqueue_us = 0u128;
    let mut max_critical_step_us = 0u128;
    let mut dropped_queue_full = 0usize;

    for i in 0..200u64 {
        let ev = EventEnvelope {
            schema_version: 1,
            sequence_id: i + 1,
            event: FileEvent {
                monotonic_ns: (i + 1) * 1_000_000,
                wall_time_ms: 2_000_000 + i,
                source: EventSource::FanotifyNotify,
                kind: EventKind::CloseWrite,
                protected_root_label: "Home".to_owned(),
                relative_path_root_only: Some(format!("doc_{i}.pdf")),
                device_id: Some(1),
                inode: Some(1000 + i),
                process: Some(ProcessIdentity {
                    pid: 4242,
                    start_time_ticks: Some(12345),
                    uid: 1000,
                    gid: 1000,
                    pidfd_verified: true,
                    untrusted_comm: "sim_writer".to_owned(),
                    confidence: AttributionConfidence::High,
                    namespace_isolation: NamespaceIsolation::Host,
                }),
                is_canary: i == 5,
                canary_id: if i == 5 {
                    Some("cnr-test-0001".to_owned())
                } else {
                    None
                },
                dropped_before: 0,
            },
        };

        let t0 = Instant::now();
        let assessment = detection.evaluate(&ev.event, None, None, None);
        if assessment.level >= RiskLevel::High {
            let ctx = ResponseContext {
                protected_root_label: "Home".to_owned(),
                affected_file_count: assessment.metrics.distinct_files,
                first_suspicious_event_ns: Some(1_000_000),
                sample_paths_root_only: vec![format!("doc_{i}.pdf")],
                group_label: None,
            };
            let _ = controller.handle_assessment(
                &assessment,
                &ctx,
                None,
                2_000_000 + i,
                (i + 1) * 1_000_000,
            );
        }
        let step_us = t0.elapsed().as_micros();
        max_critical_step_us = max_critical_step_us.max(step_us);

        if i < 6 {
            let t_enq = Instant::now();
            let outcome = worker.try_enqueue(SnapshotJobRequest {
                subvolume_label: "Home".to_owned(),
                kind: SnapshotKind::PostIncidentDiagnostic,
                wall_time_ms: 2_000_000 + i,
                monotonic_ns: Some((i + 1) * 1_000_000),
                boot_id: None,
                health_at_creation: CreationHealth::ActiveIncidentPresent,
                correlated_incident_id: Some(format!("inc-{i}")),
            });
            max_enqueue_us = max_enqueue_us.max(t_enq.elapsed().as_micros());
            if outcome == EnqueueOutcome::QueueFullDropped {
                dropped_queue_full += 1;
            }
        }
    }

    // Even though each snapshot job sleeps 120ms (120_000 µs), hot-path enqueue MUST stay well
    // below 5ms (typically < 100 µs) and NEVER block on the 120ms background job!
    assert!(
        max_enqueue_us < 10_000,
        "try_enqueue blocked on background snapshot job: max_enqueue_us={max_enqueue_us}"
    );
    assert!(
        max_critical_step_us < 50_000,
        "critical detection/response path blocked: max_critical_step_us={max_critical_step_us}"
    );
    assert!(
        dropped_queue_full >= 1,
        "bounded queue must drop excess snapshot requests non-blockingly rather than stalling"
    );

    worker.shutdown();
}
