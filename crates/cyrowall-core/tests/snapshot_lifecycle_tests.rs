#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

use cyrowall_core::{
    ConfiguredSubvolume, CreationHealth, CyroWallConfig, ErrorCode, IncidentTimelineBoundary,
    MVP_AUTO_RESTORE_DISABLED, NESTED_SUBVOLUME_WARNING, POST_INCIDENT_CORRUPTION_WARNING,
    ReadonlySnapshotContentSummary, RecoveryCandidateSafety, RestorePlanRequest, RestoreStrategy,
    SNAPSHOT_NOT_A_BACKUP_DISCLAIMER, SandboxRoot, SnapshotCatalog, SnapshotCatalogStore,
    SnapshotConfig, SnapshotKind, SnapshotRecord, SnapshotState, build_guided_restore_plan,
    correlate_snapshots_for_incident, inspect_snapshot_readonly, parse_and_migrate_config,
    plan_retention_prune,
};

fn make_sandbox() -> (TempDir, SandboxRoot) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sb = SandboxRoot::open(tmp.path()).expect("sandbox");
    (tmp, sb)
}

fn sample_subvol_config(root: &SandboxRoot) -> SnapshotConfig {
    let subvol_dir = root
        .resolve_child(Path::new("subvol_home"))
        .expect("subvol path");
    let snap_root = root
        .resolve_child(Path::new("snap_root"))
        .expect("snap_root path");
    let meta_dir = root
        .resolve_child(Path::new("snap_meta"))
        .expect("meta_dir path");
    SnapshotConfig {
        snapshot_root: snap_root,
        metadata_dir: meta_dir,
        subvolumes: vec![ConfiguredSubvolume {
            label: "Home".to_owned(),
            subvolume_path: subvol_dir,
            owner_uid: 1000,
            periodic_enabled: true,
            post_incident_enabled: false,
            known_nested_subvolumes: vec!["containers".to_owned()],
        }],
        acknowledged_not_a_backup: true,
        ..SnapshotConfig::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_record(
    id: &str,
    label: &str,
    kind: SnapshotKind,
    wall_ms: u64,
    mono_ns: Option<u64>,
    boot_id: Option<&str>,
    health: CreationHealth,
    pinned: bool,
    snap_root: &std::path::Path,
) -> SnapshotRecord {
    SnapshotRecord {
        snapshot_id: id.to_owned(),
        subvolume_label: label.to_owned(),
        owner_uid: 1000,
        kind,
        created_wall_ms: wall_ms,
        created_monotonic_ns: mono_ns,
        boot_id: boot_id.map(str::to_owned),
        read_only_verified: true,
        health_at_creation: health,
        correlated_incident_id: if kind.is_post_incident() {
            Some("inc-0001".to_owned())
        } else {
            None
        },
        pinned_for_incident: pinned,
        nested_subvolumes_excluded: vec!["containers".to_owned()],
        btrfs_uuid: Some("00000000-0000-0000-0000-000000000001".to_owned()),
        btrfs_generation: Some(42),
        snapshot_path_root_only: snap_root.join(id),
        state: SnapshotState::ActiveReadOnly,
    }
}

#[test]
fn config_enforces_opt_in_not_a_backup_ack_and_isolated_snapshot_root() {
    // 1. Default config keeps snapshots strictly OFF and post-incident disabled.
    let default_cfg = CyroWallConfig::default();
    assert!(!default_cfg.optional_features.btrfs_snapshots);
    assert!(!default_cfg.snapshot.acknowledged_not_a_backup);
    assert!(default_cfg.validate().is_ok());

    // 2. Enabling btrfs_snapshots without acknowledged_not_a_backup is rejected.
    let missing_ack = r#"
schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
btrfs_snapshots = true

[[snapshot.subvolumes]]
label = "Home"
subvolume_path = "/srv/btrfs/home"
owner_uid = 1000
"#;
    let err = parse_and_migrate_config(missing_ack).expect_err("must require not-a-backup ack");
    assert_eq!(err.code(), ErrorCode::ConfigSafetyViolation);

    // 3. Placing snapshot_root inside /home or inside protected_roots is rejected (`SR-STORE-01`).
    let inside_home = r#"
schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
btrfs_snapshots = true

[snapshot]
snapshot_root = "/home/tester/.snapshots"
acknowledged_not_a_backup = true

[[snapshot.subvolumes]]
label = "Home"
subvolume_path = "/srv/btrfs/home"
owner_uid = 1000
"#;
    let err2 = parse_and_migrate_config(inside_home).expect_err("must forbid /home snapshot_root");
    assert_eq!(err2.code(), ErrorCode::ConfigSafetyViolation);

    // 4. Placing snapshot_root inside a snapshotted subvolume is rejected.
    let inside_subvol = r#"
schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
btrfs_snapshots = true

[snapshot]
snapshot_root = "/srv/btrfs/home/.cyrowall_snaps"
acknowledged_not_a_backup = true

[[snapshot.subvolumes]]
label = "Home"
subvolume_path = "/srv/btrfs/home"
owner_uid = 1000
"#;
    let err3 = parse_and_migrate_config(inside_subvol)
        .expect_err("must forbid snapshot_root inside snapshotted subvolume");
    assert_eq!(err3.code(), ErrorCode::ConfigSafetyViolation);

    // 5. Valid pre-configured subvolume + isolated root-only snapshot_root passes.
    let valid = r#"
schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
btrfs_snapshots = true

[snapshot]
snapshot_root = "/var/lib/cyrowall/snapshots"
acknowledged_not_a_backup = true
min_free_space_percent = 15
min_free_space_mib = 1024

[[snapshot.subvolumes]]
label = "Home"
subvolume_path = "/srv/btrfs/home"
owner_uid = 1000
periodic_enabled = true
post_incident_enabled = false
known_nested_subvolumes = ["containers"]
"#;
    let (cfg, _) = parse_and_migrate_config(valid).expect("valid config must succeed");
    assert!(cfg.optional_features.btrfs_snapshots);
    assert_eq!(cfg.snapshot.subvolumes.len(), 1);
    assert!(!cfg.snapshot.subvolumes[0].post_incident_enabled);
}

#[test]
fn retention_separates_periodic_and_post_incident_buckets_and_preserves_pinned() {
    let (_tmp, sandbox) = make_sandbox();
    let mut cfg = sample_subvol_config(&sandbox);
    cfg.max_periodic_snapshots_per_subvolume = 3;
    cfg.max_post_incident_snapshots_per_subvolume = 2;
    cfg.max_total_snapshots = 5;
    cfg.retention_days = 7;

    let now_ms = 20 * 86_400_000u64; // Day 20
    let mut catalog = SnapshotCatalog::default();

    // 3 clean periodic baselines (oldest is expired on Day 1, BUT pinned for open incident!).
    catalog.records.push(make_record(
        "snap-periodic-pinned-old",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        86_400_000,
        None,
        None,
        CreationHealth::Healthy,
        true,
        &cfg.snapshot_root,
    ));
    catalog.records.push(make_record(
        "snap-periodic-2",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        18 * 86_400_000,
        None,
        None,
        CreationHealth::Healthy,
        false,
        &cfg.snapshot_root,
    ));
    catalog.records.push(make_record(
        "snap-periodic-3",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        19 * 86_400_000,
        None,
        None,
        CreationHealth::Healthy,
        false,
        &cfg.snapshot_root,
    ));

    // Incident storm creates 5 post-incident snapshots: MUST NOT evict the periodic baselines!
    for i in 0..5u64 {
        catalog.records.push(make_record(
            &format!("snap-postinc-{i}"),
            "Home",
            SnapshotKind::PostIncidentDiagnostic,
            19 * 86_400_000 + (i + 1) * 60_000,
            None,
            None,
            CreationHealth::ActiveIncidentPresent,
            false,
            &cfg.snapshot_root,
        ));
    }

    let plan = plan_retention_prune(&catalog, &cfg, now_ms);
    // Pinned periodic snapshot MUST be preserved even though older than 7 days!
    assert!(
        !plan
            .to_prune
            .iter()
            .any(|p| p.snapshot_id == "snap-periodic-pinned-old")
    );
    assert!(plan.skipped_pinned_count >= 1);

    // None of the 3 periodic snapshots should be evicted by the post-incident storm!
    assert!(
        !plan
            .to_prune
            .iter()
            .any(|p| p.kind == SnapshotKind::PeriodicPreAttack),
        "post-incident storm must never evict clean periodic snapshots: {:?}",
        plan.to_prune
    );
    // The 3 oldest post-incident snapshots (0, 1, 2) must be pruned, leaving 2 post-incident + 3 periodic = 5.
    assert_eq!(plan.to_prune.len(), 3);
    assert!(
        plan.to_prune
            .iter()
            .all(|p| p.kind == SnapshotKind::PostIncidentDiagnostic)
    );
}

#[test]
fn timeline_correlation_distinguishes_clean_pre_attack_margin_degraded_and_post_incident() {
    let (_tmp, sandbox) = make_sandbox();
    let cfg = sample_subvol_config(&sandbox);
    let mut catalog = SnapshotCatalog::default();
    let boot = "boot-uuid-1234";

    // Incident earliest suspicious event at wall=1_000_000 ms, mono=500_000_000_000 ns.
    // Safety margin = 60 s (60_000 ms / 60_000_000_000 ns).
    let boundary = IncidentTimelineBoundary {
        incident_id: "inc-42".to_owned(),
        subvolume_label: "Home".to_owned(),
        first_suspicious_wall_ms: 1_000_000,
        detected_wall_ms: 1_005_000,
        first_suspicious_monotonic_ns: Some(500_000_000_000),
        boot_id: Some(boot.to_owned()),
    };

    // 1. Clean pre-attack periodic snapshot (300 s before incident -> LikelyPreAttackClean).
    catalog.records.push(make_record(
        "snap-clean-1",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        700_000,
        Some(200_000_000_000),
        Some(boot),
        CreationHealth::Healthy,
        false,
        &cfg.snapshot_root,
    ));

    // 2. Periodic snapshot taken during DegradedOverflow (even if early -> UncertainNearIncident).
    catalog.records.push(make_record(
        "snap-degraded-2",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        800_000,
        Some(300_000_000_000),
        Some(boot),
        CreationHealth::DegradedOverflow,
        false,
        &cfg.snapshot_root,
    ));

    // 3. Periodic snapshot inside 60 s safety margin (30 s before -> UncertainNearIncident).
    catalog.records.push(make_record(
        "snap-margin-3",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        970_000,
        Some(470_000_000_000),
        Some(boot),
        CreationHealth::Healthy,
        false,
        &cfg.snapshot_root,
    ));

    // 4. Post-incident diagnostic snapshot (even with wall clock skewed earlier -> ALWAYS PostIncidentPotentiallyCorrupted!).
    catalog.records.push(make_record(
        "snap-postinc-4",
        "Home",
        SnapshotKind::PostIncidentDiagnostic,
        1_010_000,
        Some(510_000_000_000),
        Some(boot),
        CreationHealth::ActiveIncidentPresent,
        false,
        &cfg.snapshot_root,
    ));

    let report = correlate_snapshots_for_incident(&catalog, &boundary, 60);
    assert_eq!(
        report.recommended_pre_attack_snapshot_id.as_deref(),
        Some("snap-clean-1")
    );
    assert!(report.not_a_backup_disclaimer.contains("NOT a backup"));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("nested subvolumes"))
    );

    let by_id = |id: &str| {
        report
            .candidates
            .iter()
            .find(|c| c.snapshot.snapshot_id == id)
            .expect("candidate present")
    };
    assert_eq!(
        by_id("snap-clean-1").safety,
        RecoveryCandidateSafety::LikelyPreAttackClean
    );
    assert!(by_id("snap-clean-1").used_monotonic_clock);
    assert_eq!(
        by_id("snap-degraded-2").safety,
        RecoveryCandidateSafety::UncertainNearIncident
    );
    assert_eq!(
        by_id("snap-margin-3").safety,
        RecoveryCandidateSafety::UncertainNearIncident
    );
    assert_eq!(
        by_id("snap-postinc-4").safety,
        RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted
    );
    assert!(
        by_id("snap-postinc-4")
            .snapshot
            .post_incident_corruption_warning
            .as_deref()
            .unwrap()
            .contains("half-written")
    );
}

#[test]
fn guided_restore_requires_readonly_inspection_confirmations_and_never_auto_restores() {
    let (_tmp, sandbox) = make_sandbox();
    let cfg = sample_subvol_config(&sandbox);
    let mut catalog = SnapshotCatalog::default();

    catalog.records.push(make_record(
        "snap-clean-1",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        700_000,
        None,
        None,
        CreationHealth::Healthy,
        false,
        &cfg.snapshot_root,
    ));
    catalog.records.push(make_record(
        "snap-postinc-1",
        "Home",
        SnapshotKind::PostIncidentDiagnostic,
        1_010_000,
        None,
        None,
        CreationHealth::ActiveIncidentPresent,
        false,
        &cfg.snapshot_root,
    ));

    let content_ok = ReadonlySnapshotContentSummary {
        verified_read_only_on_disk: true,
        total_entries_sampled: 2,
        truncated: false,
        sample_top_level_names: vec!["Documents".to_owned(), "containers".to_owned()],
        detected_nested_stubs: vec!["containers".to_owned()],
    };

    // Refuses read-only inspection if on-disk read-only verification failed.
    let mut content_rw = content_ok.clone();
    content_rw.verified_read_only_on_disk = false;
    let err_rw =
        inspect_snapshot_readonly(&catalog, "snap-clean-1", content_rw, None, 60, 2_000_000)
            .expect_err("must reject writable snapshot");
    assert_eq!(err_rw.code(), ErrorCode::SnapshotOperationFailure);

    // Step 1: Valid read-only inspection produces bound token.
    let inspect_clean = inspect_snapshot_readonly(
        &catalog,
        "snap-clean-1",
        content_ok.clone(),
        None,
        60,
        2_000_000,
    )
    .expect("clean inspect succeeds");
    assert!(inspect_clean.verified_read_only);
    assert!(inspect_clean.mvp_auto_restore_disabled);
    assert!(!inspect_clean.requires_extra_corruption_confirmation);
    assert!(
        inspect_clean
            .warnings
            .iter()
            .any(|w| w.contains(NESTED_SUBVOLUME_WARNING))
    );

    // Step 2 refuses without `--confirm`.
    let err_no_confirm = build_guided_restore_plan(
        &catalog,
        &RestorePlanRequest {
            snapshot_id: "snap-clean-1".to_owned(),
            target_subvolume_path: PathBuf::from("/srv/btrfs/home"),
            strategy: RestoreStrategy::SelectiveCopyToStaging,
            inspection_token: inspect_clean.inspection_token.clone(),
            inspected_wall_ms: inspect_clean.inspected_wall_ms,
            inspected_safety: inspect_clean.safety,
            now_wall_ms: 2_005_000,
            user_confirmed: false,
            confirm_potentially_corrupted: false,
        },
    )
    .expect_err("must refuse without user_confirmed");
    assert_eq!(err_no_confirm.code(), ErrorCode::SnapshotOperationFailure);

    // Step 2 refuses with invalid/forged inspection token.
    let err_bad_tok = build_guided_restore_plan(
        &catalog,
        &RestorePlanRequest {
            snapshot_id: "snap-clean-1".to_owned(),
            target_subvolume_path: PathBuf::from("/srv/btrfs/home"),
            strategy: RestoreStrategy::SelectiveCopyToStaging,
            inspection_token: "forged-token".to_owned(),
            inspected_wall_ms: inspect_clean.inspected_wall_ms,
            inspected_safety: inspect_clean.safety,
            now_wall_ms: 2_005_000,
            user_confirmed: true,
            confirm_potentially_corrupted: false,
        },
    )
    .expect_err("must refuse forged inspection token");
    assert_eq!(err_bad_tok.code(), ErrorCode::SnapshotOperationFailure);

    // Step 2 succeeds for clean snapshot with valid token + confirm -> NEVER auto-executes, includes rollback!
    let plan = build_guided_restore_plan(
        &catalog,
        &RestorePlanRequest {
            snapshot_id: "snap-clean-1".to_owned(),
            target_subvolume_path: PathBuf::from("/srv/btrfs/home"),
            strategy: RestoreStrategy::SubvolumeSwapWithRollback,
            inspection_token: inspect_clean.inspection_token.clone(),
            inspected_wall_ms: inspect_clean.inspected_wall_ms,
            inspected_safety: inspect_clean.safety,
            now_wall_ms: 2_005_000,
            user_confirmed: true,
            confirm_potentially_corrupted: false,
        },
    )
    .expect("guided plan succeeds");
    assert!(!plan.auto_restore_executed);
    const {
        assert!(MVP_AUTO_RESTORE_DISABLED);
    }
    assert!(!plan.steps.is_empty());
    assert!(!plan.rollback_plan.rollback_steps.is_empty());
    assert_eq!(
        plan.not_a_backup_disclaimer,
        SNAPSHOT_NOT_A_BACKUP_DISCLAIMER
    );

    // Post-incident snapshot requires EXTRA `--confirm-potentially-corrupted` confirmation!
    let inspect_post =
        inspect_snapshot_readonly(&catalog, "snap-postinc-1", content_ok, None, 60, 2_000_000)
            .expect("post-inc inspect succeeds");
    assert!(inspect_post.requires_extra_corruption_confirmation);
    assert!(
        inspect_post
            .warnings
            .iter()
            .any(|w| w.contains(POST_INCIDENT_CORRUPTION_WARNING))
    );

    let err_missing_extra = build_guided_restore_plan(
        &catalog,
        &RestorePlanRequest {
            snapshot_id: "snap-postinc-1".to_owned(),
            target_subvolume_path: PathBuf::from("/srv/btrfs/home"),
            strategy: RestoreStrategy::SelectiveCopyToStaging,
            inspection_token: inspect_post.inspection_token.clone(),
            inspected_wall_ms: inspect_post.inspected_wall_ms,
            inspected_safety: inspect_post.safety,
            now_wall_ms: 2_005_000,
            user_confirmed: true,
            confirm_potentially_corrupted: false,
        },
    )
    .expect_err("must require extra confirmation for post-incident snapshot");
    assert_eq!(
        err_missing_extra.code(),
        ErrorCode::SnapshotOperationFailure
    );

    let plan_post = build_guided_restore_plan(
        &catalog,
        &RestorePlanRequest {
            snapshot_id: "snap-postinc-1".to_owned(),
            target_subvolume_path: PathBuf::from("/srv/btrfs/home"),
            strategy: RestoreStrategy::SelectiveCopyToStaging,
            inspection_token: inspect_post.inspection_token,
            inspected_wall_ms: inspect_post.inspected_wall_ms,
            inspected_safety: inspect_post.safety,
            now_wall_ms: 2_005_000,
            user_confirmed: true,
            confirm_potentially_corrupted: true,
        },
    )
    .expect("post-inc plan succeeds with explicit double confirmation");
    assert!(!plan_post.auto_restore_executed);
    assert!(
        plan_post
            .warnings
            .iter()
            .any(|w| w.contains(POST_INCIDENT_CORRUPTION_WARNING))
    );
}

#[test]
fn catalog_atomic_store_rejects_symlinks_and_redacts_full_paths() {
    let (_tmp, sandbox) = make_sandbox();
    let cfg = sample_subvol_config(&sandbox);
    let store = SnapshotCatalogStore::new(cfg.metadata_dir.clone());

    let mut catalog = SnapshotCatalog::default();
    let secret_subpath = cfg.snapshot_root.join("snap-secret-0001");
    let rec = make_record(
        "snap-secret-0001",
        "Home",
        SnapshotKind::PeriodicPreAttack,
        1_000_000,
        None,
        None,
        CreationHealth::Healthy,
        false,
        &cfg.snapshot_root,
    );
    catalog.records.push(rec.clone());
    store.save_atomic(&catalog).expect("atomic save succeeds");

    let reloaded = store
        .load_existing_readonly()
        .expect("reload ok")
        .expect("catalog present");
    assert_eq!(reloaded, catalog);

    // Golden redaction check: RedactedSnapshotView MUST NOT leak full root-only filesystem path!
    let redacted_json = serde_json::to_string(&rec.to_redacted_view()).expect("serialize");
    assert!(
        !redacted_json.contains(&secret_subpath.display().to_string()),
        "redacted view leaked full snapshot path: {redacted_json}"
    );
    assert!(
        !redacted_json.contains("snap_root"),
        "redacted view leaked root dir name: {redacted_json}"
    );

    // Symlink attack check: replacing catalog file with symlink must fail closed.
    let cat_path = store.catalog_path();
    let decoy = sandbox
        .resolve_child(Path::new("decoy.json"))
        .expect("decoy");
    std::fs::write(&decoy, "{}").expect("write decoy");
    std::fs::remove_file(&cat_path).expect("rm catalog");
    symlink(&decoy, &cat_path).expect("create symlink");
    let err = store
        .load_existing_readonly()
        .expect_err("must reject symlink catalog");
    assert_eq!(err.code(), ErrorCode::SnapshotOperationFailure);
}
