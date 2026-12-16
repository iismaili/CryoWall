#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use cyrowall_core::{
    CreationHealth, SandboxRoot, SnapshotCatalog, SnapshotCatalogStore, SnapshotKind,
    SnapshotRecord, SnapshotState,
};

fn cyrowallctl_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cyrowallctl")
}

#[test]
fn snapshot_cli_enforces_two_phase_inspect_confirm_and_never_auto_restores() {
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
    let cfg_path = sandbox
        .resolve_child(Path::new("cyrowall.toml"))
        .expect("cfg_path");

    fs::create_dir_all(&subvol_dir).expect("mkdir subvol");
    fs::create_dir_all(&snap_root).expect("mkdir snap_root");
    fs::set_permissions(&snap_root, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    // Materialize a read-only simulated snapshot directory (0500) + file (0400).
    let snap_clean_id = "snap-periodic-Home-700000-0001";
    let snap_clean_dir = snap_root.join(snap_clean_id);
    fs::create_dir_all(&snap_clean_dir).expect("mkdir snap");
    fs::write(snap_clean_dir.join("notes.txt"), b"clean-baseline").expect("write");
    fs::set_permissions(
        snap_clean_dir.join("notes.txt"),
        fs::Permissions::from_mode(0o400),
    )
    .expect("chmod file ro");
    fs::set_permissions(&snap_clean_dir, fs::Permissions::from_mode(0o500)).expect("chmod dir ro");

    let snap_post_id = "snap-postinc-Home-1010000-0002";
    let snap_post_dir = snap_root.join(snap_post_id);
    fs::create_dir_all(&snap_post_dir).expect("mkdir post");
    fs::write(snap_post_dir.join("corrupted.enc"), b"half-written").expect("write");
    fs::set_permissions(
        snap_post_dir.join("corrupted.enc"),
        fs::Permissions::from_mode(0o400),
    )
    .expect("chmod file ro");
    fs::set_permissions(&snap_post_dir, fs::Permissions::from_mode(0o500)).expect("chmod dir ro");

    let store = SnapshotCatalogStore::new(meta_dir.clone());
    let mut catalog = SnapshotCatalog::default();
    catalog.records.push(SnapshotRecord {
        snapshot_id: snap_clean_id.to_owned(),
        subvolume_label: "Home".to_owned(),
        owner_uid: 1000,
        kind: SnapshotKind::PeriodicPreAttack,
        created_wall_ms: 700_000,
        created_monotonic_ns: None,
        boot_id: None,
        read_only_verified: true,
        health_at_creation: CreationHealth::Healthy,
        correlated_incident_id: None,
        pinned_for_incident: true,
        nested_subvolumes_excluded: vec!["containers".to_owned()],
        btrfs_uuid: None,
        btrfs_generation: Some(1),
        snapshot_path_root_only: snap_clean_dir.clone(),
        state: SnapshotState::ActiveReadOnly,
    });
    catalog.records.push(SnapshotRecord {
        snapshot_id: snap_post_id.to_owned(),
        subvolume_label: "Home".to_owned(),
        owner_uid: 1000,
        kind: SnapshotKind::PostIncidentDiagnostic,
        created_wall_ms: 1_010_000,
        created_monotonic_ns: None,
        boot_id: None,
        read_only_verified: true,
        health_at_creation: CreationHealth::ActiveIncidentPresent,
        correlated_incident_id: Some("inc-1".to_owned()),
        pinned_for_incident: false,
        nested_subvolumes_excluded: vec!["containers".to_owned()],
        btrfs_uuid: None,
        btrfs_generation: Some(2),
        snapshot_path_root_only: snap_post_dir.clone(),
        state: SnapshotState::ActiveReadOnly,
    });
    store.save_atomic(&catalog).expect("save catalog");

    let toml_cfg = format!(
        r#"
schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
btrfs_snapshots = true

[snapshot]
snapshot_root = "{}"
metadata_dir = "{}"
acknowledged_not_a_backup = true

[[snapshot.subvolumes]]
label = "Home"
subvolume_path = "{}"
owner_uid = 1000
known_nested_subvolumes = ["containers"]
"#,
        snap_root.display(),
        meta_dir.display(),
        subvol_dir.display()
    );
    fs::write(&cfg_path, toml_cfg).expect("write config");

    // 1. `snapshot status` and `snapshot list` succeed and show redacted views + disclaimer.
    let status_out = Command::new(cyrowallctl_bin())
        .args(["snapshot", "status", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run status");
    assert!(status_out.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&status_out.stdout).expect("parse status json");
    assert_eq!(status_json["mvp_auto_restore_disabled"], true);
    assert_eq!(status_json["active_snapshot_count"], 2);

    let list_out = Command::new(cyrowallctl_bin())
        .args(["snapshot", "list", "--config"])
        .arg(&cfg_path)
        .output()
        .expect("run list");
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        !list_stdout.contains(&snap_root.display().to_string()),
        "redacted list must not expose full snapshot_root path"
    );
    assert!(list_stdout.contains("half-written"));

    // 2. `snapshot correlate` recommends ONLY the clean pre-attack snapshot.
    let corr_out = Command::new(cyrowallctl_bin())
        .args(["snapshot", "correlate", "--config"])
        .arg(&cfg_path)
        .args([
            "--subvolume",
            "Home",
            "--incident-id",
            "inc-1",
            "--first-suspicious-wall-ms",
            "1000000",
        ])
        .output()
        .expect("run correlate");
    assert!(corr_out.status.success());
    let corr_json: serde_json::Value =
        serde_json::from_slice(&corr_out.stdout).expect("parse correlate json");
    assert_eq!(
        corr_json["recommended_pre_attack_snapshot_id"],
        snap_clean_id
    );

    // 3. Step 1: `snapshot inspect` issues bound inspection token (sandbox flag required non-root).
    let inspect_out = Command::new(cyrowallctl_bin())
        .args(["snapshot", "inspect", snap_clean_id, "--config"])
        .arg(&cfg_path)
        .args([
            "--incident-id",
            "inc-1",
            "--first-suspicious-wall-ms",
            "1000000",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run inspect");
    assert!(
        inspect_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inspect_out.stderr)
    );
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&inspect_out.stdout).expect("parse inspect");
    let token = inspect_json["inspection_token"].as_str().expect("token");
    let inspected_ms = inspect_json["inspected_wall_ms"].as_u64().expect("ms");

    // 4. Step 2 without `--confirm` MUST FAIL.
    let fail_no_confirm = Command::new(cyrowallctl_bin())
        .args(["snapshot", "restore-plan", snap_clean_id, "--config"])
        .arg(&cfg_path)
        .args([
            "--inspection-token",
            token,
            "--inspected-wall-ms",
            &inspected_ms.to_string(),
            "--inspected-safety",
            "clean",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run restore-plan without confirm");
    assert!(!fail_no_confirm.status.success());

    // 5. Step 2 WITH `--confirm` succeeds, outputs rollback plan, and `auto_restore_executed == false`.
    let plan_out = Command::new(cyrowallctl_bin())
        .args(["snapshot", "restore-plan", snap_clean_id, "--config"])
        .arg(&cfg_path)
        .args([
            "--inspection-token",
            token,
            "--inspected-wall-ms",
            &inspected_ms.to_string(),
            "--inspected-safety",
            "clean",
            "--confirm",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run restore-plan");
    assert!(
        plan_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json: serde_json::Value =
        serde_json::from_slice(&plan_out.stdout).expect("parse plan");
    assert_eq!(plan_json["auto_restore_executed"], false);
    assert!(
        !plan_json["rollback_plan"]["rollback_steps"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Cleanup permissions so TempDir drops cleanly.
    let _ = fs::set_permissions(&snap_clean_dir, fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(&snap_post_dir, fs::Permissions::from_mode(0o700));
}
