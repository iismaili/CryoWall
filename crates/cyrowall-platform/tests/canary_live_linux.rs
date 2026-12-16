#![cfg(all(target_os = "linux", feature = "fanotify"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Live Linux `fanotify` + `name_to_handle_at(2)` integration tests for Faz 05 Canary Management.
//!
//! Strictly operates inside isolated temporary `SandboxRoot` directories (never `/`, never `$HOME`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use cyrowall_core::{
    CanaryAlert, CanaryAlertKind, CanaryConfig, CanaryEvaluation, CanaryManager, OperationMode,
    ProtectedRootConfig, SandboxRoot, SelfProcessIdentity,
};
use cyrowall_platform::LinuxFileIdentityProbe;
use cyrowall_platform::fanotify::{
    FanotifyAdapterConfig, FanotifyObserver, LinuxFanotifyObserver, NotificationEventStream,
};

fn drain_and_evaluate(
    observer: &mut LinuxFanotifyObserver,
    mgr: &mut CanaryManager<LinuxFileIdentityProbe>,
    max_wait: Duration,
) -> Vec<CanaryAlert> {
    let mut alerts = Vec::new();
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let _ = observer.poll_batch(30).expect("poll_batch");
        while let Some(mut env) = observer.pop_event() {
            if let CanaryEvaluation::Alert(alert) = mgr.evaluate_event(&mut env.event) {
                alerts.push(alert);
            }
        }
    }
    alerts
}

fn spawn_helper_script(script: &str, arg1: &Path, arg2: Option<&Path>) {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(script)
        .arg("canary_test_helper")
        .arg(arg1);
    if let Some(a2) = arg2 {
        cmd.arg(a2);
    }
    let status = cmd.status().expect("run helper shell");
    assert!(status.success(), "helper script failed: {script}");
}

#[test]
fn live_linux_canary_handles_self_trigger_suppression_and_external_tamper() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let watched = sandbox.root().join("docs");
    let meta_dir = sandbox.root().join("meta");
    fs::create_dir_all(&watched).expect("mkdir");

    let roots = vec![ProtectedRootConfig {
        label: "LiveCanaryRoot".to_owned(),
        path: watched.clone(),
        owner_uid: 1000,
        canary_subdir: None,
    }];

    // Start live fanotify observer BEFORE creating canaries to prove CyroWall's own creation/read/
    // reconciliation produces ZERO false alerts (`05-CANARY-YONETIMI/TODO.md`).
    let mut observer = LinuxFanotifyObserver::new(FanotifyAdapterConfig::for_sandbox(
        OperationMode::AlertOnly,
        roots.clone(),
        Vec::new(),
    ))
    .expect("start observer");

    let canary_cfg = CanaryConfig {
        canaries_per_root: 3,
        max_total_canaries: 8,
        canary_size_bytes: 2048,
        alert_on_read: false,
        recreate_cooldown_secs: 10,
        metadata_dir: meta_dir,
        ..CanaryConfig::default()
    };

    let mut mgr = CanaryManager::open_with_probe(
        canary_cfg,
        roots,
        LinuxFileIdentityProbe,
        SelfProcessIdentity::capture_current(),
        Some([0xAA; 32]),
    )
    .expect("open canary manager");

    // 1. CyroWall creates 3 canaries while observer is live.
    let init = mgr.ensure_initialized(1_000).expect("init canaries");
    assert_eq!(init.created_count, 3);

    // Verify Linux `name_to_handle_at(2)` populated mount_id + file_handle when filesystem supports it.
    let paths = mgr.active_canary_paths();
    assert_eq!(paths.len(), 3);
    for rec in mgr.records() {
        assert!(rec.inode > 0);
        if let Some(ref fh) = rec.file_handle {
            assert!(fh.mount_id.is_some());
            assert!(!fh.handle_hex.is_empty());
        }
    }

    // Attach canary index to live observer.
    let _marks = observer.attach_canary_index(mgr.lookup_index(), &paths, false);

    // 2. CyroWall reconciles/reads its own canaries while observer is live -> ZERO self-trigger alerts.
    let rec_report = mgr.reconcile_on_startup(2_000).expect("reconcile");
    assert_eq!(rec_report.verified_healthy, 3);
    assert_eq!(rec_report.bytes_written, 0);

    let self_alerts = drain_and_evaluate(&mut observer, &mut mgr, Duration::from_millis(200));
    assert!(
        self_alerts.is_empty(),
        "CyroWall's own canary create/read/reconcile must NEVER trigger alerts: {self_alerts:?}"
    );
    assert!(
        mgr.stats().self_events_suppressed > 0,
        "CyroWall's own events should be transparently counted as suppressed self-actions"
    );

    // 3. Separate external child processes write, rename, and delete the 3 canaries!
    let c0 = paths[0].clone();
    let c1 = paths[1].clone();
    let c1_renamed = watched.join("encrypted_decoy.locked");
    let c2 = paths[2].clone();

    spawn_helper_script("printf 'tampered' >> \"$1\"", &c0, None);
    spawn_helper_script("mv \"$1\" \"$2\"", &c1, Some(&c1_renamed));
    spawn_helper_script("rm -f \"$1\"", &c2, None);

    let ext_alerts = drain_and_evaluate(&mut observer, &mut mgr, Duration::from_millis(350));
    assert!(
        ext_alerts
            .iter()
            .any(|a| a.kind == CanaryAlertKind::Modified && a.high_weight),
        "external modify must trigger high-weight Modified alert: {ext_alerts:?}"
    );
    assert!(
        ext_alerts
            .iter()
            .any(|a| a.kind == CanaryAlertKind::Renamed && a.high_weight),
        "external rename must trigger high-weight Renamed alert: {ext_alerts:?}"
    );
    assert!(
        ext_alerts
            .iter()
            .any(|a| a.kind == CanaryAlertKind::Deleted && a.high_weight),
        "external delete must trigger high-weight Deleted alert: {ext_alerts:?}"
    );

    // Verify IPC status reports active canaries cleanly without blocking.
    assert!(!observer.permission_gating_active());
}

#[test]
fn live_linux_backup_indexer_desktop_false_positive_suite_and_opt_in_read_notice() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let watched = sandbox.root().join("user_docs");
    let backup_dest = sandbox.root().join("backup_target");
    let meta_dir = sandbox.root().join("meta");
    fs::create_dir_all(&watched).expect("mkdir watched");
    fs::create_dir_all(&backup_dest).expect("mkdir backup");

    // Populate synthetic user files alongside canaries.
    for i in 0..20 {
        fs::write(
            watched.join(format!("document_{i:02}.txt")),
            format!("synthetic user doc #{i}\n"),
        )
        .expect("write user doc");
    }

    let roots = vec![ProtectedRootConfig {
        label: "UserDocs".to_owned(),
        path: watched.clone(),
        owner_uid: 1000,
        canary_subdir: None,
    }];

    let mut mgr = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 2,
            alert_on_read: false,
            metadata_dir: meta_dir.clone(),
            ..CanaryConfig::default()
        },
        roots.clone(),
        LinuxFileIdentityProbe,
        SelfProcessIdentity::capture_current(),
        Some([0xBB; 32]),
    )
    .expect("open mgr");
    mgr.ensure_initialized(1_000).expect("init");
    let canary_paths = mgr.active_canary_paths();

    let mut observer = LinuxFanotifyObserver::new(FanotifyAdapterConfig::for_sandbox(
        OperationMode::AlertOnly,
        roots.clone(),
        Vec::new(),
    ))
    .expect("observer");
    let _ = observer.attach_canary_index(mgr.lookup_index(), &canary_paths, false);

    // Workload 1: Desktop indexer (Baloo/Tracker) stat + full read of all files including canaries.
    spawn_helper_script(
        "for f in \"$1\"/*; do [ -f \"$f\" ] && wc -c \"$f\" >/dev/null; done",
        &watched,
        None,
    );

    // Workload 2: Backup tool (rsync/borg/restic style) reads every file and copies to backup_dest.
    spawn_helper_script("cp -a \"$1\"/. \"$2\"/", &watched, Some(&backup_dest));

    // Workload 3: Desktop thumbnailer/preview reads headers of all files + user edits normal docs.
    spawn_helper_script(
        "for f in \"$1\"/*; do [ -f \"$f\" ] && head -c 128 \"$f\" >/dev/null; done; \
         printf 'updated' >> \"$1/document_00.txt\"; \
         printf 'new' > \"$1/new_user_note.txt\"; \
         rm -f \"$1/new_user_note.txt\"",
        &watched,
        None,
    );

    let fp_alerts = drain_and_evaluate(&mut observer, &mut mgr, Duration::from_millis(300));
    assert!(
        fp_alerts.is_empty(),
        "backup/indexer/desktop workloads must produce ZERO canary false positives: {fp_alerts:?}"
    );

    // Now test opt-in `alert_on_read = true` on a fresh observer: reading a canary emits ONLY
    // a low-weight ReadOnlyAccess notice (`high_weight == false`, `SR-CAN-02`).
    let mut mgr_read = CanaryManager::open_with_probe(
        CanaryConfig {
            canaries_per_root: 2,
            alert_on_read: true,
            metadata_dir: meta_dir,
            ..CanaryConfig::default()
        },
        roots.clone(),
        LinuxFileIdentityProbe,
        SelfProcessIdentity::capture_current(),
        None,
    )
    .expect("reopen with alert_on_read");
    let mut obs_read = LinuxFanotifyObserver::new(FanotifyAdapterConfig::for_sandbox(
        OperationMode::AlertOnly,
        roots,
        Vec::new(),
    ))
    .expect("obs_read");
    let read_marks = obs_read.attach_canary_index(mgr_read.lookup_index(), &canary_paths, true);

    if read_marks > 0 {
        spawn_helper_script("cat \"$1\" >/dev/null", &canary_paths[0], None);
        let read_alerts =
            drain_and_evaluate(&mut obs_read, &mut mgr_read, Duration::from_millis(250));
        assert!(
            read_alerts
                .iter()
                .all(|a| a.kind == CanaryAlertKind::ReadOnlyAccess && !a.high_weight),
            "opt-in read notices must strictly have high_weight=false: {read_alerts:?}"
        );
    }

    // Verified cleanup removes ONLY the 2 canaries and preserves all 20 synthetic user documents.
    let rm = mgr.remove_all(5_000).expect("remove_all");
    assert_eq!(rm.removed_verified, 2);
    assert_eq!(rm.skipped_unverified, 0);
    for i in 0..20 {
        assert!(watched.join(format!("document_{i:02}.txt")).exists());
    }
}
