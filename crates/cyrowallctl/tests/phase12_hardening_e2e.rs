#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 12 end-to-end hardening regressions (`SEC-P12-01..06`), same-UID agent-kill resilience,
//! corrupt-journal degraded status visibility, config rollback, and 4-step UX flow tests
//! (`12-SERTLESTIRME-TEST/TODO.md` #3, #8, #9, #12, #16, #19).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    IncidentJournal, IncidentJournalEvent, JOURNAL_FILENAME, PersistedProcessIdentity,
    ProcessState, RiskLevel, SignalMechanism, SignalOutcome,
};
use cyrowall_events::AttributionConfidence;
use cyrowall_platform::current_effective_uid;
use tempfile::TempDir;

fn workspace_bin(name: &str) -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .parent()
        .expect("binary output dir")
        .join(name)
}

fn ensure_binaries_built() {
    use std::sync::Once;
    static BUILD_ONCE: Once = Once::new();
    BUILD_ONCE.call_once(|| {
        for bin in ["cyrowalld", "cyrowall-agent"] {
            let path = workspace_bin(bin);
            if !path.is_file() {
                let status = Command::new("cargo")
                    .args(["build", "--quiet", "--offline", "-p", bin, "--bin", bin])
                    .status()
                    .expect("build companion binary");
                assert!(status.success(), "failed to build {bin}");
            }
        }
    });
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_socket(sock: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if sock.exists() {
            thread::sleep(Duration::from_millis(30));
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for IPC socket {}", sock.display());
}

#[test]
fn sec_p12_hardening_mode_off_disarms_permission_gating_and_corrupt_journal_surfaces_degraded() {
    ensure_binaries_built();
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let docs_dir = dir.path().join("Documents");
    let inc_dir = dir.path().join("incidents");
    fs::create_dir_all(&docs_dir).unwrap();
    fs::create_dir_all(&inc_dir).unwrap();
    fs::set_permissions(&inc_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let uid = current_effective_uid();
    let cfg_path = dir.path().join("cyrowall.toml");
    // Start in SUSPEND with permission_gating = true (`SEC-P12-03` regression test!)
    let toml = format!(
        r#"
schema_version = 1
mode = "SUSPEND"

[[protected_roots]]
label = "Documents"
path = "{}"
owner_uid = {uid}

[canary]
enabled = false

[response]
incident_dir = "{}"
suspend_opt_in_confirmed = true

[optional_features]
permission_gating = true
"#,
        docs_dir.display(),
        inc_dir.display()
    );
    fs::write(&cfg_path, toml).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Seed an open suspended incident so disabling protection MUST keep it visible and NOT auto-resume
    let journal_path = inc_dir.join(JOURNAL_FILENAME);
    let mut journal = IncidentJournal::open_file(journal_path.clone(), 5 * 1024 * 1024).unwrap();
    journal
        .append(
            "inc-p12-open".to_owned(),
            1_765_000_000_000,
            1_000,
            IncidentJournalEvent::SuspendIntent {
                target: PersistedProcessIdentity {
                    pid: 98_888,
                    start_time_ticks: 55_555,
                    uid,
                    gid: uid,
                    untrusted_comm: "sim_enc".to_owned(),
                    exe_path_root_only: Some(PathBuf::from("/tmp/sim_enc")),
                    exe_sha256: Some("c".repeat(64)),
                    exe_deleted: false,
                    exe_memfd: false,
                    cgroup_path: None,
                    systemd_unit: None,
                },
                cyrowall_action: "SIGSTOP".to_owned(),
                risk_score: 91,
                risk_level: RiskLevel::Critical,
                confidence: AttributionConfidence::High,
                protected_root_label: "Documents".to_owned(),
                affected_file_count: 11,
                evidence: Vec::new(),
                sample_paths_root_only: vec!["/home/alice/Documents/file.pdf".to_owned()],
                attribution_root_only: None,
                lineage_context: Vec::new(),
                pre_existing_stop_detected: false,
                fan_out_active_peers: 0,
            },
        )
        .unwrap();
    journal
        .append(
            "inc-p12-open".to_owned(),
            1_765_000_000_020,
            1_020,
            IncidentJournalEvent::SuspendOutcome {
                signal_outcome: SignalOutcome::Delivered {
                    mechanism: SignalMechanism::PidfdSendSignal,
                },
                observed_state_after: Some(ProcessState::Stopped),
                stop_latency_ns: Some(5_000_000),
                files_lost_before_stop: 3,
            },
        )
        .unwrap();

    let sock_path = dir.path().join("cyrowalld.sock");
    let _daemon = KillOnDrop(
        Command::new(workspace_bin("cyrowalld"))
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--socket",
                sock_path.to_str().unwrap(),
                "--serve-ms",
                "10000",
                "--allow-unprivileged-sandbox",
                "--polkit-mode",
                "allow",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cyrowalld"),
    );
    wait_for_socket(&sock_path, Duration::from_secs(3));

    // 1. SEC-P12-03: `mode off --confirm` from `SUSPEND + permission_gating=true` MUST succeed,
    //    disarm `permission_gating`, persist 0600 config, and report open suspended without auto-resume!
    let off_out = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "mode",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "off",
            "--confirm",
        ])
        .output()
        .unwrap();
    assert!(
        off_out.status.success(),
        "mode off failed: {}",
        String::from_utf8_lossy(&off_out.stderr)
    );
    let off_stdout = String::from_utf8_lossy(&off_out.stdout);
    assert!(
        off_stdout.contains("NOT auto-resumed"),
        "expected open suspended warning, got: {off_stdout}"
    );
    let persisted = fs::read_to_string(&cfg_path).unwrap();
    assert!(persisted.contains("permission_gating = false"));
    let cfg_mode = fs::symlink_metadata(&cfg_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        cfg_mode, 0o600,
        "persisted config must keep 0600 mode (SEC-P12-02)"
    );

    // 2. SEC-P12-04: Corrupting journal.jsonl MUST surface Degraded health + journal_integrity_error
    let raw_wal = fs::read_to_string(&journal_path).unwrap();
    fs::write(&journal_path, raw_wal.replace("sim_enc", "tampered")).unwrap();

    let status_out = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "status",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_json.contains("degraded") && status_json.contains("journal_integrity_error"),
        "corrupt WAL must surface degraded status in IPC GetStatus, got: {status_json}"
    );
}

#[test]
fn sec_p12_hardening_rejects_world_writable_config_and_rolls_back_on_write_error() {
    ensure_binaries_built();
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    // 1. SEC-P12-06: World-writable config file is refused at daemon startup
    let bad_cfg = dir.path().join("world_writable.toml");
    fs::write(&bad_cfg, "schema_version = 1\nmode = \"ALERT_ONLY\"\n").unwrap();
    fs::set_permissions(&bad_cfg, fs::Permissions::from_mode(0o666)).unwrap();
    let bad_check = Command::new(workspace_bin("cyrowalld"))
        .args(["--config", bad_cfg.to_str().unwrap(), "--check-config"])
        .output()
        .unwrap();
    assert!(
        !bad_check.status.success(),
        "world-writable config must be refused by cyrowalld"
    );
    assert!(
        String::from_utf8_lossy(&bad_check.stderr).contains("world-writable"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_check.stderr)
    );

    // 2. SEC-P12-01: Read-only config directory causes transactional rollback (in-memory mode unchanged)
    let ro_cfg_dir = dir.path().join("ro_etc");
    let inc_dir = dir.path().join("incidents");
    let sock_dir = dir.path().join("run");
    fs::create_dir_all(&ro_cfg_dir).unwrap();
    fs::create_dir_all(&inc_dir).unwrap();
    fs::create_dir_all(&sock_dir).unwrap();
    fs::set_permissions(&inc_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let ro_cfg = ro_cfg_dir.join("cyrowall.toml");
    fs::write(
        &ro_cfg,
        format!(
            "schema_version = 1\nmode = \"ALERT_ONLY\"\n[canary]\nenabled = false\n[response]\nincident_dir = \"{}\"\n",
            inc_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&ro_cfg, fs::Permissions::from_mode(0o600)).unwrap();
    // Make config directory read-only (simulates ENOSPC / EACCES during persistence)
    fs::set_permissions(&ro_cfg_dir, fs::Permissions::from_mode(0o500)).unwrap();

    let sock_path = sock_dir.join("cyrowalld.sock");
    let _daemon = KillOnDrop(
        Command::new(workspace_bin("cyrowalld"))
            .args([
                "--config",
                ro_cfg.to_str().unwrap(),
                "--socket",
                sock_path.to_str().unwrap(),
                "--serve-ms",
                "10000",
                "--allow-unprivileged-sandbox",
                "--polkit-mode",
                "allow",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cyrowalld"),
    );
    wait_for_socket(&sock_path, Duration::from_secs(3));

    // Attempt mode change -> MUST fail due to unwritable config dir
    let mut_out = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "mode",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "observe",
            "--confirm",
        ])
        .output()
        .unwrap();
    assert!(
        !mut_out.status.success(),
        "mode change on read-only config dir must fail"
    );

    // Verify in-memory mode rolled back and is STILL ALERT_ONLY (not OBSERVE)!
    let status_out = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "status",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_json.contains("\"ALERT_ONLY\""),
        "in-memory mode must stay ALERT_ONLY after failed persist, got: {status_json}"
    );

    // Restore permissions so TempDir cleans up cleanly
    fs::set_permissions(&ro_cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn same_uid_kills_user_agent_while_daemon_ipc_and_ux_flow_continue_unimpaired() {
    ensure_binaries_built();
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let docs_dir = dir.path().join("Documents");
    let inc_dir = dir.path().join("incidents");
    fs::create_dir_all(&docs_dir).unwrap();
    fs::create_dir_all(&inc_dir).unwrap();
    fs::set_permissions(&inc_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let uid = current_effective_uid();
    let cfg_path = dir.path().join("cyrowall.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = 1\nmode = \"ALERT_ONLY\"\n[[protected_roots]]\nlabel = \"Documents\"\npath = \"{}\"\nowner_uid = {uid}\n[canary]\nenabled = false\n[response]\nincident_dir = \"{}\"\n",
            docs_dir.display(),
            inc_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let sock_path = dir.path().join("cyrowalld.sock");
    let _daemon = KillOnDrop(
        Command::new(workspace_bin("cyrowalld"))
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--socket",
                sock_path.to_str().unwrap(),
                "--serve-ms",
                "10000",
                "--allow-unprivileged-sandbox",
                "--polkit-mode",
                "deny",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cyrowalld"),
    );
    wait_for_socket(&sock_path, Duration::from_secs(3));

    // Spawn unprivileged user-session agent, let it register, then simulate same-UID attacker SIGKILL!
    let mut agent = Command::new(workspace_bin("cyrowall-agent"))
        .args([
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "--dry-run",
            "--run-ms",
            "8000",
            "--poll-interval-ms",
            "150",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn cyrowall-agent");
    thread::sleep(Duration::from_millis(250));
    agent.kill().expect("same-UID attacker kills agent");
    let _ = agent.wait();

    // Daemon IPC MUST remain completely alive and responsive after agent is killed!
    let status_out = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "status",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status_out.status.success());

    // Same-UID attacker attempting to turn off protection without polkit MUST be denied & audited!
    let attack_off = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "mode",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
            "off",
            "--confirm",
        ])
        .output()
        .unwrap();
    assert!(
        !attack_off.status.success(),
        "same-UID attacker without polkit must be denied mode off"
    );

    // Verify denial was durably recorded in hash-chained WAL
    let wal_state = IncidentJournal::load_readonly(&inc_dir.join(JOURNAL_FILENAME)).unwrap();
    assert!(
        wal_state.records.iter().any(|r| matches!(
            &r.event,
            IncidentJournalEvent::PolicyChangeAudit {
                authorized: false,
                action,
                ..
            } if action == "ipc_polkit_denied"
        )),
        "unauthorized same-UID IPC mutation must be audited in WAL"
    );
}
