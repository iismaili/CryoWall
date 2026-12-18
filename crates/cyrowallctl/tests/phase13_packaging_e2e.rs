#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 13 packaging, service lifecycle, systemd `sd_notify`, agent-absent resilience,
//! no-inbound-network socket audit, pre-upgrade/pre-uninstall suspended-incident warning,
//! and explicit-confirmation data purge E2E tests (`13-PAKETLEME/TODO.md`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    IncidentJournal, IncidentJournalEvent, JOURNAL_FILENAME, PersistedProcessIdentity,
    ProcessState, RiskLevel, SignalMechanism, SignalOutcome,
};
use cyrowall_events::AttributionConfidence;
use cyrowall_platform::{audit_process_inet_sockets, current_effective_uid};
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

fn write_open_suspended_incident(inc_dir: &Path, incident_id: &str) -> PathBuf {
    let uid = current_effective_uid();
    let mut journal = IncidentJournal::open_in_dir(inc_dir, 10).unwrap();
    let target = PersistedProcessIdentity {
        pid: 424242,
        start_time_ticks: 987_654,
        uid,
        gid: uid,
        untrusted_comm: "synthetic_enc".to_owned(),
        exe_path_root_only: Some(PathBuf::from("/usr/bin/synthetic-encryptor")),
        exe_sha256: Some("a".repeat(64)),
        exe_deleted: false,
        exe_memfd: false,
        cgroup_path: None,
        systemd_unit: None,
    };
    journal
        .append(
            incident_id.to_owned(),
            1_765_000_000_000,
            100,
            IncidentJournalEvent::SuspendIntent {
                target,
                cyrowall_action: "SIGSTOP".to_owned(),
                risk_score: 95,
                risk_level: RiskLevel::Critical,
                confidence: AttributionConfidence::High,
                protected_root_label: "PersonalDocs".to_owned(),
                affected_file_count: 10,
                evidence: Vec::new(),
                sample_paths_root_only: vec!["/tmp/synthetic/doc1.pdf".to_owned()],
                attribution_root_only: None,
                lineage_context: Vec::new(),
                pre_existing_stop_detected: false,
                fan_out_active_peers: 0,
            },
        )
        .unwrap();
    journal
        .append(
            incident_id.to_owned(),
            1_765_000_000_010,
            110,
            IncidentJournalEvent::SuspendOutcome {
                signal_outcome: SignalOutcome::Delivered {
                    mechanism: SignalMechanism::PidfdSendSignal,
                },
                observed_state_after: Some(ProcessState::Stopped),
                stop_latency_ns: Some(25_000),
                files_lost_before_stop: 3,
            },
        )
        .unwrap();
    inc_dir.join(JOURNAL_FILENAME)
}

#[test]
fn daemon_runs_without_agent_emits_sd_notify_and_opens_zero_inet_sockets() {
    ensure_binaries_built();
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let inc_dir = dir.path().join("incidents");
    let docs_dir = dir.path().join("SecretUserDocs");
    fs::create_dir_all(&inc_dir).unwrap();
    fs::create_dir_all(&docs_dir).unwrap();
    fs::set_permissions(&inc_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let uid = current_effective_uid();
    let cfg_path = dir.path().join("cyrowall.toml");
    let cfg_toml = format!(
        r#"
schema_version = 1
mode = "ALERT_ONLY"
log_format = "json"

[[protected_roots]]
label = "PersonalDocs"
path = "{}"
owner_uid = {uid}

[response]
incident_dir = "{}"
"#,
        docs_dir.display(),
        inc_dir.display()
    );
    fs::write(&cfg_path, cfg_toml).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    let notify_sock = dir.path().join("sd_notify.sock");
    let notify_rx = UnixDatagram::bind(&notify_sock).unwrap();
    notify_rx
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();

    let ipc_sock = dir.path().join("cyrowalld.sock");

    // Start cyrowalld in --daemon mode WITHOUT cyrowall-agent running!
    let mut daemon = KillOnDrop(
        Command::new(workspace_bin("cyrowalld"))
            .args([
                "--daemon",
                "--config",
                cfg_path.to_str().unwrap(),
                "--socket",
                ipc_sock.to_str().unwrap(),
                "--allow-unprivileged-sandbox",
                "--polkit-mode",
                "allow",
            ])
            .env("NOTIFY_SOCKET", &notify_sock)
            .env("WATCHDOG_USEC", "400000") // 200ms watchdog ping interval
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cyrowalld --daemon"),
    );

    wait_for_socket(&ipc_sock, Duration::from_secs(5));

    // 1. Verify READY=1 and WATCHDOG=1 notifications arrived over AF_UNIX datagram socket
    let mut buf = [0u8; 512];
    let n1 = notify_rx.recv(&mut buf).expect("receive READY=1");
    let ready_msg = String::from_utf8_lossy(&buf[..n1]);
    assert!(
        ready_msg.contains("READY=1"),
        "expected READY=1 from cyrowalld --daemon, got: {ready_msg}"
    );
    let n2 = notify_rx.recv(&mut buf).expect("receive WATCHDOG=1");
    let wd_msg = String::from_utf8_lossy(&buf[..n2]);
    assert!(
        wd_msg.contains("WATCHDOG=1"),
        "expected WATCHDOG=1 heartbeat, got: {wd_msg}"
    );

    // 2. Verify ZERO AF_INET / AF_INET6 sockets are held by live cyrowalld (`README §4 #19`)
    let daemon_pid = daemon.0.id();
    let net_audit = audit_process_inet_sockets(daemon_pid).expect("audit cyrowalld sockets");
    assert_eq!(
        net_audit.listening_inet_sockets, 0,
        "cyrowalld must NEVER open an inbound network listener"
    );
    assert_eq!(net_audit.inet_tcp_sockets, 0);
    assert_eq!(net_audit.inet_udp_sockets, 0);

    // 3. Verify health-check passes cleanly WITHOUT cyrowall-agent running!
    let hc = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "health-check",
            "--config",
            cfg_path.to_str().unwrap(),
            "--journal",
            inc_dir.join(JOURNAL_FILENAME).to_str().unwrap(),
            "--socket",
            ipc_sock.to_str().unwrap(),
            "--require-daemon",
            "--json",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run health-check");
    assert!(
        hc.status.success(),
        "health-check must pass without cyrowall-agent; stderr={}",
        String::from_utf8_lossy(&hc.stderr)
    );
    let hc_json: serde_json::Value = serde_json::from_slice(&hc.stdout).unwrap();
    assert_eq!(hc_json["status"], "healthy");
    assert_eq!(hc_json["daemon_ipc"]["reachable"], true);
    assert_eq!(hc_json["daemon_ipc"]["agent_connected"], false);
    assert_eq!(
        hc_json["security_invariants"]["self_updater_enabled"],
        false
    );
    assert_eq!(
        hc_json["security_invariants"]["inbound_network_listener"],
        false
    );

    // 4. Verify `diagnose --json` is strictly redacted (NEVER leaks `SecretUserDocs` raw path)
    let diag = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "diagnose",
            "--config",
            cfg_path.to_str().unwrap(),
            "--journal",
            inc_dir.join(JOURNAL_FILENAME).to_str().unwrap(),
            "--socket",
            ipc_sock.to_str().unwrap(),
            "--json",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run diagnose");
    assert!(diag.status.success());
    let diag_str = String::from_utf8_lossy(&diag.stdout);
    assert!(
        !diag_str.contains("SecretUserDocs"),
        "diagnose output must NEVER leak raw protected directory path!"
    );
    let diag_json: serde_json::Value = serde_json::from_str(&diag_str).unwrap();
    assert_eq!(diag_json["redacted"], true);
    assert_eq!(
        diag_json["security_posture"]["self_updater"],
        "disabled_by_design"
    );
    assert_eq!(
        diag_json["security_posture"]["inbound_network_listener"],
        "none_af_unix_only"
    );
    assert_eq!(
        diag_json["config_summary"]["protected_root_labels"][0],
        "PersonalDocs"
    );

    // 5. Also verify live cyrowall-agent opens ZERO inet sockets while polling cyrowalld
    let agent = KillOnDrop(
        Command::new(workspace_bin("cyrowall-agent"))
            .args([
                "--socket",
                ipc_sock.to_str().unwrap(),
                "--poll-interval-ms",
                "100",
                "--run-ms",
                "2000",
                "--dry-run",
                "--allow-unprivileged-sandbox",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cyrowall-agent"),
    );
    thread::sleep(Duration::from_millis(150));
    let agent_net = audit_process_inet_sockets(agent.0.id()).expect("audit cyrowall-agent sockets");
    assert_eq!(agent_net.listening_inet_sockets, 0);
    assert_eq!(agent_net.inet_tcp_sockets, 0);
    assert_eq!(agent_net.inet_udp_sockets, 0);
    drop(agent);

    // 6. Send SIGTERM to cyrowalld --daemon and confirm graceful STOPPING=1 & exit 0
    let kill_status = Command::new("/usr/bin/kill")
        .args(["-TERM", &daemon_pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());
    let exit = daemon.0.wait().expect("wait daemon exit");
    assert!(
        exit.success(),
        "cyrowalld --daemon should exit 0 on SIGTERM"
    );

    // Drain datagrams until STOPPING=1 is observed
    let mut saw_stopping = false;
    for _ in 0..8 {
        match notify_rx.recv(&mut buf) {
            Ok(n) => {
                if String::from_utf8_lossy(&buf[..n]).contains("STOPPING=1") {
                    saw_stopping = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(saw_stopping, "expected STOPPING=1 notification on SIGTERM");
}

#[test]
fn pre_upgrade_pre_uninstall_post_restart_and_purge_protect_open_suspended_incidents() {
    ensure_binaries_built();
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    let cfg_dir = dir.path().join("etc_cyrowall");
    let state_dir = dir.path().join("var_lib_cyrowall");
    let inc_dir = state_dir.join("incidents");
    let log_dir = dir.path().join("var_log_cyrowall");
    let snap_dir = dir.path().join("cyrowall_snapshots");
    let user_docs = dir.path().join("UserDocuments");
    for d in [&cfg_dir, &inc_dir, &log_dir, &snap_dir, &user_docs] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(user_docs.join("important.txt"), "user-data-must-survive").unwrap();
    fs::write(snap_dir.join("snap_meta.json"), "{}").unwrap();
    fs::write(log_dir.join("audit.log"), "{}").unwrap();

    let cfg_path = cfg_dir.join("cyrowall.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = 1\nmode = \"ALERT_ONLY\"\n[response]\nincident_dir = \"{}\"\n",
            inc_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Seed an open SUSPENDED incident in the hash-chained journal
    let journal_path = write_open_suspended_incident(&inc_dir, "inc-p13-open-01");

    // 1. Pre-upgrade check (daemon offline!) must surface warning & incident ID
    let pre_upg = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "health-check",
            "--config",
            cfg_path.to_str().unwrap(),
            "--journal",
            journal_path.to_str().unwrap(),
            "--socket",
            dir.path().join("absent.sock").to_str().unwrap(),
            "--pre-lifecycle",
            "upgrade",
            "--json",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run pre-upgrade health-check");
    assert!(pre_upg.status.success());
    let upg_json: serde_json::Value = serde_json::from_slice(&pre_upg.stdout).unwrap();
    assert_eq!(upg_json["status"], "attention_suspended_incidents");
    assert_eq!(upg_json["journal"]["open_suspended_count"], 1);
    assert_eq!(
        upg_json["journal"]["open_suspended_ids"][0],
        "inc-p13-open-01"
    );
    assert!(
        upg_json["warnings"][0]
            .as_str()
            .unwrap()
            .contains("pre-upgrade")
    );

    // 2. Pre-uninstall with --fail-on-suspended must return non-zero and warn
    let pre_uninst = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "health-check",
            "--config",
            cfg_path.to_str().unwrap(),
            "--journal",
            journal_path.to_str().unwrap(),
            "--socket",
            dir.path().join("absent.sock").to_str().unwrap(),
            "--pre-lifecycle",
            "uninstall",
            "--fail-on-suspended",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run pre-uninstall health-check");
    assert!(!pre_uninst.status.success());
    let stderr_txt = String::from_utf8_lossy(&pre_uninst.stderr);
    assert!(stderr_txt.contains("pre-uninstall"));

    // 3. Restarting cyrowalld with open suspended incident must surface restart_recovery_pending=true
    let ipc_sock = dir.path().join("restarted.sock");
    let _daemon = KillOnDrop(
        Command::new(workspace_bin("cyrowalld"))
            .args([
                "--daemon",
                "--config",
                cfg_path.to_str().unwrap(),
                "--socket",
                ipc_sock.to_str().unwrap(),
                "--allow-unprivileged-sandbox",
                "--polkit-mode",
                "allow",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn restarted cyrowalld"),
    );
    wait_for_socket(&ipc_sock, Duration::from_secs(5));

    let post_restart = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "health-check",
            "--config",
            cfg_path.to_str().unwrap(),
            "--journal",
            journal_path.to_str().unwrap(),
            "--socket",
            ipc_sock.to_str().unwrap(),
            "--post-restart",
            "--require-daemon",
            "--json",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run post-restart health-check");
    assert!(post_restart.status.success());
    let pr_json: serde_json::Value = serde_json::from_slice(&post_restart.stdout).unwrap();
    assert_eq!(pr_json["status"], "attention_suspended_incidents");
    assert_eq!(pr_json["daemon_ipc"]["restart_recovery_pending"], true);
    assert_eq!(pr_json["daemon_ipc"]["open_suspended_count"], 1);

    // 4. `purge-data --confirm-purge-state` MUST REFUSE while open suspended incident exists!
    let blocked_purge = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "purge-data",
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--log-dir",
            log_dir.to_str().unwrap(),
            "--snapshot-dir",
            snap_dir.to_str().unwrap(),
            "--confirm-purge-state",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run blocked purge-data");
    assert!(
        !blocked_purge.status.success(),
        "purge-data must refuse to delete journal while open SUSPENDED incident exists"
    );
    assert!(cfg_dir.exists() && state_dir.exists() && log_dir.exists() && snap_dir.exists());

    // 5. With explicit `--force-with-suspended --confirm-purge-state`: removes state/config/logs
    //    but STILL PRESERVES snapshots and user documents!
    let state_purge = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "purge-data",
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--log-dir",
            log_dir.to_str().unwrap(),
            "--snapshot-dir",
            snap_dir.to_str().unwrap(),
            "--confirm-purge-state",
            "--force-with-suspended",
            "--json",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run state-only purge-data");
    assert!(
        state_purge.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&state_purge.stderr)
    );
    assert!(!cfg_dir.exists());
    assert!(!state_dir.exists());
    assert!(!log_dir.exists());
    assert!(
        snap_dir.exists(),
        "snapshots MUST remain preserved without separate --include-snapshots --confirm-purge-snapshots"
    );
    assert!(
        user_docs.join("important.txt").is_file(),
        "user personal documents must NEVER be deleted"
    );

    // 6. Separate explicit snapshot confirmation removes snapshots only
    let snap_purge = Command::new(env!("CARGO_BIN_EXE_cyrowallctl"))
        .args([
            "purge-data",
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--log-dir",
            log_dir.to_str().unwrap(),
            "--snapshot-dir",
            snap_dir.to_str().unwrap(),
            "--include-snapshots",
            "--confirm-purge-snapshots",
            "--json",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run snapshot purge-data");
    assert!(snap_purge.status.success());
    assert!(!snap_dir.exists());
    assert!(user_docs.join("important.txt").is_file());
}
