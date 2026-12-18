#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end UX, local IPC, polkit denial, `cyrowall-agent` notification relay, false-positive /
//! allowlist flow, sensitive audit, offline emergency recovery, and PII-free `export-report` tests
//! (`Faz 10`, `ADR-003`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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
                    .args(["build", "--quiet", "-p", bin, "--bin", bin])
                    .status()
                    .expect("build companion binary");
                assert!(status.success(), "failed to build {bin}");
            }
        }
    });
}

fn seed_sandbox_env() -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let docs_dir = dir.path().join("Documents");
    let pics_dir = dir.path().join("Pictures");
    let inc_dir = dir.path().join("incidents");
    fs::create_dir_all(&docs_dir).expect("mkdir docs");
    fs::create_dir_all(&pics_dir).expect("mkdir pics");
    fs::create_dir_all(&inc_dir).expect("mkdir inc");
    fs::set_permissions(&inc_dir, fs::Permissions::from_mode(0o700)).expect("chmod inc");

    let cfg_path = dir.path().join("cyrowall.toml");
    let uid = current_effective_uid();
    let toml = format!(
        r#"
schema_version = 1
mode = "ALERT_ONLY"

[[protected_roots]]
label = "Documents"
path = "{}"
owner_uid = {uid}

[canary]
enabled = false

[response]
incident_dir = "{}"
"#,
        docs_dir.display(),
        inc_dir.display()
    );
    fs::write(&cfg_path, toml).expect("write config");
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).expect("chmod cfg");

    let journal_path = inc_dir.join(JOURNAL_FILENAME);
    let mut journal = IncidentJournal::open_file(journal_path.clone(), 5 * 1024 * 1024).unwrap();
    journal
        .append(
            "inc-ux-1".to_owned(),
            1_765_000_000_000,
            1_000,
            IncidentJournalEvent::SuspendIntent {
                target: PersistedProcessIdentity {
                    pid: 99_999,
                    start_time_ticks: 123_456,
                    uid,
                    gid: uid,
                    untrusted_comm: "borg<script>".to_owned(),
                    exe_path_root_only: Some(PathBuf::from("/usr/bin/borg")),
                    exe_sha256: Some("b".repeat(64)),
                    exe_deleted: false,
                    exe_memfd: false,
                    cgroup_path: None,
                    systemd_unit: Some("backup.service".to_owned()),
                },
                cyrowall_action: "SIGSTOP".to_owned(),
                risk_score: 88,
                risk_level: RiskLevel::Critical,
                confidence: AttributionConfidence::High,
                protected_root_label: "Documents".to_owned(),
                affected_file_count: 19,
                evidence: Vec::new(),
                sample_paths_root_only: vec![
                    "/home/alice/Documents/secret_salary_2026.ods".to_owned(),
                ],
                attribution_root_only: None,
                lineage_context: Vec::new(),
                pre_existing_stop_detected: false,
                fan_out_active_peers: 0,
            },
        )
        .unwrap();
    journal
        .append(
            "inc-ux-1".to_owned(),
            1_765_000_000_050,
            1_050,
            IncidentJournalEvent::SuspendOutcome {
                signal_outcome: SignalOutcome::Delivered {
                    mechanism: SignalMechanism::PidfdSendSignal,
                },
                observed_state_after: Some(ProcessState::Stopped),
                stop_latency_ns: Some(2_000_000),
                files_lost_before_stop: 2,
            },
        )
        .unwrap();

    let sock_path = dir.path().join("cyrowalld.sock");
    (dir, cfg_path, journal_path, sock_path, pics_dir)
}

fn wait_for_socket(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() {
            thread::sleep(Duration::from_millis(30));
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("cyrowalld socket did not appear at {}", sock.display());
}

#[test]
fn full_ipc_cli_and_agent_ux_flow_with_redaction_and_offline_recovery() {
    ensure_binaries_built();
    let (_dir, cfg_path, journal_path, sock_path, pics_dir) = seed_sandbox_env();
    let cyrowallctl = env!("CARGO_BIN_EXE_cyrowallctl");
    let cyrowalld = workspace_bin("cyrowalld");
    let cyrowall_agent = workspace_bin("cyrowall-agent");

    let mut daemon = Command::new(&cyrowalld)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--serve-ms",
            "4000",
            "--allow-unprivileged-sandbox",
            "--polkit-mode",
            "allow",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn cyrowalld");
    wait_for_socket(&sock_path);

    // 1. `cyrowallctl status` in Turkish shows mode, protected scope, open suspended, and recovery guidance.
    let status_out = Command::new(cyrowallctl)
        .args([
            "status",
            "--socket",
            sock_path.to_str().unwrap(),
            "--lang",
            "tr",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("status");
    assert!(
        status_out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_txt = String::from_utf8_lossy(&status_out.stdout);
    assert!(status_txt.contains("ALERT_ONLY"));
    assert!(status_txt.contains("Documents"));
    assert!(status_txt.contains("Askıda süreçler: 1"));
    assert!(status_txt.contains("emergency-status"));
    assert!(!status_txt.contains("secret_salary_2026.ods"));

    // 2. `cyrowallctl protect` refuses without `--confirm` and succeeds with `--confirm`.
    let no_confirm = Command::new(cyrowallctl)
        .args([
            "protect",
            pics_dir.to_str().unwrap(),
            "--label",
            "Pictures",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("protect without confirm");
    assert!(!no_confirm.status.success());

    let ok_protect = Command::new(cyrowallctl)
        .args([
            "protect",
            pics_dir.to_str().unwrap(),
            "--label",
            "Pictures",
            "--socket",
            sock_path.to_str().unwrap(),
            "--confirm",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("protect with confirm");
    assert!(
        ok_protect.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_protect.stderr)
    );

    // 3. `cyrowallctl events` and `incident show --socket` show confidence & zero sensitive paths.
    let events_out = Command::new(cyrowallctl)
        .args([
            "events",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("events");
    assert!(events_out.status.success());
    let events_txt = String::from_utf8_lossy(&events_out.stdout);
    assert!(events_txt.contains("inc-ux-1"));
    assert!(!events_txt.contains("secret_salary_2026.ods"));

    let show_ipc = Command::new(cyrowallctl)
        .args([
            "incident",
            "show",
            "inc-ux-1",
            "--socket",
            sock_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("incident show ipc");
    assert!(show_ipc.status.success());
    let show_txt = String::from_utf8_lossy(&show_ipc.stdout);
    assert!(show_txt.contains("inc-ux-1"));
    assert!(show_txt.contains("\"allowlist_suggestion_eligible\": true"));
    assert!(!show_txt.contains("secret_salary_2026.ods"));
    assert!(!show_txt.contains("/home/alice"));

    // 4. `cyrowall-agent --once --dry-run --lang tr` receives redacted notification and escapes markup!
    let agent_out = Command::new(&cyrowall_agent)
        .args([
            "--socket",
            sock_path.to_str().unwrap(),
            "--once",
            "--dry-run",
            "--lang",
            "tr",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("run cyrowall-agent");
    assert!(
        agent_out.status.success(),
        "{}",
        String::from_utf8_lossy(&agent_out.stderr)
    );
    let agent_txt = String::from_utf8_lossy(&agent_out.stdout);
    assert!(agent_txt.contains("[KRİTİK]"));
    assert!(agent_txt.contains("borg&lt;script&gt;"));
    assert!(agent_txt.contains("cyrowallctl resume inc-ux-1 --confirm"));
    assert!(!agent_txt.contains("secret_salary_2026.ods"));
    assert!(!agent_txt.contains("/home/alice"));

    // 5. `cyrowallctl mode suspend` refuses without `--confirm-suspend-risk` and succeeds with both flags.
    let mode_no_risk = Command::new(cyrowallctl)
        .args([
            "mode",
            "suspend",
            "--socket",
            sock_path.to_str().unwrap(),
            "--confirm",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("mode no risk");
    assert!(!mode_no_risk.status.success());

    let mode_ok = Command::new(cyrowallctl)
        .args([
            "mode",
            "suspend",
            "--socket",
            sock_path.to_str().unwrap(),
            "--confirm",
            "--confirm-suspend-risk",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("mode ok");
    assert!(
        mode_ok.status.success(),
        "{}",
        String::from_utf8_lossy(&mode_ok.stderr)
    );

    // 6. `cyrowallctl unprotect Pictures --confirm` succeeds.
    let unprotect_ok = Command::new(cyrowallctl)
        .args([
            "unprotect",
            "Pictures",
            "--socket",
            sock_path.to_str().unwrap(),
            "--confirm",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("unprotect");
    assert!(unprotect_ok.status.success());

    // Stop daemon and verify offline CLI recovery path works with daemon AND agent both down!
    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = fs::remove_file(&sock_path);

    let offline_status = Command::new(cyrowallctl)
        .args([
            "status",
            "--socket",
            sock_path.to_str().unwrap(),
            "--lang",
            "tr",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("offline status");
    assert!(!offline_status.status.success());
    let offline_err = String::from_utf8_lossy(&offline_status.stderr);
    assert!(offline_err.contains("sudo cyrowallctl emergency-status"));

    // 7. Daemonless `emergency-status` works cleanly when daemon & agent are closed.
    let emerg = Command::new(cyrowallctl)
        .args([
            "emergency-status",
            "--journal",
            journal_path.to_str().unwrap(),
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("emergency-status");
    assert!(emerg.status.success());
    assert!(String::from_utf8_lossy(&emerg.stdout).contains("inc-ux-1"));

    // 8. `incident show --sensitive` audits access in hash-chained journal; default hides paths.
    let show_default = Command::new(cyrowallctl)
        .args([
            "incident",
            "show",
            "inc-ux-1",
            "--journal",
            journal_path.to_str().unwrap(),
        ])
        .output()
        .expect("show default");
    assert!(show_default.status.success());
    assert!(!String::from_utf8_lossy(&show_default.stdout).contains("secret_salary_2026.ods"));

    let show_sens = Command::new(cyrowallctl)
        .args([
            "incident",
            "show",
            "inc-ux-1",
            "--journal",
            journal_path.to_str().unwrap(),
            "--sensitive",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("show sensitive");
    assert!(show_sens.status.success());
    let sens_txt = String::from_utf8_lossy(&show_sens.stdout);
    assert!(sens_txt.contains("secret_salary_2026.ods"));
    assert!(sens_txt.contains("\"sensitive_access_audited\": true"));

    let verified = IncidentJournal::load_readonly(&journal_path).expect("journal hash chain valid");
    assert!(verified.records.iter().any(|r| matches!(
        r.event,
        IncidentJournalEvent::SensitiveAccessAudit {
            authorized: true,
            ..
        }
    )));

    // 9. `false-positive --propose-allowlist` & `export-report` (zero PII!).
    let fp_out = Command::new(cyrowallctl)
        .args([
            "false-positive",
            "inc-ux-1",
            "--journal",
            journal_path.to_str().unwrap(),
            "--note",
            "weekly backup",
            "--propose-allowlist",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("false-positive");
    assert!(fp_out.status.success());
    assert!(String::from_utf8_lossy(&fp_out.stdout).contains("\"eligibility\": \"eligible\""));

    let exp_out = Command::new(cyrowallctl)
        .args([
            "export-report",
            "--config",
            cfg_path.to_str().unwrap(),
            "--journal",
            journal_path.to_str().unwrap(),
            "--incident",
            "inc-ux-1",
            "--kind",
            "false_positive",
            "--note",
            "saw alert under /home/alice/Documents",
        ])
        .output()
        .expect("export-report");
    assert!(
        exp_out.status.success(),
        "{}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_txt = String::from_utf8_lossy(&exp_out.stdout);
    assert!(exp_txt.contains("\"contains_file_contents\": false"));
    assert!(exp_txt.contains("\"contains_full_paths\": false"));
    assert!(!exp_txt.contains("/home/alice"));
    assert!(!exp_txt.contains("secret_salary_2026.ods"));
    assert!(exp_txt.contains("inc-ux-1"));
}

#[test]
fn unauthorized_polkit_ipc_calls_are_rejected_and_audited() {
    ensure_binaries_built();
    let (_dir, cfg_path, journal_path, sock_path, pics_dir) = seed_sandbox_env();
    let cyrowallctl = env!("CARGO_BIN_EXE_cyrowallctl");
    let cyrowalld = workspace_bin("cyrowalld");

    let mut daemon = Command::new(&cyrowalld)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--serve-ms",
            "3000",
            "--allow-unprivileged-sandbox",
            "--polkit-mode",
            "deny",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn cyrowalld");
    wait_for_socket(&sock_path);

    let denied = Command::new(cyrowallctl)
        .args([
            "protect",
            pics_dir.to_str().unwrap(),
            "--label",
            "Pictures",
            "--socket",
            sock_path.to_str().unwrap(),
            "--confirm",
            "--allow-unprivileged-sandbox",
        ])
        .output()
        .expect("denied protect");
    assert!(!denied.status.success());
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr.contains("CYROWALL-E3001"));

    let _ = daemon.kill();
    let _ = daemon.wait();

    let verified = IncidentJournal::load_readonly(&journal_path).expect("journal valid");
    assert!(verified.records.iter().any(|r| matches!(
        r.event,
        IncidentJournalEvent::PolicyChangeAudit {
            authorized: false,
            ..
        }
    )));
}
