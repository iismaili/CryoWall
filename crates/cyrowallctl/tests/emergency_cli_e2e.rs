//! End-to-end binary tests for `cyrowallctl` daemonless emergency recovery (`emergency-status`,
//! `emergency-resume`), `incident list|show|review`, `disable-protection`, and privilege gates
//! (`ADR-007`, `SR-REC-03..05`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    EvidenceItem, IncidentJournal, OperationMode, ProcessControlOps, ProcessState, ResponseConfig,
    ResponseContext, ResponseController, ResponseDecision, RiskAssessment, RiskLevel, SandboxRoot,
    SelfProcessIdentity, SignalCategory, SignalId, WindowMetricsSnapshot,
};
use cyrowall_events::{AttributionConfidence, NamespaceIsolation, ProcessIdentity};
use cyrowall_platform::LinuxProcessControlOps;
use tempfile::TempDir;

fn tempdir() -> std::io::Result<TempDir> {
    let dir = tempfile::tempdir()?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

struct ChildGuard(Child);

impl ChildGuard {
    fn spawn_sleep() -> Self {
        let bin = if Path::new("/usr/bin/sleep").is_file() {
            "/usr/bin/sleep"
        } else {
            "/bin/sleep"
        };
        Self(
            Command::new(bin)
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn benign sleep child"),
        )
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn cyrowallctl_binary_daemonless_emergency_recovery_and_privilege_gate() {
    let dir = tempdir().unwrap();
    let _sandbox = SandboxRoot::open(dir.path()).unwrap();
    let child = ChildGuard::spawn_sleep();
    let pid = child.pid();
    let ops = LinuxProcessControlOps::new();

    // Wait for exec(sleep)
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(snap) = ops.inspect_live(pid)
            && snap
                .exe_path
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                == Some("sleep")
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let snap = ops.inspect_live(pid).unwrap();
    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let jpath = journal.path().to_path_buf();
    let mut ctrl = ResponseController::new(
        ResponseConfig {
            incident_dir: dir.path().to_path_buf(),
            suspend_opt_in_confirmed: true,
            ..ResponseConfig::default()
        },
        OperationMode::Suspend,
        journal,
        ops,
        SelfProcessIdentity::capture_current(),
    )
    .unwrap();

    let assessment = RiskAssessment {
        score: 96,
        raw_behavioral_score: 96,
        level: RiskLevel::Critical,
        confidence: AttributionConfidence::High,
        action_eligible: true,
        allowlist_anomaly_audit: false,
        telemetry_degraded: false,
        target_process: Some(ProcessIdentity {
            pid: snap.pid,
            uid: snap.uid,
            gid: snap.gid,
            start_time_ticks: Some(snap.start_time_ticks),
            pidfd_verified: true,
            untrusted_comm: snap.untrusted_comm,
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }),
        evidence: vec![EvidenceItem {
            signal: SignalId::CanaryWriteOrDelete,
            category: SignalCategory::Canary,
            raw_value: 1,
            points: 50,
            summary: "cli e2e test".to_owned(),
        }],
        metrics: WindowMetricsSnapshot::default(),
    };

    let inc_id = match ctrl.handle_assessment(
        &assessment,
        &ResponseContext {
            protected_root_label: "SyntheticDocs".to_owned(),
            affected_file_count: 2,
            first_suspicious_event_ns: Some(0),
            sample_paths_root_only: vec!["/tmp/secret/path/file.docx".to_owned()],
            group_label: None,
        },
        None,
        1_700_000_100_000,
        10_000,
    ) {
        ResponseDecision::Suspended { incident_id, .. } => incident_id,
        other => panic!("expected Suspended, got {other:?}"),
    };

    // Drop controller: daemon is completely offline!
    drop(ctrl);

    // Wait until kernel reflects State: T
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        if ops
            .inspect_live(pid)
            .is_some_and(|s| s.state == ProcessState::Stopped)
        {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    let ctl = env!("CARGO_BIN_EXE_cyrowallctl");

    // 1. Unprivileged call without sandbox override fails with CYROWALL-E3001 (unless running as root).
    if ops.current_euid() != 0 {
        let out_denied = Command::new(ctl)
            .args(["emergency-status", "--journal"])
            .arg(&jpath)
            .output()
            .unwrap();
        assert!(!out_denied.status.success());
        let stderr = String::from_utf8_lossy(&out_denied.stderr);
        assert!(stderr.contains("CYROWALL-E3001"), "stderr was: {stderr}");
    }

    // 2. `incident list` returns redacted view (zero full paths!).
    let out_list = Command::new(ctl)
        .args(["incident", "list", "--open-only", "--journal"])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(out_list.status.success());
    let list_stdout = String::from_utf8_lossy(&out_list.stdout);
    assert!(list_stdout.contains(&inc_id));
    assert!(!list_stdout.contains("/tmp/secret/path/file.docx"));

    // 3. `incident show` displays stop ownership and explicit MVP boundary (`terminate_available: false`).
    let out_show = Command::new(ctl)
        .args(["incident", "show", &inc_id, "--journal"])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(out_show.status.success());
    let show_stdout = String::from_utf8_lossy(&out_show.stdout);
    assert!(show_stdout.contains("cyrowall_owned"));
    assert!(show_stdout.contains("\"terminate_available\": false"));

    // 4. `disable-protection` sets OFF, NEVER auto-resumes, lists open process for review!
    let out_disable = Command::new(ctl)
        .args([
            "disable-protection",
            "--allow-unprivileged-sandbox",
            "--journal",
        ])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(out_disable.status.success());
    let disable_stdout = String::from_utf8_lossy(&out_disable.stdout);
    assert!(disable_stdout.contains("\"auto_resumed_count\": 0"));
    assert_eq!(ops.inspect_live(pid).unwrap().state, ProcessState::Stopped);

    // 5. `emergency-status` works completely daemonless!
    let out_status = Command::new(ctl)
        .args([
            "emergency-status",
            "--allow-unprivileged-sandbox",
            "--journal",
        ])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(out_status.status.success());
    let status_stdout = String::from_utf8_lossy(&out_status.stdout);
    assert!(status_stdout.contains("\"daemon_required\": false"));
    assert!(status_stdout.contains("\"open_suspended_count\": 1"));

    // 6. `emergency-resume` WITHOUT `--confirm` MUST FAIL!
    let out_no_confirm = Command::new(ctl)
        .args([
            "emergency-resume",
            &inc_id,
            "--allow-unprivileged-sandbox",
            "--journal",
        ])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(!out_no_confirm.status.success());
    assert_eq!(ops.inspect_live(pid).unwrap().state, ProcessState::Stopped);

    // 7. `emergency-resume` WITH `--confirm` resumes the real child via pidfd_send_signal(SIGCONT)!
    let out_resume = Command::new(ctl)
        .args([
            "emergency-resume",
            &inc_id,
            "--confirm",
            "--allow-unprivileged-sandbox",
            "--journal",
        ])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(
        out_resume.status.success(),
        "emergency-resume failed: {}",
        String::from_utf8_lossy(&out_resume.stderr)
    );
    let resume_stdout = String::from_utf8_lossy(&out_resume.stdout);
    assert!(resume_stdout.contains("pidfd_send_signal"));

    let deadline = Instant::now() + Duration::from_secs(1);
    let mut resumed_ok = false;
    while Instant::now() < deadline {
        if ops
            .inspect_live(pid)
            .is_some_and(|s| s.state.is_active_execution())
        {
            resumed_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(resumed_ok, "child process should have resumed");

    // 8. `incident review` appends audited manual review record cleanly.
    let out_review = Command::new(ctl)
        .args([
            "incident",
            "review",
            &inc_id,
            "--decision",
            "terminate-disabled",
            "--note",
            "checked MVP boundary",
            "--allow-unprivileged-sandbox",
            "--journal",
        ])
        .arg(&jpath)
        .output()
        .unwrap();
    assert!(out_review.status.success());
    let review_stdout = String::from_utf8_lossy(&out_review.stdout);
    assert!(review_stdout.contains("Terminate (SIGKILL/SIGTERM) is disabled in MVP"));
}
