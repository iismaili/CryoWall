//! Live Linux `pidfd_open(2)` + `pidfd_send_signal(2)` + fallback + self-`SIGCONT` evasion
//! + daemonless `cyrowallctl emergency-status` / `emergency-resume` integration tests (`Faz 07`).
//!
//! Safety: spawns ONLY benign local `/usr/bin/sleep` (or `/bin/sleep`) child processes owned by
//! the test runner UID, writes incident journals strictly inside an isolated `tempfile::tempdir()`
//! sandbox, and always reaps child processes on exit. Zero host files are modified.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    EvidenceItem, IncidentJournal, IncidentStatus, OperationMode, ProcessControlOps, ProcessState,
    ResponseConfig, ResponseContext, ResponseController, ResponseDecision, ResumeExecutionRequest,
    ReversibleSignal, RiskAssessment, RiskLevel, SandboxRoot, SelfProcessIdentity, SignalCategory,
    SignalId, SignalMechanism, StopOwnership, WindowMetricsSnapshot,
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
        let child = Command::new(bin)
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn benign sleep child");
        Self(child)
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

fn wait_for_state(
    ops: &LinuxProcessControlOps,
    pid: u32,
    predicate: impl Fn(ProcessState) -> bool,
    timeout: Duration,
) -> Option<ProcessState> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snap) = ops.inspect_live(pid)
            && predicate(snap.state)
        {
            return Some(snap.state);
        }
        thread::sleep(Duration::from_millis(5));
    }
    ops.inspect_live(pid).map(|s| s.state)
}

fn build_assessment_for_live(ops: &LinuxProcessControlOps, pid: u32) -> RiskAssessment {
    let snap = ops.inspect_live(pid).expect("inspect live child");
    RiskAssessment {
        score: 95,
        raw_behavioral_score: 95,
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
            summary: "synthetic live pidfd test".to_owned(),
        }],
        metrics: WindowMetricsSnapshot {
            distinct_files: 5,
            canary_write_ops: 1,
            ..WindowMetricsSnapshot::default()
        },
    }
}

#[test]
fn live_pidfd_suspend_evasion_resuspend_and_fallback_resume() {
    let dir = tempdir().unwrap();
    let _sandbox = SandboxRoot::open(dir.path()).unwrap();
    let child = ChildGuard::spawn_sleep();
    let pid = child.pid();

    let ops = LinuxProcessControlOps::new();
    assert!(
        ops.pidfd_supported(),
        "Linux 5.3+ kernel should support pidfd"
    );
    // Wait until child has exec'd sleep (exe is sleep, not test binary)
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

    let cfg = ResponseConfig {
        incident_dir: dir.path().to_path_buf(),
        suspend_opt_in_confirmed: true,
        evasion_poll_interval_ms: 50,
        max_re_suspend_attempts: 2,
        ..ResponseConfig::default()
    };
    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        cfg,
        OperationMode::Suspend,
        journal,
        ops,
        SelfProcessIdentity::capture_current(),
    )
    .unwrap();

    // 1. Live verified pidfd_send_signal(SIGSTOP)
    let assessment = build_assessment_for_live(&ops, pid);
    let dec = ctrl.handle_assessment(
        &assessment,
        &ResponseContext {
            protected_root_label: "SyntheticDocs".to_owned(),
            affected_file_count: 5,
            first_suspicious_event_ns: Some(1_000),
            sample_paths_root_only: vec!["dummy_1.txt".to_owned()],
            group_label: None,
        },
        None,
        1_700_000_000_000,
        500_000,
    );

    let inc_id = match dec {
        ResponseDecision::Suspended {
            incident_id,
            mechanism,
            ..
        } => {
            assert_eq!(mechanism, SignalMechanism::PidfdSendSignal);
            incident_id
        }
        other => panic!("expected live Suspended, got {other:?}"),
    };

    let stopped = wait_for_state(
        &ops,
        pid,
        |s| s == ProcessState::Stopped,
        Duration::from_secs(1),
    );
    assert_eq!(stopped, Some(ProcessState::Stopped));

    // 2. Live T-07 same-UID self-SIGCONT evasion simulation:
    //    Send SIGCONT directly to the child outside CyroWall!
    let target_snap = ops.inspect_live(pid).unwrap();
    let verified = cyrowall_core::VerifiedSignalTarget {
        pid,
        uid: target_snap.uid,
        start_time_ticks: target_snap.start_time_ticks,
        exe_path: target_snap.exe_path.clone(),
        exe_deleted: target_snap.exe_deleted,
        exe_memfd: target_snap.exe_memfd,
    };
    let external_cont = ops.send_signal_verified(&verified, ReversibleSignal::SigCont);
    assert!(external_cont.is_delivered());

    let active = wait_for_state(
        &ops,
        pid,
        ProcessState::is_active_execution,
        Duration::from_secs(1),
    );
    assert!(active.is_some_and(ProcessState::is_active_execution));

    // Poll evasion monitor -> detects SELF_SIGCONT_EVASION and re-suspends via SIGSTOP!
    let evasions = ctrl.poll_suspended_evasion(1_700_000_001_000, 200_000_000);
    assert_eq!(evasions.len(), 1);
    assert_eq!(evasions[0].incident_id, inc_id);
    assert_eq!(evasions[0].re_suspend_attempt, 1);

    let re_stopped = wait_for_state(
        &ops,
        pid,
        |s| s == ProcessState::Stopped,
        Duration::from_secs(1),
    );
    assert_eq!(re_stopped, Some(ProcessState::Stopped));

    // 3. Verified fallback mechanism test (`FallbackKillVerified`): resume child via forced fallback!
    let fallback_ops = LinuxProcessControlOps::with_forced_fallback();
    assert!(!fallback_ops.pidfd_supported());
    let res = cyrowall_core::execute_verified_resume(
        ctrl.journal_mut(),
        &inc_id,
        &fallback_ops,
        ResumeExecutionRequest {
            actor_uid: fallback_ops.current_euid(),
            via_emergency_cli: false,
            user_confirmed: true,
            confirm_ambiguous: false,
            wall_time_ms: 1_700_000_002_000,
            monotonic_ns: 400_000_000,
        },
    )
    .expect("verified fallback SIGCONT succeeds");
    assert_eq!(res.ownership, StopOwnership::CyroWallOwned);
    assert_eq!(
        res.signal_outcome,
        cyrowall_core::SignalOutcome::Delivered {
            mechanism: SignalMechanism::FallbackKillVerified
        }
    );

    let resumed_state = wait_for_state(
        &ops,
        pid,
        ProcessState::is_active_execution,
        Duration::from_secs(1),
    );
    assert!(resumed_state.is_some_and(ProcessState::is_active_execution));
}

#[test]
fn daemonless_emergency_status_and_resume_work_after_controller_dropped() {
    let dir = tempdir().unwrap();
    let _sandbox = SandboxRoot::open(dir.path()).unwrap();
    let child = ChildGuard::spawn_sleep();
    let pid = child.pid();
    let ops = LinuxProcessControlOps::new();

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

    let journal_path = {
        let cfg = ResponseConfig {
            incident_dir: dir.path().to_path_buf(),
            suspend_opt_in_confirmed: true,
            ..ResponseConfig::default()
        };
        let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
        let jpath = journal.path().to_path_buf();
        let mut ctrl = ResponseController::new(
            cfg,
            OperationMode::Suspend,
            journal,
            ops,
            SelfProcessIdentity::capture_current(),
        )
        .unwrap();

        let dec = ctrl.handle_assessment(
            &build_assessment_for_live(&ops, pid),
            &ResponseContext {
                protected_root_label: "SyntheticDocs".to_owned(),
                affected_file_count: 3,
                first_suspicious_event_ns: Some(0),
                sample_paths_root_only: vec!["x.txt".to_owned()],
                group_label: None,
            },
            None,
            1_700_000_050_000,
            100_000,
        );
        assert!(matches!(dec, ResponseDecision::Suspended { .. }));
        // Drop `ResponseController` here to simulate complete daemon crash / unavailability!
        jpath
    };

    let stopped = wait_for_state(
        &ops,
        pid,
        |s| s == ProcessState::Stopped,
        Duration::from_secs(1),
    );
    assert_eq!(stopped, Some(ProcessState::Stopped));

    // Daemonless emergency-status works with zero running daemon!
    let status = cyrowall_core::evaluate_emergency_status(&journal_path, &ops).unwrap();
    assert!(status.journal_verified);
    assert!(!status.daemon_required);
    assert_eq!(status.open_suspended_count, 1);
    assert_eq!(
        status.open_incidents[0].ownership,
        StopOwnership::CyroWallOwned
    );
    let inc_id = status.open_incidents[0].incident_id.clone();

    // Daemonless emergency-resume resumes the real child and writes RESUMED_EMERGENCY to hash chain!
    let mut store = IncidentJournal::open_file(journal_path.clone(), 10 * 1024 * 1024).unwrap();
    let res = cyrowall_core::execute_verified_resume(
        &mut store,
        &inc_id,
        &ops,
        ResumeExecutionRequest {
            actor_uid: ops.current_euid(),
            via_emergency_cli: true,
            user_confirmed: true,
            confirm_ambiguous: false,
            wall_time_ms: 1_700_000_060_000,
            monotonic_ns: 200_000,
        },
    )
    .unwrap();
    assert!(res.signal_outcome.is_delivered());

    let resumed = wait_for_state(
        &ops,
        pid,
        ProcessState::is_active_execution,
        Duration::from_secs(1),
    );
    assert!(resumed.is_some_and(ProcessState::is_active_execution));

    let verified_after = IncidentJournal::load_readonly(&journal_path).unwrap();
    assert_eq!(
        verified_after.incidents.get(&inc_id).unwrap().status,
        IncidentStatus::ResumedEmergency
    );
    assert!(verified_after.open_suspended_incidents().is_empty());
}
