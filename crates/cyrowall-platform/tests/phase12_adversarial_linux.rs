//! Phase 12 live Linux adversarial, race-condition, same-UID attacker, and `/proc` attribution
//! integration tests (`12-SERTLESTIRME-TEST/TODO.md` #6, #7, #8, #18, #19).
//!
//! Safety: spawns ONLY benign local `/usr/bin/sleep`, `/bin/sh`, or `/usr/bin/python3` children
//! owned by the test UID inside an isolated `tempfile::tempdir()` sandbox. Zero host data touched.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    AttributionConfig, EvidenceItem, IncidentJournal, IncidentStatus, OperationMode,
    ProcessControlOps, ProcessState, ResponseConfig, ResponseContext, ResponseController,
    ResponseDecision, ResumeExecutionRequest, ReversibleSignal, RiskAssessment, RiskLevel,
    SandboxRoot, SelfProcessIdentity, SignalCategory, SignalId, SignalMechanism, SignalOutcome,
    SourceAttributionEngine, StopOwnership, VerifiedSignalTarget, WindowMetricsSnapshot,
    evaluate_emergency_status, execute_verified_resume,
};
use cyrowall_events::{AttributionConfidence, NamespaceIsolation, ProcessIdentity};
use cyrowall_platform::{LinuxProcAttributionProvider, LinuxProcessControlOps};
use tempfile::tempdir;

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

fn critical_assessment_for_live(ops: &LinuxProcessControlOps, pid: u32) -> RiskAssessment {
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
            summary: "phase12 live adversarial test".to_owned(),
        }],
        metrics: WindowMetricsSnapshot {
            distinct_files: 6,
            canary_write_ops: 1,
            ..WindowMetricsSnapshot::default()
        },
    }
}

#[test]
fn live_pid_reuse_process_exit_race_and_stale_pidfd_never_signal_wrong_process() {
    let ops = LinuxProcessControlOps::new();

    // 1. Live PID reuse defense: mismatched start_time_ticks MUST reject signaling
    let child = ChildGuard::spawn_sleep();
    let snap = ops.inspect_live(child.pid()).expect("inspect live child");
    let mismatched_target = VerifiedSignalTarget {
        pid: snap.pid,
        uid: snap.uid,
        start_time_ticks: snap.start_time_ticks.wrapping_add(999),
        exe_path: snap.exe_path.clone(),
        exe_deleted: false,
        exe_memfd: false,
    };
    let outcome = ops.send_signal_verified(&mismatched_target, ReversibleSignal::SigStop);
    assert!(
        matches!(outcome, SignalOutcome::IdentityMismatch { .. }),
        "PID reuse mismatch must abort signaling, got {outcome:?}"
    );
    let after = ops.inspect_live(child.pid()).expect("child still alive");
    assert_ne!(
        after.state,
        ProcessState::Stopped,
        "innocent process with reused PID must NEVER be stopped"
    );

    // 2. Process exit race & stale pidfd: spawn short-lived child, let it exit, verify ProcessExited
    let mut short = Command::new("/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/true");
    let exited_pid = short.id();
    let _ = short.wait();

    let stale_target = VerifiedSignalTarget {
        pid: exited_pid,
        uid: snap.uid,
        start_time_ticks: 1,
        exe_path: Some(PathBuf::from("/bin/true")),
        exe_deleted: false,
        exe_memfd: false,
    };
    let outcome_stop = ops.send_signal_verified(&stale_target, ReversibleSignal::SigStop);
    assert!(
        matches!(
            outcome_stop,
            SignalOutcome::ProcessExited | SignalOutcome::IdentityMismatch { .. }
        ),
        "exited/reused PID must return ProcessExited or IdentityMismatch, got {outcome_stop:?}"
    );
}

#[test]
fn live_external_stopped_process_is_not_resumed_by_emergency_resume() {
    let dir = tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let _sandbox = SandboxRoot::open(dir.path()).unwrap();
    let inc_dir = dir.path().join("incidents");
    let mut journal = IncidentJournal::open_in_dir(&inc_dir, 10).unwrap();

    let ops = LinuxProcessControlOps::new();
    let external_child = ChildGuard::spawn_sleep();
    let ext_pid = external_child.pid();
    let ext_snap = ops.inspect_live(ext_pid).expect("inspect external child");

    // Stop the child EXTERNALLY (not recorded in CyroWall's incident journal)
    let ext_target = VerifiedSignalTarget {
        pid: ext_snap.pid,
        uid: ext_snap.uid,
        start_time_ticks: ext_snap.start_time_ticks,
        exe_path: ext_snap.exe_path.clone(),
        exe_deleted: false,
        exe_memfd: false,
    };
    assert!(matches!(
        ops.send_signal_verified(&ext_target, ReversibleSignal::SigStop),
        SignalOutcome::Delivered { .. }
    ));
    assert_eq!(
        wait_for_state(
            &ops,
            ext_pid,
            |s| s == ProcessState::Stopped,
            Duration::from_secs(2)
        ),
        Some(ProcessState::Stopped)
    );

    // Emergency status shows 0 CyroWall-owned open suspended incidents
    let status = evaluate_emergency_status(journal.path(), &ops).unwrap();
    assert_eq!(status.open_suspended_count, 0);

    // Attempting emergency-resume with any guessed ID refuses and leaves external child stopped!
    let err = execute_verified_resume(
        &mut journal,
        &format!("inc-ext-{ext_pid}"),
        &ops,
        ResumeExecutionRequest {
            actor_uid: ext_snap.uid,
            via_emergency_cli: true,
            user_confirmed: true,
            confirm_ambiguous: true,
            wall_time_ms: 1_765_000_001_000,
            monotonic_ns: 1_000,
        },
    )
    .expect_err("emergency-resume must refuse non-CyroWall stopped process");
    assert_eq!(
        err.code(),
        cyrowall_core::ErrorCode::ProcessIdentityUnverified
    );

    let still = ops.inspect_live(ext_pid).expect("still exists");
    assert_eq!(
        still.state,
        ProcessState::Stopped,
        "external stopped process must remain untouched"
    );
}

#[test]
fn live_same_uid_attacker_sigcont_evasion_and_daemon_crash_restart_recovery() {
    let dir = tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let _sandbox = SandboxRoot::open(dir.path()).unwrap();
    let inc_dir = dir.path().join("incidents");
    let journal = IncidentJournal::open_in_dir(&inc_dir, 10).unwrap();
    let journal_path = journal.path().to_path_buf();

    let ops = LinuxProcessControlOps::new();
    let child = ChildGuard::spawn_sleep();
    let pid = child.pid();
    let snap_before = ops.inspect_live(pid).expect("inspect child");

    let cfg = ResponseConfig {
        incident_dir: inc_dir.clone(),
        suspend_opt_in_confirmed: true,
        evasion_poll_interval_ms: 50,
        max_re_suspend_attempts: 2,
        ..ResponseConfig::default()
    };

    // 1. Daemon suspends target process via verified pidfd SIGSTOP
    let mut ctrl = ResponseController::new(
        cfg.clone(),
        OperationMode::Suspend,
        journal,
        ops,
        SelfProcessIdentity::capture_current(),
    )
    .unwrap();
    let assessment = critical_assessment_for_live(&ops, pid);
    let decision = ctrl.handle_assessment(
        &assessment,
        &ResponseContext {
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 6,
            first_suspicious_event_ns: Some(1_000_000),
            sample_paths_root_only: vec!["doc1.pdf".to_owned()],
            group_label: None,
        },
        None,
        1_765_000_000_000,
        2_000_000,
    );
    let incident_id = match decision {
        ResponseDecision::Suspended {
            incident_id,
            mechanism,
            ..
        } => {
            assert_eq!(mechanism, SignalMechanism::PidfdSendSignal);
            incident_id
        }
        other => panic!("expected Suspended, got {other:?}"),
    };
    assert_eq!(
        wait_for_state(
            &ops,
            pid,
            |s| s == ProcessState::Stopped,
            Duration::from_secs(2)
        ),
        Some(ProcessState::Stopped)
    );

    // 2. Same-UID attacker sends SIGCONT to resume the stopped process!
    let attacker_target = VerifiedSignalTarget {
        pid,
        uid: snap_before.uid,
        start_time_ticks: snap_before.start_time_ticks,
        exe_path: snap_before.exe_path.clone(),
        exe_deleted: false,
        exe_memfd: false,
    };
    assert!(matches!(
        ops.send_signal_verified(&attacker_target, ReversibleSignal::SigCont),
        SignalOutcome::Delivered { .. }
    ));
    assert_eq!(
        wait_for_state(
            &ops,
            pid,
            |s| s != ProcessState::Stopped,
            Duration::from_secs(2)
        )
        .map(|s| s != ProcessState::Stopped),
        Some(true)
    );

    // 3. Daemon detects self-SIGCONT evasion, emits non-suppressible alert, and re-suspends
    let evasions = ctrl.poll_suspended_evasion(1_765_000_000_500, 100_000_000);
    assert_eq!(evasions.len(), 1);
    assert_eq!(evasions[0].incident_id, incident_id);
    assert_eq!(evasions[0].re_suspend_attempt, 1);
    assert_eq!(
        wait_for_state(
            &ops,
            pid,
            |s| s == ProcessState::Stopped,
            Duration::from_secs(2)
        ),
        Some(ProcessState::Stopped)
    );
    let alerts = ctrl.drain_alerts();
    assert!(
        alerts.iter().any(
            |a| a.kind == cyrowall_core::SessionAlertKind::SelfSigcontEvasion && !a.suppressible
        ),
        "self-SIGCONT evasion must raise a non-suppressible alert"
    );

    // 4. Simulate abrupt daemon crash (drop controller without clean shutdown)
    drop(ctrl);

    // 5. Daemon restarts: reconcile_on_startup surfaces open suspended incident with 0 auto-resume
    let journal_after_crash = IncidentJournal::open_in_dir(&inc_dir, 10).unwrap();
    let mut restarted = ResponseController::new(
        cfg,
        OperationMode::AlertOnly,
        journal_after_crash,
        ops,
        SelfProcessIdentity::capture_current(),
    )
    .unwrap();
    let reconcile = restarted
        .reconcile_on_startup(1_765_000_001_000, 200_000_000)
        .unwrap();
    assert_eq!(reconcile.open_suspended_count, 1);
    assert_eq!(reconcile.auto_resumed_count, 0);
    assert_eq!(
        reconcile.still_suspended_incidents[0].ownership,
        StopOwnership::CyroWallOwned
    );
    drop(restarted);

    // 6. Daemonless emergency-resume recovers the CyroWall-suspended child cleanly
    let mut emergency_journal = IncidentJournal::open_file(journal_path, 10 * 1024 * 1024).unwrap();
    let res = execute_verified_resume(
        &mut emergency_journal,
        &incident_id,
        &ops,
        ResumeExecutionRequest {
            actor_uid: snap_before.uid,
            via_emergency_cli: true,
            user_confirmed: true,
            confirm_ambiguous: false,
            wall_time_ms: 1_765_000_002_000,
            monotonic_ns: 300_000_000,
        },
    )
    .unwrap();
    assert!(matches!(
        res.signal_outcome,
        SignalOutcome::Delivered { .. }
    ));
    let verified_after = emergency_journal.load_verified().unwrap();
    assert_eq!(
        verified_after.incidents[&incident_id].status,
        IncidentStatus::ResumedEmergency
    );
}

#[test]
fn live_proc_attribution_catches_spoofed_comm_and_interpreter_script() {
    let dir = tempdir().unwrap();
    let script_path = dir.path().join("harmless_sim.py");
    // Python script sets its own `/proc/self/comm` to "systemd" (spoofed!) via `/proc/self/comm`
    // and sleeps until killed by ChildGuard.
    fs::write(
        &script_path,
        "import ctypes, time\n\
         libc = ctypes.CDLL(None)\n\
         libc.prctl(15, b'systemd\\0', 0, 0, 0)\n\
         time.sleep(30)\n",
    )
    .unwrap();

    let python = if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        return; // skip cleanly if python3 absent
    };

    let child = ChildGuard(
        Command::new(python)
            .arg(&script_path)
            .arg("--api-token=secret_should_never_leak")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn python3 spoof test"),
    );
    let pid = child.pid();

    // Wait briefly until Python sets /proc/<pid>/comm = "systemd"
    let ops = LinuxProcessControlOps::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut live_snap = None;
    while Instant::now() < deadline {
        if let Some(s) = ops.inspect_live(pid)
            && s.untrusted_comm == "systemd"
        {
            live_snap = Some(s);
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    let snap = live_snap.unwrap_or_else(|| ops.inspect_live(pid).expect("live python snap"));

    let mut engine =
        SourceAttributionEngine::new(AttributionConfig::default(), LinuxProcAttributionProvider)
            .unwrap();
    let _ = engine.enqueue(
        ProcessIdentity {
            pid: snap.pid,
            uid: snap.uid,
            gid: snap.gid,
            start_time_ticks: Some(snap.start_time_ticks),
            pidfd_verified: true,
            untrusted_comm: snap.untrusted_comm.clone(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        },
        1_000_000,
    );
    let resolved = engine.process_pending(4, 2_000_000);
    assert_eq!(resolved.len(), 1);
    let attr = &resolved[0];

    // Must recognize spoofed comm ("systemd" != python3.x exe) AND interpreter context
    assert!(
        attr.comm_spoofed,
        "live spoofed comm 'systemd' must be flagged"
    );
    assert!(
        attr.interpreter.is_some(),
        "live python3 interpreter must be detected"
    );
    let redacted = serde_json::to_string(&attr.to_redacted_summary()).unwrap();
    assert!(!redacted.contains("secret_should_never_leak"));
    assert!(
        !redacted.contains(&dir.path().to_string_lossy().into_owned()),
        "redacted attribution must strip full parent directory path"
    );
}
