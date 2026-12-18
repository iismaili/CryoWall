#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Comprehensive deterministic tests for Faz 07 `ResponseController`, immutable critical-process
//! guard, write-ahead hash-chained journal, stop-ownership, self-`SIGCONT` evasion (`T-07`),
//! multi-process fan-out (`T-08`), crash/restart/corruption recovery (`T-11`), and redaction (`DH-04`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use cyrowall_core::{
    AllowlistEntry, EvidenceItem, IncidentJournal, IncidentJournalEvent, IncidentStatus,
    LiveProcessSnapshot, ManualReviewDecision, OperationMode, ParentSummary,
    PersistedProcessIdentity, ProcessControlOps, ProcessState, ProtectionReason, ResponseConfig,
    ResponseContext, ResponseController, ResponseDecision, ResumeExecutionRequest,
    ReversibleSignal, RiskAssessment, RiskLevel, SandboxRoot, SelfProcessIdentity,
    SessionAlertKind, SignalCategory, SignalId, SignalMechanism, SignalOutcome, SourceAttribution,
    StopOwnership, VerifiedSignalTarget, WindowMetricsSnapshot, evaluate_emergency_status,
    evaluate_stop_ownership, execute_verified_resume, parse_and_migrate_config,
    parse_and_verify_journal_bytes,
};
use cyrowall_events::{AttributionConfidence, NamespaceIsolation, ProcessIdentity};
use tempfile::TempDir;

fn tempdir() -> std::io::Result<TempDir> {
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[derive(Debug, Default)]
struct MockOsState {
    procs: HashMap<u32, LiveProcessSnapshot>,
    signals_sent: Vec<(u32, ReversibleSignal)>,
    force_permission_denied: bool,
    force_exit_on_signal: bool,
    force_identity_mismatch_on_signal: bool,
    pidfd_supported: bool,
    euid: u32,
}

#[derive(Debug, Clone)]
struct MockProcessOps {
    state: Arc<Mutex<MockOsState>>,
}

impl MockProcessOps {
    fn new() -> Self {
        let s = MockOsState {
            pidfd_supported: true,
            euid: 0,
            ..Default::default()
        };
        Self {
            state: Arc::new(Mutex::new(s)),
        }
    }

    fn insert(&self, snap: LiveProcessSnapshot) {
        self.state.lock().unwrap().procs.insert(snap.pid, snap);
    }

    fn remove(&self, pid: u32) {
        self.state.lock().unwrap().procs.remove(&pid);
    }

    fn set_state(&self, pid: u32, st: ProcessState) {
        if let Some(p) = self.state.lock().unwrap().procs.get_mut(&pid) {
            p.state = st;
        }
    }

    fn set_tracer(&self, pid: u32, tracer_pid: u32) {
        if let Some(p) = self.state.lock().unwrap().procs.get_mut(&pid) {
            p.tracer_pid = tracer_pid;
        }
    }

    fn signals(&self) -> Vec<(u32, ReversibleSignal)> {
        self.state.lock().unwrap().signals_sent.clone()
    }
}

impl ProcessControlOps for MockProcessOps {
    fn inspect_live(&self, pid: u32) -> Option<LiveProcessSnapshot> {
        self.state.lock().unwrap().procs.get(&pid).cloned()
    }

    fn send_signal_verified(
        &self,
        target: &VerifiedSignalTarget,
        signal: ReversibleSignal,
    ) -> SignalOutcome {
        let mut guard = self.state.lock().unwrap();
        if guard.force_permission_denied {
            return SignalOutcome::PermissionDenied {
                detail: "simulated EPERM".to_owned(),
            };
        }
        if guard.force_exit_on_signal {
            guard.procs.remove(&target.pid);
            return SignalOutcome::ProcessExited;
        }
        if guard.force_identity_mismatch_on_signal {
            return SignalOutcome::IdentityMismatch {
                reason: "simulated PID reuse race at signal boundary".to_owned(),
            };
        }
        let Some(live) = guard.procs.get_mut(&target.pid) else {
            return SignalOutcome::ProcessExited;
        };
        if let Err(reason) = target.matches_snapshot(live) {
            return SignalOutcome::IdentityMismatch { reason };
        }
        match signal {
            ReversibleSignal::SigStop => {
                if live.state != ProcessState::TracingStop {
                    live.state = ProcessState::Stopped;
                }
            }
            ReversibleSignal::SigCont => {
                live.state = ProcessState::Running;
            }
        }
        let mechanism = if guard.pidfd_supported {
            SignalMechanism::PidfdSendSignal
        } else {
            SignalMechanism::FallbackKillVerified
        };
        guard.signals_sent.push((target.pid, signal));
        SignalOutcome::Delivered { mechanism }
    }

    fn pidfd_supported(&self) -> bool {
        self.state.lock().unwrap().pidfd_supported
    }

    fn current_euid(&self) -> u32 {
        self.state.lock().unwrap().euid
    }
}

fn sample_snapshot(pid: u32, start_time: u64, comm: &str, exe: &str) -> LiveProcessSnapshot {
    LiveProcessSnapshot {
        pid,
        uid: 1000,
        gid: 1000,
        ppid: 2000,
        start_time_ticks: start_time,
        state: ProcessState::Running,
        tracer_pid: 0,
        is_kthread: false,
        untrusted_comm: comm.to_owned(),
        exe_path: Some(PathBuf::from(exe)),
        exe_deleted: false,
        exe_memfd: false,
        exe_sha256: Some("a".repeat(64)),
        cgroup_path: Some("0::/user.slice/user-1000.slice/app-test.scope".to_owned()),
        systemd_unit: Some("app-test.scope".to_owned()),
    }
}

fn critical_assessment(pid: u32, start_time: u64, group_members: u32) -> RiskAssessment {
    RiskAssessment {
        score: 92,
        raw_behavioral_score: 92,
        level: RiskLevel::Critical,
        confidence: AttributionConfidence::High,
        action_eligible: true,
        allowlist_anomaly_audit: false,
        telemetry_degraded: false,
        target_process: Some(ProcessIdentity {
            pid,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(start_time),
            pidfd_verified: true,
            untrusted_comm: "locker-sim".to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }),
        evidence: vec![
            EvidenceItem {
                signal: SignalId::CanaryWriteOrDelete,
                category: SignalCategory::Canary,
                raw_value: 1,
                points: 45,
                summary: "canary modified".to_owned(),
            },
            EvidenceItem {
                signal: SignalId::WriteBurst,
                category: SignalCategory::FileVelocity,
                raw_value: 25,
                points: 35,
                summary: "rapid write burst".to_owned(),
            },
        ],
        metrics: WindowMetricsSnapshot {
            write_and_close_ops: 25,
            distinct_files: 18,
            distinct_dirs: 3,
            canary_write_ops: 1,
            group_distinct_members: group_members,
            ..WindowMetricsSnapshot::default()
        },
    }
}

fn opt_in_suspend_config(incident_dir: PathBuf) -> ResponseConfig {
    ResponseConfig {
        incident_dir,
        suspend_opt_in_confirmed: true,
        ..ResponseConfig::default()
    }
}

#[test]
fn default_alert_only_never_suspends_and_config_enforces_opt_in_and_mvp_boundaries() {
    let dir = tempdir().unwrap();
    let _sandbox = SandboxRoot::open(dir.path()).unwrap();
    let ops = MockProcessOps::new();
    ops.insert(sample_snapshot(
        4001,
        555_001,
        "locker-sim",
        "/tmp/sim/locker",
    ));

    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        ResponseConfig {
            incident_dir: dir.path().to_path_buf(),
            ..ResponseConfig::default()
        },
        OperationMode::AlertOnly,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    let decision = ctrl.handle_assessment(
        &critical_assessment(4001, 555_001, 1),
        &ResponseContext {
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 18,
            first_suspicious_event_ns: Some(1_000),
            sample_paths_root_only: vec!["report.docx".to_owned()],
            group_label: None,
        },
        None,
        1_700_000_000_000,
        5_000,
    );

    assert!(matches!(decision, ResponseDecision::AlertOnly { .. }));
    assert!(
        ops.signals().is_empty(),
        "default ALERT_ONLY must NEVER signal"
    );

    // Config validation: SUSPEND without suspend_opt_in_confirmed=true must fail!
    let raw_missing_ack = r#"
schema_version = 1
mode = "SUSPEND"
[[protected_roots]]
label = "Docs"
path = "/tmp/cyrowall-synthetic/Docs"
owner_uid = 1000
"#;
    assert!(parse_and_migrate_config(raw_missing_ack).is_err());

    // Config validation: terminate_enabled=true and allow_process_tree_suspend=true are forbidden in MVP!
    let raw_terminate = r#"
schema_version = 1
mode = "ALERT_ONLY"
[response]
terminate_enabled = true
"#;
    assert!(parse_and_migrate_config(raw_terminate).is_err());

    let raw_tree = r#"
schema_version = 1
mode = "ALERT_ONLY"
[response]
allow_process_tree_suspend = true
"#;
    assert!(parse_and_migrate_config(raw_tree).is_err());

    // Config validation: interpreter allowlist rejected (SR-ATTR-03)
    let raw_interp = r#"
schema_version = 1
mode = "ALERT_ONLY"
[[response.allowlist]]
label = "bad-py"
exe_path = "/usr/bin/python3"
"#;
    assert!(parse_and_migrate_config(raw_interp).is_err());
}

#[test]
fn opt_in_suspend_and_confirmed_resume_lifecycle_with_mvp_boundary_and_audit() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();
    ops.insert(sample_snapshot(
        4100,
        777_001,
        "locker-sim",
        "/tmp/sim/locker",
    ));

    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        opt_in_suspend_config(dir.path().to_path_buf()),
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    let decision = ctrl.handle_assessment(
        &critical_assessment(4100, 777_001, 1),
        &ResponseContext {
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 7,
            first_suspicious_event_ns: Some(10_000),
            sample_paths_root_only: vec!["a.txt".to_owned()],
            group_label: None,
        },
        None,
        1_700_000_001_000,
        250_000,
    );

    let incident_id = match decision {
        ResponseDecision::Suspended {
            incident_id,
            pid,
            mechanism,
            verified_stopped,
            stop_latency_ns,
            files_lost_before_stop,
            ..
        } => {
            assert_eq!(pid, 4100);
            assert_eq!(mechanism, SignalMechanism::PidfdSendSignal);
            assert!(verified_stopped);
            assert_eq!(stop_latency_ns, Some(240_000));
            assert_eq!(files_lost_before_stop, 7);
            incident_id
        }
        other => panic!("expected Suspended, got {other:?}"),
    };

    assert_eq!(ops.signals(), vec![(4100, ReversibleSignal::SigStop)]);
    assert_eq!(ctrl.open_suspended_count(), 1);

    // Session alert must be un-suppressible and carry explicit MVP boundary.
    let alerts = ctrl.drain_alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, SessionAlertKind::ProcessSuspended);
    assert!(!alerts[0].suppressible);
    let boundary = alerts[0].mvp_boundary.as_ref().unwrap();
    assert!(boundary.resume_available);
    assert!(!boundary.terminate_available);

    // Unconfirmed resume MUST be refused (SR-REC-03).
    let err = ctrl
        .resume_incident(
            &incident_id,
            ResumeExecutionRequest {
                actor_uid: 1000,
                via_emergency_cli: false,
                user_confirmed: false,
                confirm_ambiguous: false,
                wall_time_ms: 1_700_000_002_000,
                monotonic_ns: 300_000,
            },
        )
        .expect_err("unconfirmed resume must fail");
    assert_eq!(err.code(), cyrowall_core::ErrorCode::ConfigSafetyViolation);

    // Confirmed resume succeeds via pidfd_send_signal(SIGCONT).
    let resumed = ctrl
        .resume_incident(
            &incident_id,
            ResumeExecutionRequest {
                actor_uid: 1000,
                via_emergency_cli: false,
                user_confirmed: true,
                confirm_ambiguous: false,
                wall_time_ms: 1_700_000_003_000,
                monotonic_ns: 400_000,
            },
        )
        .expect("confirmed resume succeeds");
    assert_eq!(resumed.ownership, StopOwnership::CyroWallOwned);
    assert!(resumed.signal_outcome.is_delivered());
    assert_eq!(ctrl.open_suspended_count(), 0);
    assert_eq!(
        ops.signals(),
        vec![
            (4100, ReversibleSignal::SigStop),
            (4100, ReversibleSignal::SigCont),
        ]
    );

    // Manual operator review audit recorded in hash chain.
    ctrl.record_manual_review(
        &incident_id,
        1000,
        ManualReviewDecision::ConfirmedFalsePositive,
        "verified benign synthetic test",
        1_700_000_004_000,
        500_000,
    )
    .unwrap();

    // Hash chain verifies end-to-end.
    let state = ctrl.journal().load_verified().unwrap();
    let inc = state.incidents.get(&incident_id).unwrap();
    assert_eq!(inc.status, IncidentStatus::Resumed);
    assert!(inc.notes.iter().any(|n| n.contains("manual_review")));
}

#[test]
fn protects_pid1_kthread_cyrowall_desktop_systemd_allowlist_and_blocks_spoofing() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();

    // 1. PID 1
    let mut pid1 = sample_snapshot(1, 1, "systemd", "/usr/lib/systemd/systemd");
    pid1.uid = 0;
    ops.insert(pid1);

    // 2. Kernel thread
    let mut kthread = sample_snapshot(42, 2, "kworker/0:1", "");
    kthread.exe_path = None;
    kthread.ppid = 2;
    kthread.is_kthread = true;
    ops.insert(kthread);

    // 3. CyroWall daemon itself
    ops.insert(sample_snapshot(500, 10, "cyrowalld", "/usr/bin/cyrowalld"));

    // 4. Desktop shell (KDE Plasma)
    ops.insert(sample_snapshot(
        600,
        20,
        "plasmashell",
        "/usr/bin/plasmashell",
    ));

    // 5. systemd user session
    ops.insert(sample_snapshot(
        700,
        30,
        "systemd",
        "/usr/lib/systemd/systemd",
    ));

    // 6. Verified user allowlist binary
    let allow_hash = "b".repeat(64);
    let mut backup = sample_snapshot(800, 40, "borg", "/usr/bin/borg");
    backup.exe_sha256 = Some(allow_hash.clone());
    ops.insert(backup);

    // 7. Attacker spoofing `comm = "plasmashell"` from `/tmp/evil` -> MUST NOT BE PROTECTED!
    ops.insert(sample_snapshot(900, 50, "plasmashell", "/tmp/evil-locker"));

    let mut cfg = opt_in_suspend_config(dir.path().to_path_buf());
    cfg.allowlist.push(AllowlistEntry {
        label: "borg-backup".to_owned(),
        exe_path: PathBuf::from("/usr/bin/borg"),
        exe_sha256: Some(allow_hash),
    });

    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        cfg,
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 500,
            start_time_ticks: Some(10),
        },
    )
    .unwrap();

    for (pid, st) in [(1, 1), (42, 2), (500, 10), (600, 20), (700, 30), (800, 40)] {
        let mut assessment = critical_assessment(pid, st, 1);
        if pid == 1 {
            assessment.target_process.as_mut().unwrap().uid = 0;
        }
        let d = ctrl.handle_assessment(&assessment, &ResponseContext::default(), None, 1000, 1000);
        assert!(
            matches!(
                d,
                ResponseDecision::ProtectedRefused { .. } | ResponseDecision::AlertOnly { .. }
            ),
            "protected pid {pid} MUST NOT be suspended, got {d:?}"
        );
    }
    assert!(ops.signals().is_empty());

    // Spoofed `/tmp/evil-locker` with `comm = "plasmashell"` MUST be suspended!
    let spoof_dec = ctrl.handle_assessment(
        &critical_assessment(900, 50, 1),
        &ResponseContext::default(),
        None,
        2000,
        2000,
    );
    assert!(matches!(
        spoof_dec,
        ResponseDecision::Suspended { pid: 900, .. }
    ));
    assert_eq!(ops.signals(), vec![(900, ReversibleSignal::SigStop)]);
}

#[test]
fn handles_fake_pid_pid_reuse_exit_race_eperm_and_resume_races() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();
    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        opt_in_suspend_config(dir.path().to_path_buf()),
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    // 1. Fake / non-existent PID
    let d_fake = ctrl.handle_assessment(
        &critical_assessment(99991, 12345, 1),
        &ResponseContext::default(),
        None,
        1000,
        1000,
    );
    assert!(matches!(d_fake, ResponseDecision::Aborted { .. }));

    // 2. PID reuse BEFORE suspend (observed start_time != assessment start_time)
    ops.insert(sample_snapshot(4200, 999_999, "innocent", "/usr/bin/cat"));
    let d_reuse = ctrl.handle_assessment(
        &critical_assessment(4200, 111_111, 1),
        &ResponseContext::default(),
        None,
        2000,
        2000,
    );
    assert!(matches!(d_reuse, ResponseDecision::Aborted { .. }));
    assert!(ops.signals().is_empty());

    // 3. Process exits right at signal boundary (ESRCH)
    ops.insert(sample_snapshot(4201, 222_222, "fast-exit", "/tmp/sim/fast"));
    ops.state.lock().unwrap().force_exit_on_signal = true;
    let d_exit = ctrl.handle_assessment(
        &critical_assessment(4201, 222_222, 1),
        &ResponseContext::default(),
        None,
        3000,
        3000,
    );
    assert!(matches!(d_exit, ResponseDecision::Aborted { .. }));
    ops.state.lock().unwrap().force_exit_on_signal = false;

    // 4. Permission denied (EPERM)
    ops.insert(sample_snapshot(4202, 333_333, "locked", "/tmp/sim/locked"));
    ops.state.lock().unwrap().force_permission_denied = true;
    let d_perm = ctrl.handle_assessment(
        &critical_assessment(4202, 333_333, 1),
        &ResponseContext::default(),
        None,
        4000,
        4000,
    );
    assert!(matches!(d_perm, ResponseDecision::Aborted { .. }));
    ops.state.lock().unwrap().force_permission_denied = false;

    // 5. PID reuse BEFORE resume -> SIGCONT strictly refused!
    ops.insert(sample_snapshot(4203, 444_444, "locker", "/tmp/sim/locker"));
    let inc_id = match ctrl.handle_assessment(
        &critical_assessment(4203, 444_444, 1),
        &ResponseContext::default(),
        None,
        5000,
        5000,
    ) {
        ResponseDecision::Suspended { incident_id, .. } => incident_id,
        other => panic!("expected suspended, got {other:?}"),
    };

    // Simulate process dying and PID 4203 being reused by an innocent process!
    ops.insert(sample_snapshot(
        4203,
        888_888,
        "firefox",
        "/usr/bin/firefox",
    ));
    let err = ctrl
        .resume_incident(
            &inc_id,
            ResumeExecutionRequest {
                actor_uid: 1000,
                via_emergency_cli: false,
                user_confirmed: true,
                confirm_ambiguous: true,
                wall_time_ms: 6000,
                monotonic_ns: 6000,
            },
        )
        .expect_err("PID reuse must block SIGCONT");
    assert_eq!(
        err.code(),
        cyrowall_core::ErrorCode::ProcessIdentityUnverified
    );
    // Only the initial SIGSTOP should have been sent, NEVER SIGCONT!
    assert_eq!(ops.signals(), vec![(4203, ReversibleSignal::SigStop)]);
}

#[test]
fn non_cyrowall_stop_and_ambiguous_debugger_stop_require_strict_ownership_confirmation() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();

    // Manual Ctrl+Z stopped process not in journal
    let mut manual = sample_snapshot(4300, 100, "vim", "/usr/bin/vim");
    manual.state = ProcessState::Stopped;
    ops.insert(manual);

    // Process already traced by gdb (TracerPid != 0) when CyroWall evaluates it
    let mut traced = sample_snapshot(4301, 200, "suspect", "/tmp/sim/suspect");
    traced.tracer_pid = 8888;
    traced.state = ProcessState::TracingStop;
    ops.insert(traced);

    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        opt_in_suspend_config(dir.path().to_path_buf()),
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    // Non-CyroWall incident ID must be rejected as NotCyroWallOwned
    let err_manual = ctrl
        .resume_incident(
            "inc-nonexistent-manual",
            ResumeExecutionRequest {
                actor_uid: 1000,
                via_emergency_cli: false,
                user_confirmed: true,
                confirm_ambiguous: true,
                wall_time_ms: 1000,
                monotonic_ns: 1000,
            },
        )
        .expect_err("non-CyroWall stop must be rejected");
    assert!(err_manual.to_string().contains("NOT CyroWall-owned"));

    // Traced process suspended -> flagged pre_existing_stop_detected -> Ambiguous!
    let inc_traced = match ctrl.handle_assessment(
        &critical_assessment(4301, 200, 1),
        &ResponseContext::default(),
        None,
        2000,
        2000,
    ) {
        ResponseDecision::Suspended {
            incident_id,
            pre_existing_stop_detected,
            ..
        } => {
            assert!(pre_existing_stop_detected);
            incident_id
        }
        other => panic!("expected suspended, got {other:?}"),
    };

    let state = ctrl.journal().load_verified().unwrap();
    let report = evaluate_stop_ownership(&state, &inc_traced, &ops);
    assert!(matches!(report.ownership, StopOwnership::Ambiguous { .. }));
    assert!(report.requires_double_confirmation);

    // Single confirm is NOT enough for Ambiguous ownership!
    let err_amb = ctrl
        .resume_incident(
            &inc_traced,
            ResumeExecutionRequest {
                actor_uid: 1000,
                via_emergency_cli: false,
                user_confirmed: true,
                confirm_ambiguous: false,
                wall_time_ms: 3000,
                monotonic_ns: 3000,
            },
        )
        .expect_err("ambiguous ownership must require confirm_ambiguous");
    assert!(err_amb.to_string().contains("AMBIGUOUS"));

    // Double confirmation succeeds explicitly.
    let res = ctrl
        .resume_incident(
            &inc_traced,
            ResumeExecutionRequest {
                actor_uid: 1000,
                via_emergency_cli: false,
                user_confirmed: true,
                confirm_ambiguous: true,
                wall_time_ms: 4000,
                monotonic_ns: 4000,
            },
        )
        .expect("double confirmed ambiguous resume succeeds");
    assert!(matches!(res.ownership, StopOwnership::Ambiguous { .. }));
    assert!(res.signal_outcome.is_delivered());
}

#[test]
fn self_sigcont_evasion_detected_alerted_and_bounded_resuspended_without_sigkill() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();
    ops.insert(sample_snapshot(4400, 500, "evader", "/tmp/sim/evader"));

    let mut cfg = opt_in_suspend_config(dir.path().to_path_buf());
    cfg.max_re_suspend_attempts = 2;
    cfg.evasion_poll_interval_ms = 50;

    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        cfg,
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    let inc_id = match ctrl.handle_assessment(
        &critical_assessment(4400, 500, 1),
        &ResponseContext::default(),
        None,
        1000,
        1_000_000,
    ) {
        ResponseDecision::Suspended { incident_id, .. } => incident_id,
        other => panic!("expected suspended, got {other:?}"),
    };
    let _ = ctrl.drain_alerts();

    // Same-UID attacker sends SIGCONT externally -> process resumes running!
    ops.set_state(4400, ProcessState::Running);
    let ev1 = ctrl.poll_suspended_evasion(1100, 100_000_000);
    assert_eq!(ev1.len(), 1);
    assert_eq!(ev1[0].incident_id, inc_id);
    assert_eq!(ev1[0].re_suspend_attempt, 1);
    assert!(ev1[0].re_suspend_outcome.as_ref().unwrap().is_delivered());
    assert_eq!(ops.inspect_live(4400).unwrap().state, ProcessState::Stopped);

    let alerts = ctrl.drain_alerts();
    assert_eq!(alerts[0].kind, SessionAlertKind::SelfSigcontEvasion);
    assert!(!alerts[0].suppressible);

    // Second evasion -> attempt 2/2 re-SIGSTOP.
    ops.set_state(4400, ProcessState::Running);
    let ev2 = ctrl.poll_suspended_evasion(1200, 200_000_000);
    assert_eq!(ev2.len(), 1);
    assert_eq!(ev2[0].re_suspend_attempt, 2);

    // Third evasion -> max attempts reached: STILL emits visible alert, NO further signal, NEVER SIGKILL!
    ops.set_state(4400, ProcessState::Running);
    let ev3 = ctrl.poll_suspended_evasion(1300, 300_000_000);
    assert_eq!(ev3.len(), 1);
    assert!(ev3[0].re_suspend_outcome.is_none());
    assert_eq!(ctrl.stats().evasion_detections, 3);
    assert_eq!(ctrl.stats().re_suspend_attempts, 2);
}

#[test]
fn journal_write_failure_aborts_sigstop_and_crash_restart_corruption_and_disable_flow() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();
    ops.insert(sample_snapshot(4500, 600, "target", "/tmp/sim/target"));

    // 1. WAL write failure MUST abort SIGSTOP (SR-REC-01)!
    let mut failing_journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    failing_journal.set_simulate_write_failure(true);
    let mut ctrl_fail = ResponseController::new(
        opt_in_suspend_config(dir.path().to_path_buf()),
        OperationMode::Suspend,
        failing_journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    let dec = ctrl_fail.handle_assessment(
        &critical_assessment(4500, 600, 1),
        &ResponseContext::default(),
        None,
        1000,
        1000,
    );
    assert!(matches!(
        dec,
        ResponseDecision::JournalFailureAborted { .. }
    ));
    assert!(ctrl_fail.is_journal_degraded());
    assert!(
        ops.signals().is_empty(),
        "SIGSTOP MUST NOT fire if WAL failed"
    );

    // 2. Simulate daemon crash/upgrade mid-suspend (WAL SuspendIntent written, no SuspendOutcome).
    let dir2 = tempdir().unwrap();
    let mut wal_journal = IncidentJournal::open_in_dir(dir2.path(), 10).unwrap();
    ops.set_state(4500, ProcessState::Stopped);
    let persisted = PersistedProcessIdentity {
        pid: 4500,
        uid: 1000,
        gid: 1000,
        start_time_ticks: 600,
        untrusted_comm: "target".to_owned(),
        exe_path_root_only: Some(PathBuf::from("/tmp/sim/target")),
        exe_deleted: false,
        exe_memfd: false,
        exe_sha256: Some("a".repeat(64)),
        cgroup_path: None,
        systemd_unit: None,
    };
    wal_journal
        .append(
            "inc-crash-1".to_owned(),
            2000,
            2000,
            IncidentJournalEvent::SuspendIntent {
                target: persisted,
                cyrowall_action: "SIGSTOP".to_owned(),
                risk_score: 95,
                risk_level: RiskLevel::Critical,
                confidence: AttributionConfidence::High,
                protected_root_label: "Documents".to_owned(),
                affected_file_count: 4,
                evidence: Vec::new(),
                sample_paths_root_only: Vec::new(),
                attribution_root_only: None,
                lineage_context: Vec::new(),
                pre_existing_stop_detected: false,
                fan_out_active_peers: 0,
            },
        )
        .unwrap();

    // Daemon restarts and reconciles: MUST NOT auto-resume, MUST report open & Ambiguous!
    let restarted_journal = IncidentJournal::open_in_dir(dir2.path(), 10).unwrap();
    let mut ctrl2 = ResponseController::new(
        opt_in_suspend_config(dir2.path().to_path_buf()),
        OperationMode::Suspend,
        restarted_journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();
    let rec = ctrl2.reconcile_on_startup(3000, 3000).unwrap();
    assert_eq!(rec.auto_resumed_count, 0);
    assert_eq!(rec.open_suspended_count, 1);
    assert!(matches!(
        rec.still_suspended_incidents[0].ownership,
        StopOwnership::Ambiguous { .. }
    ));
    assert!(ops.signals().is_empty());

    // Single-step disable protection & review: switches mode to OFF, NEVER auto-resumes!
    let disable_rep = ctrl2
        .disable_protection_and_review(1000, 3500, 3500)
        .unwrap();
    assert_eq!(disable_rep.new_mode, OperationMode::Off);
    assert_eq!(disable_rep.auto_resumed_count, 0);
    assert_eq!(disable_rep.open_suspended_to_review.len(), 1);
    assert!(ops.signals().is_empty());

    // Daemonless emergency-status works directly on journal file.
    let em = evaluate_emergency_status(ctrl2.journal().path(), &ops).unwrap();
    assert!(em.journal_verified);
    assert!(!em.daemon_required);
    assert_eq!(em.open_suspended_count, 1);

    // 3. 1-byte tamper in journal.jsonl MUST be detected and block emergency-status/resume!
    let jpath = ctrl2.journal().path().to_path_buf();
    let mut raw = fs::read(&jpath).unwrap();
    let idx = raw.len() / 2;
    raw[idx] = if raw[idx] == b'a' { b'b' } else { b'a' };
    fs::write(&jpath, &raw).unwrap();

    let err_tamper = evaluate_emergency_status(&jpath, &ops)
        .expect_err("tampered journal must fail integrity check");
    assert_eq!(
        err_tamper.code(),
        cyrowall_core::ErrorCode::IncidentJournalFailure
    );

    // 4. Truncated/partial trailing line from disk crash also rejected explicitly.
    let dir3 = tempdir().unwrap();
    let mut j3 = IncidentJournal::open_in_dir(dir3.path(), 10).unwrap();
    j3.append(
        "inc-ok".to_owned(),
        100,
        100,
        IncidentJournalEvent::ProcessExitedObserved {
            reason: "ok".to_owned(),
        },
    )
    .unwrap();
    let mut f = OpenOptions::new().append(true).open(j3.path()).unwrap();
    f.write_all(b"{\"schema_version\":1,\"seq\":2,\"partial_crash")
        .unwrap();
    assert!(IncidentJournal::load_readonly(j3.path()).is_err());

    // 5. Machine reboot / PID gone on restart transitions to ExitedWhileSuspended safely.
    let dir4 = tempdir().unwrap();
    let ops_reboot = MockProcessOps::new();
    ops_reboot.insert(sample_snapshot(4600, 700, "gone", "/tmp/sim/gone"));
    let mut ctrl4 = ResponseController::new(
        opt_in_suspend_config(dir4.path().to_path_buf()),
        OperationMode::Suspend,
        IncidentJournal::open_in_dir(dir4.path(), 10).unwrap(),
        ops_reboot.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();
    let _ = ctrl4.handle_assessment(
        &critical_assessment(4600, 700, 1),
        &ResponseContext::default(),
        None,
        1000,
        1000,
    );
    ops_reboot.remove(4600);
    let mut ctrl4_after = ResponseController::new(
        opt_in_suspend_config(dir4.path().to_path_buf()),
        OperationMode::Suspend,
        IncidentJournal::open_in_dir(dir4.path(), 10).unwrap(),
        ops_reboot,
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();
    let rec_after = ctrl4_after.reconcile_on_startup(5000, 5000).unwrap();
    assert_eq!(rec_after.open_suspended_count, 0);
    assert_eq!(rec_after.exited_while_down_ids.len(), 1);
}

#[test]
fn fan_out_suspends_only_single_verified_process_and_redaction_golden_hides_paths_and_secrets() {
    let dir = tempdir().unwrap();
    let ops = MockProcessOps::new();
    // Parent + 2 sibling workers + 1 active target worker
    ops.insert(sample_snapshot(5000, 10, "orchestrator", "/tmp/sim/orch"));
    ops.insert(sample_snapshot(5001, 11, "worker-1", "/tmp/sim/worker"));
    ops.insert(sample_snapshot(5002, 12, "worker-2", "/tmp/sim/worker"));

    let journal = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    let mut ctrl = ResponseController::new(
        opt_in_suspend_config(dir.path().to_path_buf()),
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity {
            pid: 99999,
            start_time_ticks: Some(1),
        },
    )
    .unwrap();

    // Rich root-only attribution with sensitive paths & lineage
    let attr = SourceAttribution {
        pid: 5001,
        start_time_ticks: Some(11),
        uid: 1000,
        gid: 1000,
        pidfd_verified: true,
        untrusted_comm: "worker-1".to_owned(),
        exe_path_root_only: Some("/home/alice/Private/secret_dropper/worker".to_owned()),
        exe_basename: Some("worker".to_owned()),
        exe_sha256: Some("c".repeat(64)),
        exe_deleted: false,
        exe_memfd: false,
        comm_spoofed: false,
        cgroup_path: Some("0::/user.slice/user-1000.slice/app-fanout.scope".to_owned()),
        systemd_unit: Some("app-fanout.scope".to_owned()),
        session_id: Some(3),
        namespace_isolation: NamespaceIsolation::Host,
        interpreter: None,
        cwd_root_only: Some("/home/alice/SecretTaxReturns".to_owned()),
        launch_hints: Vec::new(),
        ld_preload_detected: false,
        package_owner: cyrowall_core::PackageOwnership::Unpackaged,
        lineage: vec![ParentSummary {
            pid: 5000,
            start_time_ticks: Some(10),
            uid: Some(1000),
            untrusted_comm: "orchestrator".to_owned(),
            exe_basename: Some("orch".to_owned()),
            exe_path_root_only: Some("/home/alice/Private/orch".to_owned()),
            exe_deleted: false,
        }],
        confidence: AttributionConfidence::High,
        evidence: Vec::new(),
    };

    let dec = ctrl.handle_assessment(
        &critical_assessment(5001, 11, 3), // 3 group members -> 2 active peers
        &ResponseContext {
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 14,
            first_suspicious_event_ns: Some(100),
            sample_paths_root_only: vec![
                "/home/alice/Documents/Passport_2026_SUPERSECRET.pdf".to_owned(),
            ],
            group_label: Some("app-fanout.scope".to_owned()),
        },
        Some(attr),
        1_700_000_010_000,
        2_000,
    );

    let inc_id = match dec {
        ResponseDecision::Suspended {
            incident_id,
            pid,
            fan_out_active_peers,
            ..
        } => {
            assert_eq!(pid, 5001);
            assert_eq!(fan_out_active_peers, 2);
            incident_id
        }
        other => panic!("expected suspended, got {other:?}"),
    };

    // ONLY single verified process 5001 was suspended; parent 5000 and sibling 5002 untouched!
    assert_eq!(ops.signals(), vec![(5001, ReversibleSignal::SigStop)]);
    assert_eq!(ops.inspect_live(5000).unwrap().state, ProcessState::Running);
    assert_eq!(ops.inspect_live(5002).unwrap().state, ProcessState::Running);

    // Alerts include both ProcessSuspended and FanOutPeerWarning, both un-suppressible & redacted!
    let alerts = ctrl.drain_alerts();
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == SessionAlertKind::FanOutPeerWarning)
    );
    assert!(
        alerts
            .iter()
            .any(|a| a.kind == SessionAlertKind::ProcessSuspended)
    );
    let alerts_json = serde_json::to_string(&alerts).unwrap();
    assert!(!alerts_json.contains("Passport_2026_SUPERSECRET"));
    assert!(!alerts_json.contains("SecretTaxReturns"));
    assert!(!alerts_json.contains("/home/alice/Private"));

    // Golden redaction check on RedactedIncidentView & IPC summary vs root-only journal:
    let state = ctrl.journal().load_verified().unwrap();
    let root_inc = state.incidents.get(&inc_id).unwrap();
    assert!(root_inc.attribution_root_only.is_some());
    assert_eq!(root_inc.lineage_context.len(), 1);
    assert_eq!(root_inc.lineage_context[0].pid, 5000);

    let redacted_json = serde_json::to_string(&root_inc.to_redacted_view()).unwrap();
    assert!(!redacted_json.contains("Passport_2026_SUPERSECRET"));
    assert!(!redacted_json.contains("SecretTaxReturns"));
    assert!(!redacted_json.contains("/home/alice/Private"));

    let ipc_summary = root_inc.to_ipc_summary().unwrap();
    let ipc_json = serde_json::to_string(&ipc_summary).unwrap();
    assert!(!ipc_json.contains("Passport_2026_SUPERSECRET"));
    assert!(!ipc_json.contains("/home/alice"));

    // Retention pruning preserves open suspended incidents while pruning old closed alerts!
    let mut j = IncidentJournal::open_in_dir(dir.path(), 10).unwrap();
    j.append(
        "inc-old-closed".to_owned(),
        10,
        10,
        IncidentJournalEvent::AlertRecorded {
            target: None,
            risk_score: 70,
            risk_level: RiskLevel::High,
            confidence: AttributionConfidence::Medium,
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 2,
            reason: "old alert".to_owned(),
            evidence: Vec::new(),
            sample_paths_root_only: Vec::new(),
            attribution_root_only: None,
            lineage_context: Vec::new(),
        },
    )
    .unwrap();
    let pruned = j.prune_closed(1_700_000_000_000).unwrap();
    assert_eq!(pruned, 1);
    let after_prune = j.load_verified().unwrap();
    assert!(!after_prune.incidents.contains_key("inc-old-closed"));
    assert!(after_prune.incidents.contains_key(&inc_id));

    // Also test direct execute_verified_resume on journal & parser roundtrip.
    let raw_bytes = fs::read(j.path()).unwrap();
    assert!(parse_and_verify_journal_bytes(&raw_bytes).is_ok());

    ops.set_tracer(5001, 0);
    let res = execute_verified_resume(
        &mut j,
        &inc_id,
        &ops,
        ResumeExecutionRequest {
            actor_uid: 0,
            via_emergency_cli: true,
            user_confirmed: true,
            confirm_ambiguous: false,
            wall_time_ms: 1_700_000_020_000,
            monotonic_ns: 9_000,
        },
    )
    .unwrap();
    assert!(res.signal_outcome.is_delivered());
    assert_eq!(
        j.load_verified()
            .unwrap()
            .incidents
            .get(&inc_id)
            .unwrap()
            .status,
        IncidentStatus::ResumedEmergency
    );

    // Silence unused import warning for ProtectionReason check
    let _ = ProtectionReason::PidOneOrZero;
}
