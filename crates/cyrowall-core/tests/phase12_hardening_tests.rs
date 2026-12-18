#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Phase 12 security hardening, fault-injection, default-off safety, attribution accuracy,
//! and config upgrade/rollback verification suite (`12-SERTLESTIRME-TEST/TODO.md`).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cyrowall_core::{
    AttributionConfig, AttributionProvider, CanaryConfig, CanaryRegistryStore, CyroWallConfig,
    DetectionEngine, EbpfTelemetryConfig, EbpfTelemetryPipeline, ErrorCode, IncidentJournal,
    IncidentJournalEvent, IncidentStatus, LiveProcessSnapshot, OperationMode,
    PersistedProcessIdentity, ProcessControlOps, ProcessState, ProtectedRootConfig,
    RawAttributionSnapshot, RawParentSnapshot, ResponseConfig, ResponseContext, ResponseController,
    ResponseDecision, ResumeExecutionRequest, ReversibleSignal, RiskAssessment, RiskLevel,
    SelfProcessIdentity, SignalMechanism, SignalOutcome, SourceAttributionEngine, StopOwnership,
    VerifiedSignalTarget, evaluate_emergency_status, execute_verified_resume,
    parse_and_migrate_config,
};
use cyrowall_events::{
    AttributionConfidence, EventKind, EventSource, FileEvent, NamespaceIsolation, ProcessIdentity,
};

// ---------------------------------------------------------------------------
// 1. Default-off safety invariants for risky / high-FP automated actions
// ---------------------------------------------------------------------------

#[test]
fn dangerous_or_high_fp_automations_are_disabled_by_default() {
    let cfg = CyroWallConfig::default();
    assert!(cfg.validate().is_ok());

    // Never auto-suspend by default (`README §4 #4`, `12-SERTLESTIRME-TEST/TODO.md` #15)
    assert_eq!(cfg.mode, OperationMode::AlertOnly);
    assert!(!cfg.mode.allows_intervention());
    assert!(cfg.mode.is_non_blocking());
    assert!(!cfg.response.suspend_opt_in_confirmed);
    assert!(cfg.protected_roots.is_empty());

    // All optional / invasive subsystems strictly off by default
    assert!(!cfg.optional_features.permission_gating);
    assert!(!cfg.optional_features.ebpf_telemetry);
    assert!(!cfg.optional_features.btrfs_snapshots);
    assert!(!cfg.optional_features.local_llm_explainer);

    // Entropy alone can NEVER reach High/Critical threshold
    assert!(cfg.detection.weights.entropy_only_score_cap < cfg.detection.thresholds.high);

    // Canary read-only access does not alert by default (avoids backup/AV/indexer FP)
    assert!(!cfg.canary.alert_on_read);
}

// ---------------------------------------------------------------------------
// 2. Config upgrade / migration / rollback / corrupt TOML & permission guards
// ---------------------------------------------------------------------------

#[test]
fn config_upgrade_migration_and_corrupt_rejection() {
    // v0 -> v1 legacy config with SUSPEND must downgrade safely to ALERT_ONLY
    let legacy_suspend = r#"
schema_version = 0
mode = "SUSPEND"
"#;
    let (migrated, report) = parse_and_migrate_config(legacy_suspend).expect("v0 migrates safely");
    assert!(report.migrated);
    assert_eq!(migrated.schema_version, 1);
    assert_eq!(migrated.mode, OperationMode::AlertOnly);
    assert!(!migrated.response.suspend_opt_in_confirmed);

    // Future unknown schema version rejected (prevents silent downgrade/misparse)
    let future_schema = "schema_version = 99\nmode = \"ALERT_ONLY\"\n";
    let err = parse_and_migrate_config(future_schema).expect_err("future schema must fail");
    assert_eq!(err.code(), ErrorCode::ConfigSchemaVersion);

    // Corrupt TOML syntax rejected cleanly
    let corrupt_toml = "schema_version = 1\nmode = [unterminated\n";
    let err = parse_and_migrate_config(corrupt_toml).expect_err("corrupt TOML must fail");
    assert_eq!(err.code(), ErrorCode::ConfigParse);

    // Unknown field rejected (`deny_unknown_fields`) — catches typos / partial upgrade mismatch
    let unknown_field = "schema_version = 1\nmode = \"ALERT_ONLY\"\nauto_kill = true\n";
    let err = parse_and_migrate_config(unknown_field).expect_err("unknown field must fail");
    assert_eq!(err.code(), ErrorCode::ConfigParse);

    // Permission gating in non-blocking mode rejected
    let invalid_perm = r#"
schema_version = 1
mode = "ALERT_ONLY"
[optional_features]
permission_gating = true
"#;
    let err = parse_and_migrate_config(invalid_perm).expect_err("perm gating in ALERT_ONLY fails");
    assert_eq!(err.code(), ErrorCode::ConfigSafetyViolation);
}

#[test]
fn world_writable_journal_and_canary_dirs_are_rejected_sec_p12_05() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // World-writable incident journal directory must be rejected
    let bad_journal_dir = tmp.path().join("world_writable_journal");
    fs::create_dir(&bad_journal_dir).expect("mkdir");
    fs::set_permissions(&bad_journal_dir, fs::Permissions::from_mode(0o777)).expect("chmod 777");
    let err = IncidentJournal::open_in_dir(&bad_journal_dir, 10)
        .expect_err("world-writable incident dir must be refused");
    assert_eq!(err.code(), ErrorCode::IncidentJournalFailure);
    assert!(err.to_string().contains("world-writable"));

    // World-writable canary metadata directory must be rejected
    let bad_canary_dir = tmp.path().join("world_writable_canary");
    fs::create_dir(&bad_canary_dir).expect("mkdir");
    fs::set_permissions(&bad_canary_dir, fs::Permissions::from_mode(0o777)).expect("chmod 777");
    let store = CanaryRegistryStore::new(bad_canary_dir);
    let err = store
        .load_or_init(Some([0x42; 32]))
        .expect_err("world-writable canary metadata_dir must be refused");
    assert_eq!(err.code(), ErrorCode::CanaryLifecycleFailure);
    assert!(err.to_string().contains("world-writable"));

    // Tightening 0755 -> 0700 on owned incident dir succeeds cleanly
    let loose_journal_dir = tmp.path().join("loose_journal");
    fs::create_dir(&loose_journal_dir).expect("mkdir");
    fs::set_permissions(&loose_journal_dir, fs::Permissions::from_mode(0o755)).expect("chmod 755");
    let _journal = IncidentJournal::open_in_dir(&loose_journal_dir, 10).expect("tightens 0755");
    let mode = fs::symlink_metadata(&loose_journal_dir)
        .expect("stat")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "incident dir should be tightened to 0700");

    // World-writable journal.jsonl file itself must be rejected on read
    let good_dir = tmp.path().join("good_journal_dir");
    let mut j = IncidentJournal::open_in_dir(&good_dir, 10).expect("open");
    j.append(
        "inc-1".to_owned(),
        1_765_000_000_000,
        100,
        IncidentJournalEvent::DaemonRestartRecovery {
            open_suspended_incident_ids: Vec::new(),
            auto_resumed: false,
        },
    )
    .expect("append");
    fs::set_permissions(j.path(), fs::Permissions::from_mode(0o666)).expect("chmod 666");
    let err = IncidentJournal::load_readonly(j.path())
        .expect_err("world-writable journal.jsonl must be rejected");
    assert_eq!(err.code(), ErrorCode::IncidentJournalFailure);
    assert!(err.to_string().contains("world-writable"));

    // Clean canary config still validates with default safe dir
    let cfg = CyroWallConfig {
        canary: CanaryConfig::default(),
        protected_roots: vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: tmp.path().to_path_buf(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        ..CyroWallConfig::default()
    };
    assert!(cfg.validate().is_ok());
}

// ---------------------------------------------------------------------------
// 3. Mock ProcessControlOps for deterministic fault-injection & recovery tests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct MockOps {
    processes: Arc<Mutex<HashMap<u32, LiveProcessSnapshot>>>,
    signals_sent: Arc<Mutex<Vec<(u32, ReversibleSignal)>>>,
}

impl MockOps {
    fn insert(&self, snap: LiveProcessSnapshot) {
        self.processes.lock().unwrap().insert(snap.pid, snap);
    }

    fn signals(&self) -> Vec<(u32, ReversibleSignal)> {
        self.signals_sent.lock().unwrap().clone()
    }
}

impl ProcessControlOps for MockOps {
    fn pidfd_supported(&self) -> bool {
        true
    }

    fn current_euid(&self) -> u32 {
        0
    }

    fn inspect_live(&self, pid: u32) -> Option<LiveProcessSnapshot> {
        self.processes.lock().unwrap().get(&pid).cloned()
    }

    fn send_signal_verified(
        &self,
        target: &VerifiedSignalTarget,
        signal: ReversibleSignal,
    ) -> SignalOutcome {
        let mut procs = self.processes.lock().unwrap();
        let Some(live) = procs.get_mut(&target.pid) else {
            return SignalOutcome::ProcessExited;
        };
        if let Err(reason) = target.matches_snapshot(live) {
            return SignalOutcome::IdentityMismatch { reason };
        }
        self.signals_sent.lock().unwrap().push((target.pid, signal));
        match signal {
            ReversibleSignal::SigStop => live.state = ProcessState::Stopped,
            ReversibleSignal::SigCont => live.state = ProcessState::Running,
        }
        SignalOutcome::Delivered {
            mechanism: SignalMechanism::PidfdSendSignal,
        }
    }
}

fn make_critical_assessment(pid: u32, start: u64, exe_comm: &str) -> RiskAssessment {
    RiskAssessment {
        score: 92,
        raw_behavioral_score: 92,
        level: RiskLevel::Critical,
        confidence: AttributionConfidence::High,
        telemetry_degraded: false,
        action_eligible: true,
        allowlist_anomaly_audit: false,
        target_process: Some(ProcessIdentity {
            pid,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(start),
            pidfd_verified: true,
            untrusted_comm: exe_comm.to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }),
        evidence: Vec::new(),
        metrics: Default::default(),
    }
}

fn make_live_snap(pid: u32, start: u64, state: ProcessState) -> LiveProcessSnapshot {
    LiveProcessSnapshot {
        pid,
        uid: 1000,
        gid: 1000,
        ppid: 1000,
        start_time_ticks: start,
        state,
        tracer_pid: 0,
        is_kthread: false,
        untrusted_comm: "sim_worker".to_owned(),
        exe_path: Some(PathBuf::from("/tmp/sim_worker")),
        exe_deleted: false,
        exe_memfd: false,
        exe_sha256: Some("a".repeat(64)),
        cgroup_path: Some("0::/user.slice/user-1000.slice/session-1.scope".to_owned()),
        systemd_unit: Some("session-1.scope".to_owned()),
    }
}

// ---------------------------------------------------------------------------
// 4. Disk-full / WAL failure aborts SIGSTOP + Corrupt/Missing WAL emergency-resume
// ---------------------------------------------------------------------------

#[test]
fn disk_full_journal_write_failure_strictly_aborts_sigstop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let journal_dir = tmp.path().join("incidents");
    let mut journal = IncidentJournal::open_in_dir(&journal_dir, 10).expect("open journal");
    journal.set_simulate_write_failure(true);

    let ops = MockOps::default();
    ops.insert(make_live_snap(44001, 77_000, ProcessState::Running));

    let resp_cfg = ResponseConfig {
        incident_dir: journal_dir,
        suspend_opt_in_confirmed: true,
        ..ResponseConfig::default()
    };
    let mut ctrl = ResponseController::new(
        resp_cfg,
        OperationMode::Suspend,
        journal,
        ops.clone(),
        SelfProcessIdentity::capture_current(),
    )
    .expect("controller");

    let assessment = make_critical_assessment(44001, 77_000, "sim_worker");
    let ctx = ResponseContext {
        protected_root_label: "Documents".to_owned(),
        affected_file_count: 15,
        first_suspicious_event_ns: Some(1_000),
        sample_paths_root_only: vec!["doc1.txt".to_owned()],
        group_label: None,
    };

    let decision = ctrl.handle_assessment(&assessment, &ctx, None, 1_765_000_000_000, 2_000);
    assert!(
        matches!(decision, ResponseDecision::JournalFailureAborted { .. }),
        "WAL disk-full must abort SIGSTOP, got {decision:?}"
    );
    assert!(
        ops.signals().is_empty(),
        "ZERO signals may be sent when write-ahead journal fails"
    );
    assert_eq!(ctrl.stats().journal_failures, 1);

    let alerts = ctrl.drain_alerts();
    assert!(
        alerts.iter().any(|a| !a.suppressible),
        "disk-full journal degradation must emit a non-suppressible alert"
    );
}

#[test]
fn emergency_resume_only_resumes_cyrowall_owned_and_stops_safely_on_corrupt_or_missing_state() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Case A: Missing journal file -> emergency-resume returns clean error, sends 0 signals
    let missing_path = tmp.path().join("nonexistent_dir/journal.jsonl");
    let ops = MockOps::default();
    ops.insert(make_live_snap(55001, 88_000, ProcessState::Stopped));
    let mut empty_journal = IncidentJournal::open_file(missing_path.clone(), 1024 * 1024)
        .expect("open empty journal handle");
    let err = execute_verified_resume(
        &mut empty_journal,
        "inc-does-not-exist",
        &ops,
        ResumeExecutionRequest {
            actor_uid: 0,
            via_emergency_cli: true,
            user_confirmed: true,
            confirm_ambiguous: false,
            wall_time_ms: 1_765_000_000_100,
            monotonic_ns: 100,
        },
    )
    .expect_err("missing incident must refuse resume");
    assert_eq!(err.code(), ErrorCode::ProcessIdentityUnverified);
    assert!(ops.signals().is_empty());

    // Case B: External process stopped NOT by CyroWall (only AlertOnly in journal) -> refused
    let dir_b = tmp.path().join("external_stop");
    let mut journal_b = IncidentJournal::open_in_dir(&dir_b, 10).expect("open b");
    journal_b
        .append(
            "inc-alert-only".to_owned(),
            1_765_000_000_000,
            10,
            IncidentJournalEvent::AlertRecorded {
                target: Some(PersistedProcessIdentity {
                    pid: 55001,
                    uid: 1000,
                    gid: 1000,
                    start_time_ticks: 88_000,
                    untrusted_comm: "sim_worker".to_owned(),
                    exe_path_root_only: Some(PathBuf::from("/tmp/sim_worker")),
                    exe_deleted: false,
                    exe_memfd: false,
                    exe_sha256: Some("a".repeat(64)),
                    cgroup_path: None,
                    systemd_unit: None,
                }),
                risk_score: 75,
                risk_level: RiskLevel::High,
                confidence: AttributionConfidence::High,
                protected_root_label: "Documents".to_owned(),
                affected_file_count: 5,
                reason: "alert_only".to_owned(),
                evidence: Vec::new(),
                sample_paths_root_only: Vec::new(),
                attribution_root_only: None,
                lineage_context: Vec::new(),
            },
        )
        .expect("append alert");

    let err = execute_verified_resume(
        &mut journal_b,
        "inc-alert-only",
        &ops,
        ResumeExecutionRequest {
            actor_uid: 0,
            via_emergency_cli: true,
            user_confirmed: true,
            confirm_ambiguous: true,
            wall_time_ms: 1_765_000_000_200,
            monotonic_ns: 200,
        },
    )
    .expect_err("must NEVER resume a process CyroWall did not suspend");
    assert_eq!(err.code(), ErrorCode::ProcessIdentityUnverified);
    assert!(ops.signals().is_empty());

    // Case C: Corrupt / tampered journal -> emergency-status and emergency-resume fail safely, 0 signals
    let raw = fs::read_to_string(journal_b.path()).expect("read");
    let tampered = raw.replace("alert_only", "tampered!!");
    fs::write(journal_b.path(), tampered).expect("write tampered");
    assert!(evaluate_emergency_status(journal_b.path(), &ops).is_err());
    assert!(
        execute_verified_resume(
            &mut journal_b,
            "inc-alert-only",
            &ops,
            ResumeExecutionRequest {
                actor_uid: 0,
                via_emergency_cli: true,
                user_confirmed: true,
                confirm_ambiguous: true,
                wall_time_ms: 1_765_000_000_300,
                monotonic_ns: 300,
            },
        )
        .is_err()
    );
    assert!(ops.signals().is_empty());
}

// ---------------------------------------------------------------------------
// 5. Event flood + BPF ring buffer loss visibility
// ---------------------------------------------------------------------------

#[test]
fn event_flood_and_bpf_ringbuf_loss_are_visible_and_block_auto_action() {
    // 1. BPF ring buffer drops are never hidden and appear in EbpfTelemetryPipeline health
    let ebpf_cfg = EbpfTelemetryConfig::default();
    let mut pipeline =
        EbpfTelemetryPipeline::new(&ebpf_cfg, Some(4026531836)).expect("ebpf pipeline");
    pipeline.sync_kernel_counters(321, 50, 1_000_000, 1_765_000_000_000);
    let health = pipeline.health_snapshot();
    assert_eq!(health.kernel_ringbuf_drops_total, 321);
    assert_eq!(health.total_dropped_events, 321);
    let marker = pipeline
        .pop_event()
        .expect("kernel drop must enqueue visible QueueOverflow marker");
    assert_eq!(marker.envelope.event.kind, EventKind::QueueOverflow);

    // 2. DetectionEngine under event-drop flag forces telemetry_degraded=true & action_eligible=false
    let mut engine =
        DetectionEngine::new(Default::default(), OperationMode::Suspend, 256, 30).expect("engine");
    let ev = FileEvent {
        monotonic_ns: 100_000_000,
        wall_time_ms: 1_765_000_000_100,
        source: EventSource::FanotifyNotify,
        kind: EventKind::CanaryTouched,
        protected_root_label: "Documents".to_owned(),
        device_id: Some(2049),
        inode: Some(1),
        relative_path_root_only: Some("000_canary.docx".to_owned()),
        process: Some(ProcessIdentity {
            pid: 9901,
            uid: 1000,
            gid: 1000,
            start_time_ticks: Some(5000),
            pidfd_verified: true,
            untrusted_comm: "sim_flood".to_owned(),
            confidence: AttributionConfidence::High,
            namespace_isolation: NamespaceIsolation::Host,
        }),
        is_canary: true,
        canary_id: Some("cnr-1".to_owned()),
        dropped_before: 42,
    };
    let assessment = engine.evaluate(&ev, None, None, None);
    assert!(assessment.telemetry_degraded);
    assert!(
        !assessment.action_eligible,
        "dropped events must downgrade confidence and prevent blind auto-suspend"
    );
}

// ---------------------------------------------------------------------------
// 6. Comprehensive source attribution accuracy matrix (`0.0%` false attribution)
// ---------------------------------------------------------------------------

struct MatrixProvider {
    snaps: HashMap<u32, RawAttributionSnapshot>,
}

impl AttributionProvider for MatrixProvider {
    fn inspect_process(&self, pid: u32, _max_lineage_depth: u8) -> Option<RawAttributionSnapshot> {
        self.snaps.get(&pid).cloned()
    }
    fn hash_executable(&self, _exe_path: &Path, _max_bytes: u64) -> Option<String> {
        Some("b".repeat(64))
    }
}

#[test]
fn source_attribution_accuracy_matrix_has_zero_false_attributions() {
    let mut snaps = HashMap::new();

    // Case 1: Spoofed comm (`comm = "systemd"` while exe is `/tmp/evil_sim`)
    snaps.insert(
        7001,
        RawAttributionSnapshot {
            live_pid: 7001,
            live_start_time_ticks: Some(10_001),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("systemd".to_owned()),
            exe_path: Some(PathBuf::from("/tmp/evil_sim")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((1, 101)),
            exe_mtime_ns: Some(100),
            exe_size_bytes: Some(4096),
            precomputed_exe_sha256: None,
            cmdline_args: vec!["/tmp/evil_sim".to_owned()],
            cwd: Some(PathBuf::from("/tmp")),
            cgroup_raw: Some("0::/user.slice/user-1000.slice/session-1.scope\n".to_owned()),
            session_id: Some(1),
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: Vec::new(),
            lineage_truncated: false,
        },
    );

    // Case 2: Deleted executable (`(deleted)`) -> confidence must NOT be High
    snaps.insert(
        7002,
        RawAttributionSnapshot {
            live_pid: 7002,
            live_start_time_ticks: Some(10_002),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("deleted_bin".to_owned()),
            exe_path: Some(PathBuf::from("/tmp/deleted_bin (deleted)")),
            exe_deleted: true,
            exe_memfd: false,
            exe_dev_ino: None,
            exe_mtime_ns: None,
            exe_size_bytes: None,
            precomputed_exe_sha256: None,
            cmdline_args: vec!["./deleted_bin".to_owned()],
            cwd: None,
            cgroup_raw: None,
            session_id: None,
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: Vec::new(),
            lineage_truncated: false,
        },
    );

    // Case 3: Fileless `memfd:` executable -> confidence must be Low/Unknown, flagged memfd
    snaps.insert(
        7003,
        RawAttributionSnapshot {
            live_pid: 7003,
            live_start_time_ticks: Some(10_003),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("memfd_runner".to_owned()),
            exe_path: Some(PathBuf::from("/memfd:payload (deleted)")),
            exe_deleted: true,
            exe_memfd: true,
            exe_dev_ino: None,
            exe_mtime_ns: None,
            exe_size_bytes: None,
            precomputed_exe_sha256: None,
            cmdline_args: vec!["memfd_runner".to_owned()],
            cwd: None,
            cgroup_raw: None,
            session_id: None,
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: Vec::new(),
            lineage_truncated: false,
        },
    );

    // Case 4: Interpreter-hosted script (`python3 /tmp/sim_script.py`)
    snaps.insert(
        7004,
        RawAttributionSnapshot {
            live_pid: 7004,
            live_start_time_ticks: Some(10_004),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("python3".to_owned()),
            exe_path: Some(PathBuf::from("/usr/bin/python3.13")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((1, 104)),
            exe_mtime_ns: Some(200),
            exe_size_bytes: Some(16_384),
            precomputed_exe_sha256: None,
            cmdline_args: vec![
                "python3".to_owned(),
                "/tmp/sim_script.py".to_owned(),
                "--secret=do_not_leak".to_owned(),
            ],
            cwd: Some(PathBuf::from("/tmp")),
            cgroup_raw: Some("0::/user.slice/user-1000.slice/session-1.scope\n".to_owned()),
            session_id: Some(1),
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: vec![RawParentSnapshot {
                pid: 1000,
                ppid: Some(1),
                start_time_ticks: Some(500),
                uid: Some(1000),
                comm: Some("bash".to_owned()),
                exe_path: Some(PathBuf::from("/usr/bin/bash")),
                exe_deleted: false,
            }],
            lineage_truncated: false,
        },
    );

    // Case 5: Container / Flatpak namespace (`nspid_depth > 1`, flatpak cgroup)
    snaps.insert(
        7005,
        RawAttributionSnapshot {
            live_pid: 7005,
            live_start_time_ticks: Some(10_005),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("flatpak_app".to_owned()),
            exe_path: Some(PathBuf::from("/app/bin/viewer")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((2, 105)),
            exe_mtime_ns: Some(300),
            exe_size_bytes: Some(8192),
            precomputed_exe_sha256: None,
            cmdline_args: vec!["/app/bin/viewer".to_owned()],
            cwd: None,
            cgroup_raw: Some(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.example.App-7005.scope\n"
                    .to_owned(),
            ),
            session_id: Some(1),
            nspid_depth: 2,
            namespace_isolation: NamespaceIsolation::Flatpak,
            ld_preload_present: false,
            parents: Vec::new(),
            lineage_truncated: true,
        },
    );

    // Case 6: PID reuse (event recorded start_time=9999, live `/proc` shows 99999) -> MUST yield Unknown!
    snaps.insert(
        7006,
        RawAttributionSnapshot {
            live_pid: 7006,
            live_start_time_ticks: Some(99_999),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("innocent_new_proc".to_owned()),
            exe_path: Some(PathBuf::from("/usr/bin/kate")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((1, 106)),
            exe_mtime_ns: Some(400),
            exe_size_bytes: Some(8192),
            precomputed_exe_sha256: None,
            cmdline_args: vec!["/usr/bin/kate".to_owned()],
            cwd: None,
            cgroup_raw: None,
            session_id: None,
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: Vec::new(),
            lineage_truncated: false,
        },
    );

    // Case 7: Process already exited (missing from `/proc`) -> MUST yield Unknown, never guess!
    let mut engine =
        SourceAttributionEngine::new(AttributionConfig::default(), MatrixProvider { snaps })
            .expect("engine");

    let cases: [(u32, u64, &str); 7] = [
        (7001, 10_001, "systemd"),
        (7002, 10_002, "deleted_bin"),
        (7003, 10_003, "memfd_runner"),
        (7004, 10_004, "python3"),
        (7005, 10_005, "flatpak_app"),
        (7006, 9_999, "old_attacker"), // PID reuse mismatch!
        (7007, 10_007, "ephemeral_exited"),
    ];

    for (idx, (pid, start, comm)) in cases.iter().enumerate() {
        let _ = engine.enqueue(
            ProcessIdentity {
                pid: *pid,
                uid: 1000,
                gid: 1000,
                start_time_ticks: Some(*start),
                pidfd_verified: true,
                untrusted_comm: (*comm).to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: NamespaceIsolation::Host,
            },
            (idx as u64 + 1) * 1_000_000,
        );
    }

    let results = engine.process_pending(16, 100_000_000);
    assert_eq!(results.len(), 7);

    let by_pid: HashMap<u32, _> = results.into_iter().map(|r| (r.pid, r)).collect();

    // 1. Spoofed comm flagged, exe is real binary not "systemd"
    let r1 = &by_pid[&7001];
    assert!(r1.comm_spoofed, "spoofed comm must be detected");
    assert_eq!(
        r1.to_redacted_summary().exe_basename.as_deref(),
        Some("evil_sim")
    );

    // 2. Deleted exe downgraded from High
    let r2 = &by_pid[&7002];
    assert!(r2.exe_deleted);
    assert!(matches!(
        r2.confidence,
        AttributionConfidence::Low | AttributionConfidence::Unknown
    ));

    // 3. memfd exe flagged and downgraded
    let r3 = &by_pid[&7003];
    assert!(r3.exe_memfd);
    assert!(matches!(
        r3.confidence,
        AttributionConfidence::Low | AttributionConfidence::Unknown
    ));

    // 4. Interpreter detected cleanly; redacted view leaks NO secret script path/args
    let r4 = &by_pid[&7004];
    assert!(r4.interpreter.is_some());
    let r4_redacted = serde_json::to_string(&r4.to_redacted_summary()).unwrap();
    assert!(!r4_redacted.contains("do_not_leak"));
    assert!(!r4_redacted.contains("/tmp/sim_script.py"));

    // 5. Flatpak namespace preserved and never falsely reported as Host
    let r5 = &by_pid[&7005];
    assert_eq!(r5.namespace_isolation, NamespaceIsolation::Flatpak);

    // 6. PID reuse MUST yield Unknown and NEVER attribute to innocent `/usr/bin/kate`!
    let r6 = &by_pid[&7006];
    assert_eq!(r6.confidence, AttributionConfidence::Unknown);
    assert!(
        r6.exe_path_root_only.is_none(),
        "PID reuse must NOT attach the innocent replacement binary"
    );

    // 7. Exited process MUST yield Unknown
    let r7 = &by_pid[&7007];
    assert_eq!(r7.confidence, AttributionConfidence::Unknown);
    assert!(r7.exe_path_root_only.is_none());

    // Confirm IncidentStatus::Suspended and StopOwnership::CyroWallOwned types stay usable
    let _ = (IncidentStatus::Suspended, StopOwnership::CyroWallOwned);
}
