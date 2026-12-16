#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Synthetic source attribution accuracy, anti-spoofing, PID-reuse, namespace, redaction,
//! and bounded-queue tests (`06-DAVRANIS-ANALIZI/TODO.md`, `testing.md`, `ADR-011`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use cyrowall_core::{
    AttributionConfig, AttributionEvidenceKind, AttributionProvider, LaunchHint, PackageOwnership,
    QueuePushOutcome, RawAttributionSnapshot, RawParentSnapshot, SourceAttributionEngine,
};
use cyrowall_events::{AttributionConfidence, NamespaceIsolation, ProcessIdentity};

struct MockAttributionProvider {
    snapshots: HashMap<u32, RawAttributionSnapshot>,
    hashes: HashMap<PathBuf, String>,
    packages: HashMap<PathBuf, PackageOwnership>,
}

impl MockAttributionProvider {
    fn new() -> Self {
        Self {
            snapshots: HashMap::new(),
            hashes: HashMap::new(),
            packages: HashMap::new(),
        }
    }
}

impl AttributionProvider for MockAttributionProvider {
    fn inspect_process(&self, pid: u32, _max_lineage_depth: u8) -> Option<RawAttributionSnapshot> {
        self.snapshots.get(&pid).cloned()
    }

    fn hash_executable(&self, exe_path: &Path, _max_bytes: u64) -> Option<String> {
        self.hashes.get(exe_path).cloned()
    }

    fn query_package_owner(&self, exe_path: &Path, _timeout_ms: u64) -> PackageOwnership {
        self.packages
            .get(exe_path)
            .cloned()
            .unwrap_or(PackageOwnership::Unpackaged)
    }
}

fn host_id(pid: u32, start: u64, comm: &str, pidfd: bool) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        uid: 1000,
        gid: 1000,
        start_time_ticks: Some(start),
        pidfd_verified: pidfd,
        untrusted_comm: comm.to_owned(),
        confidence: if pidfd {
            AttributionConfidence::High
        } else {
            AttributionConfidence::Medium
        },
        namespace_isolation: NamespaceIsolation::Host,
    }
}

#[test]
fn verified_host_binary_produces_high_confidence_and_caches_exe_sha256() {
    let mut provider = MockAttributionProvider::new();
    let exe = PathBuf::from("/usr/bin/editor");
    let digest = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff".to_owned();
    provider.hashes.insert(exe.clone(), digest.clone());
    provider.packages.insert(
        exe.clone(),
        PackageOwnership::Packaged {
            manager: "rpm".to_owned(),
            package: "editor-1.2-1.fc45".to_owned(),
        },
    );
    provider.snapshots.insert(
        3001,
        RawAttributionSnapshot {
            live_pid: 3001,
            live_start_time_ticks: Some(44_000),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("editor".to_owned()),
            exe_path: Some(exe),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((2049, 777)),
            exe_mtime_ns: Some(1_700_000_000_000),
            exe_size_bytes: Some(200_000),
            precomputed_exe_sha256: None,
            cmdline_args: vec![
                "/usr/bin/editor".to_owned(),
                "/home/alice/notes.txt".to_owned(),
            ],
            cwd: Some(PathBuf::from("/home/alice/Documents")),
            cgroup_raw: Some(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-konsole-1.scope\n"
                    .to_owned(),
            ),
            session_id: Some(3),
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: vec![RawParentSnapshot {
                pid: 2000,
                ppid: Some(1),
                start_time_ticks: Some(10_000),
                uid: Some(1000),
                comm: Some("konsole".to_owned()),
                exe_path: Some(PathBuf::from("/usr/bin/konsole")),
                exe_deleted: false,
            }],
            lineage_truncated: false,
        },
    );

    let mut engine = SourceAttributionEngine::new(AttributionConfig::default(), provider).unwrap();
    let id = host_id(3001, 44_000, "editor", true);

    let a1 = engine.attribute_now(&id, 1_000_000_000);
    assert_eq!(a1.confidence, AttributionConfidence::High);
    assert_eq!(a1.exe_sha256.as_deref(), Some(digest.as_str()));
    assert!(!a1.comm_spoofed);
    assert!(
        a1.launch_hints
            .contains(&LaunchHint::ParentInteractiveTerminal)
    );
    assert_eq!(a1.systemd_unit.as_deref(), Some("app-konsole-1.scope"));
    assert!(matches!(
        a1.package_owner,
        PackageOwnership::Packaged { .. }
    ));
    assert_eq!(engine.stats().hash_cache_misses, 1);

    // Second lookup hits LRU SHA-256 cache without re-hashing
    let a2 = engine.attribute_now(&id, 2_000_000_000);
    assert_eq!(a2.exe_sha256, a1.exe_sha256);
    assert_eq!(engine.stats().hash_cache_hits, 1);
}

#[test]
fn detects_spoofed_comm_and_tmp_staging_without_trusting_process_name() {
    let mut provider = MockAttributionProvider::new();
    provider.snapshots.insert(
        3002,
        RawAttributionSnapshot {
            live_pid: 3002,
            live_start_time_ticks: Some(55_000),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("systemd".to_owned()), // spoofed via prctl(PR_SET_NAME)
            exe_path: Some(PathBuf::from("/tmp/.cache/dropper_bin")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((2049, 888)),
            exe_mtime_ns: Some(1_700_000_000_000),
            exe_size_bytes: Some(40_000),
            precomputed_exe_sha256: Some("b".repeat(64)),
            cmdline_args: vec!["systemd".to_owned()],
            cwd: Some(PathBuf::from("/tmp")),
            cgroup_raw: Some("0::/user.slice/user-1000.slice\n".to_owned()),
            session_id: Some(2),
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: vec![],
            lineage_truncated: false,
        },
    );

    let mut engine = SourceAttributionEngine::new(AttributionConfig::default(), provider).unwrap();
    let res = engine.attribute_now(&host_id(3002, 55_000, "systemd", true), 1_000);

    assert!(res.comm_spoofed);
    assert_eq!(res.exe_basename.as_deref(), Some("dropper_bin"));
    assert!(res.launch_hints.contains(&LaunchHint::ExecutableInTmp));
    assert!(res.launch_hints.contains(&LaunchHint::CwdInTmpOrShm));
    assert!(
        res.evidence
            .iter()
            .any(|e| e.kind == AttributionEvidenceKind::CommSpoofingIndicator)
    );
}

#[test]
fn caps_deleted_and_memfd_executables_at_low_confidence() {
    let mut provider = MockAttributionProvider::new();
    provider.snapshots.insert(
        3003,
        RawAttributionSnapshot {
            live_pid: 3003,
            live_start_time_ticks: Some(66_000),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("kworker".to_owned()),
            exe_path: Some(PathBuf::from("/memfd:stage2 (deleted)")),
            exe_deleted: true,
            exe_memfd: true,
            exe_dev_ino: None,
            exe_mtime_ns: None,
            exe_size_bytes: None,
            precomputed_exe_sha256: None,
            cmdline_args: vec![],
            cwd: Some(PathBuf::from("/dev/shm")),
            cgroup_raw: Some("0::/user.slice/user-1000.slice\n".to_owned()),
            session_id: Some(2),
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: vec![],
            lineage_truncated: true,
        },
    );

    let mut engine = SourceAttributionEngine::new(AttributionConfig::default(), provider).unwrap();
    let res = engine.attribute_now(&host_id(3003, 66_000, "kworker", true), 1_000);

    assert!(res.exe_deleted);
    assert!(res.exe_memfd);
    assert!(res.comm_spoofed);
    assert_eq!(res.confidence, AttributionConfidence::Low);
    assert!(
        res.evidence
            .iter()
            .any(|e| e.kind == AttributionEvidenceKind::ExecutableDeletedOrMemfd)
    );
}

#[test]
fn extracts_interpreter_script_launch_hints_and_redacts_secrets_and_paths() {
    let mut provider = MockAttributionProvider::new();
    provider.snapshots.insert(
        3004,
        RawAttributionSnapshot {
            live_pid: 3004,
            live_start_time_ticks: Some(77_000),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("python3".to_owned()),
            exe_path: Some(PathBuf::from("/usr/bin/python3.12")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: Some((2049, 999)),
            exe_mtime_ns: Some(1_700_000_000_000),
            exe_size_bytes: Some(50_000),
            precomputed_exe_sha256: Some("c".repeat(64)),
            cmdline_args: vec![
                "python3".to_owned(),
                "-u".to_owned(),
                "/home/alice/Downloads/invoice_macro.py".to_owned(),
                "--token=SUPERSECRET_API_KEY_999".to_owned(),
            ],
            cwd: Some(PathBuf::from("/home/alice/Downloads")),
            cgroup_raw: Some("0::/user.slice/user-1000.slice\n".to_owned()),
            session_id: Some(4),
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: true,
            parents: vec![RawParentSnapshot {
                pid: 2500,
                ppid: Some(1),
                start_time_ticks: Some(12_000),
                uid: Some(1000),
                comm: Some("firefox".to_owned()),
                exe_path: Some(PathBuf::from("/usr/lib64/firefox/firefox")),
                exe_deleted: false,
            }],
            lineage_truncated: false,
        },
    );

    let mut engine = SourceAttributionEngine::new(AttributionConfig::default(), provider).unwrap();
    let res = engine.attribute_now(&host_id(3004, 77_000, "python3", true), 1_000);

    let interp = res.interpreter.as_ref().expect("interpreter context");
    assert_eq!(interp.interpreter_name, "python3.12");
    assert_eq!(interp.script_basename.as_deref(), Some("invoice_macro.py"));
    assert!(
        !interp
            .redacted_cmdline_summary
            .contains("SUPERSECRET_API_KEY_999"),
        "secret token must be masked in cmdline summary"
    );
    assert!(res.ld_preload_detected);
    assert_eq!(res.confidence, AttributionConfidence::Medium); // capped due to LD_PRELOAD
    assert!(res.launch_hints.contains(&LaunchHint::ScriptInDownloads));
    assert!(res.launch_hints.contains(&LaunchHint::CwdInDownloads));
    assert!(res.launch_hints.contains(&LaunchHint::ParentBrowser));

    // Golden redaction check (`DH-04`): user-session summary must leak zero full paths or secrets
    let redacted = res.to_redacted_summary();
    let json = serde_json::to_string(&redacted).expect("serialize redacted");
    assert!(!json.contains("/home/alice"));
    assert!(!json.contains("SUPERSECRET_API_KEY_999"));
    assert!(json.contains("invoice_macro.py"));
}

#[test]
fn pid_reuse_and_missing_process_return_unknown_never_guessing() {
    let mut provider = MockAttributionProvider::new();
    // Live PID 3005 has DIFFERENT start_time_ticks (PID reuse!)
    provider.snapshots.insert(
        3005,
        RawAttributionSnapshot {
            live_pid: 3005,
            live_start_time_ticks: Some(999_999),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("innocent_cat".to_owned()),
            exe_path: Some(PathBuf::from("/usr/bin/cat")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: None,
            exe_mtime_ns: None,
            exe_size_bytes: None,
            precomputed_exe_sha256: None,
            cmdline_args: vec!["cat".to_owned()],
            cwd: None,
            cgroup_raw: None,
            session_id: None,
            nspid_depth: 1,
            namespace_isolation: NamespaceIsolation::Host,
            ld_preload_present: false,
            parents: vec![],
            lineage_truncated: false,
        },
    );

    let mut engine = SourceAttributionEngine::new(AttributionConfig::default(), provider).unwrap();

    // Case A: PID reuse contradiction -> UNKNOWN, never attributes to `/usr/bin/cat`!
    let reused = engine.attribute_now(&host_id(3005, 111_111, "sim_bad", true), 1_000);
    assert_eq!(reused.confidence, AttributionConfidence::Unknown);
    assert!(reused.exe_path_root_only.is_none());
    assert!(
        reused
            .evidence
            .iter()
            .any(|e| e.kind == AttributionEvidenceKind::ContradictionDetected)
    );
    assert_eq!(engine.stats().pid_reuse_contradictions, 1);

    // Case B: Process already exited (not in /proc) -> UNKNOWN
    let exited = engine.attribute_now(&host_id(3999, 222_222, "gone", true), 2_000);
    assert_eq!(exited.confidence, AttributionConfidence::Unknown);
    assert!(
        exited
            .evidence
            .iter()
            .any(|e| e.kind == AttributionEvidenceKind::MissingEvidence)
    );

    // Case C: Missing start_time_ticks at event time -> UNKNOWN
    let no_start = ProcessIdentity::unknown(3005, NamespaceIsolation::Unresolved);
    let unk = engine.attribute_now(&no_start, 3_000);
    assert_eq!(unk.confidence, AttributionConfidence::Unknown);
}

#[test]
fn container_and_flatpak_namespaces_are_flagged_and_queue_overflow_is_bounded() {
    let mut provider = MockAttributionProvider::new();
    provider.snapshots.insert(
        3006,
        RawAttributionSnapshot {
            live_pid: 3006,
            live_start_time_ticks: Some(88_000),
            live_uid: Some(1000),
            live_gid: Some(1000),
            live_comm: Some("worker".to_owned()),
            exe_path: Some(PathBuf::from("/usr/bin/worker")),
            exe_deleted: false,
            exe_memfd: false,
            exe_dev_ino: None,
            exe_mtime_ns: None,
            exe_size_bytes: None,
            precomputed_exe_sha256: None,
            cmdline_args: vec!["worker".to_owned()],
            cwd: None,
            cgroup_raw: Some("0::/machine.slice/libpod-deadbeef.scope/container\n".to_owned()),
            session_id: None,
            nspid_depth: 2,
            namespace_isolation: NamespaceIsolation::Container,
            ld_preload_present: false,
            parents: vec![],
            lineage_truncated: false,
        },
    );

    let cfg = AttributionConfig {
        queue_capacity: 16,
        ..AttributionConfig::default()
    };
    let mut engine = SourceAttributionEngine::new(cfg, provider).unwrap();
    let id = host_id(3006, 88_000, "worker", true);

    // Enqueue 20 requests into a capacity-16 bounded queue -> 4 explicit drops
    let mut dropped = 0u32;
    for i in 0..20 {
        if let QueuePushOutcome::DroppedOverflow { .. } = engine.enqueue(id.clone(), i) {
            dropped += 1;
        }
    }
    assert_eq!(dropped, 4);
    assert_eq!(engine.stats().requests_dropped_overflow, 4);

    let results = engine.process_pending(1, 100);
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0].namespace_isolation,
        NamespaceIsolation::Container
    );
    assert_eq!(results[0].confidence, AttributionConfidence::Medium);
    assert!(
        results[0]
            .evidence
            .iter()
            .any(|e| e.kind == AttributionEvidenceKind::NamespaceIsolationDetected)
    );
}
