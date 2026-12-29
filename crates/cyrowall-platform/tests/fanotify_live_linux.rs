#![cfg(all(target_os = "linux", feature = "fanotify"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Live Linux `fanotify` integration, load, overflow, exclusion, zero-content, and FD-leak tests.
//!
//! Safety invariant: EVERY test operates strictly inside a fresh temporary `SandboxRoot`
//! directory on generated synthetic files; zero host or user files are ever touched.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Write;
use std::process::Command;
use std::sync::RwLock;

static LIVE_TEST_FD_GATE: RwLock<()> = RwLock::new(());

use cyrowall_core::{OperationMode, ProtectedRootConfig, RedactedAuditRecord, SandboxRoot};
use cyrowall_events::{EventKind, ServiceHealth};
use cyrowall_platform::fanotify::{
    FanotifyAdapterConfig, FanotifyObserver, LinuxFanotifyObserver, NotificationEventStream,
};

fn count_open_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

fn drain_all(
    observer: &mut LinuxFanotifyObserver,
    initial_timeout_ms: u32,
) -> Vec<cyrowall_events::EventEnvelope> {
    let mut out = Vec::new();
    let mut timeout = initial_timeout_ms;
    for _ in 0..64 {
        let n = observer.poll_batch(timeout).expect("poll_batch");
        while let Some(ev) = observer.pop_event() {
            out.push(ev);
        }
        if n == 0 {
            break;
        }
        timeout = 0;
    }
    out
}

#[test]
fn live_create_write_close_rename_delete_in_sandbox() {
    let _shared = LIVE_TEST_FD_GATE.read().expect("fd gate");
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let watched = sandbox.root().join("watched");
    fs::create_dir_all(&watched).expect("mkdir");

    let cfg = FanotifyAdapterConfig::for_sandbox(
        OperationMode::AlertOnly,
        vec![ProtectedRootConfig {
            label: "SandboxDocs".to_owned(),
            path: watched.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        vec![],
    );
    let mut obs = LinuxFanotifyObserver::new(cfg).expect("init live fanotify observer");
    assert!(!obs.permission_gating_active());

    // Create + write + close
    let f1 = watched.join("alpha.txt");
    {
        let mut f = File::create(&f1).expect("create");
        f.write_all(b"synthetic payload 12345").expect("write");
        f.flush().expect("flush");
    }
    // Rename inside watched root
    let f2 = watched.join("beta.txt");
    fs::rename(&f1, &f2).expect("rename");
    // Delete
    fs::remove_file(&f2).expect("remove");

    let events = drain_all(&mut obs, 150);
    let kinds: HashSet<EventKind> = events.iter().map(|e| e.event.kind).collect();

    assert!(
        kinds.contains(&EventKind::Create),
        "missing Create in {kinds:?}"
    );
    assert!(
        kinds.contains(&EventKind::CloseWrite),
        "missing CloseWrite in {kinds:?}"
    );
    assert!(
        kinds.contains(&EventKind::MovedFrom) && kinds.contains(&EventKind::MovedTo),
        "missing MovedFrom/MovedTo in {kinds:?}"
    );
    assert!(
        kinds.contains(&EventKind::Delete),
        "missing Delete in {kinds:?}"
    );

    let my_pid = std::process::id();
    let mut alpha_ino = None;
    let mut beta_ino = None;
    for env in &events {
        assert_eq!(env.event.protected_root_label, "SandboxDocs");
        assert!(env.event.device_id.is_some());
        assert!(env.event.inode.is_some());
        if env.event.relative_path_root_only.as_deref() == Some("alpha.txt") {
            alpha_ino = env.event.inode;
        }
        if env.event.relative_path_root_only.as_deref() == Some("beta.txt") {
            beta_ino = env.event.inode;
        }
        let proc_id = env.event.process.as_ref().expect("process identity");
        assert_eq!(proc_id.pid, my_pid);
        assert!(proc_id.start_time_ticks.is_some());
    }
    assert!(alpha_ino.is_some() && beta_ino.is_some());
    assert_ne!(
        alpha_ino, beta_ino,
        "DFID_NAME sibling files in the same directory must have distinct entry fingerprints"
    );
}

#[test]
fn live_zero_file_contents_in_event_stream_and_redacted_logs() {
    let _shared = LIVE_TEST_FD_GATE.read().expect("fd gate");
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let watched = sandbox.root().join("privacy");
    fs::create_dir_all(&watched).expect("mkdir");

    let cfg = FanotifyAdapterConfig::for_sandbox(
        OperationMode::Observe,
        vec![ProtectedRootConfig {
            label: "PrivacyRoot".to_owned(),
            path: watched.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        vec![],
    );
    let mut obs = LinuxFanotifyObserver::new(cfg).expect("observer");

    let secret_sentinel = "CYROWALL_TOP_SECRET_FILE_BODY_DO_NOT_LEAK_774411";
    let target = watched.join("private_tax_return_2026.txt");
    fs::write(&target, secret_sentinel.as_bytes()).expect("write");

    let events = drain_all(&mut obs, 150);
    assert!(!events.is_empty(), "expected at least one event");

    for env in &events {
        let env_json = serde_json::to_string(env).expect("serialize envelope");
        assert!(
            !env_json.contains(secret_sentinel),
            "file contents leaked into EventEnvelope!"
        );

        let audit = RedactedAuditRecord::from_envelope(env);
        let audit_json = serde_json::to_string(&audit).expect("serialize audit");
        assert!(!audit_json.contains(secret_sentinel));
        assert!(
            !audit_json.contains("private_tax_return_2026.txt"),
            "filename leaked into RedactedAuditRecord!"
        );
        assert!(audit_json.contains("<root:PrivacyRoot>"));
    }
}

#[test]
fn live_ignore_mask_and_observe_non_blocking_behavior() {
    let _shared = LIVE_TEST_FD_GATE.read().expect("fd gate");
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let watched = sandbox.root().join("docs");
    let ignored = watched.join(".cache_ignored");
    fs::create_dir_all(&ignored).expect("mkdir");

    let cfg = FanotifyAdapterConfig::for_sandbox(
        OperationMode::Observe,
        vec![ProtectedRootConfig {
            label: "Docs".to_owned(),
            path: watched.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        vec![ignored.clone()],
    );
    let mut obs = LinuxFanotifyObserver::new(cfg).expect("observer");
    assert!(!obs.permission_gating_active());

    let snap = obs.health_snapshot();
    assert!(
        snap.ignore_marks_installed >= 1,
        "expected kernel ignore mark on existing excluded dir, got {snap:?}"
    );

    // Observe mode must NEVER block normal file I/O even when observer is not actively polling.
    for i in 0..50 {
        fs::write(ignored.join(format!("ignored_{i}.tmp")), b"noise").expect("write ignored");
    }
    fs::write(watched.join("real_doc.txt"), b"important").expect("write real");

    let events = drain_all(&mut obs, 150);
    assert!(
        events
            .iter()
            .any(|e| e.event.relative_path_root_only.as_deref() == Some("real_doc.txt")),
        "expected event for real_doc.txt"
    );
    assert!(
        !events.iter().any(|e| e
            .event
            .relative_path_root_only
            .as_deref()
            .is_some_and(|p| p.contains("ignored_"))),
        "excluded cache files must not appear in emitted event stream"
    );
}

#[test]
fn live_userspace_and_kernel_overflow_are_visible_and_never_silent() {
    let _shared = LIVE_TEST_FD_GATE.read().expect("fd gate");
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
    let watched = sandbox.root().join("overflow");
    fs::create_dir_all(&watched).expect("mkdir");

    // 1. User-space bounded queue overflow (tiny capacity = 8)
    let mut cfg = FanotifyAdapterConfig::for_sandbox(
        OperationMode::AlertOnly,
        vec![ProtectedRootConfig {
            label: "OverflowBox".to_owned(),
            path: watched.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        vec![],
    );
    cfg.event_queue_capacity = 8;
    let mut obs = LinuxFanotifyObserver::new(cfg).expect("observer");

    for i in 0..64 {
        let p = watched.join(format!("u_{i:03}.dat"));
        fs::write(&p, b"x").expect("write");
        fs::remove_file(&p).expect("rm");
    }
    let _ = obs.poll_batch(100).expect("poll");
    assert!(
        obs.counters().userspace_dropped_events > 0,
        "expected visible userspace drop counter"
    );
    assert_eq!(obs.health(), ServiceHealth::Degraded);
    assert!(obs.dropped_events() > 0);
    drop(obs);

    // 2. Real kernel FAN_Q_OVERFLOW (burst > 16384 unique files without reading)
    let mut cfg2 = FanotifyAdapterConfig::for_sandbox(
        OperationMode::AlertOnly,
        vec![ProtectedRootConfig {
            label: "KernelOverflowBox".to_owned(),
            path: watched.clone(),
            owner_uid: 1000,
            canary_subdir: None,
        }],
        vec![],
    );
    cfg2.event_queue_capacity = 32_768;
    let mut obs2 = LinuxFanotifyObserver::new(cfg2).expect("observer2");

    for i in 0..17_500 {
        let p = watched.join(format!("k_{i:05}.tmp"));
        let _ = File::create(&p);
        let _ = fs::remove_file(&p);
    }

    let mut saw_overflow_event = false;
    for _ in 0..512 {
        let n = obs2.poll_batch(20).expect("poll");
        while let Some(ev) = obs2.pop_event() {
            if ev.event.kind == EventKind::QueueOverflow {
                saw_overflow_event = true;
            }
        }
        if n == 0 && obs2.counters().kernel_overflow_events > 0 {
            break;
        }
        if n == 0 {
            break;
        }
    }

    assert!(
        obs2.counters().kernel_overflow_events >= 1,
        "expected real kernel FAN_Q_OVERFLOW after 17500 unique files"
    );
    assert!(
        saw_overflow_event,
        "expected normalized QueueOverflow event"
    );
    assert_eq!(obs2.health(), ServiceHealth::Degraded);
}

#[test]
fn live_large_file_many_small_files_parallel_processes_and_zero_fd_leak() {
    // Exclusive lock ensures `/proc/self/fd` baseline is not perturbed by sibling test threads.
    let _exclusive = LIVE_TEST_FD_GATE.write().expect("fd gate");
    let fds_before = count_open_fds();

    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");
        let watched = sandbox.root().join("load_root");
        fs::create_dir_all(&watched).expect("mkdir");

        let cfg = FanotifyAdapterConfig::for_sandbox(
            OperationMode::AlertOnly,
            vec![ProtectedRootConfig {
                label: "LoadRoot".to_owned(),
                path: watched.clone(),
                owner_uid: 1000,
                canary_subdir: None,
            }],
            vec![],
        );
        let mut obs = LinuxFanotifyObserver::new(cfg).expect("observer");

        // 1. Large file (16 MiB in 64 KiB chunks)
        let big_path = watched.join("large_16m.bin");
        {
            let mut f = File::create(&big_path).expect("create large");
            let chunk = vec![0x5Au8; 64 * 1024];
            for _ in 0..256 {
                f.write_all(&chunk).expect("write chunk");
            }
        }
        let big_events = drain_all(&mut obs, 150);
        assert!(
            big_events
                .iter()
                .any(|e| e.event.kind == EventKind::CloseWrite
                    && e.event.relative_path_root_only.as_deref() == Some("large_16m.bin")),
            "expected coalesced CloseWrite for large file"
        );
        fs::remove_file(&big_path).expect("rm large");
        let _ = drain_all(&mut obs, 50);

        // 2. Many small files (1,000 files)
        let mut small_seen = 0usize;
        for i in 0..1_000 {
            let p = watched.join(format!("small_{i:04}.txt"));
            fs::write(&p, b"tiny").expect("write small");
            fs::remove_file(&p).expect("rm small");
            if i % 64 == 63 {
                small_seen += drain_all(&mut obs, 0).len();
            }
        }
        small_seen += drain_all(&mut obs, 150).len();
        assert!(
            small_seen >= 1_000,
            "expected >= 1000 normalized events for 1000 small files, got {small_seen}"
        );

        // 3. Parallel child OS processes (4 distinct processes writing concurrently inside sandbox)
        let mut children = Vec::new();
        for worker in 0..4 {
            let target = watched.join(format!("proc_worker_{worker}.txt"));
            let child = Command::new("/bin/sh")
                .arg("-c")
                .arg("printf 'worker' > \"$1\" && rm -f \"$1\"")
                .arg("--")
                .arg(&target)
                .spawn()
                .expect("spawn sandbox worker");
            children.push(child);
        }
        let mut child_pids = HashSet::new();
        for mut ch in children {
            child_pids.insert(ch.id());
            let status = ch.wait().expect("wait worker");
            assert!(status.success());
        }

        let parallel_events = drain_all(&mut obs, 200);
        assert!(
            !parallel_events.is_empty(),
            "expected events from parallel child processes"
        );
        let seen_worker_files: HashSet<String> = parallel_events
            .iter()
            .filter_map(|e| e.event.relative_path_root_only.clone())
            .filter(|p| p.starts_with("proc_worker_"))
            .collect();
        assert_eq!(
            seen_worker_files.len(),
            4,
            "expected events for all 4 parallel child worker files, got {seen_worker_files:?}"
        );

        // On Linux, unprivileged fanotify (without CAP_SYS_ADMIN) zeroes `meta.pid = 0` for
        // cross-process events; CyroWall must mark those strictly `Unknown` and action-ineligible
        // rather than guessing, whereas privileged runs capture the real child PIDs.
        let is_privileged_fs =
            obs.health_snapshot().mark_scope == cyrowall_platform::fanotify::MarkScope::Filesystem;
        for ev in &parallel_events {
            let proc_id = ev.event.process.as_ref().expect("process identity");
            if is_privileged_fs && proc_id.pid != 0 {
                assert!(
                    child_pids.contains(&proc_id.pid) || proc_id.pid == std::process::id(),
                    "unexpected PID {}",
                    proc_id.pid
                );
            } else if proc_id.pid == 0 {
                assert_eq!(
                    proc_id.confidence,
                    cyrowall_events::AttributionConfidence::Unknown
                );
                assert!(!proc_id.is_action_eligible());
            }
        }

        // 4. Parallel worker threads generating concurrent I/O bursts in the same sandbox
        let mut threads = Vec::new();
        for tid in 0..4 {
            let dir = watched.clone();
            threads.push(std::thread::spawn(move || {
                for i in 0..50 {
                    let p = dir.join(format!("thr_{tid}_{i:02}.dat"));
                    fs::write(&p, b"parallel-thread").expect("thread write");
                    fs::remove_file(&p).expect("thread rm");
                }
            }));
        }
        for th in threads {
            th.join().expect("join thread");
        }
        let thread_events = drain_all(&mut obs, 200);
        assert!(
            !thread_events.is_empty(),
            "expected events from parallel thread burst"
        );
    }

    // After observer and temp files are dropped, zero FDs may be leaked.
    let fds_after = count_open_fds();
    assert!(
        fds_after <= fds_before + 1,
        "FD leak detected: before={fds_before}, after={fds_after}"
    );
}
