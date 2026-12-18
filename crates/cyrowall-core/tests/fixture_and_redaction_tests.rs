#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use cyrowall_core::{
    CompressedIncidentDigest, ErrorCode, IncidentJournal, IncidentJournalEvent, Locale,
    OperationMode, PersistedProcessIdentity, RedactedAuditRecord, RiskLevel, SandboxRoot,
    format_notification, parse_and_migrate_config,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, IpcFrame, NotificationKindWire, NotificationUrgencyWire,
    REDACTED_SECRET_PLACEHOLDER, RedactedIncidentSummary, RedactedNotificationEvent,
    redact_cmdline_summary,
};

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn parses_valid_v1_config_fixture() {
    let raw = fs::read_to_string(fixture_path("valid_config_v1.toml")).expect("read fixture");
    let (cfg, report) = parse_and_migrate_config(&raw).expect("valid v1 config");
    assert!(!report.migrated);
    assert_eq!(cfg.mode, OperationMode::AlertOnly);
    assert_eq!(cfg.protected_roots.len(), 1);
    assert!(!cfg.optional_features.ebpf_telemetry);
    assert!(!cfg.optional_features.local_llm_explainer);
}

#[test]
fn migrates_legacy_v0_config_without_elevating_mode() {
    let raw =
        fs::read_to_string(fixture_path("valid_config_v0_legacy.toml")).expect("read fixture");
    let (cfg, report) = parse_and_migrate_config(&raw).expect("migrate v0 config");
    assert!(report.migrated);
    assert_eq!(cfg.schema_version, 1);
    assert_eq!(cfg.mode, OperationMode::AlertOnly);
}

#[test]
fn rejects_invalid_suspend_empty_scope_fixture() {
    let raw = fs::read_to_string(fixture_path("invalid_config_suspend_empty_scope.toml"))
        .expect("read fixture");
    let err = parse_and_migrate_config(&raw).expect_err("must reject");
    assert_eq!(err.code(), ErrorCode::ConfigSafetyViolation);
}

#[test]
fn parses_event_and_ipc_fixtures() {
    let ev_bytes = fs::read(fixture_path("valid_file_event_v1.json")).expect("read event fixture");
    let env = EventEnvelope::from_json_bytes(&ev_bytes).expect("valid event");
    assert_eq!(env.sequence_id, 42);

    let ipc_bytes = fs::read(fixture_path("valid_ipc_status_v1.json")).expect("read ipc fixture");
    let frame = IpcFrame::from_json_bytes(&ipc_bytes).expect("valid ipc");
    assert_eq!(frame.request_id, 9);
}

#[test]
fn golden_redaction_never_leaks_paths_filenames_or_secrets() {
    let ev_bytes =
        fs::read(fixture_path("malicious_redaction_event.json")).expect("read malicious fixture");
    let env = EventEnvelope::from_json_bytes(&ev_bytes).expect("valid schema");

    let audit = RedactedAuditRecord::from_envelope(&env);
    let serialized = serde_json::to_string(&audit).expect("serialize audit");

    // Golden assertions (DH-01, DH-04, testing.md):
    assert!(serialized.contains("<root:PersonalVault>"));
    assert!(!serialized.contains("/home/alice"));
    assert!(!serialized.contains("tax_return_2026_SENSITIVE.pdf"));
    assert!(!serialized.contains("relative_path"));

    let summary = RedactedIncidentSummary::new_redacted(
        "inc-99",
        1_765_000_001_000,
        "ALERT",
        "evil\x1b[31m\r\nfake=1",
        AttributionConfidence::Low,
        "/home/alice/PersonalVault",
        12,
        false,
    )
    .expect("redacted summary");

    let summary_json = serde_json::to_string(&summary).expect("serialize summary");
    assert!(!summary_json.contains('\n'));
    assert!(!summary_json.contains('\x1b'));
    assert!(!summary.protected_root_label.contains('/'));

    let cmd_redacted =
        redact_cmdline_summary("curl -H 'Authorization: Bearer dummy_tok_123' --password=dummy_pw");
    assert!(!cmd_redacted.contains("dummy_tok_123"));
    assert!(!cmd_redacted.contains("dummy_pw"));
    assert!(cmd_redacted.contains(REDACTED_SECRET_PLACEHOLDER));
}

#[test]
fn sandbox_guard_isolates_synthetic_files() {
    let tmp = tempfile::tempdir().expect("isolated tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("open sandbox");
    let target = sandbox
        .resolve_child(std::path::Path::new("synthetic_001.dat"))
        .expect("safe synthetic path");
    fs::write(&target, b"synthetic-only-payload").expect("write inside sandbox");
    assert!(target.exists());
}

fn assert_matches_golden(rel_path: &str, actual: &str) {
    let path = fixture_path(rel_path);
    if std::env::var("CYROWALL_WRITE_GOLDEN").as_deref() == Ok("1") {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create golden dir");
        }
        fs::write(&path, format!("{actual}\n")).expect("write golden");
    }
    let expected =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("read golden {}: {e}", path.display()));
    assert_eq!(
        actual.trim(),
        expected.trim(),
        "golden mismatch: {rel_path}"
    );
}

#[test]
fn phase12_golden_snapshot_files_match_all_redacted_surfaces_and_isolate_root_paths() {
    let ev_bytes =
        fs::read(fixture_path("malicious_redaction_event.json")).expect("read malicious fixture");
    let env = EventEnvelope::from_json_bytes(&ev_bytes).expect("valid schema");

    // 1. RedactedAuditRecord golden check
    let audit = RedactedAuditRecord::from_envelope(&env);
    let audit_pretty = serde_json::to_string_pretty(&audit).expect("serialize audit");
    assert_matches_golden("golden/redacted_audit_record.golden.json", &audit_pretty);

    // 2. IncidentJournal (root-only WAL) vs RedactedIncidentView vs LLM CompressedIncidentDigest
    let tmp = tempfile::tempdir().expect("tempdir");
    let jdir = tmp.path().join("incidents");
    let mut journal = IncidentJournal::open_in_dir(&jdir, 10).expect("open journal");
    journal
        .append(
            "inc-golden-001".to_owned(),
            1_765_000_005_000,
            5_000_000,
            IncidentJournalEvent::SuspendIntent {
                target: PersistedProcessIdentity {
                    pid: 4242,
                    uid: 1000,
                    gid: 1000,
                    start_time_ticks: 987_654,
                    untrusted_comm: "evil\x1b[31m_proc".to_owned(),
                    exe_path_root_only: Some(PathBuf::from("/home/alice/bin/evil_bin")),
                    exe_deleted: false,
                    exe_memfd: false,
                    exe_sha256: Some("a".repeat(64)),
                    cgroup_path: Some("0::/user.slice/user-1000.slice/session-1.scope".to_owned()),
                    systemd_unit: Some("session-1.scope".to_owned()),
                },
                cyrowall_action: "SIGSTOP".to_owned(),
                risk_score: 94,
                risk_level: RiskLevel::Critical,
                confidence: AttributionConfidence::High,
                protected_root_label: "PersonalVault".to_owned(),
                affected_file_count: 14,
                evidence: Vec::new(),
                sample_paths_root_only: vec![
                    "/home/alice/PersonalVault/tax_return_2026_SENSITIVE.pdf".to_owned(),
                ],
                attribution_root_only: None,
                lineage_context: Vec::new(),
                pre_existing_stop_detected: false,
                fan_out_active_peers: 0,
            },
        )
        .expect("append suspend intent");

    // Root-only WAL retains root-only path metadata (and never stores file contents)
    let raw_wal = fs::read_to_string(journal.path()).expect("read raw wal");
    assert!(raw_wal.contains("/home/alice/PersonalVault/tax_return_2026_SENSITIVE.pdf"));
    assert!(raw_wal.contains("/home/alice/bin/evil_bin"));

    let state = journal.load_verified().expect("load verified");
    let inc = state.incidents.get("inc-golden-001").expect("incident");

    // RedactedIncidentView golden check (ZERO full paths, ZERO filenames, ZERO ANSI)
    let view = inc.to_redacted_view();
    let view_pretty = serde_json::to_string_pretty(&view).expect("serialize view");
    assert_matches_golden("golden/redacted_incident_view.golden.json", &view_pretty);
    for forbidden in [
        "/home/alice",
        "tax_return_2026_SENSITIVE.pdf",
        "\x1b[",
        "supersecret",
    ] {
        assert!(
            !view_pretty.contains(forbidden),
            "leaked {forbidden} in view"
        );
    }

    // LLM CompressedIncidentDigest golden check (ZERO full paths / secrets)
    let digest = CompressedIncidentDigest::from_redacted_view(&view);
    let digest_pretty = serde_json::to_string_pretty(&digest).expect("serialize digest");
    assert_matches_golden("golden/llm_compressed_digest.golden.json", &digest_pretty);
    assert!(!digest_pretty.contains("/home/alice"));
    assert!(!digest_pretty.contains("tax_return_2026_SENSITIVE.pdf"));

    // Freedesktop notification (TR) golden check (markup escaped, redacted)
    let notif_event = RedactedNotificationEvent {
        seq: 1,
        wall_time_ms: 1_765_000_005_000,
        kind: NotificationKindWire::ProcessSuspended,
        urgency: NotificationUrgencyWire::Critical,
        suppressible: false,
        incident_id: Some("inc-golden-001".to_owned()),
        process_comm_sanitized: "evil<b>_proc".to_owned(),
        risk_level: "CRITICAL".to_owned(),
        confidence: AttributionConfidence::High,
        protected_root_label: "PersonalVault".to_owned(),
        affected_file_count: 14,
        reasons: vec!["canary_touched".to_owned()],
        safe_actions: vec!["inspect".to_owned(), "resume".to_owned()],
    };
    let notif = format_notification(&notif_event, Locale::Tr);
    let notif_pretty = serde_json::to_string_pretty(&notif).expect("serialize notif");
    assert_matches_golden("golden/redacted_notification_tr.golden.json", &notif_pretty);
    assert!(
        !notif_pretty.contains("<b>"),
        "HTML/Pango markup must be escaped"
    );
}
