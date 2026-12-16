#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use cyrowall_core::{
    ErrorCode, OperationMode, RedactedAuditRecord, SandboxRoot, parse_and_migrate_config,
};
use cyrowall_events::{
    AttributionConfidence, EventEnvelope, IpcFrame, REDACTED_SECRET_PLACEHOLDER,
    RedactedIncidentSummary, redact_cmdline_summary,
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
