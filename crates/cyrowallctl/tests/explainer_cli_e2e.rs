#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end CLI tests for `cyrowallctl incident explain` (`Faz 11`, `SR-LLM-01..04`).

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use cyrowall_core::{
    EvidenceItem, IncidentJournal, IncidentJournalEvent, PersistedProcessIdentity, RiskLevel,
    SignalCategory, SignalId,
};
use cyrowall_events::AttributionConfidence;
use tempfile::TempDir;

fn cyrowallctl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cyrowallctl"))
}

fn seed_journal(dir: &std::path::Path) -> PathBuf {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let journal_path = dir.join("journal.jsonl");
    let mut store =
        IncidentJournal::open_file(journal_path.clone(), 10 * 1024 * 1024).expect("open journal");
    store
        .append(
            "inc-cli-llm-1".to_owned(),
            1_765_000_000_000,
            1_000,
            IncidentJournalEvent::AlertRecorded {
                target: Some(PersistedProcessIdentity {
                    pid: 5151,
                    uid: 1000,
                    gid: 1000,
                    start_time_ticks: 44444,
                    untrusted_comm: "sim_encrypt".to_owned(),
                    exe_path_root_only: Some(PathBuf::from("/home/alice/.local/bin/sim_encrypt")),
                    exe_deleted: false,
                    exe_memfd: false,
                    exe_sha256: Some("b".repeat(64)),
                    cgroup_path: None,
                    systemd_unit: None,
                }),
                risk_score: 84,
                risk_level: RiskLevel::High,
                confidence: AttributionConfidence::High,
                protected_root_label: "Documents".to_owned(),
                affected_file_count: 17,
                reason: "burst writes detected on /home/alice/Documents/tax.pdf".to_owned(),
                evidence: vec![EvidenceItem {
                    signal: SignalId::WriteBurst,
                    category: SignalCategory::FileVelocity,
                    raw_value: 17,
                    points: 40,
                    summary: "rapid writes in Documents".to_owned(),
                }],
                sample_paths_root_only: vec!["/home/alice/Documents/tax.pdf".to_owned()],
                attribution_root_only: None,
                lineage_context: Vec::new(),
            },
        )
        .expect("append alert");
    journal_path
}

#[test]
fn cli_incident_explain_default_deterministic_is_redacted_and_zero_token() {
    let tmp = TempDir::new().expect("tempdir");
    let journal = seed_journal(tmp.path());

    let out = Command::new(cyrowallctl_bin())
        .args([
            "incident",
            "explain",
            "inc-cli-llm-1",
            "--journal",
            &journal.to_string_lossy(),
            "--lang",
            "tr",
            "--json",
        ])
        .output()
        .expect("run cyrowallctl");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(parsed["source"]["kind"], "deterministic_template");
    assert_eq!(parsed["token_metrics"]["input_tokens_estimated"], 0);
    assert_eq!(parsed["token_metrics"]["output_tokens_estimated"], 0);
    assert!(!stdout.contains("/home/alice"));
    assert!(!stdout.contains("tax.pdf"));

    // Requesting `--use-local-llm` with no opt-in config falls back cleanly (`feature_disabled`).
    let out_fb = Command::new(cyrowallctl_bin())
        .args([
            "incident",
            "explain",
            "inc-cli-llm-1",
            "--journal",
            &journal.to_string_lossy(),
            "--use-local-llm",
            "--lang",
            "en",
            "--json",
        ])
        .output()
        .expect("run cyrowallctl fallback");
    assert!(out_fb.status.success());
    let parsed_fb: serde_json::Value =
        serde_json::from_slice(&out_fb.stdout).expect("json fallback");
    assert_eq!(parsed_fb["source"]["kind"], "deterministic_fallback");
    assert_eq!(parsed_fb["source"]["reason"], "feature_disabled");
}

#[test]
fn cli_incident_explain_opt_in_offline_runner_returns_advisory_and_policy_actions() {
    let tmp = TempDir::new().expect("tempdir");
    let journal = seed_journal(tmp.path());

    let model_path = tmp.path().join("tiny.gguf");
    fs::write(&model_path, b"GGUF_TEST_MODEL").expect("write model");

    let runner_path = tmp.path().join("offline_llm.sh");
    {
        let mut f = File::create(&runner_path).expect("create runner");
        f.write_all(
            b"#!/bin/sh\ncat >/dev/null\necho 'CyroWall recorded a high-risk write burst in Documents by sim_encrypt. Inspect the redacted details before taking action.'\n",
        )
        .expect("write runner");
        let mut perms = fs::metadata(&runner_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&runner_path, perms).expect("chmod");
    }

    let cfg_path = tmp.path().join("cyrowall.toml");
    let cfg_toml = format!(
        r#"schema_version = 1
mode = "ALERT_ONLY"

[optional_features]
local_llm_explainer = true

[llm]
runtime = "custom_local_cli"
binary_path = "{}"
model_path = "{}"
max_input_tokens = 1024
max_output_tokens = 256
timeout_ms = 3000
require_netns_isolation = false
"#,
        runner_path.display(),
        model_path.display()
    );
    fs::write(&cfg_path, cfg_toml).expect("write config");

    let out = Command::new(cyrowallctl_bin())
        .args([
            "incident",
            "explain",
            "inc-cli-llm-1",
            "--journal",
            &journal.to_string_lossy(),
            "--config",
            &cfg_path.to_string_lossy(),
            "--use-local-llm",
            "--lang",
            "en",
            "--json",
        ])
        .output()
        .expect("run cyrowallctl opt-in llm");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(parsed["source"]["kind"], "local_llm_advisory");
    assert!(
        parsed["advisory_banner"]
            .as_str()
            .unwrap_or_default()
            .contains("ADVISORY ONLY")
    );
    assert!(
        parsed["token_metrics"]["input_tokens_estimated"]
            .as_u64()
            .unwrap_or(9999)
            <= 1024
    );
    assert!(
        parsed["token_metrics"]["output_tokens_estimated"]
            .as_u64()
            .unwrap_or(9999)
            <= 256
    );
    assert!(
        parsed["policy_verified_actions"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
}
