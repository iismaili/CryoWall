#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Deterministic replay, false-positive/false-negative, policy, and sandboxed entropy tests
//! for the Phase 06 behavioral risk engine (`06-DAVRANIS-ANALIZI/TODO.md`, `testing.md`).

use std::fs;
use std::path::PathBuf;

use cyrowall_core::detection::config::{
    DetectionConfig, EntropyBudgetConfig, ProcessPolicyEffect, ProcessPolicyOverride,
};
use cyrowall_core::{
    CyroWallConfig, EntropySampler, OperationMode, ReplayScenario, RiskLevel, SampleOutcome,
    SandboxRoot, SignalId, parse_and_migrate_config,
};

fn detection_fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures/detection")
}

#[test]
fn all_detection_replay_fixtures_pass_deterministically() {
    let dir = detection_fixtures_dir();
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("read detection fixtures dir")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();

    assert!(
        paths.len() >= 14,
        "expected >= 14 Phase 06 synthetic fixtures, found {}",
        paths.len()
    );

    let mut fp_count = 0usize;
    let mut fp_auto_suspend_violations = 0usize;
    let mut attack_count = 0usize;
    let mut attack_detected = 0usize;

    for path in &paths {
        let bytes = fs::read(path).expect("read fixture bytes");
        let scenario = ReplayScenario::from_json_bytes(&bytes)
            .unwrap_or_else(|e| panic!("fixture {} failed parse: {e}", path.display()));

        // Determinism check: running twice produces bit-identical summaries
        let run1 = scenario.run().expect("run 1");
        let run2 = scenario.run().expect("run 2");
        assert_eq!(
            run1, run2,
            "fixture {} must be strictly deterministic",
            scenario.name
        );

        assert!(
            run1.peak_level >= scenario.expected.min_peak_level
                && run1.peak_level <= scenario.expected.max_peak_level,
            "fixture {} peak_level {:?} (score={}) outside expected {:?}..={:?}; evidence={:?}",
            scenario.name,
            run1.peak_level,
            run1.peak_score,
            scenario.expected.min_peak_level,
            scenario.expected.max_peak_level,
            run1.final_assessment.as_ref().map(|a| &a.evidence)
        );
        assert_eq!(
            run1.any_action_eligible, scenario.expected.expect_action_eligible,
            "fixture {} action_eligible mismatch (score={}, level={:?})",
            scenario.name, run1.peak_score, run1.peak_level
        );
        assert_eq!(
            run1.any_telemetry_degraded, scenario.expected.expect_telemetry_degraded,
            "fixture {} telemetry_degraded mismatch",
            scenario.name
        );
        assert_eq!(
            run1.any_allowlist_anomaly_audit, scenario.expected.expect_allowlist_anomaly_audit,
            "fixture {} allowlist_anomaly_audit mismatch",
            scenario.name
        );

        // Verify ALERT_ONLY never reports action_eligible even on CRITICAL attacks (`SR-RESP-01`)
        if scenario.mode == OperationMode::Suspend {
            let mut alert_only_scenario = scenario.clone();
            alert_only_scenario.mode = OperationMode::AlertOnly;
            let alert_res = alert_only_scenario.run().expect("alert_only run");
            assert!(
                !alert_res.any_action_eligible,
                "ALERT_ONLY mode must never mark action_eligible=true for {}",
                scenario.name
            );
        }

        // Verify canary-triggered burst reaches Critical quickly (<= 5 modified files)
        if scenario.name == "fn_canary_triggered_burst" {
            let step = run1
                .first_critical_step
                .expect("canary burst must hit critical");
            assert!(
                step <= 9,
                "canary burst should hit Critical within <=5 files (<=9 events), got step {step}"
            );
        }

        // Verify parallel worker pool targets ONLY a single verified offending process (`SR-RESP-05`)
        if scenario.name == "fn_parallel_worker_pool_cgroup" {
            let final_a = run1.final_assessment.as_ref().expect("final assessment");
            assert!(final_a.metrics.group_distinct_members >= 2);
            assert!(final_a.target_process.is_some());
            assert!(
                final_a
                    .evidence
                    .iter()
                    .any(|e| e.signal == SignalId::GroupFanOutCorrelation),
                "parallel pool must record GroupFanOutCorrelation evidence"
            );
        }

        match scenario.category.as_str() {
            "false_positive" => {
                fp_count += 1;
                if run1.any_action_eligible || run1.peak_level == RiskLevel::Critical {
                    fp_auto_suspend_violations += 1;
                }
            }
            "synthetic_attack" => {
                attack_count += 1;
                if run1.peak_level == RiskLevel::Critical && run1.any_action_eligible {
                    attack_detected += 1;
                }
            }
            _ => {}
        }
    }

    assert!(fp_count >= 7, "expected >= 7 false-positive scenarios");
    assert_eq!(
        fp_auto_suspend_violations, 0,
        "zero false positives may reach Critical/action_eligible"
    );
    assert!(
        attack_count >= 5,
        "expected >= 5 synthetic attack scenarios"
    );
    assert_eq!(
        attack_detected, attack_count,
        "all synthetic attack patterns must be detected"
    );
}

#[test]
fn config_rejects_interpreter_allowlist_and_unsafe_entropy_cap() {
    // SR-ATTR-03: interpreter binaries cannot be blindly added to VerifiedAllowlist
    let mut cfg = CyroWallConfig::default();
    cfg.detection.process_policies.push(ProcessPolicyOverride {
        exe_path: PathBuf::from("/usr/bin/python3"),
        exe_sha256: None,
        effect: ProcessPolicyEffect::VerifiedAllowlist,
        weight_scale_bps: 1000,
    });
    assert!(cfg.validate().is_err());

    // Exit gate #2: entropy_only_score_cap cannot reach thresholds.high
    let mut cfg2 = DetectionConfig::default();
    cfg2.weights.entropy_only_score_cap = cfg2.thresholds.high;
    assert!(cfg2.validate().is_err());

    // Valid TOML with custom detection weights parses and validates cleanly
    let raw_toml = r#"
schema_version = 1
mode = "ALERT_ONLY"

[detection.thresholds]
medium = 25
high = 55
critical = 85

[detection.entropy]
enabled = true
max_sample_bytes_per_file = 4096
max_samples_per_window = 32
max_total_bytes_per_window = 131072

[[detection.process_policies]]
exe_path = "/usr/bin/tar"
effect = "scale_weight"
weight_scale_bps = 450
"#;
    let (parsed, report) = parse_and_migrate_config(raw_toml).expect("valid Phase 06 config");
    assert!(!report.migrated);
    assert_eq!(parsed.detection.thresholds.critical, 85);
    assert_eq!(parsed.detection.process_policies.len(), 1);
}

#[test]
fn sandboxed_entropy_sampler_samples_head_tail_without_reading_full_file_and_rejects_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sandbox = SandboxRoot::open(tmp.path()).expect("sandbox");

    // Write a 256 KiB synthetic file (large enough to prove bounded sampling)
    let large_path = sandbox
        .resolve_child(std::path::Path::new("large_doc.txt"))
        .expect("child");
    let plain = b"Synthetic harmless report line 0123456789.\n".repeat(6400);
    fs::write(&large_path, &plain).expect("write plain");

    let mut sampler = EntropySampler::new(
        EntropyBudgetConfig {
            max_sample_bytes_per_file: 4096,
            ..EntropyBudgetConfig::default()
        },
        30_000_000_000,
    );

    let SampleOutcome::Sampled(before) = sampler
        .sample_regular_file(&large_path, 1_000_000_000)
        .expect("sample before")
    else {
        panic!("expected sampled");
    };
    assert_eq!(before.bytes_sampled, 4096);
    assert!(!before.is_suspicious_high_entropy);

    // Overwrite same inode with 256 KiB deterministic pseudo-random bytes
    let mut x = 0xdead_beef_cafe_babe_u64;
    let mut encrypted = vec![0u8; 256 * 1024];
    for b in &mut encrypted {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
    }
    fs::write(&large_path, &encrypted).expect("overwrite");

    let SampleOutcome::Sampled(after) = sampler
        .sample_regular_file(&large_path, 2_000_000_000)
        .expect("sample after")
    else {
        panic!("expected sampled after");
    };
    // Strictly capped at 4096 B, never reads full 256 KiB
    assert_eq!(after.bytes_sampled, 4096);
    assert!(after.is_suspicious_high_entropy);
    assert!(after.magic_destroyed);
    assert!(after.delta_mbits.unwrap_or(0) >= 2000);

    // Symlink must be rejected
    #[cfg(unix)]
    {
        let link_path = tmp.path().join("escape_link.txt");
        std::os::unix::fs::symlink(&large_path, &link_path).expect("symlink");
        assert!(
            sampler
                .sample_regular_file(&link_path, 3_000_000_000)
                .is_err()
        );
    }
}
