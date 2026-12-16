//! Evidence-based allowlist recommendations and PII-free redacted diagnostic report export
//! (`Faz 10`, compatible with Faz 14 bug/incident report template, `DH-01..05`).

use cyrowall_events::{AttributionConfidence, sanitize_untrusted_text};
use serde::{Deserialize, Serialize};

use crate::config::{CyroWallConfig, OperationMode};
use crate::detection::config::is_interpreter_basename;
use crate::error::CyroWallError;
use crate::response::{AllowlistEntry, ReconstructedIncident, RedactedIncidentView};

/// Schema version for `cyrowallctl export-report` JSON output (Phase 14 template compatible).
pub const EXPORT_REPORT_SCHEMA_VERSION: u16 = 1;

/// Hard upper limit on redacted incident summaries bundled into one exported diagnostic report.
pub const MAX_EXPORTED_INCIDENTS: usize = 16;

/// Evidence-based allowlist recommendation generated from a verified incident (`USER_FLOWS.md` §2 Akış 4).
///
/// Never recommends allowlisting by untrusted process `comm` alone; requires an on-disk,
/// non-deleted, non-interpreter verified executable path (and pins SHA-256 when available).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "eligibility", rename_all = "snake_case")]
pub enum AllowlistSuggestion {
    Eligible {
        incident_id: String,
        recommended_entry: AllowlistEntry,
        confidence: AttributionConfidence,
        command_hint: String,
        rationale: String,
    },
    Ineligible {
        incident_id: String,
        confidence: AttributionConfidence,
        reason: String,
    },
}

/// Evaluates whether a verified incident has sufficient non-interpreter executable identity
/// to propose a safe allowlist rule after a user confirms a false positive.
pub fn suggest_allowlist_for_incident(inc: &ReconstructedIncident) -> AllowlistSuggestion {
    if inc.confidence == AttributionConfidence::Unknown {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: "attribution confidence is `unknown`; CyroWall never proposes allowlist rules without verified identity".to_owned(),
        };
    }

    let Some(ref target) = inc.target else {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: "no verified process identity recorded for this incident".to_owned(),
        };
    };

    if target.exe_deleted || target.exe_memfd {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: "executable is deleted or memfd-backed; allowlisting ephemeral binaries is forbidden".to_owned(),
        };
    }

    let Some(ref exe_path) = target.exe_path_root_only else {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: "verified absolute executable path is unavailable; process name (comm) alone is untrusted".to_owned(),
        };
    };

    if !exe_path.is_absolute() {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: "recorded executable path is not absolute".to_owned(),
        };
    }

    let Some(basename) = exe_path.file_name().and_then(|s| s.to_str()) else {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: "executable path has no valid file name".to_owned(),
        };
    };

    if is_interpreter_basename(basename) {
        return AllowlistSuggestion::Ineligible {
            incident_id: inc.incident_id.clone(),
            confidence: inc.confidence,
            reason: format!(
                "executable '{basename}' is a general-purpose interpreter; allowlisting interpreters globally is forbidden (SR-ATTR-03)"
            ),
        };
    }

    let label = sanitize_untrusted_text(basename, 48).replace(['/', '\\', ' '], "_");
    let sha = target.exe_sha256.clone();
    let exe_display = exe_path.display();
    let command_hint = match &sha {
        Some(hash) => format!(
            "cyrowallctl allowlist add --config <path> --label {label} --exe {exe_display} --sha256 {hash} --confirm"
        ),
        None => format!(
            "cyrowallctl allowlist add --config <path> --label {label} --exe {exe_display} --confirm"
        ),
    };

    AllowlistSuggestion::Eligible {
        incident_id: inc.incident_id.clone(),
        recommended_entry: AllowlistEntry {
            label,
            exe_path: exe_path.clone(),
            exe_sha256: sha.clone(),
        },
        confidence: inc.confidence,
        command_hint,
        rationale: if sha.is_some() {
            "Verified on-disk non-interpreter executable with SHA-256 digest pin.".to_owned()
        } else {
            "Verified on-disk non-interpreter executable (consider adding --sha256 for digest pinning)."
                .to_owned()
        },
    }
}

/// Explicit KVKK/GDPR privacy guarantee attached to every exported report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportPrivacyAttestation {
    pub contains_file_contents: bool,
    pub contains_full_paths: bool,
    pub contains_raw_cmdline: bool,
    pub contains_usernames_or_hostnames: bool,
    pub statement: String,
}

/// Non-identifying runtime environment metadata (zero hostnames, usernames, or IP addresses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportEnvironmentSummary {
    pub os: String,
    pub arch: String,
    pub lockdown_mode: String,
    pub btf_vmlinux_present: bool,
    pub pidfd_supported: bool,
    pub fanotify_state: String,
    pub ebpf_state: String,
    pub btrfs_state: String,
}

/// Redacted policy configuration summary (labels & counts only; zero absolute paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportPolicySummary {
    pub schema_version: u16,
    pub mode: OperationMode,
    pub protected_roots_count: usize,
    pub protected_root_labels: Vec<String>,
    pub excluded_paths_count: usize,
    pub canary_enabled: bool,
    pub ebpf_telemetry_enabled: bool,
    pub btrfs_snapshots_enabled: bool,
    pub local_llm_enabled: bool,
    pub allowlist_count: usize,
    pub allowlist_labels: Vec<String>,
}

/// Structured user-fillable template fields aligned with Phase 14 public bug/incident reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phase14TemplateSections {
    pub report_kind: String,
    pub expected_behavior: String,
    pub observed_behavior: String,
    pub reproduction_steps_synthetic_only: String,
    pub user_notes_sanitized: String,
}

/// PII-free, redacted diagnostic bundle emitted by `cyrowallctl export-report` (`Faz 10` + `Faz 14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedDiagnosticReport {
    pub schema_version: u16,
    pub cyrowall_version: String,
    pub generated_wall_time_ms: u64,
    pub privacy_attestation: ExportPrivacyAttestation,
    pub environment: ExportEnvironmentSummary,
    pub policy_summary: ExportPolicySummary,
    pub open_suspended_count: usize,
    pub total_journal_records: usize,
    pub incidents_redacted: Vec<RedactedIncidentView>,
    pub phase14_template: Phase14TemplateSections,
}

impl ExportedDiagnosticReport {
    /// Self-checks serialized output to ensure zero `/home/`, `/root/`, `/var/lib/cyrowall/`,
    /// ANSI escape sequences, or raw control characters leaked into the exported bundle.
    pub fn validate_no_pii_leak(&self) -> Result<(), CyroWallError> {
        let json = serde_json::to_string(self)
            .map_err(|e| CyroWallError::ConfigParse(format!("export report serialize: {e}")))?;
        for forbidden in ["/home/", "/root/", "/var/lib/cyrowall/", "\x1b"] {
            if json.contains(forbidden) {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "export-report redaction guard rejected forbidden token '{forbidden}'"
                )));
            }
        }
        Ok(())
    }
}

/// Builds and redaction-verifies a PII-free diagnostic/incident report compatible with Phase 14.
#[allow(clippy::too_many_arguments)]
pub fn build_redacted_export_report(
    cyrowall_version: &str,
    generated_wall_time_ms: u64,
    environment: ExportEnvironmentSummary,
    config: Option<&CyroWallConfig>,
    incidents: &[&ReconstructedIncident],
    open_suspended_count: usize,
    total_journal_records: usize,
    report_kind: &str,
    user_note: &str,
) -> Result<ExportedDiagnosticReport, CyroWallError> {
    let policy_summary = match config {
        Some(cfg) => ExportPolicySummary {
            schema_version: cfg.schema_version,
            mode: cfg.mode,
            protected_roots_count: cfg.protected_roots.len(),
            protected_root_labels: cfg
                .protected_roots
                .iter()
                .map(|r| sanitize_untrusted_text(&r.label, 64).replace(['/', '\\'], "_"))
                .collect(),
            excluded_paths_count: cfg.excluded_paths.len(),
            canary_enabled: cfg.canary.enabled,
            ebpf_telemetry_enabled: cfg.optional_features.ebpf_telemetry,
            btrfs_snapshots_enabled: cfg.optional_features.btrfs_snapshots,
            local_llm_enabled: cfg.optional_features.local_llm_explainer,
            allowlist_count: cfg.response.allowlist.len(),
            allowlist_labels: cfg
                .response
                .allowlist
                .iter()
                .map(|a| sanitize_untrusted_text(&a.label, 64).replace(['/', '\\'], "_"))
                .collect(),
        },
        None => ExportPolicySummary {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            mode: OperationMode::AlertOnly,
            protected_roots_count: 0,
            protected_root_labels: Vec::new(),
            excluded_paths_count: 0,
            canary_enabled: true,
            ebpf_telemetry_enabled: false,
            btrfs_snapshots_enabled: false,
            local_llm_enabled: false,
            allowlist_count: 0,
            allowlist_labels: Vec::new(),
        },
    };

    let incidents_redacted: Vec<RedactedIncidentView> = incidents
        .iter()
        .take(MAX_EXPORTED_INCIDENTS)
        .map(|inc| inc.to_redacted_view())
        .collect();

    let clean_kind = sanitize_untrusted_text(report_kind, 32);
    let clean_note = sanitize_untrusted_text(user_note, 256)
        .replace("/home/", "<redacted-home>/")
        .replace("/root/", "<redacted-root>/")
        .replace("/var/lib/cyrowall/", "<redacted-store>/");

    let report = ExportedDiagnosticReport {
        schema_version: EXPORT_REPORT_SCHEMA_VERSION,
        cyrowall_version: sanitize_untrusted_text(cyrowall_version, 32),
        generated_wall_time_ms,
        privacy_attestation: ExportPrivacyAttestation {
            contains_file_contents: false,
            contains_full_paths: false,
            contains_raw_cmdline: false,
            contains_usernames_or_hostnames: false,
            statement: "Redacted local CyroWall report (KVKK/GDPR data minimization): no file contents, full filesystem paths, raw command lines, hostnames, or usernames are included. Review before sharing publicly.".to_owned(),
        },
        environment,
        policy_summary,
        open_suspended_count,
        total_journal_records,
        incidents_redacted,
        phase14_template: Phase14TemplateSections {
            report_kind: if clean_kind.is_empty() {
                "incident_report".to_owned()
            } else {
                clean_kind
            },
            expected_behavior: "<fill in expected behavior before submitting>".to_owned(),
            observed_behavior: "<fill in observed behavior without personal file paths>".to_owned(),
            reproduction_steps_synthetic_only: "<synthetic sandbox steps only; never attach real user files>".to_owned(),
            user_notes_sanitized: clean_note,
        },
    };

    report.validate_no_pii_leak()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::detection::RiskLevel;
    use crate::response::{IncidentStatus, PersistedProcessIdentity};

    fn sample_incident(exe_path: Option<&str>, deleted: bool) -> ReconstructedIncident {
        ReconstructedIncident {
            incident_id: "inc-fp-1".to_owned(),
            status: IncidentStatus::Suspended,
            created_wall_time_ms: 1_000,
            updated_wall_time_ms: 2_000,
            target: Some(PersistedProcessIdentity {
                pid: 4242,
                start_time_ticks: 99999,
                uid: 1000,
                gid: 1000,
                untrusted_comm: "borg".to_owned(),
                exe_path_root_only: exe_path.map(PathBuf::from),
                exe_sha256: Some("a".repeat(64)),
                exe_deleted: deleted,
                exe_memfd: false,
                cgroup_path: None,
                systemd_unit: None,
            }),
            cyrowall_action: "SIGSTOP".to_owned(),
            signal_mechanism: None,
            risk_score: 80,
            risk_level: RiskLevel::Critical,
            confidence: AttributionConfidence::High,
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 25,
            evidence: Vec::new(),
            sample_paths_root_only: vec!["/home/alice/Documents/private_tax.pdf".to_owned()],
            attribution_root_only: None,
            lineage_context: Vec::new(),
            pre_existing_stop_detected: false,
            fan_out_active_peers: 0,
            evasion_count: 0,
            re_suspend_attempts: 0,
            stop_latency_ns: Some(1_200_000),
            files_lost_before_stop: Some(3),
            notes: Vec::new(),
        }
    }

    #[test]
    fn allowlist_suggestion_accepts_verified_binary_and_rejects_interpreters() {
        let good = sample_incident(Some("/usr/bin/borg"), false);
        let suggestion = suggest_allowlist_for_incident(&good);
        assert!(matches!(suggestion, AllowlistSuggestion::Eligible { .. }));

        let interp = sample_incident(Some("/usr/bin/python3"), false);
        assert!(matches!(
            suggest_allowlist_for_incident(&interp),
            AllowlistSuggestion::Ineligible { .. }
        ));

        let deleted = sample_incident(Some("/usr/bin/borg"), true);
        assert!(matches!(
            suggest_allowlist_for_incident(&deleted),
            AllowlistSuggestion::Ineligible { .. }
        ));
    }

    #[test]
    fn export_report_strips_sensitive_paths_and_passes_pii_guard() {
        let inc = sample_incident(Some("/usr/bin/borg"), false);
        let env = ExportEnvironmentSummary {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            lockdown_mode: "integrity".to_owned(),
            btf_vmlinux_present: true,
            pidfd_supported: true,
            fanotify_state: "available".to_owned(),
            ebpf_state: "feature_disabled".to_owned(),
            btrfs_state: "feature_disabled".to_owned(),
        };
        let report = build_redacted_export_report(
            "0.1.0",
            1_765_000_000_000,
            env,
            None,
            &[&inc],
            1,
            3,
            "false_positive",
            "occurred under /home/alice/Documents",
        )
        .expect("redacted export report");
        let serialized = serde_json::to_string(&report).expect("json");
        assert!(!serialized.contains("/home/alice"));
        assert!(!serialized.contains("private_tax.pdf"));
        assert!(!serialized.contains("/var/lib/cyrowall/"));
        assert!(serialized.contains("inc-fp-1"));
    }
}
