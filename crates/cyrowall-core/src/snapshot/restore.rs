//! Two-phase, read-only-first, confirmation-gated guided restore workflow (`ADR-006`,
//! `SR-RESP-01`, `09-SNAPSHOT-KURTARMA/TODO.md`).
//!
//! MVP invariants:
//! - Automatic restore (`auto_restore_executed`) is STRICTLY DISABLED in MVP (`false` always).
//! - Every restore plan requires:
//!   1. Prior read-only inspection (`inspect_snapshot_readonly`) yielding a bound SHA-256
//!      `inspection_token`, verifying read-only status, timeline safety, and nested subvolume
//!      exclusions.
//!   2. Explicit operator confirmation (`user_confirmed = true`).
//!   3. For `UncertainNearIncident` or `PostIncidentPotentiallyCorrupted` snapshots, an EXTRA
//!      explicit confirmation (`confirm_potentially_corrupted = true`).
//! - Every generated restore plan includes a mandatory **Rollback Plan** (preserving the current
//!   live state before any manual copy or subvolume swap).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::CyroWallError;
use crate::sha256::sha256_hex;
use crate::snapshot::catalog::{
    CreationHealth, IncidentTimelineBoundary, RecoveryCandidateSafety, RedactedSnapshotView,
    SnapshotCatalog, SnapshotRecord, correlate_snapshots_for_incident,
};
use crate::snapshot::{
    NESTED_SUBVOLUME_WARNING, POST_INCIDENT_CORRUPTION_WARNING, SNAPSHOT_NOT_A_BACKUP_DISCLAIMER,
};

/// Constant enforcing that MVP NEVER executes automatic in-place file restore (`SR-RESP-01`).
pub const MVP_AUTO_RESTORE_DISABLED: bool = true;

/// Maximum top-level entry names surfaced during bounded read-only inspection.
pub const MAX_INSPECTION_SAMPLE_ENTRIES: usize = 32;

/// Inspection token validity window (30 minutes = 1,800,000 ms).
pub const INSPECTION_TOKEN_TTL_MS: u64 = 1_800_000;

/// Guided manual restore strategy presented to the operator.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreStrategy {
    /// Recommended: copy selected files from the read-only snapshot into a fresh recovery staging
    /// directory (`cp --reflink=auto -a`) without overwriting live files in place.
    #[default]
    SelectiveCopyToStaging,
    /// Advanced: rename live subvolume aside as a rollback copy and create a writable snapshot
    /// from the verified read-only snapshot.
    SubvolumeSwapWithRollback,
}

/// Bounded read-only directory listing summary provided by the platform adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadonlySnapshotContentSummary {
    pub verified_read_only_on_disk: bool,
    pub total_entries_sampled: usize,
    pub truncated: bool,
    /// Sanitized top-level entry basenames only (never full user paths or file contents).
    pub sample_top_level_names: Vec<String>,
    /// Any nested subvolumes detected inside the snapshot as empty stub directories.
    pub detected_nested_stubs: Vec<String>,
}

/// Result of Step 1: mandatory read-only inspection before restore planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadonlyInspectionReport {
    pub snapshot: RedactedSnapshotView,
    pub verified_read_only: bool,
    pub safety: RecoveryCandidateSafety,
    pub safety_rationale: String,
    pub inspected_wall_ms: u64,
    pub token_expires_wall_ms: u64,
    /// Bound SHA-256 token proving read-only inspection occurred for this snapshot.
    pub inspection_token: String,
    pub content_summary: ReadonlySnapshotContentSummary,
    pub warnings: Vec<String>,
    pub requires_extra_corruption_confirmation: bool,
    pub not_a_backup_disclaimer: String,
    pub mvp_auto_restore_disabled: bool,
}

/// Computes the deterministic SHA-256 inspection token binding snapshot, subvolume, safety class,
/// and inspection timestamp.
pub fn compute_inspection_token(
    snapshot_id: &str,
    subvolume_label: &str,
    safety: RecoveryCandidateSafety,
    inspected_wall_ms: u64,
) -> String {
    let safety_tag = match safety {
        RecoveryCandidateSafety::LikelyPreAttackClean => "clean",
        RecoveryCandidateSafety::UncertainNearIncident => "uncertain",
        RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted => "post_incident_corrupted",
    };
    let payload = format!(
        "cyrowall-ro-inspect-v1:{snapshot_id}:{subvolume_label}:{safety_tag}:{inspected_wall_ms}"
    );
    sha256_hex(payload.as_bytes())
}

/// Step 1 of guided restore: verifies read-only integrity, evaluates incident timeline safety,
/// records nested subvolume warnings, and issues a bound `inspection_token`.
pub fn inspect_snapshot_readonly(
    catalog: &SnapshotCatalog,
    snapshot_id: &str,
    content_summary: ReadonlySnapshotContentSummary,
    incident_boundary: Option<&IncidentTimelineBoundary>,
    safety_margin_secs: u64,
    inspected_wall_ms: u64,
) -> Result<ReadonlyInspectionReport, CyroWallError> {
    let rec = catalog.find_active(snapshot_id).ok_or_else(|| {
        CyroWallError::SnapshotOperationFailure(format!(
            "active read-only snapshot '{snapshot_id}' not found in catalog"
        ))
    })?;

    if !rec.read_only_verified || !content_summary.verified_read_only_on_disk {
        return Err(CyroWallError::SnapshotOperationFailure(format!(
            "snapshot '{snapshot_id}' is NOT verified read-only on disk; refusing restore inspection"
        )));
    }

    let (safety, safety_rationale, mut warnings) =
        classify_snapshot_safety(catalog, rec, incident_boundary, safety_margin_secs);

    if !rec.nested_subvolumes_excluded.is_empty()
        || !content_summary.detected_nested_stubs.is_empty()
    {
        warnings.push(NESTED_SUBVOLUME_WARNING.to_owned());
    }

    let requires_extra_corruption_confirmation =
        safety != RecoveryCandidateSafety::LikelyPreAttackClean;
    if requires_extra_corruption_confirmation {
        warnings.push(POST_INCIDENT_CORRUPTION_WARNING.to_owned());
    }

    let mut bounded_summary = content_summary;
    if bounded_summary.sample_top_level_names.len() > MAX_INSPECTION_SAMPLE_ENTRIES {
        bounded_summary
            .sample_top_level_names
            .truncate(MAX_INSPECTION_SAMPLE_ENTRIES);
        bounded_summary.truncated = true;
    }

    let token = compute_inspection_token(
        &rec.snapshot_id,
        &rec.subvolume_label,
        safety,
        inspected_wall_ms,
    );

    Ok(ReadonlyInspectionReport {
        snapshot: rec.to_redacted_view(),
        verified_read_only: true,
        safety,
        safety_rationale,
        inspected_wall_ms,
        token_expires_wall_ms: inspected_wall_ms.saturating_add(INSPECTION_TOKEN_TTL_MS),
        inspection_token: token,
        content_summary: bounded_summary,
        warnings,
        requires_extra_corruption_confirmation,
        not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        mvp_auto_restore_disabled: MVP_AUTO_RESTORE_DISABLED,
    })
}

fn classify_snapshot_safety(
    catalog: &SnapshotCatalog,
    rec: &SnapshotRecord,
    incident_boundary: Option<&IncidentTimelineBoundary>,
    safety_margin_secs: u64,
) -> (RecoveryCandidateSafety, String, Vec<String>) {
    if let Some(boundary) = incident_boundary {
        let report = correlate_snapshots_for_incident(catalog, boundary, safety_margin_secs);
        if let Some(entry) = report
            .candidates
            .iter()
            .find(|c| c.snapshot.snapshot_id == rec.snapshot_id)
        {
            return (entry.safety, entry.rationale.clone(), report.warnings);
        }
    }

    let mut warnings = Vec::new();
    if rec.kind.is_post_incident() {
        return (
            RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted,
            format!("Post-incident diagnostic snapshot. {POST_INCIDENT_CORRUPTION_WARNING}"),
            warnings,
        );
    }
    if rec.health_at_creation != CreationHealth::Healthy {
        return (
            RecoveryCandidateSafety::UncertainNearIncident,
            format!(
                "Snapshot created under {:?} health state; verify integrity before restoring.",
                rec.health_at_creation
            ),
            warnings,
        );
    }
    warnings.push(
        "No incident timeline boundary was supplied; verify manually that this snapshot predates any suspicious activity."
            .to_owned(),
    );
    (
        RecoveryCandidateSafety::LikelyPreAttackClean,
        "Periodic/manual read-only snapshot created in healthy state (manual date verification still required)."
            .to_owned(),
        warnings,
    )
}

/// Request to generate Step 2: a guided, rollback-protected manual restore plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlanRequest {
    pub snapshot_id: String,
    pub target_subvolume_path: PathBuf,
    pub strategy: RestoreStrategy,
    /// Must match the token issued by [`inspect_snapshot_readonly`].
    pub inspection_token: String,
    /// Timestamp returned by [`inspect_snapshot_readonly`].
    pub inspected_wall_ms: u64,
    /// Safety classification returned by [`inspect_snapshot_readonly`].
    pub inspected_safety: RecoveryCandidateSafety,
    /// Current wall time (Unix ms) to verify inspection token has not expired.
    pub now_wall_ms: u64,
    /// Mandatory explicit operator confirmation (`--confirm`).
    pub user_confirmed: bool,
    /// Mandatory second confirmation when `inspected_safety != LikelyPreAttackClean`.
    pub confirm_potentially_corrupted: bool,
}

/// Single step in the guided manual restore plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreStep {
    pub step_number: u8,
    pub title: String,
    pub purpose: String,
    pub command_hint: String,
}

/// Mandatory rollback procedure generated before any destructive step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPlan {
    pub summary: String,
    pub rollback_artifact_hint: String,
    pub rollback_steps: Vec<RestoreStep>,
}

/// Guided, step-by-step restore plan with rollback instructions.
/// Never performs automatic file overwrites in MVP (`auto_restore_executed = false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidedRestorePlan {
    pub snapshot: RedactedSnapshotView,
    pub strategy: RestoreStrategy,
    pub safety: RecoveryCandidateSafety,
    /// Always `false` in MVP (`SR-RESP-01`, `09-SNAPSHOT-KURTARMA/TODO.md`).
    pub auto_restore_executed: bool,
    pub preflight_checks: Vec<String>,
    pub steps: Vec<RestoreStep>,
    pub rollback_plan: RollbackPlan,
    pub warnings: Vec<String>,
    pub not_a_backup_disclaimer: String,
}

fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Step 2 of guided restore: validates prior read-only inspection token and explicit operator
/// confirmations, then returns a step-by-step manual restore plan with a mandatory rollback plan.
pub fn build_guided_restore_plan(
    catalog: &SnapshotCatalog,
    req: &RestorePlanRequest,
) -> Result<GuidedRestorePlan, CyroWallError> {
    if !req.user_confirmed {
        return Err(CyroWallError::SnapshotOperationFailure(
            "restore planning requires explicit operator confirmation (`--confirm`) after read-only inspection"
                .to_owned(),
        ));
    }

    let rec = catalog.find_active(&req.snapshot_id).ok_or_else(|| {
        CyroWallError::SnapshotOperationFailure(format!(
            "active read-only snapshot '{}' not found in catalog",
            req.snapshot_id
        ))
    })?;

    if !rec.read_only_verified {
        return Err(CyroWallError::SnapshotOperationFailure(format!(
            "snapshot '{}' is not verified read-only; refusing restore plan",
            req.snapshot_id
        )));
    }

    // Verify Step 1 read-only inspection actually occurred and matches this snapshot & safety class.
    let expected_token = compute_inspection_token(
        &rec.snapshot_id,
        &rec.subvolume_label,
        req.inspected_safety,
        req.inspected_wall_ms,
    );
    if req.inspection_token.is_empty() || req.inspection_token != expected_token {
        return Err(CyroWallError::SnapshotOperationFailure(
            "missing or invalid read-only inspection token; run `cyrowallctl snapshot inspect <snapshot_id>` first"
                .to_owned(),
        ));
    }

    if req.now_wall_ms < req.inspected_wall_ms
        || req.now_wall_ms.saturating_sub(req.inspected_wall_ms) > INSPECTION_TOKEN_TTL_MS
    {
        return Err(CyroWallError::SnapshotOperationFailure(
            "read-only inspection token has expired (> 30 min); re-run `cyrowallctl snapshot inspect` before planning restore"
                .to_owned(),
        ));
    }

    // Re-check post-incident safety even if caller tried to pass a gentler class: token binds safety,
    // and we also guard directly against PostIncidentDiagnostic records.
    let effective_safety = if rec.kind.is_post_incident() {
        RecoveryCandidateSafety::PostIncidentPotentiallyCorrupted
    } else {
        req.inspected_safety
    };

    if effective_safety != RecoveryCandidateSafety::LikelyPreAttackClean
        && !req.confirm_potentially_corrupted
    {
        return Err(CyroWallError::SnapshotOperationFailure(format!(
            "snapshot '{}' has safety={effective_safety:?} and may contain corrupted/half-written data; pass `--confirm-potentially-corrupted` only after verifying files read-only",
            rec.snapshot_id
        )));
    }

    if !req.target_subvolume_path.is_absolute()
        || req.target_subvolume_path == std::path::Path::new("/")
        || req
            .target_subvolume_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CyroWallError::ConfigSafetyViolation(
            "target_subvolume_path must be a canonical non-root absolute path".to_owned(),
        ));
    }

    let snap_q = posix_single_quote(&rec.snapshot_path_root_only.display().to_string());
    let target_q = posix_single_quote(&req.target_subvolume_path.display().to_string());
    let backup_tag = format!("pre-restore-{}", req.now_wall_ms);
    let rollback_subvol_raw = format!("{}.{backup_tag}", req.target_subvolume_path.display());
    let rollback_subvol_q = posix_single_quote(&rollback_subvol_raw);
    let old_subvol_raw = format!("{}.old-{backup_tag}", req.target_subvolume_path.display());
    let old_subvol_q = posix_single_quote(&old_subvol_raw);
    let reverted_subvol_q = posix_single_quote(&format!(
        "{}.reverted-{backup_tag}",
        req.target_subvolume_path.display()
    ));
    let staging_dir_raw = format!(
        "{}.cyrowall-recovery-{backup_tag}",
        req.target_subvolume_path.display()
    );
    let staging_dir_q = posix_single_quote(&staging_dir_raw);

    let mut preflight_checks = vec![
        "Confirm the offending process is stopped or resolved (`cyrowallctl emergency-status` / `incident list --open-only`) so live files are not actively modified during recovery.".to_owned(),
        "Verify available disk space (`df -h` and `btrfs filesystem usage`) is >= 15% before copying or swapping subvolumes.".to_owned(),
        "Confirm the snapshot remained read-only (`btrfs property get <snapshot> ro` => `ro=true`).".to_owned(),
    ];
    if !rec.nested_subvolumes_excluded.is_empty() {
        preflight_checks.push(format!(
            "Nested subvolumes ({}) are NOT included in this snapshot; do not expect them to be restored from it.",
            rec.nested_subvolumes_excluded.join(", ")
        ));
    }

    let (steps, rollback_plan) = match req.strategy {
        RestoreStrategy::SelectiveCopyToStaging => {
            let steps = vec![
                RestoreStep {
                    step_number: 1,
                    title: "Create isolated recovery staging directory".to_owned(),
                    purpose: "Avoid overwriting live data in place so you can diff and verify restored files first.".to_owned(),
                    command_hint: format!("sudo install -d -m 0700 -- {staging_dir_q}"),
                },
                RestoreStep {
                    step_number: 2,
                    title: "Read-only diff against current live directory".to_owned(),
                    purpose: "Inspect which files changed or were encrypted before copying.".to_owned(),
                    command_hint: format!("sudo diff -rq --no-dereference -- {snap_q} {target_q} | head -n 50"),
                },
                RestoreStep {
                    step_number: 3,
                    title: "Copy verified files using CoW reflink into staging".to_owned(),
                    purpose: "Fast, space-efficient copy into staging directory without mutating the read-only snapshot.".to_owned(),
                    command_hint: format!("sudo cp -a --reflink=auto -- {snap_q}/<relative-path> {staging_dir_q}/"),
                },
                RestoreStep {
                    step_number: 4,
                    title: "Verify restored files and move into place manually".to_owned(),
                    purpose: "Open and verify recovered documents before replacing any live files, then fix ownership if needed.".to_owned(),
                    command_hint: format!("sudo chown -R {uid}:{uid} -- {staging_dir_q}", uid = rec.owner_uid),
                },
            ];
            let rollback = RollbackPlan {
                summary: "Live files were never overwritten in place; rollback simply removes the temporary staging directory after review.".to_owned(),
                rollback_artifact_hint: staging_dir_raw,
                rollback_steps: vec![RestoreStep {
                    step_number: 1,
                    title: "Discard staging directory if restore is not needed".to_owned(),
                    purpose: "Cleanly revert staging copies without touching live files or the read-only snapshot.".to_owned(),
                    command_hint: format!("sudo rm -rf -- {staging_dir_q}"),
                }],
            };
            (steps, rollback)
        }
        RestoreStrategy::SubvolumeSwapWithRollback => {
            let steps = vec![
                RestoreStep {
                    step_number: 1,
                    title: "Preserve current live subvolume as rollback copy".to_owned(),
                    purpose: "Never delete the current live state before verifying the restored subvolume.".to_owned(),
                    command_hint: format!("sudo btrfs subvolume snapshot -r -- {target_q} {rollback_subvol_q}"),
                },
                RestoreStep {
                    step_number: 2,
                    title: "Ensure no active processes hold open handles on target subvolume".to_owned(),
                    purpose: "Switch to a VT/rescue session or log out the affected user session before renaming a live subvolume.".to_owned(),
                    command_hint: format!("sudo lsof +f -- {target_q} | head -n 30"),
                },
                RestoreStep {
                    step_number: 3,
                    title: "Rename live subvolume aside and materialize writable snapshot".to_owned(),
                    purpose: "Creates a writable replacement from the verified read-only snapshot while keeping the original subvolume intact for rollback.".to_owned(),
                    command_hint: format!(
                        "sudo mv -- {target_q} {old_subvol_q} && sudo btrfs subvolume snapshot -- {snap_q} {target_q}"
                    ),
                },
                RestoreStep {
                    step_number: 4,
                    title: "Re-attach any excluded nested subvolumes and verify integrity".to_owned(),
                    purpose: "Nested subvolumes exist only as empty stubs inside the snapshot and must be moved/mounted back from the old subvolume.".to_owned(),
                    command_hint: format!("sudo btrfs subvolume list -o {old_subvol_q}"),
                },
            ];
            let rollback = RollbackPlan {
                summary: "If the restored subvolume is incomplete or wrong, swap back to the preserved `.old-*` subvolume immediately.".to_owned(),
                rollback_artifact_hint: old_subvol_raw,
                rollback_steps: vec![
                    RestoreStep {
                        step_number: 1,
                        title: "Move newly created subvolume aside".to_owned(),
                        purpose: "Free the target mount path cleanly.".to_owned(),
                        command_hint: format!("sudo mv -- {target_q} {reverted_subvol_q}"),
                    },
                    RestoreStep {
                        step_number: 2,
                        title: "Restore original pre-restore subvolume".to_owned(),
                        purpose: "Return to the exact state captured before Step 3.".to_owned(),
                        command_hint: format!("sudo mv -- {old_subvol_q} {target_q}"),
                    },
                ],
            };
            (steps, rollback)
        }
    };

    let mut warnings = vec![
        "MVP does NOT execute restore automatically (`auto_restore_executed = false`). Review every command and execute manually after verifying files.".to_owned(),
    ];
    if effective_safety != RecoveryCandidateSafety::LikelyPreAttackClean {
        warnings.push(POST_INCIDENT_CORRUPTION_WARNING.to_owned());
    }
    if !rec.nested_subvolumes_excluded.is_empty() {
        warnings.push(NESTED_SUBVOLUME_WARNING.to_owned());
    }

    Ok(GuidedRestorePlan {
        snapshot: rec.to_redacted_view(),
        strategy: req.strategy,
        safety: effective_safety,
        auto_restore_executed: false,
        preflight_checks,
        steps,
        rollback_plan,
        warnings,
        not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
    })
}
