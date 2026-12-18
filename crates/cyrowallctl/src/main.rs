#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `cyrowallctl` — Local CLI for configuration validation, platform inspection, error catalog
//! lookup, redacted status rendering, canary management, incident review/resume, and
//! daemonless emergency recovery (`ADR-003`, `ADR-007`, `SR-REC-01..05`).

mod lifecycle_commands;
mod ux_commands;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use cyrowall_core::{
    CanaryManager, CanaryRegistryStore, CompressedIncidentDigest, CyroWallConfig, CyroWallError,
    DEFAULT_INCIDENT_DIR, DisableProtectionReviewReport, IncidentExplainerEngine, IncidentJournal,
    IncidentJournalEvent, IncidentTimelineBoundary, JOURNAL_FILENAME, MVP_AUTO_RESTORE_DISABLED,
    ManualReviewDecision, MvpActionBoundary, OperationMode, ProcessControlOps,
    ReconstructedIncident, RecoveryCandidateSafety, RestorePlanRequest, RestoreStrategy,
    ResumeExecutionRequest, SNAPSHOT_NOT_A_BACKUP_DISCLAIMER, SelfProcessIdentity, SnapshotBackend,
    SnapshotCatalogStore, build_guided_restore_plan, correlate_snapshots_for_incident,
    error_catalog, evaluate_emergency_status, evaluate_stop_ownership, execute_verified_resume,
    format_explanation_text, inspect_snapshot_readonly, parse_and_migrate_config,
    record_manual_review_in_journal, suggest_allowlist_for_incident,
};
use cyrowall_events::{IpcFrame, IpcRequest, IpcResponse, ipc::IpcBody};
use cyrowall_platform::{
    DEFAULT_IPC_SOCKET_PATH, LinuxBtrfsSnapshotBackend, LinuxFileIdentityProbe,
    LinuxProcessControlOps, OfflineSubprocessLlmBackend, inspect_directory_bounded,
    probe_btrfs_runtime, probe_filesystem_path, probe_platform_capabilities, read_linux_boot_id,
};

#[derive(Debug, Parser)]
#[command(
    name = "cyrowallctl",
    version,
    about = "CyroWall local control, validation, incident review, and daemonless emergency recovery CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Off,
    Observe,
    AlertOnly,
    Suspend,
}

impl From<ModeArg> for OperationMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Off => Self::Off,
            ModeArg::Observe => Self::Observe,
            ModeArg::AlertOnly => Self::AlertOnly,
            ModeArg::Suspend => Self::Suspend,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Query live CyroWall protection mode, protected scopes, unresolved/suspended counts, and recovery guidance over local IPC.
    Status {
        /// Local Unix domain socket path exposed by `cyrowalld`.
        #[arg(long, default_value = DEFAULT_IPC_SOCKET_PATH)]
        socket: PathBuf,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Emit raw JSON `IpcResponse::Status`.
        #[arg(long)]
        json: bool,
        /// Allow unprivileged sandbox socket during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Explicitly add a user-selected directory to CyroWall monitoring scope (requires `--confirm` + polkit/peer-cred).
    Protect {
        /// Absolute directory path owned by the consenting user.
        path: PathBuf,
        /// Short redacted display label (e.g. `Documents`).
        #[arg(long)]
        label: String,
        /// Optional Unix domain socket path to apply via live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional TOML config file path when updating offline config.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional incident journal path to record audited policy change.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Mandatory explicit user confirmation before modifying scope.
        #[arg(long)]
        confirm: bool,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Allow unprivileged sandbox paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Explicitly remove a protected root label from CyroWall monitoring scope (requires `--confirm`).
    Unprotect {
        /// Protected root label to remove.
        label: String,
        /// Optional Unix domain socket path to apply via live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional TOML config file path when updating offline config.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional incident journal path to record audited policy change.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Mandatory explicit user confirmation before modifying scope.
        #[arg(long)]
        confirm: bool,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Allow unprivileged sandbox paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Change CyroWall operation mode (`off`, `observe`, `alert-only`, `suspend`) with explicit confirmation and audit.
    Mode {
        /// Target protection mode.
        #[arg(value_enum)]
        target: ModeArg,
        /// Optional Unix domain socket path to apply via live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional TOML config file path when updating offline config.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional incident journal path to record audited policy change.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Mandatory explicit confirmation before changing mode.
        #[arg(long)]
        confirm: bool,
        /// Mandatory extra risk acknowledgment required when enabling `suspend` mode.
        #[arg(long)]
        confirm_suspend_risk: bool,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Allow unprivileged sandbox paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// View recent redacted events/incidents over local IPC or verified journal.
    Events {
        /// Optional Unix domain socket path to query live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional incident journal file fallback when querying offline.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Maximum number of recent redacted entries (`1..=16`).
        #[arg(long, default_value_t = 10)]
        limit: u8,
        /// Show only currently open CyroWall-suspended incidents.
        #[arg(long)]
        open_only: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Allow unprivileged sandbox socket during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Safely resume a verified CyroWall-suspended process (`SIGCONT`; shows identity summary and requires `--confirm`).
    Resume {
        /// Incident identifier.
        incident_id: String,
        /// Optional Unix domain socket path to resume via live `cyrowalld` (polkit-gated).
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional incident journal path when running directly with root/sandbox permissions.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Mandatory explicit operator confirmation after verifying process identity (`SR-REC-03`).
        #[arg(long)]
        confirm: bool,
        /// Mandatory extra confirmation required ONLY when stop ownership is `AMBIGUOUS`.
        #[arg(long)]
        confirm_ambiguous: bool,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Allow unprivileged sandbox paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Report a verified false positive in the audited journal and optionally propose an evidence-based allowlist rule.
    FalsePositive {
        /// Incident identifier.
        incident_id: String,
        /// Optional Unix domain socket path to submit via live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional incident journal file path.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Optional sanitized explanation note (max 256 bytes).
        #[arg(long, default_value = "")]
        note: String,
        /// Compute and display an evidence-based verified executable allowlist suggestion.
        #[arg(long)]
        propose_allowlist: bool,
        /// Allow unprivileged sandbox paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Manage verified non-interpreter executable allowlist entries (list, propose, add, remove).
    Allowlist {
        #[command(subcommand)]
        action: AllowlistCommands,
    },
    /// Export a PII-free, redacted bug/incident diagnostic report compatible with Phase 14 templates (`DH-01..05`).
    ExportReport {
        /// Optional TOML configuration file (labels and booleans only; zero paths exported).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional verified incident journal file (strictly redacted views only).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Optional single incident ID to focus the report on.
        #[arg(long)]
        incident: Option<String>,
        /// Report category (`incident_report`, `bug_report`, `false_positive`).
        #[arg(long, default_value = "incident_report")]
        kind: String,
        /// Optional short user note (sanitized and stripped of sensitive path prefixes).
        #[arg(long, default_value = "")]
        note: String,
        /// Optional output JSON file path (prints to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Validate a CyroWall TOML configuration file and show migration notes if any.
    CheckConfig {
        /// Path to the configuration file to validate.
        path: PathBuf,
    },
    /// Probe local Linux capabilities (fanotify, pidfd, BTF, lockdown, compiled features) without modifying system state.
    Probe,
    /// Print all stable CyroWall user-facing error codes and safe fallback behaviors.
    ErrorCodes,
    /// Parse and render a daemon IPC status JSON file, highlighting overflow, privilege loss, and restart states.
    InspectStatus {
        /// Path to a JSON file containing a serialized v1 `IpcFrame` status response.
        path: PathBuf,
    },
    /// Manage CyroWall canary decoy lifecycle (redacted status, init, reconcile, verified remove).
    Canary {
        #[command(subcommand)]
        action: CanaryCommands,
    },
    /// Inspect, review, and explicitly resume CyroWall-managed incidents (`ADR-007`).
    Incident {
        #[command(subcommand)]
        action: IncidentCommands,
    },
    /// Inspect optional Btrfs read-only snapshots, correlate incident timelines, and generate confirmation-gated guided restore plans (`ADR-006`).
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCommands,
    },
    /// Single-step flow: disable protection (mode=OFF) and list CyroWall-suspended processes for manual review (never auto-resumes).
    DisableProtection {
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Allow unprivileged sandbox journal path during isolated testing (never permits default system journal).
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Daemonless, IPC-independent status of CyroWall-owned suspended processes (`ADR-007`, `SR-REC-04..05`).
    EmergencyStatus {
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Allow unprivileged sandbox journal path during isolated testing (never permits default system journal).
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Daemonless, IPC-independent verified `SIGCONT` recovery for a CyroWall-owned suspended process (`ADR-007`, `SR-REC-04..05`).
    EmergencyResume {
        /// Incident identifier reported by `emergency-status`.
        incident_id: String,
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Explicit operator confirmation required before sending `SIGCONT` (`SR-REC-03`).
        #[arg(long)]
        confirm: bool,
        /// Explicit second confirmation required ONLY if stop ownership is `AMBIGUOUS` (e.g. `TracerPid != 0` or crash-interrupted WAL).
        #[arg(long)]
        confirm_ambiguous: bool,
        /// Allow unprivileged sandbox journal path during isolated testing (never permits default system journal).
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Service health check and pre-upgrade/pre-uninstall/post-restart suspended-incident verification (`Faz 13`).
    HealthCheck {
        /// Optional TOML configuration file (defaults to `/etc/cyrowall/cyrowall.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Optional Unix domain socket path (defaults to `/run/cyrowall/cyrowalld.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Run pre-lifecycle suspended-incident warning check (`upgrade`, `uninstall`, `stop`).
        #[arg(long, value_enum)]
        pre_lifecycle: Option<lifecycle_commands::LifecycleStage>,
        /// Verify zero orphaned/suspended incidents remain after systemd restart or package upgrade.
        #[arg(long)]
        post_restart: bool,
        /// Require live `cyrowalld` IPC reachability to pass.
        #[arg(long)]
        require_daemon: bool,
        /// Return non-zero exit code when any open CyroWall-suspended incident exists.
        #[arg(long)]
        fail_on_suspended: bool,
        /// Emit structured redacted JSON output.
        #[arg(long)]
        json: bool,
        /// Allow unprivileged sandbox socket/journal paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Emit a redacted, PII-free local service and platform diagnostic bundle (`Faz 13`).
    Diagnose {
        /// Optional TOML configuration file (defaults to `/etc/cyrowall/cyrowall.toml`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Optional incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Optional Unix domain socket path (defaults to `/run/cyrowall/cyrowalld.sock`).
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Emit structured redacted JSON output.
        #[arg(long)]
        json: bool,
        /// Allow unprivileged sandbox socket/journal paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Explicitly purge CyroWall metadata/config/logs (and separately snapshots) after uninstall (`KVKK/GDPR`, `Faz 13`).
    PurgeData {
        /// CyroWall configuration directory (defaults to `/etc/cyrowall`).
        #[arg(long, default_value = lifecycle_commands::DEFAULT_SYSTEM_CONFIG_DIR)]
        config_dir: PathBuf,
        /// CyroWall persistent state directory (defaults to `/var/lib/cyrowall`).
        #[arg(long, default_value = lifecycle_commands::DEFAULT_SYSTEM_STATE_DIR)]
        state_dir: PathBuf,
        /// CyroWall log directory (defaults to `/var/log/cyrowall`).
        #[arg(long, default_value = lifecycle_commands::DEFAULT_SYSTEM_LOG_DIR)]
        log_dir: PathBuf,
        /// CyroWall snapshot directory (defaults to `/.cyrowall-snapshots`).
        #[arg(long, default_value = lifecycle_commands::DEFAULT_SYSTEM_SNAPSHOT_DIR)]
        snapshot_dir: PathBuf,
        /// Optional incident journal path override.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Explicit confirmation required to delete CyroWall config, incident state, and logs.
        #[arg(long)]
        confirm_purge_state: bool,
        /// Opt-in flag to include managed snapshot directory (NEVER deleted with state alone).
        #[arg(long)]
        include_snapshots: bool,
        /// Separate explicit confirmation required alongside `--include-snapshots`.
        #[arg(long)]
        confirm_purge_snapshots: bool,
        /// Override open-suspended-incident guard ONLY after manual verification.
        #[arg(long)]
        force_with_suspended: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
        /// Allow isolated sandbox target directories during testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CanaryCommands {
    /// Print redacted canary lifecycle status (canary IDs, states, disk cost; never full paths or seed).
    Status {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Initialize missing canaries for user-configured protected roots.
    Init {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verify on-disk canary identity (inode/mount/handle/SHA-256) and report missing/tampered findings.
    Reconcile {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Safely remove ONLY verified CyroWall-owned canaries (requires `--confirm`; never deletes user files).
    Remove {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Explicit confirmation required before removing CyroWall-owned canary files.
        #[arg(long)]
        confirm: bool,
        /// Optional protected root label to restrict removal to a single root.
        #[arg(long)]
        root: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ReviewDecisionArg {
    Acknowledged,
    FalsePositive,
    Threat,
    TerminateDisabled,
}

impl From<ReviewDecisionArg> for ManualReviewDecision {
    fn from(value: ReviewDecisionArg) -> Self {
        match value {
            ReviewDecisionArg::Acknowledged => Self::Acknowledged,
            ReviewDecisionArg::FalsePositive => Self::ConfirmedFalsePositive,
            ReviewDecisionArg::Threat => Self::ConfirmedThreat,
            ReviewDecisionArg::TerminateDisabled => Self::TerminateRequestedDisabledInMvp,
        }
    }
}

#[derive(Debug, Subcommand)]
enum IncidentCommands {
    /// List verified incidents in redacted form (never leaks full paths or raw command lines).
    List {
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Show only currently open CyroWall-suspended incidents.
        #[arg(long)]
        open_only: bool,
    },
    /// Show detailed incident context, attribution confidence/evidence, stop ownership, lineage (context only), and MVP safe actions.
    Show {
        /// Incident identifier.
        incident_id: String,
        /// Optional local Unix socket path to fetch redacted details from live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Include root-only full paths and full attribution (requires root/polkit authorization and writes an audit record).
        #[arg(long, alias = "root-details")]
        sensitive: bool,
        /// Allow unprivileged sandbox journal inspection for `--sensitive` during isolated tests.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Explicitly resume a verified CyroWall-suspended process (`SIGCONT`; requires `--confirm`).
    Resume {
        /// Incident identifier.
        incident_id: String,
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Explicit user confirmation required before sending `SIGCONT` (`SR-REC-03`).
        #[arg(long)]
        confirm: bool,
        /// Explicit second confirmation required ONLY when stop ownership is `AMBIGUOUS`.
        #[arg(long)]
        confirm_ambiguous: bool,
        /// Allow unprivileged sandbox journal path during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Record an audited manual operator review decision in the hash-chained journal.
    Review {
        /// Incident identifier.
        incident_id: String,
        /// Review decision recorded in audit trail.
        #[arg(long, value_enum)]
        decision: ReviewDecisionArg,
        /// Optional operator note (sanitized, max 256 bytes).
        #[arg(long, default_value = "")]
        note: String,
        /// Path to the incident journal file (defaults to `/var/lib/cyrowall/incidents/journal.jsonl`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Allow unprivileged sandbox journal path during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// On-demand redacted incident explanation (default: zero-token deterministic template; optional offline local LLM via `--use-local-llm`, `SR-LLM-01..04`).
    Explain {
        /// Incident identifier.
        incident_id: String,
        /// Optional local Unix socket path to fetch redacted incident detail from live `cyrowalld`.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional verified incident journal path (strictly projected through `to_redacted_view()`).
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Optional CyroWall TOML configuration file (needed to enable opt-in `[llm]` settings).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Explicitly request the opt-in offline local LLM advisory summary (falls back deterministically on any fault).
        #[arg(long)]
        use_local_llm: bool,
        /// Display language override (`tr` or `en`).
        #[arg(long)]
        lang: Option<String>,
        /// Output structured JSON `IncidentExplanation`.
        #[arg(long)]
        json: bool,
        /// Allow unprivileged sandbox socket during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AllowlistCommands {
    /// List configured allowlist entries (labels, executable basenames, and SHA-256 pin presence).
    List {
        #[arg(long)]
        config: PathBuf,
    },
    /// Propose a verified non-interpreter allowlist entry from an incident record (never by comm alone).
    Propose {
        incident_id: String,
        #[arg(long)]
        journal: Option<PathBuf>,
    },
    /// Add a verified executable to the allowlist (requires `--confirm` + authorization + audit).
    Add {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        exe: PathBuf,
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        journal: Option<PathBuf>,
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Remove an allowlist entry by label (requires `--confirm` + authorization + audit).
    Remove {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        label: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        journal: Option<PathBuf>,
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RestoreStrategyArg {
    SelectiveCopy,
    SubvolumeSwap,
}

impl From<RestoreStrategyArg> for RestoreStrategy {
    fn from(value: RestoreStrategyArg) -> Self {
        match value {
            RestoreStrategyArg::SelectiveCopy => Self::SelectiveCopyToStaging,
            RestoreStrategyArg::SubvolumeSwap => Self::SubvolumeSwapWithRollback,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SafetyClassArg {
    Clean,
    Uncertain,
    PostIncidentCorrupted,
}

impl From<SafetyClassArg> for RecoveryCandidateSafety {
    fn from(value: SafetyClassArg) -> Self {
        match value {
            SafetyClassArg::Clean => Self::LikelyPreAttackClean,
            SafetyClassArg::Uncertain => Self::UncertainNearIncident,
            SafetyClassArg::PostIncidentCorrupted => Self::PostIncidentPotentiallyCorrupted,
        }
    }
}

#[derive(Debug, Subcommand)]
enum SnapshotCommands {
    /// Print Btrfs readiness, configured subvolume status, disk space, and not-a-backup disclaimer.
    Status {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// List cataloged snapshots in redacted form (never leaks full paths or file contents).
    List {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Optional configured subvolume label filter.
        #[arg(long)]
        subvolume: Option<String>,
    },
    /// Correlate active snapshots against an incident timeline to distinguish pre-attack baselines from post-incident copies.
    Correlate {
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Configured subvolume label.
        #[arg(long)]
        subvolume: String,
        /// Incident identifier to correlate.
        #[arg(long)]
        incident_id: String,
        /// Earliest observed suspicious event timestamp (Unix ms).
        #[arg(long)]
        first_suspicious_wall_ms: u64,
    },
    /// Step 1 of guided restore: mandatory read-only inspection issuing a bound inspection token (`ADR-006`).
    Inspect {
        /// Snapshot identifier from `cyrowallctl snapshot list`.
        snapshot_id: String,
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Optional incident ID for timeline correlation during inspection.
        #[arg(long)]
        incident_id: Option<String>,
        /// Optional earliest suspicious event timestamp (Unix ms) when correlating an incident.
        #[arg(long)]
        first_suspicious_wall_ms: Option<u64>,
        /// Allow unprivileged sandbox catalog/snapshot paths during isolated testing (never permits system paths).
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
    /// Step 2 of guided restore: generate a step-by-step manual restore & rollback plan (NO auto-restore in MVP).
    RestorePlan {
        /// Snapshot identifier inspected in Step 1.
        snapshot_id: String,
        /// Path to CyroWall TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Inspection token returned by `cyrowallctl snapshot inspect`.
        #[arg(long)]
        inspection_token: String,
        /// Inspection timestamp (`inspected_wall_ms`) returned by `cyrowallctl snapshot inspect`.
        #[arg(long)]
        inspected_wall_ms: u64,
        /// Safety classification returned by `cyrowallctl snapshot inspect`.
        #[arg(long, value_enum)]
        inspected_safety: SafetyClassArg,
        /// Guided manual restore strategy.
        #[arg(long, value_enum, default_value_t = RestoreStrategyArg::SelectiveCopy)]
        strategy: RestoreStrategyArg,
        /// Mandatory explicit operator confirmation after read-only inspection.
        #[arg(long)]
        confirm: bool,
        /// Mandatory extra confirmation required ONLY when snapshot safety is `uncertain` or `post-incident-corrupted`.
        #[arg(long)]
        confirm_potentially_corrupted: bool,
        /// Allow unprivileged sandbox catalog/snapshot paths during isolated testing.
        #[arg(long)]
        allow_unprivileged_sandbox: bool,
    },
}

fn default_journal_path() -> PathBuf {
    Path::new(DEFAULT_INCIDENT_DIR).join(JOURNAL_FILENAME)
}

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Enforces `SR-REC-05` privilege boundary: system journal access and emergency recovery require
/// root (`sudo` / `pkexec` / polkit). Isolated sandbox paths are permitted only with explicit
/// `--allow-unprivileged-sandbox` and NEVER for `/var/lib/cyrowall`.
fn enforce_privilege_gate(
    journal_path: &Path,
    allow_unprivileged_sandbox: bool,
    caller_euid: u32,
    action_name: &str,
) -> Result<(), CyroWallError> {
    if caller_euid == 0 {
        return Ok(());
    }
    let has_parent_traversal = journal_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir));
    let resolved_parent = journal_path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .unwrap_or_else(|| journal_path.to_path_buf());
    let is_system_store = has_parent_traversal
        || journal_path.starts_with(DEFAULT_INCIDENT_DIR)
        || journal_path.starts_with("/var/lib/cyrowall")
        || journal_path.starts_with("/etc/cyrowall")
        || resolved_parent.starts_with("/var")
        || resolved_parent.starts_with("/etc")
        || resolved_parent.starts_with("/run")
        || resolved_parent.starts_with("/root");
    if is_system_store || !allow_unprivileged_sandbox {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "`cyrowallctl {action_name}` requires root/polkit authorization (e.g. `sudo cyrowallctl {action_name}` or `pkexec`) to access the root-only incident journal and deliver verified signals (SR-REC-05; caller euid={caller_euid})"
        )));
    }
    Ok(())
}

/// Formats an [`IpcResponse::Status`] payload into a visible, redacted operator summary
/// surfacing `FAN_Q_OVERFLOW`, user-space drops, privilege fallback, and restart states.
fn format_status_response(resp: &IpcResponse) -> Result<String, CyroWallError> {
    match resp {
        IpcResponse::Status {
            mode,
            health,
            protected_roots_count,
            open_suspended_count,
            dropped_events_total,
            ebpf_active,
            ebpf_dropped_total,
            kernel_overflow_total,
            userspace_dropped_total,
            permission_timeouts_total,
            ignore_excluded_total,
            privilege_degraded,
            restart_recovery_pending,
            active_canaries_count,
            degraded_reasons,
            protected_root_labels,
            unresolved_incidents_count,
            agent_connected,
        } => {
            let roots_summary = if protected_root_labels.is_empty() {
                "none".to_owned()
            } else {
                protected_root_labels.join(", ")
            };
            let mut out = format!(
                "mode={mode:?} health={health:?} roots={protected_roots_count} ({roots_summary}) canaries={active_canaries_count} open_suspended={open_suspended_count} unresolved_incidents={unresolved_incidents_count} agent_connected={agent_connected} ebpf_active={ebpf_active} ebpf_drops={ebpf_dropped_total}\n\
                 drops: total={dropped_events_total} kernel_fan_q_overflow={kernel_overflow_total} userspace_queue={userspace_dropped_total} ebpf_ringbuf={ebpf_dropped_total} perm_timeouts={permission_timeouts_total} excluded_filtered={ignore_excluded_total}\n\
                 flags: privilege_degraded={privilege_degraded} restart_recovery_pending={restart_recovery_pending}"
            );
            if !degraded_reasons.is_empty() {
                out.push_str("\ndegraded_reasons:");
                for reason in degraded_reasons {
                    out.push_str("\n  - ");
                    out.push_str(reason);
                }
            }
            Ok(out)
        }
        other => Err(CyroWallError::ConfigParse(format!(
            "expected IPC Status response, got {other:?}"
        ))),
    }
}

fn run(cli: Cli) -> Result<(), CyroWallError> {
    match cli.command {
        Commands::Status {
            socket,
            lang,
            json,
            allow_unprivileged_sandbox,
        } => ux_commands::run_status(socket, lang, json, allow_unprivileged_sandbox),
        Commands::Protect {
            path,
            label,
            socket,
            config,
            journal,
            confirm,
            lang,
            allow_unprivileged_sandbox,
        } => ux_commands::run_protect(
            path,
            label,
            socket,
            config,
            journal,
            confirm,
            lang,
            allow_unprivileged_sandbox,
            enforce_privilege_gate,
        ),
        Commands::Unprotect {
            label,
            socket,
            config,
            journal,
            confirm,
            lang,
            allow_unprivileged_sandbox,
        } => ux_commands::run_unprotect(
            label,
            socket,
            config,
            journal,
            confirm,
            lang,
            allow_unprivileged_sandbox,
            enforce_privilege_gate,
        ),
        Commands::Mode {
            target,
            socket,
            config,
            journal,
            confirm,
            confirm_suspend_risk,
            lang,
            allow_unprivileged_sandbox,
        } => ux_commands::run_mode_change(
            target.into(),
            socket,
            config,
            journal,
            confirm,
            confirm_suspend_risk,
            lang,
            allow_unprivileged_sandbox,
            enforce_privilege_gate,
        ),
        Commands::Events {
            socket,
            journal,
            limit,
            open_only,
            json,
            lang,
            allow_unprivileged_sandbox,
        } => ux_commands::run_events(
            socket,
            journal,
            limit,
            open_only,
            json,
            lang,
            allow_unprivileged_sandbox,
        ),
        Commands::Resume {
            incident_id,
            socket,
            journal,
            confirm,
            confirm_ambiguous,
            lang,
            allow_unprivileged_sandbox,
        } => ux_commands::run_top_level_resume(
            incident_id,
            socket,
            journal,
            confirm,
            confirm_ambiguous,
            lang,
            allow_unprivileged_sandbox,
            enforce_privilege_gate,
        ),
        Commands::FalsePositive {
            incident_id,
            socket,
            journal,
            note,
            propose_allowlist,
            allow_unprivileged_sandbox,
        } => ux_commands::run_false_positive(
            incident_id,
            socket,
            journal,
            note,
            propose_allowlist,
            allow_unprivileged_sandbox,
            enforce_privilege_gate,
        ),
        Commands::Allowlist { action } => match action {
            AllowlistCommands::List { config } => ux_commands::run_allowlist_list(config),
            AllowlistCommands::Propose {
                incident_id,
                journal,
            } => ux_commands::run_allowlist_propose(incident_id, journal),
            AllowlistCommands::Add {
                config,
                label,
                exe,
                sha256,
                confirm,
                journal,
                allow_unprivileged_sandbox,
            } => ux_commands::run_allowlist_add(
                config,
                label,
                exe,
                sha256,
                confirm,
                journal,
                allow_unprivileged_sandbox,
                enforce_privilege_gate,
            ),
            AllowlistCommands::Remove {
                config,
                label,
                confirm,
                journal,
                allow_unprivileged_sandbox,
            } => ux_commands::run_allowlist_remove(
                config,
                label,
                confirm,
                journal,
                allow_unprivileged_sandbox,
                enforce_privilege_gate,
            ),
        },
        Commands::ExportReport {
            config,
            journal,
            incident,
            kind,
            note,
            output,
        } => ux_commands::run_export_report(config, journal, incident, kind, note, output),
        Commands::CheckConfig { path } => {
            let raw = fs::read_to_string(&path)?;
            let (cfg, report) = parse_and_migrate_config(&raw)?;
            println!(
                "VALID: schema_version={} mode={:?} protected_roots={} excluded_paths={} migrated={}",
                cfg.schema_version,
                cfg.mode,
                cfg.protected_roots.len(),
                cfg.excluded_paths.len(),
                report.migrated
            );
            for note in report.notes {
                println!("  note: {note}");
            }
            Ok(())
        }
        Commands::Probe => {
            let caps = probe_platform_capabilities();
            let json = serde_json::to_string_pretty(&caps)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        Commands::ErrorCodes => {
            for entry in error_catalog() {
                println!(
                    "{} [{}]: {} | fallback: {}",
                    entry.code,
                    entry.code.severity(),
                    entry.summary,
                    entry.safe_fallback
                );
            }
            Ok(())
        }
        Commands::InspectStatus { path } => {
            let raw = fs::read(&path)?;
            let frame = IpcFrame::from_json_bytes(&raw)?;
            match frame.body {
                IpcBody::Response(resp) => {
                    println!("{}", format_status_response(&resp)?);
                    Ok(())
                }
                IpcBody::Request(_) => Err(CyroWallError::ConfigParse(
                    "expected IPC response frame, got request frame".to_owned(),
                )),
            }
        }
        Commands::Canary { action } => run_canary_command(action),
        Commands::Incident { action } => run_incident_command(action),
        Commands::Snapshot { action } => run_snapshot_command(action),
        Commands::DisableProtection {
            journal,
            allow_unprivileged_sandbox,
        } => {
            let journal_path = journal.unwrap_or_else(default_journal_path);
            let ops = LinuxProcessControlOps::new();
            let caller_euid = ops.current_euid();
            enforce_privilege_gate(
                &journal_path,
                allow_unprivileged_sandbox,
                caller_euid,
                "disable-protection",
            )?;
            let mut store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
            let state = store.load_verified()?;
            let mut to_review = Vec::new();
            let mut open_ids = Vec::new();
            for inc in state.open_suspended_incidents() {
                open_ids.push(inc.incident_id.clone());
                to_review.push(evaluate_stop_ownership(&state, &inc.incident_id, &ops));
            }
            let wall_ms = now_wall_ms();
            let _ = store.append(
                format!("sys-disable-{wall_ms}"),
                wall_ms,
                0,
                IncidentJournalEvent::ProtectionDisableReview {
                    actor_uid: caller_euid,
                    open_suspended_incident_ids: open_ids,
                    auto_resumed: false,
                },
            )?;
            let guidance = if to_review.is_empty() {
                "Protection set to OFF. No CyroWall-suspended processes require review.".to_owned()
            } else {
                format!(
                    "Protection set to OFF. {} CyroWall-suspended process(es) were NOT auto-resumed (SR-REC-03). Review each entry and explicitly run `cyrowallctl incident resume <incident_id> --confirm` (or `emergency-resume`).",
                    to_review.len()
                )
            };
            let report = DisableProtectionReviewReport {
                previous_mode: OperationMode::Suspend,
                new_mode: OperationMode::Off,
                auto_resumed_count: 0,
                open_suspended_to_review: to_review,
                guidance,
            };
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        Commands::EmergencyStatus {
            journal,
            allow_unprivileged_sandbox,
        } => {
            let journal_path = journal.unwrap_or_else(default_journal_path);
            let ops = LinuxProcessControlOps::new();
            enforce_privilege_gate(
                &journal_path,
                allow_unprivileged_sandbox,
                ops.current_euid(),
                "emergency-status",
            )?;
            let report = evaluate_emergency_status(&journal_path, &ops)?;
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        Commands::EmergencyResume {
            incident_id,
            journal,
            confirm,
            confirm_ambiguous,
            allow_unprivileged_sandbox,
        } => {
            let journal_path = journal.unwrap_or_else(default_journal_path);
            let ops = LinuxProcessControlOps::new();
            let caller_euid = ops.current_euid();
            enforce_privilege_gate(
                &journal_path,
                allow_unprivileged_sandbox,
                caller_euid,
                "emergency-resume",
            )?;
            let mut store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
            // Surface verified process identity / app summary before confirming or executing SIGCONT
            // to prevent accidental emergency-resume triggering (Faz 10, ADR-007).
            if let Ok(state) = store.load_verified()
                && let Some(inc) = state.incidents.get(&incident_id)
            {
                let view = inc.to_redacted_view();
                let own = evaluate_stop_ownership(&state, &incident_id, &ops);
                eprintln!(
                    "[EMERGENCY-RESUME] incident={} process={} app={:?} confidence={:?} stop_ownership={:?} open_suspended={}",
                    view.incident_id,
                    view.process_comm_sanitized,
                    view.exe_basename,
                    view.confidence,
                    own.ownership,
                    view.is_open_suspended
                );
            }
            let res = execute_verified_resume(
                &mut store,
                &incident_id,
                &ops,
                ResumeExecutionRequest {
                    actor_uid: caller_euid,
                    via_emergency_cli: true,
                    user_confirmed: confirm,
                    confirm_ambiguous,
                    wall_time_ms: now_wall_ms(),
                    monotonic_ns: 0,
                },
            )?;
            let json = serde_json::to_string_pretty(&res)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        Commands::HealthCheck {
            config,
            journal,
            socket,
            pre_lifecycle,
            post_restart,
            require_daemon,
            fail_on_suspended,
            json,
            allow_unprivileged_sandbox,
        } => lifecycle_commands::run_health_check(lifecycle_commands::HealthCheckArgs {
            config,
            journal,
            socket,
            pre_lifecycle,
            post_restart,
            require_daemon,
            fail_on_suspended,
            json,
            allow_unprivileged_sandbox,
        }),
        Commands::Diagnose {
            config,
            journal,
            socket,
            json,
            allow_unprivileged_sandbox,
        } => lifecycle_commands::run_diagnose(lifecycle_commands::DiagnoseArgs {
            config,
            journal,
            socket,
            json,
            allow_unprivileged_sandbox,
        }),
        Commands::PurgeData {
            config_dir,
            state_dir,
            log_dir,
            snapshot_dir,
            journal,
            confirm_purge_state,
            include_snapshots,
            confirm_purge_snapshots,
            force_with_suspended,
            json,
            allow_unprivileged_sandbox,
        } => lifecycle_commands::run_purge_data(lifecycle_commands::PurgeDataArgs {
            config_dir,
            state_dir,
            log_dir,
            snapshot_dir,
            journal,
            confirm_purge_state,
            include_snapshots,
            confirm_purge_snapshots,
            force_with_suspended,
            json,
            allow_unprivileged_sandbox,
        }),
    }
}

fn run_incident_command(action: IncidentCommands) -> Result<(), CyroWallError> {
    let ops = LinuxProcessControlOps::new();
    match action {
        IncidentCommands::List { journal, open_only } => {
            let journal_path = journal.unwrap_or_else(default_journal_path);
            let state = IncidentJournal::load_readonly(&journal_path)?;
            let items: Vec<_> = state
                .incidents
                .values()
                .filter(|inc| !open_only || inc.status.is_open_suspended())
                .map(ReconstructedIncident::to_redacted_view)
                .collect();
            let out = serde_json::json!({
                "journal_verified": true,
                "total_records": state.records.len(),
                "incident_count": items.len(),
                "incidents": items,
            });
            let json = serde_json::to_string_pretty(&out)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        IncidentCommands::Show {
            incident_id,
            socket,
            journal,
            sensitive,
            allow_unprivileged_sandbox,
        } => {
            if let Some(sock) = socket {
                if sensitive {
                    return Err(CyroWallError::PlatformPermissionDenied(
                        "`incident show --sensitive` is never served over unprivileged IPC; inspect the root-only journal directly with root/polkit authorization (`sudo cyrowallctl incident show <id> --sensitive`)".to_owned(),
                    ));
                }
                let client = ux_commands::make_ipc_client(sock, allow_unprivileged_sandbox);
                match client.send_request(9, IpcRequest::GetRedactedIncident { incident_id })? {
                    IpcResponse::RedactedIncidentDetail { detail } => {
                        let json = serde_json::to_string_pretty(&detail)
                            .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
                        println!("{json}");
                        return Ok(());
                    }
                    IpcResponse::Error { code, message } => {
                        return Err(CyroWallError::PlatformPermissionDenied(format!(
                            "{code}: {message}"
                        )));
                    }
                    other => {
                        return Err(CyroWallError::ConfigParse(format!(
                            "unexpected IPC response: {other:?}"
                        )));
                    }
                }
            }

            let journal_path = journal.unwrap_or_else(default_journal_path);
            let caller_euid = ops.current_euid();
            if sensitive
                && let Err(err) = enforce_privilege_gate(
                    &journal_path,
                    allow_unprivileged_sandbox,
                    caller_euid,
                    "incident show --sensitive",
                )
            {
                ux_commands::audit_sensitive_access(
                    &journal_path,
                    &incident_id,
                    caller_euid,
                    false,
                    "unauthorized --sensitive attempt denied",
                );
                return Err(err);
            }
            let state = IncidentJournal::load_readonly(&journal_path)?;
            let inc = state.incidents.get(&incident_id).ok_or_else(|| {
                CyroWallError::ProcessIdentityUnverified(format!(
                    "incident '{incident_id}' not found in verified journal"
                ))
            })?;
            let ownership = evaluate_stop_ownership(&state, &incident_id, &ops);
            let allowlist_suggestion = suggest_allowlist_for_incident(inc);
            let payload = if sensitive {
                ux_commands::audit_sensitive_access(
                    &journal_path,
                    &incident_id,
                    caller_euid,
                    true,
                    "authorized operator viewed root-only incident details via --sensitive",
                );
                serde_json::json!({
                    "incident": inc,
                    "attribution_confidence": inc.confidence,
                    "stop_ownership": ownership,
                    "allowlist_suggestion": allowlist_suggestion,
                    "mvp_action_boundary": MvpActionBoundary::for_status(inc.status),
                    "sensitive_access_audited": true,
                })
            } else {
                serde_json::json!({
                    "incident_redacted": inc.to_redacted_view(),
                    "attribution_confidence": inc.confidence,
                    "stop_ownership": ownership,
                    "allowlist_suggestion_eligible": matches!(
                        allowlist_suggestion,
                        cyrowall_core::AllowlistSuggestion::Eligible { .. }
                    ),
                    "mvp_action_boundary": MvpActionBoundary::for_status(inc.status),
                    "redaction_note": "Sensitive full paths are redacted by default. Authorized administrators may pass `--sensitive` (audited).",
                })
            };
            let json = serde_json::to_string_pretty(&payload)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        IncidentCommands::Resume {
            incident_id,
            journal,
            confirm,
            confirm_ambiguous,
            allow_unprivileged_sandbox,
        } => {
            let journal_path = journal.unwrap_or_else(default_journal_path);
            let caller_euid = ops.current_euid();
            enforce_privilege_gate(
                &journal_path,
                allow_unprivileged_sandbox,
                caller_euid,
                "incident resume",
            )?;
            let mut store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
            // Surface verified process identity / app summary before confirming or executing SIGCONT
            // to prevent accidental emergency-resume triggering (Faz 10, ADR-007).
            if let Ok(state) = store.load_verified()
                && let Some(inc) = state.incidents.get(&incident_id)
            {
                let view = inc.to_redacted_view();
                let own = evaluate_stop_ownership(&state, &incident_id, &ops);
                eprintln!(
                    "[EMERGENCY-RESUME] incident={} process={} app={:?} confidence={:?} stop_ownership={:?} open_suspended={}",
                    view.incident_id,
                    view.process_comm_sanitized,
                    view.exe_basename,
                    view.confidence,
                    own.ownership,
                    view.is_open_suspended
                );
            }
            let res = execute_verified_resume(
                &mut store,
                &incident_id,
                &ops,
                ResumeExecutionRequest {
                    actor_uid: caller_euid,
                    via_emergency_cli: false,
                    user_confirmed: confirm,
                    confirm_ambiguous,
                    wall_time_ms: now_wall_ms(),
                    monotonic_ns: 0,
                },
            )?;
            let json = serde_json::to_string_pretty(&res)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        IncidentCommands::Review {
            incident_id,
            decision,
            note,
            journal,
            allow_unprivileged_sandbox,
        } => {
            let journal_path = journal.unwrap_or_else(default_journal_path);
            let caller_euid = ops.current_euid();
            enforce_privilege_gate(
                &journal_path,
                allow_unprivileged_sandbox,
                caller_euid,
                "incident review",
            )?;
            let mut store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
            let mapped: ManualReviewDecision = decision.into();
            record_manual_review_in_journal(
                &mut store,
                &incident_id,
                caller_euid,
                mapped,
                &note,
                now_wall_ms(),
                0,
            )?;
            let out = serde_json::json!({
                "incident_id": incident_id,
                "recorded_decision": mapped,
                "actor_uid": caller_euid,
                "mvp_note": if matches!(mapped, ManualReviewDecision::TerminateRequestedDisabledInMvp) {
                    "Terminate (SIGKILL/SIGTERM) is disabled in MVP; decision logged for audit."
                } else {
                    "Manual review recorded in hash-chained incident journal."
                }
            });
            let json = serde_json::to_string_pretty(&out)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        IncidentCommands::Explain {
            incident_id,
            socket,
            journal,
            config,
            use_local_llm,
            lang,
            json,
            allow_unprivileged_sandbox,
        } => {
            let locale = ux_commands::resolve_locale(lang.as_deref());
            let cfg = match config {
                Some(cfg_path) => {
                    let raw = fs::read_to_string(&cfg_path)?;
                    let (parsed, _) = parse_and_migrate_config(&raw)?;
                    parsed
                }
                None => CyroWallConfig::default(),
            };

            let digest = if let Some(sock) = socket {
                let client = ux_commands::make_ipc_client(sock, allow_unprivileged_sandbox);
                match client.send_request(
                    41,
                    IpcRequest::GetRedactedIncident {
                        incident_id: incident_id.clone(),
                    },
                )? {
                    IpcResponse::RedactedIncidentDetail { detail } => {
                        CompressedIncidentDigest::from_ipc_detail(&detail)
                    }
                    IpcResponse::Error { code, message } => {
                        return Err(CyroWallError::PlatformPermissionDenied(format!(
                            "{code}: {message}"
                        )));
                    }
                    other => {
                        return Err(CyroWallError::ConfigParse(format!(
                            "unexpected IPC response for incident explain: {other:?}"
                        )));
                    }
                }
            } else {
                let journal_path = journal.unwrap_or_else(default_journal_path);
                let store = IncidentJournal::open_file(journal_path, 50 * 1024 * 1024)?;
                let state = store.load_verified()?;
                let inc = state.incidents.get(&incident_id).ok_or_else(|| {
                    CyroWallError::IncidentJournalFailure(format!(
                        "incident `{incident_id}` not found"
                    ))
                })?;
                // Strictly project through `to_redacted_view()` so zero root-only paths enter digest.
                CompressedIncidentDigest::from_redacted_view(&inc.to_redacted_view())
            };

            let backend = OfflineSubprocessLlmBackend::new(cfg.llm.clone());
            let mut engine = IncidentExplainerEngine::new(
                cfg.optional_features.local_llm_explainer,
                cfg.llm.clone(),
                backend,
            );
            let explanation = engine.explain(&digest, locale, use_local_llm, now_wall_ms());

            if json {
                let out = serde_json::to_string_pretty(&explanation)
                    .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
                println!("{out}");
            } else {
                print!("{}", format_explanation_text(&explanation));
            }
            Ok(())
        }
    }
}

fn run_snapshot_command(action: SnapshotCommands) -> Result<(), CyroWallError> {
    let ops = LinuxProcessControlOps::new();
    match action {
        SnapshotCommands::Status { config } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let probe = probe_btrfs_runtime();
            let store = SnapshotCatalogStore::new(cfg.snapshot.metadata_dir.clone());
            let catalog = store.load_existing_readonly()?.unwrap_or_default();
            let active_count = catalog
                .records
                .iter()
                .filter(|r| r.state == cyrowall_core::SnapshotState::ActiveReadOnly)
                .count();
            let disk_space = probe_filesystem_path(&cfg.snapshot.snapshot_root)
                .ok()
                .map(|p| {
                    serde_json::json!({
                        "fs_kind": p.fs_kind.as_label(),
                        "is_btrfs": p.is_btrfs,
                        "available_percent": p.disk_space.available_percent(),
                        "available_mib": p.disk_space.available_mib(),
                        "meets_policy_thresholds": p.disk_space.meets_thresholds(
                            cfg.snapshot.min_free_space_percent,
                            cfg.snapshot.min_free_space_mib,
                        ),
                    })
                });
            let subvols: Vec<_> = cfg
                .snapshot
                .subvolumes
                .iter()
                .map(|s| {
                    let fs_info = probe_filesystem_path(&s.subvolume_path).ok();
                    serde_json::json!({
                        "label": s.label,
                        "periodic_enabled": s.periodic_enabled,
                        "post_incident_enabled": s.post_incident_enabled,
                        "known_nested_subvolume_count": s.known_nested_subvolumes.len(),
                        "is_btrfs": fs_info.as_ref().map(|p| p.is_btrfs),
                        "is_subvolume_root": fs_info.as_ref().map(|p| p.is_btrfs_subvolume_root),
                    })
                })
                .collect();
            let out = serde_json::json!({
                "enabled_by_config": cfg.optional_features.btrfs_snapshots,
                "acknowledged_not_a_backup": cfg.snapshot.acknowledged_not_a_backup,
                "mvp_auto_restore_disabled": MVP_AUTO_RESTORE_DISABLED,
                "runtime_probe": probe,
                "active_snapshot_count": active_count,
                "retention_days": cfg.snapshot.retention_days,
                "min_free_space_percent": cfg.snapshot.min_free_space_percent,
                "min_free_space_mib": cfg.snapshot.min_free_space_mib,
                "io_priority": cfg.snapshot.io_priority,
                "cgroup_io_weight": cfg.snapshot.cgroup_io_weight,
                "snapshot_root_disk_space": disk_space,
                "configured_subvolumes": subvols,
                "not_a_backup_disclaimer": SNAPSHOT_NOT_A_BACKUP_DISCLAIMER,
            });
            let json = serde_json::to_string_pretty(&out)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        SnapshotCommands::List { config, subvolume } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let store = SnapshotCatalogStore::new(cfg.snapshot.metadata_dir.clone());
            let catalog = store.load_existing_readonly()?.unwrap_or_default();
            let views: Vec<_> = catalog
                .records
                .iter()
                .filter(|r| {
                    subvolume
                        .as_deref()
                        .map(|lbl| r.subvolume_label == lbl)
                        .unwrap_or(true)
                })
                .map(|r| r.to_redacted_view())
                .collect();
            let out = serde_json::json!({
                "snapshot_count": views.len(),
                "mvp_auto_restore_disabled": MVP_AUTO_RESTORE_DISABLED,
                "not_a_backup_disclaimer": SNAPSHOT_NOT_A_BACKUP_DISCLAIMER,
                "snapshots": views,
            });
            let json = serde_json::to_string_pretty(&out)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        SnapshotCommands::Correlate {
            config,
            subvolume,
            incident_id,
            first_suspicious_wall_ms,
        } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let store = SnapshotCatalogStore::new(cfg.snapshot.metadata_dir.clone());
            let catalog = store.load_existing_readonly()?.unwrap_or_default();
            let boundary = IncidentTimelineBoundary {
                incident_id,
                subvolume_label: subvolume,
                first_suspicious_wall_ms,
                detected_wall_ms: now_wall_ms(),
                first_suspicious_monotonic_ns: None,
                boot_id: read_linux_boot_id(),
            };
            let report = correlate_snapshots_for_incident(
                &catalog,
                &boundary,
                cfg.snapshot.correlation_safety_margin_secs,
            );
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        SnapshotCommands::Inspect {
            snapshot_id,
            config,
            incident_id,
            first_suspicious_wall_ms,
            allow_unprivileged_sandbox,
        } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            enforce_privilege_gate(
                &cfg.snapshot.snapshot_root,
                allow_unprivileged_sandbox,
                ops.current_euid(),
                "snapshot inspect",
            )?;
            let store = SnapshotCatalogStore::new(cfg.snapshot.metadata_dir.clone());
            let catalog = store.load_existing_readonly()?.unwrap_or_default();
            let rec = catalog.find_active(&snapshot_id).ok_or_else(|| {
                CyroWallError::SnapshotOperationFailure(format!(
                    "active read-only snapshot '{snapshot_id}' not found in catalog"
                ))
            })?;

            let content_summary = if allow_unprivileged_sandbox && ops.current_euid() != 0 {
                // Sandbox read-only check verifies mode lacks write bits (0o222 == 0).
                let meta = fs::symlink_metadata(&rec.snapshot_path_root_only)?;
                use std::os::unix::fs::MetadataExt;
                let ro_on_disk = (meta.mode() & 0o222) == 0;
                inspect_directory_bounded(
                    &rec.snapshot_path_root_only,
                    ro_on_disk,
                    &rec.nested_subvolumes_excluded,
                )
                .map_err(|e| CyroWallError::SnapshotOperationFailure(e.to_string()))?
            } else {
                let backend = LinuxBtrfsSnapshotBackend::new_privileged();
                backend
                    .inspect_readonly_snapshot(
                        &cfg.snapshot.snapshot_root,
                        &rec.snapshot_path_root_only,
                    )
                    .map_err(|e| CyroWallError::SnapshotOperationFailure(e.to_string()))?
            };

            let boundary = match (incident_id, first_suspicious_wall_ms) {
                (Some(inc_id), Some(first_ms)) => Some(IncidentTimelineBoundary {
                    incident_id: inc_id,
                    subvolume_label: rec.subvolume_label.clone(),
                    first_suspicious_wall_ms: first_ms,
                    detected_wall_ms: now_wall_ms(),
                    first_suspicious_monotonic_ns: None,
                    boot_id: read_linux_boot_id(),
                }),
                _ => None,
            };

            let report = inspect_snapshot_readonly(
                &catalog,
                &snapshot_id,
                content_summary,
                boundary.as_ref(),
                cfg.snapshot.correlation_safety_margin_secs,
                now_wall_ms(),
            )?;
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        SnapshotCommands::RestorePlan {
            snapshot_id,
            config,
            inspection_token,
            inspected_wall_ms,
            inspected_safety,
            strategy,
            confirm,
            confirm_potentially_corrupted,
            allow_unprivileged_sandbox,
        } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            enforce_privilege_gate(
                &cfg.snapshot.snapshot_root,
                allow_unprivileged_sandbox,
                ops.current_euid(),
                "snapshot restore-plan",
            )?;
            let store = SnapshotCatalogStore::new(cfg.snapshot.metadata_dir.clone());
            let catalog = store.load_existing_readonly()?.unwrap_or_default();
            let rec = catalog.find_active(&snapshot_id).ok_or_else(|| {
                CyroWallError::SnapshotOperationFailure(format!(
                    "active read-only snapshot '{snapshot_id}' not found in catalog"
                ))
            })?;
            let subvol = cfg
                .snapshot
                .find_subvolume(&rec.subvolume_label)
                .ok_or_else(|| {
                    CyroWallError::SnapshotOperationFailure(format!(
                        "configured subvolume '{}' not found in config",
                        rec.subvolume_label
                    ))
                })?;

            let plan = build_guided_restore_plan(
                &catalog,
                &RestorePlanRequest {
                    snapshot_id,
                    target_subvolume_path: subvol.subvolume_path.clone(),
                    strategy: strategy.into(),
                    inspection_token,
                    inspected_wall_ms,
                    inspected_safety: inspected_safety.into(),
                    now_wall_ms: now_wall_ms(),
                    user_confirmed: confirm,
                    confirm_potentially_corrupted,
                },
            )?;
            let json = serde_json::to_string_pretty(&plan)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
    }
}

fn run_canary_command(action: CanaryCommands) -> Result<(), CyroWallError> {
    match action {
        CanaryCommands::Status { config } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let store = CanaryRegistryStore::new(cfg.canary.metadata_dir.clone());
            let records = store
                .load_existing_readonly()?
                .map(|r| r.records)
                .unwrap_or_default();
            let total_bytes: u64 = records.iter().map(|r| r.size_bytes).sum();
            let redacted: Vec<_> = records
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "canary_id": r.canary_id,
                        "root_label": r.root_label,
                        "slot": r.slot,
                        "generation": r.generation,
                        "position": r.position,
                        "format": r.format,
                        "size_bytes": r.size_bytes,
                        "state": r.state,
                        "has_file_handle": r.file_handle.is_some(),
                    })
                })
                .collect();
            let summary = serde_json::json!({
                "enabled": cfg.canary.enabled,
                "alert_on_read": cfg.canary.alert_on_read,
                "canaries_per_root": cfg.canary.canaries_per_root,
                "max_total_canaries": cfg.canary.max_total_canaries,
                "canary_count": redacted.len(),
                "total_disk_bytes": total_bytes,
                "canaries": redacted,
            });
            let json = serde_json::to_string_pretty(&summary)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        CanaryCommands::Init { config } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let mut mgr = CanaryManager::open_with_probe(
                cfg.canary,
                cfg.protected_roots,
                LinuxFileIdentityProbe,
                SelfProcessIdentity::capture_current(),
                None,
            )?;
            let report = mgr.ensure_initialized(0)?;
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        CanaryCommands::Reconcile { config } => {
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let mut mgr = CanaryManager::open_with_probe(
                cfg.canary,
                cfg.protected_roots,
                LinuxFileIdentityProbe,
                SelfProcessIdentity::capture_current(),
                None,
            )?;
            let report = mgr.reconcile_on_startup(0)?;
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        CanaryCommands::Remove {
            config,
            confirm,
            root,
        } => {
            if !confirm {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "canary remove requires explicit `--confirm` flag".to_owned(),
                ));
            }
            let raw = fs::read_to_string(&config)?;
            let (cfg, _) = parse_and_migrate_config(&raw)?;
            let mut mgr = CanaryManager::open_with_probe(
                cfg.canary,
                cfg.protected_roots,
                LinuxFileIdentityProbe,
                SelfProcessIdentity::capture_current(),
                None,
            )?;
            let report = match root {
                Some(ref label) => mgr.remove_for_root(label, 0)?,
                None => mgr.remove_all(0)?,
            };
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error [{}]: {err}", err.code());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyrowall_events::{OperationModeWire, ServiceHealth};

    #[test]
    fn renders_overflow_privilege_and_restart_degraded_status() {
        let resp = IpcResponse::Status {
            mode: OperationModeWire::AlertOnly,
            health: ServiceHealth::Degraded,
            protected_roots_count: 2,
            open_suspended_count: 1,
            dropped_events_total: 15,
            ebpf_active: false,
            ebpf_dropped_total: 3,
            kernel_overflow_total: 2,
            userspace_dropped_total: 10,
            permission_timeouts_total: 1,
            ignore_excluded_total: 55,
            privilege_degraded: true,
            restart_recovery_pending: true,
            active_canaries_count: 4,
            degraded_reasons: vec![
                "CYROWALL-E4001:kernel_fan_q_overflow".to_owned(),
                "CYROWALL-E3001:privilege_inode_fallback".to_owned(),
                "CYROWALL-E3002:daemon_restarted_recovery_pending".to_owned(),
            ],
            protected_root_labels: vec!["Documents".to_owned(), "Pictures".to_owned()],
            unresolved_incidents_count: 1,
            agent_connected: true,
        };
        let rendered = format_status_response(&resp).expect("render");
        assert!(rendered.contains("kernel_fan_q_overflow=2"));
        assert!(rendered.contains("open_suspended=1"));
        assert!(rendered.contains("privilege_degraded=true"));
        assert!(rendered.contains("restart_recovery_pending=true"));
        assert!(rendered.contains("CYROWALL-E4001:kernel_fan_q_overflow"));
        assert!(rendered.contains("canaries=4"));
        assert!(rendered.contains("ebpf_drops=3"));
    }

    #[test]
    fn canary_remove_requires_explicit_confirm_flag() {
        let err = run_canary_command(CanaryCommands::Remove {
            config: PathBuf::from("/nonexistent.toml"),
            confirm: false,
            root: None,
        })
        .expect_err("must reject without --confirm");
        assert_eq!(err.code(), cyrowall_core::ErrorCode::ConfigSafetyViolation);
    }

    #[test]
    fn emergency_privilege_gate_blocks_unprivileged_access_to_system_journal() {
        let sys_path = default_journal_path();
        let err = enforce_privilege_gate(&sys_path, false, 1000, "emergency-status")
            .expect_err("non-root must be rejected");
        assert_eq!(
            err.code(),
            cyrowall_core::ErrorCode::PlatformPermissionDenied
        );

        // Even with --allow-unprivileged-sandbox, system journal path is STILL denied for non-root!
        let err2 = enforce_privilege_gate(&sys_path, true, 1000, "emergency-resume")
            .expect_err("system store must never allow unprivileged sandbox override");
        assert_eq!(
            err2.code(),
            cyrowall_core::ErrorCode::PlatformPermissionDenied
        );

        // Root is permitted.
        assert!(enforce_privilege_gate(&sys_path, false, 0, "emergency-status").is_ok());

        // Sandbox path with explicit opt-in flag is permitted for isolated testing.
        let sandbox = PathBuf::from("/tmp/cyrowall-test-sandbox/journal.jsonl");
        assert!(enforce_privilege_gate(&sandbox, true, 1000, "emergency-status").is_ok());
        assert!(enforce_privilege_gate(&sandbox, false, 1000, "emergency-status").is_err());
    }
}
