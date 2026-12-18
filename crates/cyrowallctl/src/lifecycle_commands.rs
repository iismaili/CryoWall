//! Phase 13 packaging, service lifecycle health-check, redacted diagnostics, and
//! explicit-confirmation data purge commands for `cyrowallctl`.
//!
//! Safety & privacy invariants:
//! - Never auto-resumes suspended processes (`README §4 #6-7`, `ADR-007`).
//! - Pre-upgrade / pre-uninstall / pre-stop checks inspect the hash-chained journal even
//!   when `cyrowalld` is offline, warning loudly if any CyroWall-suspended process remains open.
//! - `diagnose` emits strictly redacted metadata (zero file contents, zero raw user paths,
//!   zero command lines) and audits open network sockets (`listening_inet_sockets == 0`).
//! - `purge-data` NEVER deletes state without `--confirm-purge-state`, NEVER deletes
//!   snapshots without separate `--include-snapshots --confirm-purge-snapshots`, refuses
//!   purging while open `SUSPENDED` incidents exist (unless `--force-with-suspended`), and
//!   refuses symlinks or dangerous system/home roots.

use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use cyrowall_core::{
    CyroWallError, DEFAULT_INCIDENT_DIR, IncidentJournal, JOURNAL_FILENAME,
    parse_and_migrate_config,
};
use cyrowall_events::{IpcRequest, IpcResponse, ServiceHealth};
use cyrowall_platform::{
    DEFAULT_IPC_SOCKET_PATH, LocalIpcClient, audit_process_inet_sockets, current_effective_uid,
    probe_platform_capabilities,
};

pub const DEFAULT_SYSTEM_CONFIG_PATH: &str = "/etc/cyrowall/cyrowall.toml";
pub const DEFAULT_SYSTEM_CONFIG_DIR: &str = "/etc/cyrowall";
pub const DEFAULT_SYSTEM_STATE_DIR: &str = "/var/lib/cyrowall";
pub const DEFAULT_SYSTEM_LOG_DIR: &str = "/var/log/cyrowall";
pub const DEFAULT_SYSTEM_SNAPSHOT_DIR: &str = "/.cyrowall-snapshots";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LifecycleStage {
    Upgrade,
    Uninstall,
    Stop,
}

impl LifecycleStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::Uninstall => "uninstall",
            Self::Stop => "stop",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HealthCheckArgs {
    pub config: Option<PathBuf>,
    pub journal: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub pre_lifecycle: Option<LifecycleStage>,
    pub post_restart: bool,
    pub require_daemon: bool,
    pub fail_on_suspended: bool,
    pub json: bool,
    pub allow_unprivileged_sandbox: bool,
}

#[derive(Debug, Clone)]
pub struct DiagnoseArgs {
    pub config: Option<PathBuf>,
    pub journal: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub json: bool,
    pub allow_unprivileged_sandbox: bool,
}

#[derive(Debug, Clone)]
pub struct PurgeDataArgs {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub log_dir: PathBuf,
    pub snapshot_dir: PathBuf,
    pub journal: Option<PathBuf>,
    pub confirm_purge_state: bool,
    pub include_snapshots: bool,
    pub confirm_purge_snapshots: bool,
    pub force_with_suspended: bool,
    pub json: bool,
    pub allow_unprivileged_sandbox: bool,
}

#[derive(Debug, Clone)]
struct JournalInspection {
    present: bool,
    integrity_ok: bool,
    error_summary: Option<String>,
    total_incidents: usize,
    open_suspended_ids: Vec<String>,
}

fn default_journal_file() -> PathBuf {
    PathBuf::from(DEFAULT_INCIDENT_DIR).join(JOURNAL_FILENAME)
}

fn inspect_journal_redacted(journal_path: &Path) -> JournalInspection {
    if !journal_path.exists() {
        return JournalInspection {
            present: false,
            integrity_ok: true,
            error_summary: None,
            total_incidents: 0,
            open_suspended_ids: Vec::new(),
        };
    }

    match IncidentJournal::load_readonly(journal_path) {
        Ok(state) => {
            let mut open_ids: Vec<String> = state
                .open_suspended_incidents()
                .into_iter()
                .map(|inc| inc.incident_id.clone())
                .collect();
            open_ids.sort();
            JournalInspection {
                present: true,
                integrity_ok: true,
                error_summary: None,
                total_incidents: state.incidents.len(),
                open_suspended_ids: open_ids,
            }
        }
        Err(err) => JournalInspection {
            present: true,
            integrity_ok: false,
            error_summary: Some(format!("{}: {err}", err.code())),
            total_incidents: 0,
            open_suspended_ids: Vec::new(),
        },
    }
}

#[derive(Debug, Clone)]
struct ConfigInspection {
    present: bool,
    valid: bool,
    mode: Option<String>,
    protected_root_labels: Vec<String>,
    ebpf_enabled: bool,
    btrfs_enabled: bool,
    local_llm_enabled: bool,
    error_summary: Option<String>,
}

fn inspect_config_redacted(config_path: &Path) -> ConfigInspection {
    if !config_path.exists() {
        return ConfigInspection {
            present: false,
            valid: true,
            mode: Some("ALERT_ONLY (default)".to_owned()),
            protected_root_labels: Vec::new(),
            ebpf_enabled: false,
            btrfs_enabled: false,
            local_llm_enabled: false,
            error_summary: None,
        };
    }

    match fs::read_to_string(config_path) {
        Ok(raw) => match parse_and_migrate_config(&raw) {
            Ok((cfg, _report)) => ConfigInspection {
                present: true,
                valid: true,
                mode: Some(format!("{:?}", cfg.mode)),
                protected_root_labels: cfg
                    .protected_roots
                    .iter()
                    .map(|r| r.label.clone())
                    .collect(),
                ebpf_enabled: cfg.optional_features.ebpf_telemetry,
                btrfs_enabled: cfg.optional_features.btrfs_snapshots,
                local_llm_enabled: cfg.optional_features.local_llm_explainer,
                error_summary: None,
            },
            Err(err) => ConfigInspection {
                present: true,
                valid: false,
                mode: None,
                protected_root_labels: Vec::new(),
                ebpf_enabled: false,
                btrfs_enabled: false,
                local_llm_enabled: false,
                error_summary: Some(format!("{}: {err}", err.code())),
            },
        },
        Err(err) => ConfigInspection {
            present: true,
            valid: false,
            mode: None,
            protected_root_labels: Vec::new(),
            ebpf_enabled: false,
            btrfs_enabled: false,
            local_llm_enabled: false,
            error_summary: Some(format!("read_error: {}", err.kind())),
        },
    }
}

#[derive(Debug, Clone)]
struct LiveDaemonProbe {
    reachable: bool,
    health: Option<String>,
    mode: Option<String>,
    open_suspended_count: u16,
    unresolved_incidents_count: u16,
    restart_recovery_pending: bool,
    agent_connected: bool,
    degraded_reasons: Vec<String>,
    error_summary: Option<String>,
}

fn probe_live_daemon(socket_path: &Path, allow_unprivileged_sandbox: bool) -> LiveDaemonProbe {
    let expected_owner = if allow_unprivileged_sandbox {
        Some(current_effective_uid())
    } else {
        Some(0)
    };
    let client = LocalIpcClient::new(socket_path.to_path_buf(), expected_owner);
    match client.send_request(1, IpcRequest::GetStatus) {
        Ok(IpcResponse::Status {
            mode,
            health,
            open_suspended_count,
            unresolved_incidents_count,
            restart_recovery_pending,
            agent_connected,
            degraded_reasons,
            ..
        }) => LiveDaemonProbe {
            reachable: true,
            health: Some(match health {
                ServiceHealth::Healthy => "healthy".to_owned(),
                ServiceHealth::Degraded => "degraded".to_owned(),
                ServiceHealth::ObserveFallback => "observe_fallback".to_owned(),
            }),
            mode: Some(format!("{mode:?}")),
            open_suspended_count,
            unresolved_incidents_count,
            restart_recovery_pending,
            agent_connected,
            degraded_reasons,
            error_summary: None,
        },
        Ok(IpcResponse::Error { code, message }) => LiveDaemonProbe {
            reachable: false,
            health: None,
            mode: None,
            open_suspended_count: 0,
            unresolved_incidents_count: 0,
            restart_recovery_pending: false,
            agent_connected: false,
            degraded_reasons: Vec::new(),
            error_summary: Some(format!("{code}: {message}")),
        },
        Ok(_) => LiveDaemonProbe {
            reachable: false,
            health: None,
            mode: None,
            open_suspended_count: 0,
            unresolved_incidents_count: 0,
            restart_recovery_pending: false,
            agent_connected: false,
            degraded_reasons: Vec::new(),
            error_summary: Some("unexpected_ipc_response".to_owned()),
        },
        Err(err) => LiveDaemonProbe {
            reachable: false,
            health: None,
            mode: None,
            open_suspended_count: 0,
            unresolved_incidents_count: 0,
            restart_recovery_pending: false,
            agent_connected: false,
            degraded_reasons: Vec::new(),
            error_summary: Some(format!("{}: {err}", err.code())),
        },
    }
}

pub fn run_health_check(args: HealthCheckArgs) -> Result<(), CyroWallError> {
    let config_path = args
        .config
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SYSTEM_CONFIG_PATH));
    let journal_path = args.journal.unwrap_or_else(default_journal_file);
    let socket_path = args
        .socket
        .unwrap_or_else(|| PathBuf::from(DEFAULT_IPC_SOCKET_PATH));

    let cfg = inspect_config_redacted(&config_path);
    let journal = inspect_journal_redacted(&journal_path);
    let daemon = probe_live_daemon(&socket_path, args.allow_unprivileged_sandbox);
    let caps = probe_platform_capabilities();

    let total_open_suspended = journal
        .open_suspended_ids
        .len()
        .max(usize::from(daemon.open_suspended_count));

    let mut warnings: Vec<String> = Vec::new();
    let mut degraded = false;

    if !cfg.valid {
        degraded = true;
        warnings.push(format!(
            "config_invalid: {}",
            cfg.error_summary.as_deref().unwrap_or("unknown")
        ));
    }
    if !journal.integrity_ok {
        degraded = true;
        warnings.push(format!(
            "journal_integrity_error: {}",
            journal.error_summary.as_deref().unwrap_or("unknown")
        ));
    }
    if total_open_suspended > 0 {
        let stage_note = match args.pre_lifecycle {
            Some(LifecycleStage::Upgrade) => {
                "UYARI / WARNING [pre-upgrade]: Askida (SUSPENDED) CyroWall olayi varken paketi guncellemek veya servisi yeniden baslatmak surecleri kurtarma tamamlanmadan askida birakabilir."
            }
            Some(LifecycleStage::Uninstall) => {
                "UYARI / WARNING [pre-uninstall]: Askida (SUSPENDED) CyroWall olayi varken paketi kaldirmak durdurulmus surecleri inceleme tamamlanmadan askida birakabilir."
            }
            Some(LifecycleStage::Stop) => {
                "UYARI / WARNING [pre-stop]: Servisi durdurmadan once askidaki (SUSPENDED) surecleri inceleyin."
            }
            None if args.post_restart => {
                "UYARI / WARNING [post-restart]: Servis yeniden baslatildiktan/guncellendikten sonra askida (SUSPENDED) kalmis olay(lar) tespit edildi."
            }
            None => {
                "UYARI / WARNING: Acik askida (SUSPENDED) CyroWall olayi mevcut; inceleme ve acik onayli devam/kurtarma gerekiyor."
            }
        };
        warnings.push(stage_note.to_owned());
    }
    if args.require_daemon && !daemon.reachable {
        degraded = true;
        warnings.push(format!(
            "daemon_unreachable: {}",
            daemon.error_summary.as_deref().unwrap_or("offline")
        ));
    }
    if daemon.reachable && daemon.health.as_deref() == Some("degraded") {
        degraded = true;
        warnings.push("daemon_reports_degraded_health".to_owned());
    }
    if daemon.reachable && !daemon.agent_connected {
        // Informational note only: daemon MUST continue operating without user-session agent.
        warnings.push(
            "info_agent_not_connected: cyrowall-agent is optional; cyrowalld protection operates normally without it"
                .to_owned(),
        );
    }

    let overall_status = if degraded {
        "degraded"
    } else if total_open_suspended > 0 {
        "attention_suspended_incidents"
    } else {
        "healthy"
    };

    let recovery_commands = if total_open_suspended > 0 {
        vec![
            "sudo cyrowallctl emergency-status".to_owned(),
            "sudo cyrowallctl emergency-resume <INCIDENT_ID> --confirm".to_owned(),
        ]
    } else {
        Vec::new()
    };

    let report = serde_json::json!({
        "status": overall_status,
        "pre_lifecycle": args.pre_lifecycle.map(LifecycleStage::as_str),
        "post_restart": args.post_restart,
        "config": {
            "present": cfg.present,
            "valid": cfg.valid,
            "mode": cfg.mode,
            "protected_root_labels": cfg.protected_root_labels,
            "error": cfg.error_summary,
        },
        "journal": {
            "present": journal.present,
            "integrity_ok": journal.integrity_ok,
            "total_incidents": journal.total_incidents,
            "open_suspended_count": journal.open_suspended_ids.len(),
            "open_suspended_ids": journal.open_suspended_ids,
            "error": journal.error_summary,
        },
        "daemon_ipc": {
            "reachable": daemon.reachable,
            "health": daemon.health,
            "mode": daemon.mode,
            "open_suspended_count": daemon.open_suspended_count,
            "unresolved_incidents_count": daemon.unresolved_incidents_count,
            "restart_recovery_pending": daemon.restart_recovery_pending,
            "agent_connected": daemon.agent_connected,
            "degraded_reasons": daemon.degraded_reasons,
            "error": daemon.error_summary,
        },
        "platform": {
            "os": caps.os,
            "arch": caps.arch,
            "selinux_mode": caps.selinux_mode,
            "lockdown_mode": caps.lockdown_mode,
            "pidfd_supported": caps.pidfd_supported,
            "fanotify_state": caps.fanotify_state,
            "ebpf_state": caps.ebpf_state,
            "btrfs_state": caps.btrfs_state,
        },
        "security_invariants": {
            "self_updater_enabled": false,
            "inbound_network_listener": false,
            "auto_resume_disabled": true,
        },
        "warnings": warnings,
        "recovery_commands": recovery_commands,
    });

    if args.json {
        let serialized = serde_json::to_string_pretty(&report)
            .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
        println!("{serialized}");
    } else {
        println!("CyroWall Health Check: {overall_status}");
        println!(
            "  Config: present={} valid={} mode={} protected_roots={}",
            cfg.present,
            cfg.valid,
            cfg.mode.as_deref().unwrap_or("unknown"),
            cfg.protected_root_labels.len()
        );
        println!(
            "  Journal: present={} integrity_ok={} total_incidents={} open_suspended={}",
            journal.present,
            journal.integrity_ok,
            journal.total_incidents,
            journal.open_suspended_ids.len()
        );
        println!(
            "  Daemon IPC: reachable={} health={} agent_connected={} restart_recovery_pending={}",
            daemon.reachable,
            daemon.health.as_deref().unwrap_or("offline"),
            daemon.agent_connected,
            daemon.restart_recovery_pending
        );
        println!(
            "  Platform: selinux={} lockdown={} pidfd={} fanotify={:?} ebpf={:?}",
            caps.selinux_mode,
            caps.lockdown_mode,
            caps.pidfd_supported,
            caps.fanotify_state,
            caps.ebpf_state
        );
        if !journal.open_suspended_ids.is_empty() {
            println!(
                "  Open suspended incident IDs: {}",
                journal.open_suspended_ids.join(", ")
            );
        }
        for w in &warnings {
            eprintln!("  [!] {w}");
        }
        for cmd in &recovery_commands {
            println!("  Recovery: {cmd}");
        }
    }

    if degraded {
        return Err(CyroWallError::IncidentJournalFailure(format!(
            "health-check failed (status={overall_status})"
        )));
    }
    if args.fail_on_suspended && total_open_suspended > 0 {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "{total_open_suspended} open CyroWall-suspended incident(s) require manual review/resume before proceeding (run `cyrowallctl emergency-status`)"
        )));
    }
    Ok(())
}

pub fn run_diagnose(args: DiagnoseArgs) -> Result<(), CyroWallError> {
    let config_path = args
        .config
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SYSTEM_CONFIG_PATH));
    let journal_path = args.journal.unwrap_or_else(default_journal_file);
    let socket_path = args
        .socket
        .unwrap_or_else(|| PathBuf::from(DEFAULT_IPC_SOCKET_PATH));

    let cfg = inspect_config_redacted(&config_path);
    let journal = inspect_journal_redacted(&journal_path);
    let daemon = probe_live_daemon(&socket_path, args.allow_unprivileged_sandbox);
    let caps = probe_platform_capabilities();
    let self_net_audit = audit_process_inet_sockets(std::process::id()).ok();

    let diag = serde_json::json!({
        "schema_version": 1,
        "redacted": true,
        "contains_file_contents": false,
        "contains_raw_paths": false,
        "contains_raw_cmdlines": false,
        "package_version": env!("CARGO_PKG_VERSION"),
        "security_posture": {
            "self_updater": "disabled_by_design",
            "inbound_network_listener": "none_af_unix_only",
            "default_mode": "ALERT_ONLY",
            "selinux_never_disabled": true,
            "cli_inet_socket_audit": self_net_audit,
        },
        "platform": caps,
        "config_summary": {
            "present": cfg.present,
            "valid": cfg.valid,
            "mode": cfg.mode,
            "protected_root_labels": cfg.protected_root_labels,
            "optional_features": {
                "ebpf_telemetry": cfg.ebpf_enabled,
                "btrfs_snapshots": cfg.btrfs_enabled,
                "local_llm_explainer": cfg.local_llm_enabled,
            },
            "error": cfg.error_summary,
        },
        "journal_summary": {
            "present": journal.present,
            "integrity_ok": journal.integrity_ok,
            "total_incidents": journal.total_incidents,
            "open_suspended_count": journal.open_suspended_ids.len(),
            "open_suspended_ids": journal.open_suspended_ids,
            "error": journal.error_summary,
        },
        "daemon_summary": {
            "reachable": daemon.reachable,
            "health": daemon.health,
            "mode": daemon.mode,
            "open_suspended_count": daemon.open_suspended_count,
            "unresolved_incidents_count": daemon.unresolved_incidents_count,
            "restart_recovery_pending": daemon.restart_recovery_pending,
            "agent_connected": daemon.agent_connected,
            "daemon_works_without_agent": true,
            "degraded_reasons": daemon.degraded_reasons,
            "error": daemon.error_summary,
        },
    });

    if args.json {
        let serialized = serde_json::to_string_pretty(&diag)
            .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
        println!("{serialized}");
    } else {
        println!(
            "CyroWall Diagnostics v{} (redacted, PII-free)",
            env!("CARGO_PKG_VERSION")
        );
        println!(
            "  Security posture: self_updater=disabled, network_listener=none (AF_UNIX only), selinux={}",
            caps.selinux_mode
        );
        println!(
            "  Platform: os={} arch={} lockdown={} pidfd={} fanotify={:?} ebpf={:?} btrfs={:?}",
            caps.os,
            caps.arch,
            caps.lockdown_mode,
            caps.pidfd_supported,
            caps.fanotify_state,
            caps.ebpf_state,
            caps.btrfs_state
        );
        println!(
            "  Config: present={} valid={} mode={} labels=[{}]",
            cfg.present,
            cfg.valid,
            cfg.mode.as_deref().unwrap_or("unknown"),
            cfg.protected_root_labels.join(", ")
        );
        println!(
            "  Journal: present={} integrity_ok={} total={} open_suspended={}",
            journal.present,
            journal.integrity_ok,
            journal.total_incidents,
            journal.open_suspended_ids.len()
        );
        println!(
            "  Daemon: reachable={} health={} agent_connected={} (agent is optional)",
            daemon.reachable,
            daemon.health.as_deref().unwrap_or("offline"),
            daemon.agent_connected
        );
        if let Some(audit) = self_net_audit {
            println!(
                "  CLI socket audit: tcp={} udp={} listening_inet={}",
                audit.inet_tcp_sockets, audit.inet_udp_sockets, audit.listening_inet_sockets
            );
        }
    }

    Ok(())
}

/// Validates that a purge target path is safe (never `/`, `$HOME`, system parent dirs, or a symlink).
fn validate_purge_target(
    path: &Path,
    expected_system_path: &str,
    allow_unprivileged_sandbox: bool,
) -> Result<(), CyroWallError> {
    if !path.is_absolute() {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "purge target '{}' must be an absolute path",
            path.display()
        )));
    }
    let path_str = path.to_string_lossy();
    let forbidden_exact = [
        "/", "/etc", "/var", "/var/lib", "/var/log", "/home", "/root", "/usr", "/run", "/tmp",
    ];
    if forbidden_exact.contains(&path_str.as_ref()) {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "refusing dangerous purge root '{}'",
            path.display()
        )));
    }
    if let Some(home) = std::env::var_os("HOME")
        && Path::new(&home) == path
    {
        return Err(CyroWallError::ConfigSafetyViolation(
            "refusing to purge user $HOME directory".to_owned(),
        ));
    }

    let is_default_system = path == Path::new(expected_system_path);
    if !is_default_system && !allow_unprivileged_sandbox {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "custom purge path '{}' requires `--allow-unprivileged-sandbox`",
            path.display()
        )));
    }
    if is_default_system && current_effective_uid() != 0 {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "purging system directory '{}' requires root privileges",
            path.display()
        )));
    }

    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "refusing to purge symlinked directory '{}'",
                path.display()
            )));
        }
        if !meta.file_type().is_dir() {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "purge target '{}' is not a directory",
                path.display()
            )));
        }
    }
    Ok(())
}

pub fn run_purge_data(args: PurgeDataArgs) -> Result<(), CyroWallError> {
    validate_purge_target(
        &args.config_dir,
        DEFAULT_SYSTEM_CONFIG_DIR,
        args.allow_unprivileged_sandbox,
    )?;
    validate_purge_target(
        &args.state_dir,
        DEFAULT_SYSTEM_STATE_DIR,
        args.allow_unprivileged_sandbox,
    )?;
    validate_purge_target(
        &args.log_dir,
        DEFAULT_SYSTEM_LOG_DIR,
        args.allow_unprivileged_sandbox,
    )?;
    validate_purge_target(
        &args.snapshot_dir,
        DEFAULT_SYSTEM_SNAPSHOT_DIR,
        args.allow_unprivileged_sandbox,
    )?;

    let journal_path = args
        .journal
        .unwrap_or_else(|| args.state_dir.join("incidents").join(JOURNAL_FILENAME));
    let journal = inspect_journal_redacted(&journal_path);

    if args.include_snapshots && !args.confirm_purge_snapshots {
        return Err(CyroWallError::ConfigSafetyViolation(
            "snapshot purge requires BOTH `--include-snapshots` and explicit `--confirm-purge-snapshots` (separate from state/log purge)".to_owned(),
        ));
    }

    let state_targets = [
        ("config", &args.config_dir),
        ("state", &args.state_dir),
        ("logs", &args.log_dir),
    ];
    let existing_state_labels: Vec<&str> = state_targets
        .iter()
        .filter(|(_, p)| p.exists())
        .map(|(label, _)| *label)
        .collect();
    let snapshots_present = args.snapshot_dir.exists();

    let execute_state = args.confirm_purge_state;
    let execute_snapshots = args.include_snapshots && args.confirm_purge_snapshots;

    if (execute_state || execute_snapshots)
        && !journal.open_suspended_ids.is_empty()
        && !args.force_with_suspended
    {
        return Err(CyroWallError::ConfigSafetyViolation(format!(
            "refusing to purge CyroWall data while {} open SUSPENDED incident(s) exist ({}); run `cyrowallctl emergency-status` and `emergency-resume` first, or pass `--force-with-suspended` after manual verification",
            journal.open_suspended_ids.len(),
            journal.open_suspended_ids.join(", ")
        )));
    }

    let mut removed_categories: Vec<&str> = Vec::new();
    let mut preserved_categories: Vec<&str> = Vec::new();

    if execute_state {
        for (label, dir) in &state_targets {
            if dir.exists() {
                fs::remove_dir_all(dir)?;
                removed_categories.push(label);
            }
        }
    } else {
        for label in &existing_state_labels {
            preserved_categories.push(label);
        }
    }

    if execute_snapshots {
        if args.snapshot_dir.exists() {
            // Note: on live Btrfs read-only subvolumes `remove_dir_all` returns EROFS/EPERM
            // unless `btrfs subvolume delete` is used explicitly; returning an explicit error
            // preserves fail-safe behavior rather than silently claiming deletion.
            fs::remove_dir_all(&args.snapshot_dir)?;
            removed_categories.push("snapshots");
        }
    } else if snapshots_present {
        preserved_categories.push("snapshots");
    }

    let mode = if execute_state || execute_snapshots {
        "executed"
    } else {
        "dry_run_no_files_deleted"
    };

    let report = serde_json::json!({
        "mode": mode,
        "user_files_touched": false,
        "open_suspended_count": journal.open_suspended_ids.len(),
        "open_suspended_ids": journal.open_suspended_ids,
        "existing_state_categories": existing_state_labels,
        "snapshots_present": snapshots_present,
        "removed_categories": removed_categories,
        "preserved_categories": preserved_categories,
        "guidance": if mode == "dry_run_no_files_deleted" {
            "Dry-run only: pass `--confirm-purge-state` to remove CyroWall config/state/logs. Snapshots require separate `--include-snapshots --confirm-purge-snapshots`."
        } else {
            "Confirmed CyroWall categories removed. Personal user files are never deleted by CyroWall."
        }
    });

    if args.json {
        let serialized = serde_json::to_string_pretty(&report)
            .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
        println!("{serialized}");
    } else {
        println!("CyroWall Data Purge ({mode}):");
        println!("  User personal files touched: false");
        println!(
            "  Open suspended incidents: {}",
            journal.open_suspended_ids.len()
        );
        println!("  Removed categories: {:?}", removed_categories);
        println!("  Preserved categories: {:?}", preserved_categories);
        if mode == "dry_run_no_files_deleted" {
            println!(
                "  To remove CyroWall config/state/logs, re-run with `--confirm-purge-state`."
            );
            if snapshots_present {
                println!(
                    "  Snapshots are preserved by default; to remove managed snapshot metadata/dir separately, add `--include-snapshots --confirm-purge-snapshots` (or `btrfs subvolume delete` for live Btrfs RO snapshots)."
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn purge_rejects_dangerous_system_roots() {
        for root in ["/", "/etc", "/var", "/home", "/usr", "/tmp"] {
            let err = validate_purge_target(Path::new(root), DEFAULT_SYSTEM_STATE_DIR, true)
                .expect_err("must reject dangerous root");
            assert_eq!(err.code(), cyrowall_core::ErrorCode::ConfigSafetyViolation);
        }
    }

    #[test]
    fn purge_dry_run_preserves_state_and_snapshots() {
        let dir = tempdir().expect("tempdir");
        let cfg = dir.path().join("etc_cyrowall");
        let state = dir.path().join("var_lib_cyrowall");
        let logs = dir.path().join("var_log_cyrowall");
        let snaps = dir.path().join("cyrowall_snapshots");
        for p in [&cfg, &state, &logs, &snaps] {
            fs::create_dir_all(p).expect("mkdir");
            fs::write(p.join("marker.txt"), "synthetic").expect("write");
        }

        run_purge_data(PurgeDataArgs {
            config_dir: cfg.clone(),
            state_dir: state.clone(),
            log_dir: logs.clone(),
            snapshot_dir: snaps.clone(),
            journal: None,
            confirm_purge_state: false,
            include_snapshots: false,
            confirm_purge_snapshots: false,
            force_with_suspended: false,
            json: true,
            allow_unprivileged_sandbox: true,
        })
        .expect("dry-run must succeed");

        assert!(cfg.exists());
        assert!(state.exists());
        assert!(logs.exists());
        assert!(snaps.exists());

        // State confirmation alone MUST preserve snapshots!
        run_purge_data(PurgeDataArgs {
            config_dir: cfg.clone(),
            state_dir: state.clone(),
            log_dir: logs.clone(),
            snapshot_dir: snaps.clone(),
            journal: None,
            confirm_purge_state: true,
            include_snapshots: false,
            confirm_purge_snapshots: false,
            force_with_suspended: false,
            json: true,
            allow_unprivileged_sandbox: true,
        })
        .expect("state-only purge must succeed");

        assert!(!cfg.exists());
        assert!(!state.exists());
        assert!(!logs.exists());
        assert!(
            snaps.exists(),
            "snapshots must NOT be deleted without separate explicit confirmation"
        );

        // Separate snapshot confirmation deletes snapshots only when both flags are supplied.
        let err = run_purge_data(PurgeDataArgs {
            config_dir: cfg.clone(),
            state_dir: state.clone(),
            log_dir: logs.clone(),
            snapshot_dir: snaps.clone(),
            journal: None,
            confirm_purge_state: false,
            include_snapshots: true,
            confirm_purge_snapshots: false,
            force_with_suspended: false,
            json: true,
            allow_unprivileged_sandbox: true,
        })
        .expect_err("include-snapshots without confirm-purge-snapshots must fail");
        assert_eq!(err.code(), cyrowall_core::ErrorCode::ConfigSafetyViolation);
        assert!(snaps.exists());

        run_purge_data(PurgeDataArgs {
            config_dir: cfg,
            state_dir: state,
            log_dir: logs,
            snapshot_dir: snaps.clone(),
            journal: None,
            confirm_purge_state: false,
            include_snapshots: true,
            confirm_purge_snapshots: true,
            force_with_suspended: false,
            json: true,
            allow_unprivileged_sandbox: true,
        })
        .expect("explicit snapshot purge must succeed");
        assert!(!snaps.exists());
    }
}
