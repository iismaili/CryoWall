#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `koructl` — Local CLI for configuration validation, platform inspection, error catalog
//! lookup, redacted status rendering, and emergency recovery (`ADR-003`, `ADR-007`).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use koru_core::{
    CanaryManager, CanaryRegistryStore, KoruError, SelfProcessIdentity, error_catalog,
    parse_and_migrate_config,
};
use koru_events::{IpcFrame, IpcResponse, ipc::IpcBody};
use koru_platform::{LinuxFileIdentityProbe, probe_platform_capabilities};

#[derive(Debug, Parser)]
#[command(
    name = "koructl",
    version,
    about = "KORU local control, validation, and emergency inspection CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a KORU TOML configuration file and show migration notes if any.
    CheckConfig {
        /// Path to the configuration file to validate.
        path: PathBuf,
    },
    /// Probe local Linux capabilities (fanotify, BTF, lockdown, compiled features) without modifying system state.
    Probe,
    /// Print all stable KORU user-facing error codes and safe fallback behaviors.
    ErrorCodes,
    /// Parse and render a daemon IPC status JSON file, highlighting overflow, privilege loss, and restart states.
    InspectStatus {
        /// Path to a JSON file containing a serialized v1 `IpcFrame` status response.
        path: PathBuf,
    },
    /// Manage KORU canary decoy lifecycle (redacted status, init, reconcile, verified remove).
    Canary {
        #[command(subcommand)]
        action: CanaryCommands,
    },
    /// Read-only emergency status preview (full daemonless incident journal reader arrives in Faz 07).
    EmergencyStatus,
}

#[derive(Debug, Subcommand)]
enum CanaryCommands {
    /// Print redacted canary lifecycle status (canary IDs, states, disk cost; never full paths or seed).
    Status {
        /// Path to KORU TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Initialize missing canaries for user-configured protected roots.
    Init {
        /// Path to KORU TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verify on-disk canary identity (inode/mount/handle/SHA-256) and report missing/tampered findings.
    Reconcile {
        /// Path to KORU TOML configuration file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Safely remove ONLY verified KORU-owned canaries (requires `--confirm`; never deletes user files).
    Remove {
        /// Path to KORU TOML configuration file.
        #[arg(long)]
        config: PathBuf,
        /// Explicit confirmation required before removing KORU-owned canary files.
        #[arg(long)]
        confirm: bool,
        /// Optional protected root label to restrict removal to a single root.
        #[arg(long)]
        root: Option<String>,
    },
}

/// Formats an [`IpcResponse::Status`] payload into a visible, redacted operator summary
/// surfacing `FAN_Q_OVERFLOW`, user-space drops, privilege fallback, and restart states.
fn format_status_response(resp: &IpcResponse) -> Result<String, KoruError> {
    match resp {
        IpcResponse::Status {
            mode,
            health,
            protected_roots_count,
            open_suspended_count,
            dropped_events_total,
            ebpf_active,
            kernel_overflow_total,
            userspace_dropped_total,
            permission_timeouts_total,
            ignore_excluded_total,
            privilege_degraded,
            restart_recovery_pending,
            active_canaries_count,
            degraded_reasons,
        } => {
            let mut out = format!(
                "mode={mode:?} health={health:?} roots={protected_roots_count} canaries={active_canaries_count} open_suspended={open_suspended_count} ebpf_active={ebpf_active}\n\
                 drops: total={dropped_events_total} kernel_fan_q_overflow={kernel_overflow_total} userspace_queue={userspace_dropped_total} perm_timeouts={permission_timeouts_total} excluded_filtered={ignore_excluded_total}\n\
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
        other => Err(KoruError::ConfigParse(format!(
            "expected IPC Status response, got {other:?}"
        ))),
    }
}

fn run(cli: Cli) -> Result<(), KoruError> {
    match cli.command {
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
                .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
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
                IpcBody::Request(_) => Err(KoruError::ConfigParse(
                    "expected IPC response frame, got request frame".to_owned(),
                )),
            }
        }
        Commands::Canary { action } => run_canary_command(action),
        Commands::EmergencyStatus => {
            println!(
                "emergency-status: no active KORU-owned suspended processes (incident journal reader lands in Faz 07 / ADR-007)."
            );
            Ok(())
        }
    }
}

fn run_canary_command(action: CanaryCommands) -> Result<(), KoruError> {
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
                .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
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
                .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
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
                .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
            println!("{json}");
            Ok(())
        }
        CanaryCommands::Remove {
            config,
            confirm,
            root,
        } => {
            if !confirm {
                return Err(KoruError::ConfigSafetyViolation(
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
                .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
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
    use koru_events::{OperationModeWire, ServiceHealth};

    #[test]
    fn renders_overflow_privilege_and_restart_degraded_status() {
        let resp = IpcResponse::Status {
            mode: OperationModeWire::AlertOnly,
            health: ServiceHealth::Degraded,
            protected_roots_count: 2,
            open_suspended_count: 0,
            dropped_events_total: 12,
            ebpf_active: false,
            kernel_overflow_total: 2,
            userspace_dropped_total: 10,
            permission_timeouts_total: 1,
            ignore_excluded_total: 55,
            privilege_degraded: true,
            restart_recovery_pending: true,
            active_canaries_count: 4,
            degraded_reasons: vec![
                "KORU-E4001:kernel_fan_q_overflow".to_owned(),
                "KORU-E3001:privilege_inode_fallback".to_owned(),
                "KORU-E3002:daemon_restarted_recovery_pending".to_owned(),
            ],
        };
        let rendered = format_status_response(&resp).expect("render");
        assert!(rendered.contains("kernel_fan_q_overflow=2"));
        assert!(rendered.contains("privilege_degraded=true"));
        assert!(rendered.contains("restart_recovery_pending=true"));
        assert!(rendered.contains("KORU-E4001:kernel_fan_q_overflow"));
        assert!(rendered.contains("canaries=4"));
    }

    #[test]
    fn canary_remove_requires_explicit_confirm_flag() {
        let err = run_canary_command(CanaryCommands::Remove {
            config: PathBuf::from("/nonexistent.toml"),
            confirm: false,
            root: None,
        })
        .expect_err("must reject without --confirm");
        assert_eq!(err.code(), koru_core::ErrorCode::ConfigSafetyViolation);
    }
}
