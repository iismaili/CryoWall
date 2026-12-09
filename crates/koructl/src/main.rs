#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `koructl` — Local CLI for configuration validation, platform inspection, error catalog
//! lookup, and (in Faz 07/10) local IPC control & emergency recovery (`ADR-003`, `ADR-007`).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use koru_core::{KoruError, error_catalog, parse_and_migrate_config};
use koru_platform::probe_platform_capabilities;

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
    /// Probe local Linux capabilities (BTF, lockdown, compiled features) without modifying system state.
    Probe,
    /// Print all stable KORU user-facing error codes and safe fallback behaviors.
    ErrorCodes,
    /// Read-only emergency status preview (full daemonless incident journal reader arrives in Faz 07).
    EmergencyStatus,
}

fn run(cli: Cli) -> Result<(), KoruError> {
    match cli.command {
        Commands::CheckConfig { path } => {
            let raw = fs::read_to_string(&path)?;
            let (cfg, report) = parse_and_migrate_config(&raw)?;
            println!(
                "VALID: schema_version={} mode={:?} protected_roots={} migrated={}",
                cfg.schema_version,
                cfg.mode,
                cfg.protected_roots.len(),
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
        Commands::EmergencyStatus => {
            println!(
                "emergency-status: no active KORU-owned suspended processes (Faz 03 skeleton; incident journal reader lands in Faz 07 / ADR-007)."
            );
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
