#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `korud` — Privileged KORU system daemon (Faz 03 workspace skeleton).
//!
//! Default mode is strictly `ALERT_ONLY`. No process signaling or blocking permission
//! hooks are enabled in Phase 03.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use koru_core::{KoruConfig, KoruError, init_structured_logging, parse_and_migrate_config};
use koru_platform::probe_platform_capabilities;

#[derive(Debug, Parser)]
#[command(
    name = "korud",
    version,
    about = "KORU privileged desktop ransomware early-response daemon"
)]
struct Cli {
    /// Path to TOML configuration file (optional; defaults to safe ALERT_ONLY config).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Validate configuration and print migration report, then exit.
    #[arg(long)]
    check_config: bool,

    /// Print read-only platform capability probe as JSON and exit.
    #[arg(long)]
    probe: bool,
}

fn load_config(path: Option<&PathBuf>) -> Result<KoruConfig, KoruError> {
    match path {
        Some(cfg_path) => {
            let raw = fs::read_to_string(cfg_path)?;
            let (cfg, report) = parse_and_migrate_config(&raw)?;
            if report.migrated {
                tracing::warn!(
                    original_version = report.original_version,
                    target_version = report.target_version,
                    notes = ?report.notes,
                    "config_migrated"
                );
            }
            Ok(cfg)
        }
        None => {
            let cfg = KoruConfig::default();
            cfg.validate()?;
            Ok(cfg)
        }
    }
}

fn run(cli: Cli) -> Result<(), KoruError> {
    let config = load_config(cli.config.as_ref())?;
    init_structured_logging(config.log_format);

    if cli.probe {
        let caps = probe_platform_capabilities();
        let json = serde_json::to_string_pretty(&caps)
            .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
        println!("{json}");
        return Ok(());
    }

    if cli.check_config {
        tracing::info!(
            schema_version = config.schema_version,
            mode = ?config.mode,
            protected_roots = config.protected_roots.len(),
            "config_valid"
        );
        println!(
            "OK: schema_version={} mode={:?} protected_roots={}",
            config.schema_version,
            config.mode,
            config.protected_roots.len()
        );
        return Ok(());
    }

    let caps = probe_platform_capabilities();
    tracing::info!(
        mode = ?config.mode,
        protected_roots = config.protected_roots.len(),
        fanotify = ?caps.fanotify_state,
        ebpf = ?caps.ebpf_state,
        btrfs = ?caps.btrfs_state,
        "korud_skeleton_ready"
    );
    Ok(())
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
