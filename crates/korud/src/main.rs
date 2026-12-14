#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `korud` — Privileged KORU system daemon (Faz 04: non-blocking `fanotify` event collection).
//!
//! Default mode is strictly `ALERT_ONLY`. No process signaling or blocking permission
//! hooks are enabled by default (`SR-FAIL-01`, `ADR-008`).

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

    /// Run a bounded non-blocking `fanotify` observation loop for N milliseconds and emit a
    /// redacted JSON health/IPC status summary (requires `--features fanotify`).
    #[arg(long)]
    observe_ms: Option<u64>,

    /// Indicate the daemon was restarted after a previous crash/upgrade so CLI/UI surfaces
    /// restart recovery status (`ADR-007`, Faz 04).
    #[arg(long)]
    restarted: bool,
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

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn run_bounded_observe(
    config: &KoruConfig,
    duration_ms: u64,
    restarted: bool,
) -> Result<(), KoruError> {
    use std::time::{Duration, Instant};

    use koru_core::{
        CanaryEvaluation, CanaryManager, DetectionEngine, RedactedAuditRecord, RiskLevel,
        SelfProcessIdentity, SourceAttributionEngine,
    };
    use koru_platform::fanotify::{
        FanotifyAdapterConfig, LinuxFanotifyObserver, NotificationEventStream,
    };
    use koru_platform::{LinuxFileIdentityProbe, LinuxProcAttributionProvider};

    let mut adapter_cfg = FanotifyAdapterConfig::from_koru_config(config)?;
    adapter_cfg.restarted_from_previous_session = restarted;

    let mut detection_engine = DetectionEngine::new(
        config.detection.clone(),
        config.mode,
        config.queues.max_tracked_processes,
        config.queues.window_secs,
    )?;
    let mut attribution_engine =
        SourceAttributionEngine::new(config.attribution.clone(), LinuxProcAttributionProvider)?;

    let mut canary_mgr = if config.canary.enabled {
        let mut mgr = CanaryManager::open_with_probe(
            config.canary.clone(),
            config.protected_roots.clone(),
            LinuxFileIdentityProbe,
            SelfProcessIdentity::capture_current(),
            None,
        )?;
        let _reconcile = mgr.reconcile_on_startup(0)?;
        let _init = mgr.ensure_initialized(0)?;
        Some(mgr)
    } else {
        None
    };

    let mut observer = LinuxFanotifyObserver::new(adapter_cfg)?;
    if let Some(ref mgr) = canary_mgr {
        let paths = mgr.active_canary_paths();
        let _ =
            observer.attach_canary_index(mgr.lookup_index(), &paths, config.canary.alert_on_read);
    }

    let loop_start = Instant::now();
    let deadline = loop_start + Duration::from_millis(duration_ms.min(60_000));
    let mut canary_alerts_count: u64 = 0;
    let mut high_or_critical_risk_events: u64 = 0;
    let mut attributions_resolved: u64 = 0;

    while Instant::now() < deadline {
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(50) as u32;
        let _ = observer.poll_batch(remaining_ms)?;
        while let Some(mut envelope) = observer.pop_event() {
            if let Some(ref mut mgr) = canary_mgr
                && let CanaryEvaluation::Alert(alert) = mgr.evaluate_event(&mut envelope.event)
            {
                canary_alerts_count = canary_alerts_count.saturating_add(1);
                tracing::warn!(
                    target: "koru::canary",
                    canary_id = %alert.canary_id,
                    root_label = %alert.root_label,
                    alert_kind = ?alert.kind,
                    high_weight = alert.high_weight,
                    match_basis = ?alert.match_basis,
                    "canary_alert_triggered"
                );
            }
            let assessment = detection_engine.evaluate(&envelope.event, None, None, None);
            if assessment.level >= RiskLevel::High {
                high_or_critical_risk_events = high_or_critical_risk_events.saturating_add(1);
                if let Some(ref proc_id) = assessment.target_process {
                    let _ =
                        attribution_engine.enqueue(proc_id.clone(), envelope.event.monotonic_ns);
                }
                tracing::warn!(
                    target: "koru::detection",
                    score = assessment.score,
                    level = ?assessment.level,
                    confidence = ?assessment.confidence,
                    telemetry_degraded = assessment.telemetry_degraded,
                    action_eligible = assessment.action_eligible,
                    evidence_count = assessment.evidence.len(),
                    "behavioral_risk_alert"
                );
            }
            let audit = RedactedAuditRecord::from_envelope(&envelope);
            audit.emit_info();
        }
        // Drain bounded off-hot-path attribution jobs (at most 4 per poll cycle)
        let now_ns = loop_start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let resolved = attribution_engine.process_pending(4, now_ns);
        for attr in resolved {
            attributions_resolved = attributions_resolved.saturating_add(1);
            let redacted = attr.to_redacted_summary();
            tracing::info!(
                target: "koru::attribution",
                pid = redacted.pid,
                confidence = ?redacted.confidence,
                exe_basename = ?redacted.exe_basename,
                comm_spoofed = redacted.comm_spoofed,
                exe_deleted = redacted.exe_deleted,
                namespace = ?redacted.namespace_isolation,
                "source_attribution_resolved"
            );
        }
        observer.tick_failsafe_recovery();
    }

    let summary = serde_json::json!({
        "ipc_status": observer.to_ipc_status(0, false),
        "fanotify_health": observer.health_snapshot(),
        "canary_stats": canary_mgr.as_ref().map(|m| m.stats()),
        "canary_alerts_count": canary_alerts_count,
        "detection_stats": detection_engine.stats(),
        "high_or_critical_risk_events": high_or_critical_risk_events,
        "attribution_stats": attribution_engine.stats(),
        "attributions_resolved": attributions_resolved,
    });
    let json = serde_json::to_string_pretty(&summary)
        .map_err(|e| KoruError::ConfigParse(e.to_string()))?;
    println!("{json}");
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
fn run_bounded_observe(
    _config: &KoruConfig,
    _duration_ms: u64,
    _restarted: bool,
) -> Result<(), KoruError> {
    Err(KoruError::PlatformFeatureFallback(
        "fanotify observer is not compiled into this build (enable `--features fanotify`)"
            .to_owned(),
    ))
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
            excluded_paths = config.excluded_paths.len(),
            "config_valid"
        );
        println!(
            "OK: schema_version={} mode={:?} protected_roots={} excluded_paths={}",
            config.schema_version,
            config.mode,
            config.protected_roots.len(),
            config.excluded_paths.len(),
        );
        return Ok(());
    }

    if let Some(duration_ms) = cli.observe_ms {
        return run_bounded_observe(&config, duration_ms, cli.restarted);
    }

    let caps = probe_platform_capabilities();
    tracing::info!(
        mode = ?config.mode,
        protected_roots = config.protected_roots.len(),
        fanotify = ?caps.fanotify_state,
        ebpf = ?caps.ebpf_state,
        btrfs = ?caps.btrfs_state,
        "korud_ready"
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
