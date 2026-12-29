#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `cyrowalld` — Privileged CyroWall system daemon (Faz 04..07: non-blocking `fanotify`
//! collection, canary verification, explainable risk scoring, off-hot-path attribution, and
//! policy-gated reversible `ResponseController`).
//!
//! Default mode is strictly `ALERT_ONLY`. No process signaling or blocking permission
//! hooks are enabled by default (`SR-FAIL-01`, `SR-RESP-01`, `ADR-008`, `ADR-010`).

mod ipc_handler;
mod live_monitor;

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use cyrowall_core::{
    CyroWallConfig, CyroWallError, IncidentJournal, ResponseController, SelfProcessIdentity,
    init_structured_logging, parse_and_migrate_config,
};
use cyrowall_platform::{
    LinuxPolkitAuthorizer, LinuxProcessControlOps, LocalIpcServer, PolkitAuthorizer,
    SdNotifyClient, SocketAccessPolicy, StaticPolkitAuthorizer, install_shutdown_signal_handlers,
    probe_platform_capabilities, shutdown_requested,
};

use crate::ipc_handler::{DaemonIpcHandler, DaemonStatusMetrics, resolve_socket_owner_check};
use crate::live_monitor::LiveMonitor;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SandboxPolkitMode {
    Live,
    Allow,
    Deny,
    Unavailable,
}

#[derive(Debug, Parser)]
#[command(
    name = "cyrowalld",
    version,
    about = "CyroWall privileged desktop ransomware early-response daemon"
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

    /// Run a bounded non-blocking `fanotify` observation & response loop for N milliseconds and
    /// emit a redacted JSON health/IPC status summary (requires `--features fanotify`).
    #[arg(long)]
    observe_ms: Option<u64>,

    /// Local Unix domain socket path for IPC (`ADR-003`).
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Serve local Unix domain socket IPC requests for N milliseconds (for live daemon or sandbox tests).
    #[arg(long)]
    serve_ms: Option<u64>,

    /// Allow unprivileged sandbox socket/journal path during isolated testing (never permits `/run/cyrowall`).
    #[arg(long)]
    allow_unprivileged_sandbox: bool,

    /// Polkit authorization backend override (non-`live` modes are rejected unless `--allow-unprivileged-sandbox` is set).
    #[arg(long, value_enum, default_value_t = SandboxPolkitMode::Live)]
    polkit_mode: SandboxPolkitMode,

    /// Run as a continuous systemd-managed daemon (`Type=notify`, `WatchdogSec`, graceful `SIGTERM`/`SIGINT`).
    #[arg(long)]
    daemon: bool,

    /// Indicate the daemon was restarted after a previous crash/upgrade so CLI/UI surfaces
    /// restart recovery status (`ADR-007`).
    #[arg(long)]
    restarted: bool,
}

/// Hard upper size cap for TOML configuration files (`SR-DOS-01`, `SEC-P12-06`).
const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;

fn load_config(path: Option<&PathBuf>) -> Result<CyroWallConfig, CyroWallError> {
    match path {
        Some(cfg_path) => {
            let meta = fs::symlink_metadata(cfg_path)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "config path '{}' must be a real regular file (symlinks forbidden)",
                    cfg_path.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o7777;
            if (mode & 0o002) != 0 {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "config file '{}' is world-writable (mode {:04o}); refusing untrusted config",
                    cfg_path.display(),
                    mode
                )));
            }
            if meta.len() > MAX_CONFIG_FILE_BYTES {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "config file size {} exceeds safety cap {MAX_CONFIG_FILE_BYTES} bytes",
                    meta.len()
                )));
            }
            let file = fs::File::open(cfg_path)?;
            let mut raw = String::new();
            file.take(MAX_CONFIG_FILE_BYTES + 1)
                .read_to_string(&mut raw)?;
            if raw.len() as u64 > MAX_CONFIG_FILE_BYTES {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "config file exceeds safety cap {MAX_CONFIG_FILE_BYTES} bytes"
                )));
            }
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
            let cfg = CyroWallConfig::default();
            cfg.validate()?;
            Ok(cfg)
        }
    }
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
fn run_bounded_observe(
    config: &CyroWallConfig,
    duration_ms: u64,
    restarted: bool,
) -> Result<(), CyroWallError> {
    use std::collections::HashMap;
    use std::path::{Component, Path};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use cyrowall_core::{
        AsyncSnapshotWorker, CanaryEvaluation, CanaryManager, CreationHealth, DetectionEngine,
        EntropySampler, IncidentJournal, RedactedAuditRecord, ResponseContext, ResponseController,
        RiskLevel, SampleOutcome, SelfProcessIdentity, SnapshotJobRequest, SnapshotKind,
        SourceAttribution, SourceAttributionEngine,
    };
    use cyrowall_events::EventKind;
    use cyrowall_platform::fanotify::{
        FanotifyAdapterConfig, LinuxFanotifyObserver, NotificationEventStream,
    };
    use cyrowall_platform::{
        EbpfTelemetryAdapter, LinuxBtrfsSnapshotBackend, LinuxFileIdentityProbe,
        LinuxProcAttributionProvider, LinuxProcessControlOps, probe_btrfs_runtime,
        read_linux_boot_id, try_start_live_ebpf_collector,
    };

    let now_wall_ms = || -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    };

    let mut adapter_cfg = FanotifyAdapterConfig::from_cyrowall_config(config)?;
    let self_id = SelfProcessIdentity::capture_current();

    let journal = IncidentJournal::open_in_dir(
        &config.response.incident_dir,
        config.retention.incident_max_mib,
    )?;
    let mut response_controller = ResponseController::new(
        config.response.clone(),
        config.mode,
        journal,
        LinuxProcessControlOps::new(),
        self_id,
    )?;
    let startup_reconcile = response_controller.reconcile_on_startup(now_wall_ms(), 0)?;
    adapter_cfg.restarted_from_previous_session =
        restarted || startup_reconcile.open_suspended_count > 0;

    let mut detection_engine = DetectionEngine::new(
        config.detection.clone(),
        config.mode,
        config.queues.max_tracked_processes,
        config.queues.window_secs,
    )?;
    let mut entropy_sampler = EntropySampler::new(
        config.detection.entropy,
        config.queues.window_secs.saturating_mul(1_000_000_000),
    );
    let canonical_roots: HashMap<String, PathBuf> = config
        .protected_roots
        .iter()
        .filter_map(|r| {
            fs::canonicalize(&r.path)
                .ok()
                .map(|canon| (r.label.clone(), canon))
        })
        .collect();
    let resolve_safe_sample_path = |root_label: &str, rel: &str| -> Option<PathBuf> {
        if rel.is_empty() {
            return None;
        }
        let base = canonical_roots.get(root_label)?;
        let rel_path = Path::new(rel);
        let mut full = base.clone();
        for comp in rel_path.components() {
            match comp {
                Component::Normal(part) => full.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        Some(full)
    };
    let mut attribution_engine =
        SourceAttributionEngine::new(config.attribution.clone(), LinuxProcAttributionProvider)?;

    let mut canary_mgr = if config.canary.enabled {
        let mut mgr = CanaryManager::open_with_probe(
            config.canary.clone(),
            config.protected_roots.clone(),
            LinuxFileIdentityProbe,
            self_id,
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

    // Optional eBPF telemetry layer (ADR-001, ADR-002): ALWAYS falls back safely to fanotify-only.
    let mut ebpf_collector = try_start_live_ebpf_collector(
        config.optional_features.ebpf_telemetry,
        &config.ebpf,
        self_id.pid,
    )?;
    if config.optional_features.ebpf_telemetry && !ebpf_collector.is_attached() {
        let st = ebpf_collector.status_snapshot();
        tracing::warn!(
            target: "cyrowall::ebpf",
            fallback_reason = ?st.fallback_reason,
            diagnostic = %st.diagnostic_message,
            "ebpf_telemetry_fallback_to_fanotify_only"
        );
    }

    // Optional Btrfs read-only snapshot worker (ADR-006): strictly asynchronous, bounded,
    // low-priority (`ionice`), and completely decoupled from detection/response critical path.
    let btrfs_probe = probe_btrfs_runtime();
    let boot_id = read_linux_boot_id();
    let snapshot_worker = if config.optional_features.btrfs_snapshots {
        if btrfs_probe.ready_for_snapshots {
            match AsyncSnapshotWorker::spawn(
                config.snapshot.clone(),
                LinuxBtrfsSnapshotBackend::new_privileged(),
            ) {
                Ok(worker) => worker,
                Err(err) => {
                    tracing::warn!(
                        target: "cyrowall::snapshot",
                        error = %err,
                        "btrfs_snapshot_worker_init_failed_fallback"
                    );
                    AsyncSnapshotWorker::disabled()
                }
            }
        } else {
            tracing::warn!(
                target: "cyrowall::snapshot",
                fallback_reason = ?btrfs_probe.fallback_reason,
                diagnostic = %btrfs_probe.diagnostic,
                "btrfs_snapshot_fallback_inactive"
            );
            AsyncSnapshotWorker::disabled()
        }
    } else {
        AsyncSnapshotWorker::disabled()
    };

    let loop_start = Instant::now();
    let deadline = loop_start + Duration::from_millis(duration_ms.min(60_000));
    let mut canary_alerts_count: u64 = 0;
    let mut high_or_critical_risk_events: u64 = 0;
    let mut attributions_resolved: u64 = 0;
    let mut resolved_attribution_cache: HashMap<(u32, Option<u64>), SourceAttribution> =
        HashMap::new();
    let mut first_suspicious_ns: HashMap<(u32, Option<u64>), u64> = HashMap::new();

    while Instant::now() < deadline {
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(50) as u32;
        let _ = observer.poll_batch(remaining_ms)?;
        while let Some(mut envelope) = observer.pop_event() {
            ebpf_collector.observe_fanotify_event(&envelope.event);
            if let Some(ref mut mgr) = canary_mgr
                && let CanaryEvaluation::Alert(alert) = mgr.evaluate_event(&mut envelope.event)
            {
                canary_alerts_count = canary_alerts_count.saturating_add(1);
                tracing::warn!(
                    target: "cyrowall::canary",
                    canary_id = %alert.canary_id,
                    root_label = %alert.root_label,
                    alert_kind = ?alert.kind,
                    high_weight = alert.high_weight,
                    match_basis = ?alert.match_basis,
                    "canary_alert_triggered"
                );
            }
            let ebpf_group_ctx = envelope
                .event
                .process
                .as_ref()
                .and_then(|p| ebpf_collector.lookup_process_context(p.pid))
                .map(|c| c.to_group_context());
            let entropy_obs = if config.detection.entropy.enabled
                && !envelope.event.is_canary
                && envelope.event.kind == EventKind::CloseWrite
                && let Some(ref rel) = envelope.event.relative_path_root_only
                && let Some(sample_path) =
                    resolve_safe_sample_path(&envelope.event.protected_root_label, rel)
            {
                match entropy_sampler.sample_regular_file(&sample_path, envelope.event.monotonic_ns)
                {
                    Ok(SampleOutcome::Sampled(obs)) => Some(obs),
                    Ok(_) | Err(_) => None,
                }
            } else {
                None
            };
            let assessment = detection_engine.evaluate(
                &envelope.event,
                entropy_obs.as_ref(),
                ebpf_group_ctx.as_ref(),
                None,
            );
            if assessment.level >= RiskLevel::High {
                high_or_critical_risk_events = high_or_critical_risk_events.saturating_add(1);
                let cached_attr = if let Some(ref proc_id) = assessment.target_process {
                    let key = (proc_id.pid, proc_id.start_time_ticks);
                    if first_suspicious_ns.len() < 1024 {
                        first_suspicious_ns
                            .entry(key)
                            .or_insert(envelope.event.monotonic_ns);
                    }
                    let _ =
                        attribution_engine.enqueue(proc_id.clone(), envelope.event.monotonic_ns);
                    resolved_attribution_cache.get(&key).cloned()
                } else {
                    None
                };

                let first_ns = assessment.target_process.as_ref().and_then(|p| {
                    first_suspicious_ns
                        .get(&(p.pid, p.start_time_ticks))
                        .copied()
                });
                let sample_paths = envelope
                    .event
                    .relative_path_root_only
                    .clone()
                    .into_iter()
                    .collect();
                let resp_ctx = ResponseContext {
                    protected_root_label: envelope.event.protected_root_label.clone(),
                    affected_file_count: assessment.metrics.distinct_files,
                    first_suspicious_event_ns: first_ns,
                    sample_paths_root_only: sample_paths,
                    group_label: None,
                };
                let now_ns = loop_start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                let wall_ms = now_wall_ms();
                let decision = response_controller.handle_assessment(
                    &assessment,
                    &resp_ctx,
                    cached_attr,
                    wall_ms,
                    now_ns,
                );
                // Optional off-hot-path post-incident diagnostic snapshot enqueue (strictly
                // non-blocking O(1), AFTER ResponseController completes, and ONLY if explicitly
                // enabled per subvolume; NEVER assumed to be a clean pre-attack copy).
                if config.optional_features.btrfs_snapshots
                    && let Some(subvol) = config
                        .snapshot
                        .find_subvolume(&envelope.event.protected_root_label)
                    && subvol.post_incident_enabled
                {
                    let _ = snapshot_worker.try_enqueue(SnapshotJobRequest {
                        subvolume_label: subvol.label.clone(),
                        kind: SnapshotKind::PostIncidentDiagnostic,
                        wall_time_ms: wall_ms,
                        monotonic_ns: Some(now_ns),
                        boot_id: boot_id.clone(),
                        health_at_creation: CreationHealth::ActiveIncidentPresent,
                        correlated_incident_id: None,
                    });
                }
                tracing::warn!(
                    target: "cyrowall::response",
                    score = assessment.score,
                    level = ?assessment.level,
                    confidence = ?assessment.confidence,
                    telemetry_degraded = assessment.telemetry_degraded,
                    action_eligible = assessment.action_eligible,
                    decision = ?decision,
                    "behavioral_risk_handled"
                );
            }
            let audit = RedactedAuditRecord::from_envelope(&envelope);
            audit.emit_info();
        }
        // Poll optional eBPF telemetry ringbuf (non-blocking; telemetry-only, never signals).
        let now_ns = loop_start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        if ebpf_collector.is_attached() {
            let _ = ebpf_collector.poll_batch(0, now_ns, now_wall_ms());
            while let Some(norm) = ebpf_collector.pop_event() {
                let _ = detection_engine.evaluate(
                    &norm.envelope.event,
                    None,
                    norm.group_context.as_ref(),
                    None,
                );
            }
        }
        // Drain bounded off-hot-path attribution jobs (at most 4 per poll cycle)
        let resolved = attribution_engine.process_pending(4, now_ns);
        for attr in resolved {
            attributions_resolved = attributions_resolved.saturating_add(1);
            let redacted = attr.to_redacted_summary();
            tracing::info!(
                target: "cyrowall::attribution",
                pid = redacted.pid,
                confidence = ?redacted.confidence,
                exe_basename = ?redacted.exe_basename,
                comm_spoofed = redacted.comm_spoofed,
                exe_deleted = redacted.exe_deleted,
                namespace = ?redacted.namespace_isolation,
                "source_attribution_resolved"
            );
            if resolved_attribution_cache.len() < 256 {
                resolved_attribution_cache.insert((attr.pid, attr.start_time_ticks), attr);
            }
        }
        // Poll active CyroWall-suspended processes for T-07 self-SIGCONT evasion.
        let evasions = response_controller.poll_suspended_evasion(now_wall_ms(), now_ns);
        for ev in evasions {
            tracing::error!(
                target: "cyrowall::response",
                incident_id = %ev.incident_id,
                pid = ev.pid,
                observed_state = ?ev.observed_state,
                re_suspend_attempt = ev.re_suspend_attempt,
                "self_sigcont_evasion_detected"
            );
        }
        for alert in response_controller.drain_alerts() {
            tracing::warn!(
                target: "cyrowall::session_alert",
                kind = ?alert.kind,
                incident_id = ?alert.incident_id,
                suppressible = alert.suppressible,
                title = %alert.title,
                summary = %alert.summary,
                "session_alert_emitted"
            );
        }
        for snap_alert in snapshot_worker.drain_alerts() {
            tracing::warn!(
                target: "cyrowall::snapshot",
                kind = ?snap_alert.kind,
                subvolume_label = %snap_alert.subvolume_label,
                snapshot_id = ?snap_alert.snapshot_id,
                message = %snap_alert.message,
                "snapshot_alert_emitted"
            );
        }
        observer.tick_failsafe_recovery();
    }

    let ebpf_status = ebpf_collector.status_snapshot();
    let ebpf_fallback_code = if ebpf_status.enabled_by_config {
        ebpf_status
            .fallback_reason
            .as_ref()
            .map(|r| r.short_degraded_code())
    } else {
        None
    };
    let ipc_status = observer.to_ipc_status_with_ebpf(
        response_controller
            .open_suspended_count()
            .min(usize::from(u16::MAX)) as u16,
        ebpf_status.attached,
        ebpf_status.pipeline_health.total_dropped_events,
        ebpf_fallback_code.as_deref(),
    );
    let snapshot_stats = snapshot_worker.stats();
    snapshot_worker.shutdown();
    let ebpf_unload = ebpf_collector.unload();
    let summary = serde_json::json!({
        "ipc_status": ipc_status,
        "fanotify_health": observer.health_snapshot(),
        "ebpf_status": ebpf_status,
        "ebpf_unload": ebpf_unload,
        "btrfs_probe": btrfs_probe,
        "snapshot_stats": snapshot_stats,
        "canary_stats": canary_mgr.as_ref().map(|m| m.stats()),
        "canary_alerts_count": canary_alerts_count,
        "detection_stats": detection_engine.stats(),
        "entropy_stats": entropy_sampler.stats(),
        "high_or_critical_risk_events": high_or_critical_risk_events,
        "attribution_stats": attribution_engine.stats(),
        "attributions_resolved": attributions_resolved,
        "response_stats": response_controller.stats(),
        "startup_reconcile": startup_reconcile,
    });
    let json = serde_json::to_string_pretty(&summary)
        .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
    println!("{json}");
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
fn run_bounded_observe(
    _config: &CyroWallConfig,
    _duration_ms: u64,
    _restarted: bool,
) -> Result<(), CyroWallError> {
    Err(CyroWallError::PlatformFeatureFallback(
        "fanotify observer is not compiled into this build (enable `--features fanotify`)"
            .to_owned(),
    ))
}

fn build_authorizer(
    polkit_mode: SandboxPolkitMode,
    allow_unprivileged_sandbox: bool,
) -> Result<Box<dyn PolkitAuthorizer>, CyroWallError> {
    if !matches!(polkit_mode, SandboxPolkitMode::Live) && !allow_unprivileged_sandbox {
        return Err(CyroWallError::ConfigSafetyViolation(
            "non-live polkit mode is strictly forbidden outside `--allow-unprivileged-sandbox`"
                .to_owned(),
        ));
    }
    Ok(match polkit_mode {
        SandboxPolkitMode::Live => Box::new(LinuxPolkitAuthorizer::new()),
        SandboxPolkitMode::Allow => Box::new(StaticPolkitAuthorizer::allow_all()),
        SandboxPolkitMode::Deny => Box::new(StaticPolkitAuthorizer::deny_all(
            "sandbox polkit policy denied privileged IPC action",
        )),
        SandboxPolkitMode::Unavailable => {
            Box::new(StaticPolkitAuthorizer::unavailable_fail_closed(
                "sandbox polkit backend unavailable (fail-closed)",
            ))
        }
    })
}

fn run_ipc_serve(
    config: CyroWallConfig,
    config_path: Option<PathBuf>,
    socket_path: PathBuf,
    serve_ms: Option<u64>,
    allow_unprivileged_sandbox: bool,
    polkit_mode: SandboxPolkitMode,
    restarted: bool,
) -> Result<(), CyroWallError> {
    install_shutdown_signal_handlers();

    let journal = IncidentJournal::open_in_dir(
        &config.response.incident_dir,
        config.retention.incident_max_mib,
    )?;

    let mut response_controller = ResponseController::new(
        config.response.clone(),
        config.mode,
        journal,
        LinuxProcessControlOps::new(),
        SelfProcessIdentity::capture_current(),
    )?;

    // Check for orphaned / open suspended incidents from prior daemon lifecycle (`ADR-007`, Faz 13).
    let now_wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0);
    let (startup_open_suspended, journal_corrupt) =
        match response_controller.reconcile_on_startup(now_wall_ms, 0) {
            Ok(report) => (report.open_suspended_count, false),
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "cyrowalld_startup_journal_integrity_degraded"
                );
                (0, true)
            }
        };

    if startup_open_suspended > 0 {
        tracing::warn!(
            open_suspended_count = startup_open_suspended,
            "cyrowalld_startup_open_suspended_incidents_detected"
        );
    }

    let authorizer = build_authorizer(polkit_mode, allow_unprivileged_sandbox)?;
    let expected_owner = resolve_socket_owner_check(&socket_path, allow_unprivileged_sandbox);
    let access_policy = if allow_unprivileged_sandbox {
        SocketAccessPolicy::OwnerOnly
    } else {
        SocketAccessPolicy::LocalUsersWithPeerCred
    };
    let mut server = LocalIpcServer::bind(socket_path, access_policy, expected_owner, authorizer)?
        .with_polkit_interaction(!allow_unprivileged_sandbox);
    let mode_label = format!("{:?}", config.mode);
    let roots_count = config.protected_roots.len();
    let mut handler = DaemonIpcHandler::new(
        config,
        config_path,
        response_controller,
        DaemonStatusMetrics {
            restart_recovery_pending: restarted || startup_open_suspended > 0 || journal_corrupt,
            ..DaemonStatusMetrics::default()
        },
    );

    let mut live_monitor = LiveMonitor::new(!allow_unprivileged_sandbox, restarted);
    let mut last_applied_generation = handler.config_generation();
    let initial_cfg = handler.config.clone();
    live_monitor.reconcile(&initial_cfg, &mut handler);

    let sd_notify = SdNotifyClient::from_env();
    let ready_status = if startup_open_suspended > 0 {
        format!(
            "mode={mode_label} roots={roots_count} open_suspended={startup_open_suspended} (recovery_required)"
        )
    } else if journal_corrupt {
        format!("mode={mode_label} roots={roots_count} health=degraded_journal")
    } else {
        format!("mode={mode_label} roots={roots_count} health=ok")
    };
    let _ = sd_notify.notify_ready(&ready_status);

    let deadline = serve_ms.map(|ms| Instant::now() + Duration::from_millis(ms.min(600_000)));
    let watchdog_interval = sd_notify.watchdog_interval();
    let mut last_watchdog = Instant::now();
    let mut total_handled: u64 = 0;

    while !shutdown_requested() {
        if let Some(limit) = deadline
            && Instant::now() >= limit
        {
            break;
        }
        let count = server.poll_connections(&mut handler, 16);
        total_handled = total_handled.saturating_add(count as u64);
        handler.check_agent_heartbeat();

        let current_generation = handler.config_generation();
        if current_generation != last_applied_generation {
            let updated_cfg = handler.config.clone();
            live_monitor.reconcile(&updated_cfg, &mut handler);
            last_applied_generation = current_generation;
        }

        let monitor_polled = live_monitor.tick(&mut handler, 10);

        if let Some(interval) = watchdog_interval
            && last_watchdog.elapsed() >= interval
        {
            let _ = sd_notify.notify_watchdog();
            last_watchdog = Instant::now();
        }

        if count == 0 && !monitor_polled {
            thread::sleep(Duration::from_millis(10));
        }
    }

    live_monitor.shutdown();

    let _ = sd_notify.notify_stopping("graceful shutdown");
    tracing::info!(
        handled_connections = total_handled,
        shutdown_signal = shutdown_requested(),
        "cyrowalld_ipc_serve_completed"
    );
    Ok(())
}

fn run(cli: Cli) -> Result<(), CyroWallError> {
    let config = load_config(cli.config.as_ref())?;
    init_structured_logging(config.log_format);

    if cli.probe {
        let caps = probe_platform_capabilities();
        let json = serde_json::to_string_pretty(&caps)
            .map_err(|e| CyroWallError::ConfigParse(e.to_string()))?;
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

    if cli.daemon || cli.serve_ms.is_some() {
        let sock = cli
            .socket
            .unwrap_or_else(|| PathBuf::from(cyrowall_platform::DEFAULT_IPC_SOCKET_PATH));
        return run_ipc_serve(
            config,
            cli.config,
            sock,
            cli.serve_ms,
            cli.allow_unprivileged_sandbox,
            cli.polkit_mode,
            cli.restarted,
        );
    }

    let caps = probe_platform_capabilities();
    tracing::info!(
        mode = ?config.mode,
        protected_roots = config.protected_roots.len(),
        fanotify = ?caps.fanotify_state,
        pidfd = caps.pidfd_supported,
        ebpf = ?caps.ebpf_state,
        btrfs = ?caps.btrfs_state,
        "cyrowalld_ready"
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
