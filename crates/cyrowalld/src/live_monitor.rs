//! Live continuous monitoring pipeline for `cyrowalld --daemon`.
//!
//! Bridges `LinuxFanotifyObserver`, optional `CanaryManager` (with graceful read-only fallback
//! under `ProtectHome=read-only` / SELinux `Enforcing`), `EntropySampler`, `DetectionEngine`,
//! `SourceAttributionEngine`, optional `eBPF` telemetry, optional `Btrfs` snapshot worker, and
//! `DaemonIpcHandler`'s unified `ResponseController` + redacted notification queue.
//!
//! Reconfigures dynamically whenever IPC mutates `mode` or `protected_roots` (zero daemon restart
//! required). Disabled automatically under `--allow-unprivileged-sandbox` so isolated unprivileged
//! IPC/UI tests remain deterministic and unaffected.

use std::time::Instant;

use cyrowall_core::CyroWallConfig;

use crate::ipc_handler::DaemonIpcHandler;

#[cfg(all(target_os = "linux", feature = "fanotify"))]
mod linux_live {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Component, Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use cyrowall_core::{
        AsyncSnapshotWorker, CanaryEvaluation, CanaryManager, CreationHealth, CyroWallConfig,
        DetectionEngine, EntropySampler, OperationMode, RedactedAuditRecord, ResponseContext,
        ResponseDecision, RiskLevel, SampleOutcome, SelfProcessIdentity, SessionAlertKind,
        SnapshotConfig, SnapshotJobRequest, SnapshotKind, SourceAttribution,
        SourceAttributionEngine,
    };
    use cyrowall_events::{EventKind, ServiceHealth};
    use cyrowall_platform::fanotify::{
        FanotifyAdapterConfig, LinuxFanotifyObserver, NotificationEventStream,
    };
    use cyrowall_platform::{
        EbpfCollector, EbpfTelemetryAdapter, LinuxBtrfsSnapshotBackend, LinuxFileIdentityProbe,
        LinuxProcAttributionProvider, LiveEbpfBackend, probe_btrfs_runtime, read_linux_boot_id,
        try_start_live_ebpf_collector,
    };

    use crate::ipc_handler::DaemonIpcHandler;

    const MAX_ATTRIBUTION_CACHE: usize = 256;
    const MAX_FIRST_SUSPICIOUS_ENTRIES: usize = 1024;
    const MAX_ALERT_COOLDOWN_ENTRIES: usize = 512;
    const ALERT_ONLY_COOLDOWN: Duration = Duration::from_secs(5);

    struct ActivePipeline {
        observer: LinuxFanotifyObserver,
        canary_mgr: Option<CanaryManager<LinuxFileIdentityProbe>>,
        detection_engine: DetectionEngine,
        entropy_sampler: EntropySampler,
        entropy_enabled: bool,
        canonical_roots: HashMap<String, PathBuf>,
        root_owners: HashMap<String, u32>,
        attribution_engine: SourceAttributionEngine<LinuxProcAttributionProvider>,
        resolved_attribution_cache: HashMap<(u32, Option<u64>), SourceAttribution>,
        first_suspicious_ns: HashMap<(u32, Option<u64>), u64>,
        alert_cooldowns: HashMap<(u32, Option<u64>, String), (RiskLevel, Instant)>,
        ebpf_collector: EbpfCollector<LiveEbpfBackend>,
        snapshot_worker: AsyncSnapshotWorker,
        optional_btrfs_enabled: bool,
        snapshot_config: SnapshotConfig,
        boot_id: Option<String>,
        mode: OperationMode,
    }

    impl ActivePipeline {
        fn shutdown(mut self) {
            self.snapshot_worker.shutdown();
            let _ = self.ebpf_collector.unload();
        }

        fn resolve_safe_sample_path(&self, root_label: &str, rel: &str) -> Option<PathBuf> {
            if rel.is_empty() {
                return None;
            }
            let base = self.canonical_roots.get(root_label)?;
            let mut full = base.clone();
            for comp in Path::new(rel).components() {
                match comp {
                    Component::Normal(part) => full.push(part),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return None;
                    }
                }
            }
            Some(full)
        }
    }

    pub struct LiveMonitor {
        enabled: bool,
        restarted: bool,
        started_at: Instant,
        active: Option<ActivePipeline>,
    }

    impl LiveMonitor {
        pub fn new(enabled: bool, restarted: bool) -> Self {
            Self {
                enabled,
                restarted,
                started_at: Instant::now(),
                active: None,
            }
        }

        pub fn reconcile(&mut self, config: &CyroWallConfig, handler: &mut DaemonIpcHandler) {
            if !self.enabled {
                return;
            }

            if let Some(prev) = self.active.take() {
                prev.shutdown();
            }

            if config.mode == OperationMode::Off || config.protected_roots.is_empty() {
                handler.metrics.health = Some(ServiceHealth::Healthy);
                handler.metrics.active_canaries_count = 0;
                handler.metrics.ebpf_active = false;
                handler.metrics.privilege_degraded = false;
                handler.metrics.degraded_reasons.clear();
                tracing::info!(
                    mode = ?config.mode,
                    protected_roots = config.protected_roots.len(),
                    "live_monitor_idle_waiting_for_scope"
                );
                return;
            }

            let self_id = SelfProcessIdentity::capture_current();
            let mut adapter_cfg = match FanotifyAdapterConfig::from_cyrowall_config(config) {
                Ok(cfg) => cfg,
                Err(err) => {
                    tracing::error!(error = %err, "live_monitor_adapter_config_failed");
                    handler.metrics.health = Some(ServiceHealth::Degraded);
                    handler.metrics.degraded_reasons = vec!["fanotify_config_error".to_owned()];
                    return;
                }
            };
            // Monitor ONLY the user-selected directories and their subdirectories (`FAN_MARK_INODE |
            // FAN_MARK_ONLYDIR`), avoiding superblock-wide `FAN_MARK_FILESYSTEM` (which requires
            // SELinux `watch_sb` and fails with `EXDEV` on Fedora Btrfs subvolumes).
            adapter_cfg.prefer_filesystem_mark = false;
            adapter_cfg.restarted_from_previous_session =
                self.restarted || handler.metrics.restart_recovery_pending;

            let mut observer = match LinuxFanotifyObserver::new(adapter_cfg) {
                Ok(obs) => obs,
                Err(err) => {
                    tracing::error!(error = %err, "live_monitor_fanotify_init_failed");
                    handler.metrics.health = Some(ServiceHealth::Degraded);
                    handler.metrics.privilege_degraded = true;
                    handler.metrics.active_canaries_count = 0;
                    handler.metrics.degraded_reasons = vec!["fanotify_unavailable".to_owned()];
                    return;
                }
            };

            let detection_engine = match DetectionEngine::new(
                config.detection.clone(),
                config.mode,
                config.queues.max_tracked_processes,
                config.queues.window_secs,
            ) {
                Ok(engine) => engine,
                Err(err) => {
                    tracing::error!(error = %err, "live_monitor_detection_init_failed");
                    handler.metrics.health = Some(ServiceHealth::Degraded);
                    handler.metrics.degraded_reasons = vec!["detection_init_failed".to_owned()];
                    return;
                }
            };

            let entropy_sampler = EntropySampler::new(
                config.detection.entropy,
                config.queues.window_secs.saturating_mul(1_000_000_000),
            );

            let attribution_engine = match SourceAttributionEngine::new(
                config.attribution.clone(),
                LinuxProcAttributionProvider,
            ) {
                Ok(engine) => engine,
                Err(err) => {
                    tracing::error!(error = %err, "live_monitor_attribution_init_failed");
                    handler.metrics.health = Some(ServiceHealth::Degraded);
                    handler.metrics.degraded_reasons = vec!["attribution_init_failed".to_owned()];
                    return;
                }
            };

            // Under strict `ProtectHome=read-only` + SELinux Enforcing (`1.9 OK :-)`), writing
            // canary files into `/home` is intentionally blocked by OS hardening. Fall back
            // cleanly to fanotify + behavioral + entropy detection without marking service degraded.
            let canary_mgr = if config.canary.enabled {
                match init_canary_best_effort(config, self_id) {
                    Ok(mgr) => {
                        let paths = mgr.active_canary_paths();
                        let _ = observer.attach_canary_index(
                            mgr.lookup_index(),
                            &paths,
                            config.canary.alert_on_read,
                        );
                        Some(mgr)
                    }
                    Err(err) => {
                        tracing::info!(
                            error = %err,
                            "live_monitor_canary_skipped_readonly_home_continuing_fanotify_only"
                        );
                        None
                    }
                }
            } else {
                None
            };

            let ebpf_collector = match try_start_live_ebpf_collector(
                config.optional_features.ebpf_telemetry,
                &config.ebpf,
                self_id.pid,
            ) {
                Ok(collector) => collector,
                Err(err) => {
                    tracing::warn!(error = %err, "live_monitor_ebpf_init_failed_fallback");
                    match try_start_live_ebpf_collector(false, &config.ebpf, self_id.pid) {
                        Ok(disabled) => disabled,
                        Err(_) => {
                            handler.metrics.health = Some(ServiceHealth::Degraded);
                            return;
                        }
                    }
                }
            };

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
                    AsyncSnapshotWorker::disabled()
                }
            } else {
                AsyncSnapshotWorker::disabled()
            };

            let canonical_roots: HashMap<String, PathBuf> = config
                .protected_roots
                .iter()
                .filter_map(|r| {
                    fs::canonicalize(&r.path)
                        .ok()
                        .map(|canon| (r.label.clone(), canon))
                })
                .collect();
            let root_owners: HashMap<String, u32> = config
                .protected_roots
                .iter()
                .map(|r| (r.label.clone(), r.owner_uid))
                .collect();

            let pipeline = ActivePipeline {
                observer,
                canary_mgr,
                detection_engine,
                entropy_sampler,
                entropy_enabled: config.detection.entropy.enabled,
                canonical_roots,
                root_owners,
                attribution_engine,
                resolved_attribution_cache: HashMap::new(),
                first_suspicious_ns: HashMap::new(),
                alert_cooldowns: HashMap::new(),
                ebpf_collector,
                snapshot_worker,
                optional_btrfs_enabled: config.optional_features.btrfs_snapshots,
                snapshot_config: config.snapshot.clone(),
                boot_id,
                mode: config.mode,
            };

            tracing::info!(
                mode = ?config.mode,
                protected_roots = config.protected_roots.len(),
                active_canaries = pipeline.canary_mgr.as_ref().map(|m| m.stats().active_count).unwrap_or(0),
                "live_monitor_reconfigured"
            );
            self.active = Some(pipeline);
            self.sync_metrics(handler);
        }

        /// Runs one non-blocking monitoring tick. Returns `true` if `fanotify` performed a timed
        /// poll wait (so the caller does not need an extra idle sleep).
        pub fn tick(&mut self, handler: &mut DaemonIpcHandler, poll_timeout_ms: u32) -> bool {
            if !self.enabled {
                return false;
            }
            let Some(pipeline) = self.active.as_mut() else {
                // Still poll active suspended processes for T-07 evasion even if scope was cleared.
                let now_ns = self.elapsed_ns();
                let wall_ms = now_wall_ms();
                let evasions = handler
                    .response_controller_mut()
                    .poll_suspended_evasion(wall_ms, now_ns);
                if !evasions.is_empty() {
                    let alerts = handler.response_controller_mut().drain_alerts();
                    for alert in alerts {
                        handler.push_session_alert(&alert, None);
                    }
                }
                return false;
            };

            if let Err(err) = pipeline.observer.poll_batch(poll_timeout_ms) {
                tracing::warn!(error = %err, "live_monitor_poll_batch_error");
            }

            let mut published_incidents: Vec<String> = Vec::new();
            while let Some(mut envelope) = pipeline.observer.pop_event() {
                pipeline
                    .ebpf_collector
                    .observe_fanotify_event(&envelope.event);
                if let Some(ref mut mgr) = pipeline.canary_mgr
                    && let CanaryEvaluation::Alert(alert) = mgr.evaluate_event(&mut envelope.event)
                {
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
                    .and_then(|p| pipeline.ebpf_collector.lookup_process_context(p.pid))
                    .map(|c| c.to_group_context());

                let entropy_obs = if pipeline.entropy_enabled
                    && !envelope.event.is_canary
                    && envelope.event.kind == EventKind::CloseWrite
                    && let Some(ref rel) = envelope.event.relative_path_root_only
                    && let Some(sample_path) =
                        pipeline.resolve_safe_sample_path(&envelope.event.protected_root_label, rel)
                {
                    match pipeline
                        .entropy_sampler
                        .sample_regular_file(&sample_path, envelope.event.monotonic_ns)
                    {
                        Ok(SampleOutcome::Sampled(obs)) => Some(obs),
                        Ok(_) | Err(_) => None,
                    }
                } else {
                    None
                };

                let assessment = pipeline.detection_engine.evaluate(
                    &envelope.event,
                    entropy_obs.as_ref(),
                    ebpf_group_ctx.as_ref(),
                    None,
                );

                // Warm up attribution cache early on Medium risk so High/Critical assessments
                // have verified executable & lineage metadata ready immediately.
                if assessment.level >= RiskLevel::Medium
                    && let Some(ref proc_id) = assessment.target_process
                {
                    let key = (proc_id.pid, proc_id.start_time_ticks);
                    if !pipeline.resolved_attribution_cache.contains_key(&key) {
                        let _ = pipeline
                            .attribution_engine
                            .enqueue(proc_id.clone(), envelope.event.monotonic_ns);
                    }
                }

                if assessment.level >= RiskLevel::High {
                    let root_label = envelope.event.protected_root_label.clone();
                    let now_inst = Instant::now();
                    let skip_duplicate_alert = if !pipeline.mode.allows_intervention() {
                        if let Some(ref proc_id) = assessment.target_process {
                            let cd_key = (
                                proc_id.pid,
                                proc_id.start_time_ticks,
                                root_label.clone(),
                            );
                            if let Some((prev_level, prev_ts)) =
                                pipeline.alert_cooldowns.get(&cd_key)
                            {
                                now_inst.duration_since(*prev_ts) < ALERT_ONLY_COOLDOWN
                                    && assessment.level <= *prev_level
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if !skip_duplicate_alert {
                        let cached_attr = if let Some(ref proc_id) = assessment.target_process {
                            let key = (proc_id.pid, proc_id.start_time_ticks);
                            if pipeline.first_suspicious_ns.len() < MAX_FIRST_SUSPICIOUS_ENTRIES {
                                pipeline
                                    .first_suspicious_ns
                                    .entry(key)
                                    .or_insert(envelope.event.monotonic_ns);
                            }
                            pipeline.resolved_attribution_cache.get(&key).cloned()
                        } else {
                            None
                        };

                        let first_ns = assessment.target_process.as_ref().and_then(|p| {
                            pipeline
                                .first_suspicious_ns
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
                            protected_root_label: root_label.clone(),
                            affected_file_count: assessment.metrics.distinct_files,
                            first_suspicious_event_ns: first_ns,
                            sample_paths_root_only: sample_paths,
                            group_label: None,
                        };
                        let now_ns = self.started_at.elapsed().as_nanos().min(u128::from(u64::MAX))
                            as u64;
                        let wall_ms = now_wall_ms();
                        let decision = handler.response_controller_mut().handle_assessment(
                            &assessment,
                            &resp_ctx,
                            cached_attr,
                            wall_ms,
                            now_ns,
                        );

                        if let Some(ref proc_id) = assessment.target_process {
                            if pipeline.alert_cooldowns.len() >= MAX_ALERT_COOLDOWN_ENTRIES {
                                pipeline.alert_cooldowns.clear();
                            }
                            pipeline.alert_cooldowns.insert(
                                (proc_id.pid, proc_id.start_time_ticks, root_label.clone()),
                                (assessment.level, now_inst),
                            );
                        }

                        let fallback_owner = pipeline.root_owners.get(&root_label).copied();
                        match &decision {
                            ResponseDecision::AlertOnly { incident_id, .. }
                            | ResponseDecision::Suspended { incident_id, .. }
                                if handler
                                    .publish_incident_notification(incident_id, fallback_owner) =>
                            {
                                published_incidents.push(incident_id.clone());
                            }
                            _ => {}
                        }

                        if pipeline.optional_btrfs_enabled
                            && let Some(subvol) =
                                pipeline.snapshot_config.find_subvolume(&root_label)
                            && subvol.post_incident_enabled
                        {
                            let _ = pipeline.snapshot_worker.try_enqueue(SnapshotJobRequest {
                                subvolume_label: subvol.label.clone(),
                                kind: SnapshotKind::PostIncidentDiagnostic,
                                wall_time_ms: wall_ms,
                                monotonic_ns: Some(now_ns),
                                boot_id: pipeline.boot_id.clone(),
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
                }

                let audit = RedactedAuditRecord::from_envelope(&envelope);
                audit.emit_info();
            }

            let now_ns = self.started_at.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            let wall_ms = now_wall_ms();

            if pipeline.ebpf_collector.is_attached() {
                let _ = pipeline.ebpf_collector.poll_batch(0, now_ns, wall_ms);
                while let Some(norm) = pipeline.ebpf_collector.pop_event() {
                    let _ = pipeline.detection_engine.evaluate(
                        &norm.envelope.event,
                        None,
                        norm.group_context.as_ref(),
                        None,
                    );
                }
            }

            // Drain bounded off-hot-path attribution jobs (<= 4 per cycle).
            let resolved = pipeline.attribution_engine.process_pending(4, now_ns);
            for attr in resolved {
                if pipeline.resolved_attribution_cache.len() >= MAX_ATTRIBUTION_CACHE {
                    pipeline.resolved_attribution_cache.clear();
                }
                pipeline
                    .resolved_attribution_cache
                    .insert((attr.pid, attr.start_time_ticks), attr);
            }

            // Poll active CyroWall-suspended processes for T-07 self-SIGCONT evasion.
            let evasions = handler
                .response_controller_mut()
                .poll_suspended_evasion(wall_ms, now_ns);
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

            let alerts = handler.response_controller_mut().drain_alerts();
            for alert in alerts {
                let already_published = alert.incident_id.as_ref().is_some_and(|id| {
                    published_incidents.iter().any(|p| p == id)
                        && matches!(
                            alert.kind,
                            SessionAlertKind::BehavioralAlert | SessionAlertKind::ProcessSuspended
                        )
                });
                if !already_published {
                    handler.push_session_alert(&alert, None);
                }
            }

            for snap_alert in pipeline.snapshot_worker.drain_alerts() {
                tracing::warn!(
                    target: "cyrowall::snapshot",
                    kind = ?snap_alert.kind,
                    subvolume_label = %snap_alert.subvolume_label,
                    snapshot_id = ?snap_alert.snapshot_id,
                    message = %snap_alert.message,
                    "snapshot_alert_emitted"
                );
            }

            pipeline.observer.tick_failsafe_recovery();
            self.sync_metrics(handler);
            true
        }

        pub fn shutdown(&mut self) {
            if let Some(prev) = self.active.take() {
                prev.shutdown();
            }
        }

        fn elapsed_ns(&self) -> u64 {
            self.started_at
                .elapsed()
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64
        }

        fn sync_metrics(&self, handler: &mut DaemonIpcHandler) {
            let Some(pipeline) = self.active.as_ref() else {
                return;
            };
            let snap = pipeline.observer.health_snapshot();
            let ebpf_status = pipeline.ebpf_collector.status_snapshot();
            handler.metrics.health = Some(snap.health);
            handler.metrics.kernel_overflow_total = snap.counters.kernel_overflow_events;
            handler.metrics.userspace_dropped_total = snap.counters.userspace_dropped_events;
            handler.metrics.dropped_events_total = snap
                .counters
                .kernel_overflow_events
                .saturating_add(snap.counters.userspace_dropped_events);
            handler.metrics.ignore_excluded_total = snap.counters.ignore_excluded_events;
            handler.metrics.ebpf_active = ebpf_status.attached;
            handler.metrics.ebpf_dropped_total = ebpf_status.pipeline_health.total_dropped_events;
            handler.metrics.privilege_degraded = false;
            handler.metrics.active_canaries_count = pipeline
                .canary_mgr
                .as_ref()
                .map(|m| m.stats().active_count.min(usize::from(u16::MAX)) as u16)
                .unwrap_or(0);
            let mut reasons = snap.degraded_reasons;
            if ebpf_status.enabled_by_config
                && let Some(ref reason) = ebpf_status.fallback_reason
            {
                let code = reason.short_degraded_code().to_owned();
                if !reasons.iter().any(|r| r == &code) {
                    reasons.push(code);
                }
            }
            handler.metrics.degraded_reasons = reasons;
        }
    }

    fn init_canary_best_effort(
        config: &CyroWallConfig,
        self_id: SelfProcessIdentity,
    ) -> Result<CanaryManager<LinuxFileIdentityProbe>, cyrowall_core::CyroWallError> {
        let mut mgr = CanaryManager::open_with_probe(
            config.canary.clone(),
            config.protected_roots.clone(),
            LinuxFileIdentityProbe,
            self_id,
            None,
        )?;
        let _reconcile = mgr.reconcile_on_startup(0)?;
        let _init = mgr.ensure_initialized(0)?;
        Ok(mgr)
    }

    fn now_wall_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0)
    }
}

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
mod fallback_live {
    use cyrowall_core::CyroWallConfig;

    use crate::ipc_handler::DaemonIpcHandler;

    pub struct LiveMonitor;

    impl LiveMonitor {
        pub fn new(_enabled: bool, _restarted: bool) -> Self {
            Self
        }

        pub fn reconcile(&mut self, _config: &CyroWallConfig, _handler: &mut DaemonIpcHandler) {}

        pub fn tick(&mut self, _handler: &mut DaemonIpcHandler, _poll_timeout_ms: u32) -> bool {
            false
        }

        pub fn shutdown(&mut self) {}
    }
}

#[cfg(all(target_os = "linux", feature = "fanotify"))]
pub use linux_live::LiveMonitor;

#[cfg(not(all(target_os = "linux", feature = "fanotify")))]
pub use fallback_live::LiveMonitor;

#[allow(dead_code)]
fn _keep_imports_used(_: Instant, _: &CyroWallConfig, _: &DaemonIpcHandler) {}
