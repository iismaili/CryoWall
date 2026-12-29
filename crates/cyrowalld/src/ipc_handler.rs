//! Privileged daemon IPC request handler (`ADR-003`, `Faz 10`).
//!
//! Enforces:
//! - Per-UID visibility isolation (`SR-MULTI-02`): non-root callers only see incidents,
//!   notifications, and roots owned by their own kernel-verified `SO_PEERCRED` UID.
//! - Explicit user confirmation & audit logging on every policy change (`protect`, `unprotect`,
//!   `mode`, `resume`, `false-positive`) and on every polkit authorization denial.
//! - Zero auto-resume when switching mode to `OFF` (`SR-REC-03`).
//! - Bounded in-memory notification ring buffer (`MAX_BUFFERED_NOTIFICATIONS = 64`) holding
//!   ONLY redacted summaries for `cyrowall-agent`.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cyrowall_core::{
    AllowlistSuggestion, CyroWallConfig, ErrorCode, IncidentJournalEvent, ManualReviewDecision,
    OperationMode, ProtectedRootConfig, ReconstructedIncident, ResponseController,
    ResumeExecutionRequest, SessionAlert, SessionAlertKind, StopOwnership, evaluate_stop_ownership,
    suggest_allowlist_for_incident,
};
use cyrowall_events::{
    AttributionConfidence, IpcRequest, IpcResponse, MAX_IPC_NOTIFICATIONS_PER_POLL,
    MAX_IPC_SUMMARIES_PER_RESPONSE, NotificationKindWire, NotificationUrgencyWire,
    OperationModeWire, RedactedIncidentDetailWire, RedactedIncidentSummary,
    RedactedNotificationEvent, ServiceHealth, sanitize_untrusted_text,
};
use cyrowall_platform::{IpcRequestHandler, LinuxProcessControlOps, PeerCredentials};

/// Hard cap on buffered redacted notifications kept in memory for `cyrowall-agent` polling.
pub const MAX_BUFFERED_NOTIFICATIONS: usize = 64;

/// If no `cyrowall-agent` poll arrives within this duration after registration, daemon logs an
/// `AgentLifecycleAudit` disconnect event (`ADR-003`).
pub const AGENT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
struct BufferedNotification {
    owner_uid: Option<u32>,
    event: RedactedNotificationEvent,
}

/// Live health counters mirrored into `IpcResponse::Status`.
#[derive(Debug, Clone, Default)]
pub struct DaemonStatusMetrics {
    pub health: Option<ServiceHealth>,
    pub dropped_events_total: u64,
    pub ebpf_active: bool,
    pub ebpf_dropped_total: u64,
    pub kernel_overflow_total: u64,
    pub userspace_dropped_total: u64,
    pub permission_timeouts_total: u64,
    pub ignore_excluded_total: u64,
    pub privilege_degraded: bool,
    pub restart_recovery_pending: bool,
    pub active_canaries_count: u16,
    pub degraded_reasons: Vec<String>,
}

/// Stateful IPC handler backed by the validated config, single unified `ResponseController`
/// (owning the root-only hash-chained incident journal and active suspended process table),
/// and bounded redacted notification queue.
pub struct DaemonIpcHandler {
    pub config: CyroWallConfig,
    config_path: Option<PathBuf>,
    response_controller: ResponseController<LinuxProcessControlOps>,
    config_generation: u64,
    pub metrics: DaemonStatusMetrics,
    notifications: VecDeque<BufferedNotification>,
    next_notif_seq: u64,
    agent_last_seen: Option<(u32, Instant)>,
    agent_disconnect_logged: bool,
}

impl DaemonIpcHandler {
    pub fn new(
        config: CyroWallConfig,
        config_path: Option<PathBuf>,
        response_controller: ResponseController<LinuxProcessControlOps>,
        metrics: DaemonStatusMetrics,
    ) -> Self {
        let mut handler = Self {
            config,
            config_path,
            response_controller,
            config_generation: 0,
            metrics,
            notifications: VecDeque::with_capacity(MAX_BUFFERED_NOTIFICATIONS),
            next_notif_seq: 1,
            agent_last_seen: None,
            agent_disconnect_logged: false,
        };
        handler.seed_notifications_from_journal();
        handler
    }

    /// Monotonically incremented whenever IPC mutates `mode` or `protected_roots`.
    pub fn config_generation(&self) -> u64 {
        self.config_generation
    }

    /// Mutable access to the single daemon `ResponseController` (shared by live monitoring & IPC).
    #[cfg_attr(not(all(target_os = "linux", feature = "fanotify")), allow(dead_code))]
    pub fn response_controller_mut(&mut self) -> &mut ResponseController<LinuxProcessControlOps> {
        &mut self.response_controller
    }

    /// Seeds bounded redacted notifications for any open suspended or recent alert incidents
    /// already present in the verified journal (e.g. after daemon restart, `ADR-007`).
    fn seed_notifications_from_journal(&mut self) {
        let Ok(state) = self.response_controller.journal().load_verified() else {
            return;
        };
        for inc in state.incidents.values() {
            if !inc.status.is_open_suspended()
                && inc.status != cyrowall_core::IncidentStatus::AlertOnly
            {
                continue;
            }
            self.push_reconstructed_incident_notification(inc, None);
        }
    }

    /// Publishes a redacted notification for a newly recorded or updated live incident so
    /// `cyrowall-agent` (desktop notifications) and `cyrowall-ui` receive real-time updates
    /// without exposing full paths or violating per-UID isolation (`SR-MULTI-02`).
    #[cfg_attr(not(all(target_os = "linux", feature = "fanotify")), allow(dead_code))]
    pub fn publish_incident_notification(
        &mut self,
        incident_id: &str,
        fallback_owner_uid: Option<u32>,
    ) -> bool {
        let Ok(state) = self.response_controller.journal().load_verified() else {
            return false;
        };
        let Some(inc) = state.incidents.get(incident_id) else {
            return false;
        };
        self.push_reconstructed_incident_notification(inc, fallback_owner_uid);
        true
    }

    fn push_reconstructed_incident_notification(
        &mut self,
        inc: &ReconstructedIncident,
        fallback_owner_uid: Option<u32>,
    ) {
        let view = inc.to_redacted_view();
        let owner_uid = inc.target.as_ref().map(|t| t.uid).or(fallback_owner_uid);
        let (kind, urgency, suppressible, safe_actions) = if view.is_open_suspended {
            (
                NotificationKindWire::ProcessSuspended,
                NotificationUrgencyWire::Critical,
                false,
                vec![
                    "inspect".to_owned(),
                    "resume".to_owned(),
                    "false_positive".to_owned(),
                ],
            )
        } else {
            (
                NotificationKindWire::AlertOnly,
                NotificationUrgencyWire::Normal,
                true,
                vec!["inspect".to_owned(), "false_positive".to_owned()],
            )
        };
        let reasons: Vec<String> = view
            .evidence
            .iter()
            .take(4)
            .map(|e| sanitize_untrusted_text(&format!("{:?}: {}", e.signal, e.summary), 96))
            .collect();
        self.push_notification(
            owner_uid,
            RedactedNotificationEvent {
                seq: 0,
                wall_time_ms: inc.updated_wall_time_ms,
                kind,
                urgency,
                suppressible,
                incident_id: Some(view.incident_id),
                process_comm_sanitized: view.process_comm_sanitized,
                risk_level: format!("{:?}", view.risk_level),
                confidence: view.confidence,
                protected_root_label: view.protected_root_label,
                affected_file_count: view.affected_file_count,
                reasons,
                safe_actions,
            },
        );
    }

    /// Pushes a redacted notification into the bounded queue for `cyrowall-agent`.
    pub fn push_notification(
        &mut self,
        owner_uid: Option<u32>,
        mut event: RedactedNotificationEvent,
    ) {
        event.seq = self.next_notif_seq;
        self.next_notif_seq = self.next_notif_seq.saturating_add(1);
        if event.validate().is_err() {
            return;
        }
        if self.notifications.len() >= MAX_BUFFERED_NOTIFICATIONS {
            self.notifications.pop_front();
        }
        self.notifications
            .push_back(BufferedNotification { owner_uid, event });
    }

    /// Converts an internal `SessionAlert` into a redacted notification event.
    #[allow(dead_code)]
    pub fn push_session_alert(&mut self, alert: &SessionAlert, owner_uid: Option<u32>) {
        let (kind, urgency, safe_actions) = match alert.kind {
            SessionAlertKind::ProcessSuspended => (
                NotificationKindWire::ProcessSuspended,
                NotificationUrgencyWire::Critical,
                vec![
                    "inspect".to_owned(),
                    "resume".to_owned(),
                    "false_positive".to_owned(),
                ],
            ),
            SessionAlertKind::SelfSigcontEvasion => (
                NotificationKindWire::SelfSigcontEvasion,
                NotificationUrgencyWire::Critical,
                vec!["inspect".to_owned(), "status".to_owned()],
            ),
            SessionAlertKind::FanOutPeerWarning
            | SessionAlertKind::BehavioralAlert
            | SessionAlertKind::ProtectedProcessRefused => (
                NotificationKindWire::AlertOnly,
                NotificationUrgencyWire::Normal,
                vec!["inspect".to_owned(), "false_positive".to_owned()],
            ),
            SessionAlertKind::RestartOrphanedSuspended => (
                NotificationKindWire::DaemonRestarted,
                NotificationUrgencyWire::Critical,
                vec!["status".to_owned()],
            ),
            SessionAlertKind::JournalDegraded => (
                NotificationKindWire::QueueDegraded,
                NotificationUrgencyWire::Critical,
                vec!["status".to_owned()],
            ),
        };

        let event = RedactedNotificationEvent {
            seq: 0,
            wall_time_ms: now_wall_ms(),
            kind,
            urgency,
            suppressible: alert.suppressible,
            incident_id: alert.incident_id.clone(),
            process_comm_sanitized: sanitize_untrusted_text(&alert.title, 64),
            risk_level: if matches!(urgency, NotificationUrgencyWire::Critical) {
                "CRITICAL".to_owned()
            } else {
                "HIGH".to_owned()
            },
            confidence: AttributionConfidence::High,
            protected_root_label: "protected_scope".to_owned(),
            affected_file_count: 0,
            reasons: vec![
                sanitize_untrusted_text(&alert.summary, 120)
                    .replace("/home/", "<redacted>/")
                    .replace("/root/", "<redacted>/"),
            ],
            safe_actions,
        };
        self.push_notification(owner_uid, event);
    }

    /// Checks whether a previously registered `cyrowall-agent` stopped polling (`ADR-003`).
    pub fn check_agent_heartbeat(&mut self) {
        if let Some((agent_uid, last_seen)) = self.agent_last_seen
            && last_seen.elapsed() >= AGENT_HEARTBEAT_TIMEOUT
            && !self.agent_disconnect_logged
        {
            self.agent_disconnect_logged = true;
            let wall_ms = now_wall_ms();
            let _ = self.response_controller.journal_mut().append(
                format!("sys-agent-drop-{wall_ms}"),
                wall_ms,
                0,
                IncidentJournalEvent::AgentLifecycleAudit {
                    agent_uid,
                    event: "disconnected".to_owned(),
                    note:
                        "cyrowall-agent heartbeat expired; daemon protection continues unaffected"
                            .to_owned(),
                },
            );
            tracing::warn!(
                agent_uid,
                "cyrowall_agent_heartbeat_expired_protection_unaffected"
            );
        }
    }

    fn is_agent_connected(&self) -> bool {
        self.agent_last_seen
            .map(|(_, ts)| ts.elapsed() < AGENT_HEARTBEAT_TIMEOUT)
            .unwrap_or(false)
    }

    /// Persists a validated candidate configuration atomically (`0600`, `O_NOFOLLOW`, `fsync`,
    /// atomic `rename`) BEFORE committing it to `self.config` (`SEC-P12-01`, `SEC-P12-02`).
    fn persist_config_candidate(&self, candidate: &CyroWallConfig) -> Result<(), String> {
        let Some(ref cfg_path) = self.config_path else {
            return Ok(());
        };
        candidate.validate().map_err(|e| e.to_string())?;
        let parent = cfg_path
            .parent()
            .ok_or_else(|| "config path must have a parent directory".to_owned())?;
        let parent_meta = fs::symlink_metadata(parent)
            .map_err(|e| format!("cannot inspect config parent directory: {e}"))?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err("config parent path must be a real non-symlink directory".to_owned());
        }
        if (parent_meta.permissions().mode() & 0o002) != 0 {
            return Err("refusing to write config into a world-writable directory".to_owned());
        }
        if let Ok(meta) = fs::symlink_metadata(cfg_path)
            && meta.file_type().is_symlink()
        {
            return Err("refusing to overwrite symlink config file".to_owned());
        }

        let serialized = toml::to_string_pretty(candidate)
            .map_err(|e| format!("failed to serialize updated config: {e}"))?;
        let tmp_path = cfg_path.with_extension("toml.tmp");
        if let Ok(meta) = fs::symlink_metadata(&tmp_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err("refusing to overwrite non-regular or symlink temp config".to_owned());
            }
            let _ = fs::remove_file(&tmp_path);
        }

        #[cfg(target_os = "linux")]
        const O_NOFOLLOW: i32 = 0o400_000;
        #[cfg(not(target_os = "linux"))]
        const O_NOFOLLOW: i32 = 0;

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to durably write temp config: {err}"));
        }

        if let Err(err) = fs::rename(&tmp_path, cfg_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to atomically replace config: {err}"));
        }
        if let Ok(dir_fd) = File::open(parent) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    }

    fn incident_visible_to_peer(inc: &ReconstructedIncident, peer: &PeerCredentials) -> bool {
        if peer.uid == 0 {
            return true;
        }
        inc.target.as_ref().is_none_or(|t| t.uid == peer.uid)
    }
}

impl IpcRequestHandler for DaemonIpcHandler {
    fn handle_request(
        &mut self,
        peer: &PeerCredentials,
        request: IpcRequest,
        polkit_action: Option<&'static str>,
    ) -> IpcResponse {
        match request {
            IpcRequest::GetStatus => self.handle_get_status(peer),
            IpcRequest::ListRedactedIncidents { limit, open_only } => {
                self.handle_list_incidents(peer, limit, open_only)
            }
            IpcRequest::GetRedactedIncident { incident_id } => {
                self.handle_get_incident_detail(peer, &incident_id)
            }
            IpcRequest::RequestModeChange {
                target_mode,
                user_confirmed,
                suspend_risk_acknowledged,
            } => self.handle_mode_change(
                peer,
                target_mode,
                user_confirmed,
                suspend_risk_acknowledged,
                polkit_action.unwrap_or("org.cyrowall.change-mode"),
            ),
            IpcRequest::RequestResume {
                incident_id,
                user_confirmed,
                confirm_ambiguous,
            } => self.handle_resume(peer, &incident_id, user_confirmed, confirm_ambiguous),
            IpcRequest::ProtectRoot {
                label,
                path,
                user_confirmed,
            } => self.handle_protect_root(
                peer,
                label,
                path,
                user_confirmed,
                polkit_action.unwrap_or("org.cyrowall.manage-scope"),
            ),
            IpcRequest::UnprotectRoot {
                label,
                user_confirmed,
            } => self.handle_unprotect_root(
                peer,
                &label,
                user_confirmed,
                polkit_action.unwrap_or("org.cyrowall.manage-scope"),
            ),
            IpcRequest::ReportFalsePositive { incident_id, note } => {
                self.handle_false_positive(peer, &incident_id, &note)
            }
            IpcRequest::PollNotifications { since_seq, limit } => {
                self.handle_poll_notifications(peer, since_seq, limit)
            }
            IpcRequest::RegisterAgent { locale } => self.handle_register_agent(peer, &locale),
        }
    }

    fn record_auth_denial(
        &mut self,
        peer: &PeerCredentials,
        action_id: &'static str,
        reason: &str,
    ) {
        let wall_ms = now_wall_ms();
        let _ = self.response_controller.journal_mut().append(
            format!("sys-auth-deny-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: peer.uid,
                action: "ipc_polkit_denied".to_owned(),
                polkit_action_id: action_id.to_owned(),
                authorized: false,
                summary: sanitize_untrusted_text(reason, 200),
            },
        );
    }
}

impl DaemonIpcHandler {
    fn handle_get_status(&self, peer: &PeerCredentials) -> IpcResponse {
        let visible_roots: Vec<String> = self
            .config
            .protected_roots
            .iter()
            .filter(|r| peer.uid == 0 || r.owner_uid == peer.uid)
            .map(|r| sanitize_untrusted_text(&r.label, 64).replace(['/', '\\'], "_"))
            .collect();

        let (open_suspended, unresolved, journal_corrupt) =
            match self.response_controller.journal().load_verified() {
            Ok(state) => {
                let open = state
                    .incidents
                    .values()
                    .filter(|inc| {
                        Self::incident_visible_to_peer(inc, peer) && inc.status.is_open_suspended()
                    })
                    .count()
                    .min(usize::from(u16::MAX)) as u16;
                let unres = state
                    .incidents
                    .values()
                    .filter(|inc| {
                        Self::incident_visible_to_peer(inc, peer)
                            && (inc.status.is_open_suspended()
                                || inc.status == cyrowall_core::IncidentStatus::AlertOnly)
                    })
                    .count()
                    .min(usize::from(u16::MAX)) as u16;
                (open, unres, false)
            }
            Err(_) => (0, 0, true),
        };

        let mut health = self.metrics.health.unwrap_or(ServiceHealth::Healthy);
        let mut degraded_reasons = self.metrics.degraded_reasons.clone();
        if journal_corrupt {
            health = ServiceHealth::Degraded;
            if !degraded_reasons
                .iter()
                .any(|r| r == "journal_integrity_error")
            {
                degraded_reasons.push("journal_integrity_error".to_owned());
            }
        }

        IpcResponse::Status {
            mode: mode_to_wire(self.config.mode),
            health,
            protected_roots_count: visible_roots.len().min(usize::from(u16::MAX)) as u16,
            open_suspended_count: open_suspended,
            dropped_events_total: self.metrics.dropped_events_total,
            ebpf_active: self.metrics.ebpf_active,
            ebpf_dropped_total: self.metrics.ebpf_dropped_total,
            kernel_overflow_total: self.metrics.kernel_overflow_total,
            userspace_dropped_total: self.metrics.userspace_dropped_total,
            permission_timeouts_total: self.metrics.permission_timeouts_total,
            ignore_excluded_total: self.metrics.ignore_excluded_total,
            privilege_degraded: self.metrics.privilege_degraded,
            restart_recovery_pending: self.metrics.restart_recovery_pending
                || open_suspended > 0
                || journal_corrupt,
            active_canaries_count: self.metrics.active_canaries_count,
            degraded_reasons,
            protected_root_labels: visible_roots,
            unresolved_incidents_count: unresolved,
            agent_connected: self.is_agent_connected(),
        }
    }

    fn handle_list_incidents(
        &self,
        peer: &PeerCredentials,
        limit: u8,
        open_only: bool,
    ) -> IpcResponse {
        let state = match self.response_controller.journal().load_verified() {
            Ok(s) => s,
            Err(err) => {
                return IpcResponse::Error {
                    code: err.code().as_str().to_owned(),
                    message: sanitize_untrusted_text(&err.to_string(), 200),
                };
            }
        };
        let cap = usize::from(limit).min(MAX_IPC_SUMMARIES_PER_RESPONSE);
        let mut items = Vec::new();
        for inc in state.incidents.values().rev() {
            if !Self::incident_visible_to_peer(inc, peer) {
                continue;
            }
            if open_only && !inc.status.is_open_suspended() {
                continue;
            }
            let view = inc.to_redacted_view();
            if let Ok(summary) = RedactedIncidentSummary::new_redacted(
                &view.incident_id,
                inc.created_wall_time_ms,
                &view.cyrowall_action,
                &view.process_comm_sanitized,
                view.confidence,
                &view.protected_root_label,
                view.affected_file_count,
                view.is_open_suspended,
            ) {
                items.push(summary);
                if items.len() >= cap {
                    break;
                }
            }
        }
        IpcResponse::RedactedIncidents { items }
    }

    fn handle_get_incident_detail(&self, peer: &PeerCredentials, incident_id: &str) -> IpcResponse {
        let state = match self.response_controller.journal().load_verified() {
            Ok(s) => s,
            Err(err) => {
                return IpcResponse::Error {
                    code: err.code().as_str().to_owned(),
                    message: sanitize_untrusted_text(&err.to_string(), 200),
                };
            }
        };
        let Some(inc) = state.incidents.get(incident_id) else {
            return IpcResponse::Error {
                code: ErrorCode::ProcessIdentityUnverified.as_str().to_owned(),
                message: format!("incident '{incident_id}' not found"),
            };
        };
        if !Self::incident_visible_to_peer(inc, peer) {
            return IpcResponse::Error {
                code: ErrorCode::PlatformPermissionDenied.as_str().to_owned(),
                message: "caller UID is not permitted to inspect another user's incident"
                    .to_owned(),
            };
        }
        let view = inc.to_redacted_view();
        let ownership =
            evaluate_stop_ownership(&state, incident_id, self.response_controller.ops());
        let summary = match RedactedIncidentSummary::new_redacted(
            &view.incident_id,
            inc.created_wall_time_ms,
            &view.cyrowall_action,
            &view.process_comm_sanitized,
            view.confidence,
            &view.protected_root_label,
            view.affected_file_count,
            view.is_open_suspended,
        ) {
            Ok(s) => s,
            Err(err) => {
                return IpcResponse::Error {
                    code: ErrorCode::IpcInvalid.as_str().to_owned(),
                    message: err.to_string(),
                };
            }
        };

        let reasons: Vec<String> = view
            .evidence
            .iter()
            .take(6)
            .map(|e| sanitize_untrusted_text(&format!("{:?}: {}", e.signal, e.summary), 110))
            .collect();
        let mut attr_evidence: Vec<String> = Vec::new();
        if let Some(ref a) = view.attribution_summary {
            attr_evidence.push(format!(
                "confidence={:?} pidfd_verified={}",
                a.confidence, a.pidfd_verified
            ));
            if let Some(ref base) = a.exe_basename {
                attr_evidence.push(format!("exe_basename={base}"));
            }
            if let Some(ref prefix) = a.exe_sha256_prefix {
                attr_evidence.push(format!("exe_sha256_prefix={prefix}"));
            }
            if a.comm_spoofed {
                attr_evidence.push("comm_spoofed=true".to_owned());
            }
            if a.exe_deleted || a.exe_memfd {
                attr_evidence.push(format!(
                    "ephemeral_exe(deleted={}, memfd={})",
                    a.exe_deleted, a.exe_memfd
                ));
            }
            if let Some(ref unit) = a.systemd_unit {
                attr_evidence.push(format!(
                    "systemd_unit={}",
                    sanitize_untrusted_text(unit, 64)
                ));
            }
            attr_evidence.push(format!("namespace={:?}", a.namespace_isolation));
        }
        attr_evidence.truncate(6);
        let mut safe_actions = vec!["inspect".to_owned(), "false_positive".to_owned()];
        if view.is_open_suspended {
            safe_actions.push("resume".to_owned());
        }
        let allowlist_eligible = matches!(
            suggest_allowlist_for_incident(inc),
            AllowlistSuggestion::Eligible { .. }
        );
        let stop_ownership_str = match ownership.ownership {
            StopOwnership::CyroWallOwned => "cyrowall_owned",
            StopOwnership::Ambiguous { .. } => "ambiguous",
            StopOwnership::NotCyroWallOwned { .. } => "not_cyrowall_owned",
            StopOwnership::ProcessExited => "process_exited",
            StopOwnership::IdentityMismatch { .. } => "identity_mismatch",
            StopOwnership::NotStopped { .. } => "not_stopped",
        };

        IpcResponse::RedactedIncidentDetail {
            detail: Box::new(RedactedIncidentDetailWire {
                summary,
                risk_score: view.risk_score,
                risk_level: format!("{:?}", view.risk_level),
                exe_basename: view.exe_basename,
                reasons,
                attribution_evidence: attr_evidence,
                stop_ownership: stop_ownership_str.to_owned(),
                evasion_count: view.evasion_count,
                safe_actions,
                allowlist_suggestion_eligible: allowlist_eligible,
            }),
        }
    }

    fn handle_mode_change(
        &mut self,
        peer: &PeerCredentials,
        target_mode_wire: OperationModeWire,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool,
        polkit_action: &'static str,
    ) -> IpcResponse {
        if !user_confirmed {
            return IpcResponse::Error {
                code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                message: "explicit user confirmation (`--confirm`) is required to change mode"
                    .to_owned(),
            };
        }

        let target_mode = wire_to_mode(target_mode_wire);
        let mut candidate = self.config.clone();
        candidate.mode = target_mode;
        // README §4 #15 / SEC-P12-03: leaving SUSPEND mode always disarms permission gating.
        if candidate.mode.is_non_blocking() {
            candidate.optional_features.permission_gating = false;
        }
        if target_mode == OperationMode::Suspend {
            if !suspend_risk_acknowledged {
                return IpcResponse::Error {
                    code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                    message: "enabling SUSPEND mode requires explicit risk acknowledgment (`--confirm-suspend-risk`)"
                        .to_owned(),
                };
            }
            candidate.response.suspend_opt_in_confirmed = true;
        }
        if let Err(err) = candidate.validate() {
            return IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 220),
            };
        }

        // Persist durably BEFORE mutating in-memory config so disk-full/write errors roll back cleanly.
        if let Err(err) = self.persist_config_candidate(&candidate) {
            return IpcResponse::Error {
                code: ErrorCode::IoFailure.as_str().to_owned(),
                message: sanitize_untrusted_text(&err, 220),
            };
        }
        if let Err(err) = self
            .response_controller
            .update_policy(candidate.response.clone(), candidate.mode)
        {
            return IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 220),
            };
        }
        let prev = self.config.mode;
        self.config = candidate;
        self.config_generation = self.config_generation.saturating_add(1);

        let wall_ms = now_wall_ms();
        let mut open_ids = Vec::new();
        if target_mode == OperationMode::Off
            && let Ok(state) = self.response_controller.journal().load_verified()
        {
            open_ids = state
                .open_suspended_incidents()
                .into_iter()
                .map(|i| i.incident_id.clone())
                .collect();
            let _ = self.response_controller.journal_mut().append(
                format!("sys-disable-{wall_ms}"),
                wall_ms,
                0,
                IncidentJournalEvent::ProtectionDisableReview {
                    actor_uid: peer.uid,
                    open_suspended_incident_ids: open_ids.clone(),
                    auto_resumed: false,
                },
            );
        }

        let summary = format!("mode changed {:?} -> {:?}", prev, target_mode);
        let _ = self.response_controller.journal_mut().append(
            format!("sys-mode-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: peer.uid,
                action: "change_mode".to_owned(),
                polkit_action_id: polkit_action.to_owned(),
                authorized: true,
                summary: summary.clone(),
            },
        );

        if target_mode == OperationMode::Off {
            self.push_notification(
                Some(peer.uid),
                RedactedNotificationEvent {
                    seq: 0,
                    wall_time_ms: wall_ms,
                    kind: NotificationKindWire::ProtectionDisabled,
                    urgency: NotificationUrgencyWire::Normal,
                    suppressible: true,
                    incident_id: None,
                    process_comm_sanitized: "cyrowalld".to_owned(),
                    risk_level: "INFO".to_owned(),
                    confidence: AttributionConfidence::High,
                    protected_root_label: "system".to_owned(),
                    affected_file_count: open_ids.len().min(u32::MAX as usize) as u32,
                    reasons: vec![if open_ids.is_empty() {
                        "protection_disabled_no_suspended_processes".to_owned()
                    } else {
                        "protection_disabled_open_suspended_require_manual_review".to_owned()
                    }],
                    safe_actions: vec!["status".to_owned()],
                },
            );
        }

        let ack_msg = if target_mode == OperationMode::Off && !open_ids.is_empty() {
            format!(
                "{summary}; {} open suspended process(es) NOT auto-resumed — review with `cyrowallctl incident list --open-only`",
                open_ids.len()
            )
        } else {
            summary
        };
        IpcResponse::Ack { message: ack_msg }
    }

    fn handle_resume(
        &mut self,
        peer: &PeerCredentials,
        incident_id: &str,
        user_confirmed: bool,
        confirm_ambiguous: bool,
    ) -> IpcResponse {
        let state = match self.response_controller.journal().load_verified() {
            Ok(s) => s,
            Err(err) => {
                return IpcResponse::Error {
                    code: err.code().as_str().to_owned(),
                    message: sanitize_untrusted_text(&err.to_string(), 200),
                };
            }
        };
        let Some(inc) = state.incidents.get(incident_id) else {
            return IpcResponse::Error {
                code: ErrorCode::ProcessIdentityUnverified.as_str().to_owned(),
                message: format!("incident '{incident_id}' not found"),
            };
        };
        if !Self::incident_visible_to_peer(inc, peer) {
            return IpcResponse::Error {
                code: ErrorCode::PlatformPermissionDenied.as_str().to_owned(),
                message: "caller UID cannot resume another user's suspended process".to_owned(),
            };
        }

        match self.response_controller.resume_incident(
            incident_id,
            ResumeExecutionRequest {
                actor_uid: peer.uid,
                via_emergency_cli: false,
                user_confirmed,
                confirm_ambiguous,
                wall_time_ms: now_wall_ms(),
                monotonic_ns: 0,
            },
        ) {
            Ok(res) => IpcResponse::Ack {
                message: sanitize_untrusted_text(
                    &format!(
                        "resume outcome for '{}': {:?} (ownership={:?})",
                        res.incident_id, res.signal_outcome, res.ownership
                    ),
                    220,
                ),
            },
            Err(err) => IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 220),
            },
        }
    }

    fn handle_protect_root(
        &mut self,
        peer: &PeerCredentials,
        label: String,
        path_str: String,
        user_confirmed: bool,
        polkit_action: &'static str,
    ) -> IpcResponse {
        if !user_confirmed {
            return IpcResponse::Error {
                code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                message: "explicit confirmation (`--confirm`) is required to add a protected root"
                    .to_owned(),
            };
        }
        let path = PathBuf::from(&path_str);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                return IpcResponse::Error {
                    code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                    message: format!("target directory unavailable: {err}"),
                };
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return IpcResponse::Error {
                code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                message: "protected root must be a real non-symlink directory".to_owned(),
            };
        }
        // Multi-user boundary (SR-MULTI-01): non-root user may only protect their own directory.
        if peer.uid != 0 && meta.uid() != peer.uid {
            return IpcResponse::Error {
                code: ErrorCode::PlatformPermissionDenied.as_str().to_owned(),
                message:
                    "multi-user boundary: cannot monitor another user's directory without consent"
                        .to_owned(),
            };
        }

        let mut candidate = self.config.clone();
        if candidate
            .protected_roots
            .iter()
            .any(|r| r.label == label || r.path == path)
        {
            return IpcResponse::Error {
                code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                message: format!("protected root label '{label}' or path already exists"),
            };
        }
        candidate.protected_roots.push(ProtectedRootConfig {
            label: label.clone(),
            path,
            owner_uid: meta.uid(),
            canary_subdir: None,
        });
        if let Err(err) = candidate.validate() {
            return IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 220),
            };
        }

        if let Err(err) = self.persist_config_candidate(&candidate) {
            return IpcResponse::Error {
                code: ErrorCode::IoFailure.as_str().to_owned(),
                message: sanitize_untrusted_text(&err, 220),
            };
        }
        self.config = candidate;
        self.config_generation = self.config_generation.saturating_add(1);

        let wall_ms = now_wall_ms();
        let _ = self.response_controller.journal_mut().append(
            format!("sys-protect-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: peer.uid,
                action: "protect_root".to_owned(),
                polkit_action_id: polkit_action.to_owned(),
                authorized: true,
                summary: format!(
                    "added protected root label='{label}' owner_uid={}",
                    meta.uid()
                ),
            },
        );
        IpcResponse::Ack {
            message: format!(
                "Protected scope '{label}' added (total roots={})",
                self.config.protected_roots.len()
            ),
        }
    }

    fn handle_unprotect_root(
        &mut self,
        peer: &PeerCredentials,
        label: &str,
        user_confirmed: bool,
        polkit_action: &'static str,
    ) -> IpcResponse {
        if !user_confirmed {
            return IpcResponse::Error {
                code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                message:
                    "explicit confirmation (`--confirm`) is required to remove a protected root"
                        .to_owned(),
            };
        }
        let Some(pos) = self
            .config
            .protected_roots
            .iter()
            .position(|r| r.label == label)
        else {
            return IpcResponse::Error {
                code: ErrorCode::ConfigSafetyViolation.as_str().to_owned(),
                message: format!("protected root label '{label}' not found"),
            };
        };
        if peer.uid != 0 && self.config.protected_roots[pos].owner_uid != peer.uid {
            return IpcResponse::Error {
                code: ErrorCode::PlatformPermissionDenied.as_str().to_owned(),
                message: "cannot remove another user's protected root".to_owned(),
            };
        }

        let mut candidate = self.config.clone();
        candidate.protected_roots.remove(pos);
        // Never allow SUSPEND with empty protected roots — downgrade safely to ALERT_ONLY and
        // disarm permission gating if last root is removed.
        let downgraded =
            if candidate.protected_roots.is_empty() && candidate.mode == OperationMode::Suspend {
                candidate.mode = OperationMode::AlertOnly;
                candidate.optional_features.permission_gating = false;
                true
            } else {
                false
            };
        if let Err(err) = candidate.validate() {
            return IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 220),
            };
        }
        if let Err(err) = self.persist_config_candidate(&candidate) {
            return IpcResponse::Error {
                code: ErrorCode::IoFailure.as_str().to_owned(),
                message: sanitize_untrusted_text(&err, 220),
            };
        }
        if let Err(err) = self
            .response_controller
            .update_policy(candidate.response.clone(), candidate.mode)
        {
            return IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 220),
            };
        }
        self.config = candidate;
        self.config_generation = self.config_generation.saturating_add(1);

        let wall_ms = now_wall_ms();
        let summary = if downgraded {
            format!(
                "removed protected root label='{label}'; mode downgraded to ALERT_ONLY (no roots left)"
            )
        } else {
            format!("removed protected root label='{label}'")
        };
        let _ = self.response_controller.journal_mut().append(
            format!("sys-unprotect-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::PolicyChangeAudit {
                actor_uid: peer.uid,
                action: "unprotect_root".to_owned(),
                polkit_action_id: polkit_action.to_owned(),
                authorized: true,
                summary: summary.clone(),
            },
        );
        IpcResponse::Ack { message: summary }
    }

    fn handle_false_positive(
        &mut self,
        peer: &PeerCredentials,
        incident_id: &str,
        note: &str,
    ) -> IpcResponse {
        let state = match self.response_controller.journal().load_verified() {
            Ok(s) => s,
            Err(err) => {
                return IpcResponse::Error {
                    code: err.code().as_str().to_owned(),
                    message: sanitize_untrusted_text(&err.to_string(), 200),
                };
            }
        };
        let Some(inc) = state.incidents.get(incident_id) else {
            return IpcResponse::Error {
                code: ErrorCode::ProcessIdentityUnverified.as_str().to_owned(),
                message: format!("incident '{incident_id}' not found"),
            };
        };
        if !Self::incident_visible_to_peer(inc, peer) {
            return IpcResponse::Error {
                code: ErrorCode::PlatformPermissionDenied.as_str().to_owned(),
                message: "caller UID cannot review another user's incident".to_owned(),
            };
        }
        let suggestion = suggest_allowlist_for_incident(inc);
        if let Err(err) = self.response_controller.record_manual_review(
            incident_id,
            peer.uid,
            ManualReviewDecision::ConfirmedFalsePositive,
            note,
            now_wall_ms(),
            0,
        ) {
            return IpcResponse::Error {
                code: err.code().as_str().to_owned(),
                message: sanitize_untrusted_text(&err.to_string(), 200),
            };
        }

        let hint = match suggestion {
            AllowlistSuggestion::Eligible {
                recommended_entry, ..
            } => format!(
                "False positive recorded for '{incident_id}'. Allowlist candidate eligible: label='{}' (run `cyrowallctl allowlist propose {incident_id}`)",
                recommended_entry.label
            ),
            AllowlistSuggestion::Ineligible { reason, .. } => format!(
                "False positive recorded for '{incident_id}'. Allowlist not recommended: {}",
                sanitize_untrusted_text(&reason, 120)
            ),
        };
        IpcResponse::Ack { message: hint }
    }

    fn handle_poll_notifications(
        &mut self,
        peer: &PeerCredentials,
        since_seq: u64,
        limit: u8,
    ) -> IpcResponse {
        self.agent_last_seen = Some((peer.uid, Instant::now()));
        self.agent_disconnect_logged = false;
        let cap = usize::from(limit).min(MAX_IPC_NOTIFICATIONS_PER_POLL);
        let mut items = Vec::new();
        let mut max_seq = since_seq;
        for entry in &self.notifications {
            if entry.event.seq <= since_seq {
                continue;
            }
            if peer.uid != 0
                && let Some(owner) = entry.owner_uid
                && owner != peer.uid
            {
                continue;
            }
            max_seq = max_seq.max(entry.event.seq);
            items.push(entry.event.clone());
            if items.len() >= cap {
                break;
            }
        }
        IpcResponse::Notifications {
            next_seq: max_seq,
            items,
        }
    }

    fn handle_register_agent(&mut self, peer: &PeerCredentials, locale: &str) -> IpcResponse {
        self.agent_last_seen = Some((peer.uid, Instant::now()));
        self.agent_disconnect_logged = false;
        let wall_ms = now_wall_ms();
        let _ = self.response_controller.journal_mut().append(
            format!("sys-agent-reg-{wall_ms}"),
            wall_ms,
            0,
            IncidentJournalEvent::AgentLifecycleAudit {
                agent_uid: peer.uid,
                event: "connected".to_owned(),
                note: format!("unprivileged user-session agent connected (locale={locale})"),
            },
        );
        IpcResponse::Ack {
            message: format!("agent registered for uid={}", peer.uid),
        }
    }
}

fn mode_to_wire(mode: OperationMode) -> OperationModeWire {
    match mode {
        OperationMode::Off => OperationModeWire::Off,
        OperationMode::Observe => OperationModeWire::Observe,
        OperationMode::AlertOnly => OperationModeWire::AlertOnly,
        OperationMode::Suspend => OperationModeWire::Suspend,
    }
}

fn wire_to_mode(mode: OperationModeWire) -> OperationMode {
    match mode {
        OperationModeWire::Off => OperationMode::Off,
        OperationModeWire::Observe => OperationMode::Observe,
        OperationModeWire::AlertOnly => OperationMode::AlertOnly,
        OperationModeWire::Suspend => OperationMode::Suspend,
    }
}

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Helper for tests/daemon startup to resolve socket parent ownership policy safely.
pub fn resolve_socket_owner_check(
    socket_path: &Path,
    allow_unprivileged_sandbox: bool,
) -> Option<u32> {
    if allow_unprivileged_sandbox && !socket_path.starts_with("/run/cyrowall") {
        None
    } else {
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyrowall_core::{
        IncidentJournal, ResponseContext, ResponseDecision, RiskAssessment, RiskLevel,
        SelfProcessIdentity, WindowMetricsSnapshot,
    };
    use cyrowall_events::{NamespaceIsolation, ProcessIdentity};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "cyrowall-ipc-handler-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod test dir");
        dir
    }

    fn current_peer(path: &Path) -> PeerCredentials {
        let meta = fs::metadata(path).expect("stat test dir");
        PeerCredentials {
            pid: std::process::id(),
            uid: meta.uid(),
            gid: meta.gid(),
            start_time_ticks: Some(12345),
        }
    }

    #[test]
    fn ipc_mutations_increment_generation_sync_controller_and_preserve_journal_chain() {
        let root = unique_test_dir("gen-sync");
        let watch_dir = root.join("ProtectedDocs");
        let inc_dir = root.join("incidents");
        let cfg_path = root.join("cyrowall.toml");
        fs::create_dir_all(&watch_dir).expect("create watch dir");
        fs::create_dir_all(&inc_dir).expect("create incident dir");
        fs::set_permissions(&inc_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod incident dir");

        let mut cfg = CyroWallConfig::default();
        cfg.response.incident_dir = inc_dir.clone();
        let journal = IncidentJournal::open_in_dir(&inc_dir, cfg.retention.incident_max_mib)
            .expect("open journal");
        let ctrl = ResponseController::new(
            cfg.response.clone(),
            cfg.mode,
            journal,
            LinuxProcessControlOps::new(),
            SelfProcessIdentity::capture_current(),
        )
        .expect("build response controller");
        let mut handler =
            DaemonIpcHandler::new(cfg, Some(cfg_path), ctrl, DaemonStatusMetrics::default());
        let peer = current_peer(&watch_dir);

        assert_eq!(handler.config_generation(), 0);
        assert_eq!(
            handler.response_controller_mut().mode(),
            OperationMode::AlertOnly
        );

        // 1. Protect folder -> generation increments to 1
        let resp = handler.handle_request(
            &peer,
            IpcRequest::ProtectRoot {
                label: "Docs".to_owned(),
                path: watch_dir.to_string_lossy().into_owned(),
                user_confirmed: true,
            },
            Some("org.cyrowall.manage-scope"),
        );
        assert!(matches!(resp, IpcResponse::Ack { .. }), "got {resp:?}");
        assert_eq!(handler.config_generation(), 1);

        // 2. Switch mode to SUSPEND -> controller policy updates live & generation increments to 2
        let resp = handler.handle_request(
            &peer,
            IpcRequest::RequestModeChange {
                target_mode: OperationModeWire::Suspend,
                user_confirmed: true,
                suspend_risk_acknowledged: true,
            },
            Some("org.cyrowall.change-mode"),
        );
        assert!(matches!(resp, IpcResponse::Ack { .. }), "got {resp:?}");
        assert_eq!(handler.config_generation(), 2);
        assert_eq!(
            handler.response_controller_mut().mode(),
            OperationMode::Suspend
        );

        // 3. Switch back to ALERT_ONLY and record a live alert through the unified controller
        let resp = handler.handle_request(
            &peer,
            IpcRequest::RequestModeChange {
                target_mode: OperationModeWire::AlertOnly,
                user_confirmed: true,
                suspend_risk_acknowledged: false,
            },
            Some("org.cyrowall.change-mode"),
        );
        assert!(matches!(resp, IpcResponse::Ack { .. }), "got {resp:?}");
        assert_eq!(handler.config_generation(), 3);
        assert_eq!(
            handler.response_controller_mut().mode(),
            OperationMode::AlertOnly
        );

        let assessment = RiskAssessment {
            score: 80,
            raw_behavioral_score: 80,
            level: RiskLevel::High,
            confidence: AttributionConfidence::High,
            telemetry_degraded: false,
            action_eligible: false,
            allowlist_anomaly_audit: false,
            target_process: Some(ProcessIdentity {
                pid: std::process::id(),
                uid: peer.uid,
                gid: peer.gid,
                start_time_ticks: Some(12345),
                pidfd_verified: true,
                untrusted_comm: "sim-test".to_owned(),
                confidence: AttributionConfidence::High,
                namespace_isolation: NamespaceIsolation::Host,
            }),
            evidence: Vec::new(),
            metrics: WindowMetricsSnapshot {
                distinct_files: 12,
                ..WindowMetricsSnapshot::default()
            },
        };
        let decision = handler.response_controller_mut().handle_assessment(
            &assessment,
            &ResponseContext {
                protected_root_label: "Docs".to_owned(),
                affected_file_count: 12,
                first_suspicious_event_ns: Some(100),
                sample_paths_root_only: vec!["file_01.txt".to_owned()],
                group_label: None,
            },
            None,
            now_wall_ms(),
            1_000,
        );
        let incident_id = match decision {
            ResponseDecision::AlertOnly { incident_id, .. } => incident_id,
            other => panic!("expected AlertOnly decision, got {other:?}"),
        };

        assert!(handler.publish_incident_notification(&incident_id, Some(peer.uid)));

        // Owner sees the redacted notification with exact root label & count
        match handler.handle_request(
            &peer,
            IpcRequest::PollNotifications {
                since_seq: 0,
                limit: 16,
            },
            None,
        ) {
            IpcResponse::Notifications { items, .. } => {
                let found = items
                    .iter()
                    .find(|n| n.incident_id.as_deref() == Some(incident_id.as_str()))
                    .expect("expected live incident notification");
                assert_eq!(found.protected_root_label, "Docs");
                assert_eq!(found.affected_file_count, 12);
            }
            other => panic!("unexpected poll response: {other:?}"),
        }

        // Another non-root user MUST NOT see this user's incident notification (SR-MULTI-02)
        let other_peer = PeerCredentials {
            pid: 999_999,
            uid: peer.uid.saturating_add(1).max(1),
            gid: peer.gid,
            start_time_ticks: Some(54321),
        };
        match handler.handle_request(
            &other_peer,
            IpcRequest::PollNotifications {
                since_seq: 0,
                limit: 16,
            },
            None,
        ) {
            IpcResponse::Notifications { items, .. } => {
                assert!(
                    !items
                        .iter()
                        .any(|n| n.incident_id.as_deref() == Some(incident_id.as_str())),
                    "cross-UID notification leak detected"
                );
            }
            other => panic!("unexpected poll response: {other:?}"),
        }

        // Hash-chained journal must remain 100% intact across interleaved IPC + live writes
        let verified = handler
            .response_controller_mut()
            .journal()
            .load_verified()
            .expect("journal hash chain must remain valid");
        assert!(verified.incidents.contains_key(&incident_id));

        // 4. Unprotect folder -> generation increments to 4
        let resp = handler.handle_request(
            &peer,
            IpcRequest::UnprotectRoot {
                label: "Docs".to_owned(),
                user_confirmed: true,
            },
            Some("org.cyrowall.manage-scope"),
        );
        assert!(matches!(resp, IpcResponse::Ack { .. }), "got {resp:?}");
        assert_eq!(handler.config_generation(), 4);

        let _ = fs::remove_dir_all(&root);
    }
}
