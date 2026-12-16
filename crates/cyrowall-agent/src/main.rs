#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `cyrowall-agent` — Unprivileged user-session relay (`systemd --user`, `ADR-003`, `Faz 10`).
//!
//! Security & privilege-separation invariants:
//! - Holds ZERO Linux capabilities and never touches root-only incident/config stores directly.
//! - Connects to `cyrowalld` strictly over the local Unix domain socket (`/run/cyrowall/cyrowalld.sock`),
//!   receiving ONLY redacted notification summaries and status counters (`DH-04`).
//! - Dispatches accessible, markup-escaped freedesktop D-Bus notifications (`org.freedesktop.Notifications`)
//!   compatible with KDE Plasma and GNOME, enforcing repeat-rate limits (`NotificationRateLimiter`).
//! - If `cyrowall-agent` crashes or D-Bus is absent, `cyrowalld` protection continues unimpaired
//!   and `cyrowallctl` / `emergency-status` remain fully functional.

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use cyrowall_core::{
    DEFAULT_CRITICAL_DEDUP_SECS, DEFAULT_MAX_NOTIFICATIONS_PER_MINUTE,
    DEFAULT_SAME_INCIDENT_COOLDOWN_SECS, Locale, LogFormat, NotificationDeliveryDecision,
    NotificationRateLimiter, format_daemon_offline_guidance, format_notification,
    init_structured_logging,
};
use cyrowall_events::{
    IPC_SCHEMA_VERSION, IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES,
    MAX_IPC_NOTIFICATIONS_PER_POLL, NotificationKindWire, NotificationUrgencyWire,
    RedactedNotificationEvent,
};
use cyrowall_platform::{
    DEFAULT_IPC_SOCKET_PATH, FreedesktopDbusTransport, LocalIpcClient, NotificationTransport,
    current_effective_uid,
};

#[derive(Debug, Parser)]
#[command(
    name = "cyrowall-agent",
    version,
    about = "CyroWall unprivileged user-session D-Bus notification and IPC relay agent (ADR-003)"
)]
struct Cli {
    /// Local Unix domain socket path exposed by `cyrowalld`.
    #[arg(long, default_value = DEFAULT_IPC_SOCKET_PATH)]
    socket: PathBuf,

    /// Display language override (`tr` or `en`; defaults to environment locale).
    #[arg(long)]
    lang: Option<String>,

    /// Poll interval in milliseconds (`100..=10000`, default `1000`).
    #[arg(long, default_value_t = 1000)]
    poll_interval_ms: u64,

    /// Print agent capabilities, D-Bus probe, and IPC protocol version, then exit.
    #[arg(long)]
    status: bool,

    /// Run exactly one poll cycle (register + status + notifications) and exit.
    #[arg(long)]
    once: bool,

    /// Run a bounded relay loop for N milliseconds and exit (useful for tests/diagnostics).
    #[arg(long)]
    run_ms: Option<u64>,

    /// Dry-run mode: emit formatted D-Bus notification payloads as JSON to stdout instead of
    /// calling the live session D-Bus server.
    #[arg(long)]
    dry_run: bool,

    /// Allow connecting to an unprivileged sandbox socket owned by the current UID during tests
    /// (production defaults to expecting root-owned `/run/cyrowall/cyrowalld.sock`).
    #[arg(long)]
    allow_unprivileged_sandbox: bool,
}

#[derive(Debug, Default)]
struct AgentRunStats {
    cycles: u64,
    delivered_notifications: u64,
    suppressed_notifications: u64,
    dbus_fallbacks: u64,
    daemon_offline_cycles: u64,
    last_open_suspended: u16,
    last_unresolved: u16,
}

fn resolve_expected_owner(cli: &Cli) -> Option<u32> {
    if cli.allow_unprivileged_sandbox {
        Some(current_effective_uid())
    } else {
        Some(0)
    }
}

fn dispatch_notification(
    transport: &dyn NotificationTransport,
    event: &RedactedNotificationEvent,
    locale: Locale,
    dry_run: bool,
    limiter: &mut NotificationRateLimiter,
    stats: &mut AgentRunStats,
) {
    match limiter.evaluate(event, Instant::now()) {
        NotificationDeliveryDecision::Deliver => {}
        NotificationDeliveryDecision::SuppressedDuplicate
        | NotificationDeliveryDecision::SuppressedBurstLimit => {
            stats.suppressed_notifications = stats.suppressed_notifications.saturating_add(1);
            return;
        }
    }

    let notif = format_notification(event, locale);
    if dry_run {
        if let Ok(json) = serde_json::to_string(&notif) {
            println!("{json}");
        }
        stats.delivered_notifications = stats.delivered_notifications.saturating_add(1);
        return;
    }

    match transport.send(&notif) {
        Ok(dbus_id) => {
            stats.delivered_notifications = stats.delivered_notifications.saturating_add(1);
            tracing::info!(
                dbus_notification_id = dbus_id,
                kind = ?event.kind,
                incident_id = ?event.incident_id,
                "desktop_notification_dispatched"
            );
        }
        Err(err) => {
            stats.dbus_fallbacks = stats.dbus_fallbacks.saturating_add(1);
            tracing::warn!(
                error = %err,
                kind = ?event.kind,
                "desktop_notification_dbus_fallback"
            );
            // Visible fallback on stderr/journal when session bus is unavailable; never crashes.
            eprintln!("{} — {}", notif.summary, notif.body);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_single_cycle(
    client: &LocalIpcClient,
    transport: &dyn NotificationTransport,
    locale: Locale,
    dry_run: bool,
    seq_cursor: &mut u64,
    req_counter: &mut u64,
    limiter: &mut NotificationRateLimiter,
    stats: &mut AgentRunStats,
    registered: &mut bool,
) {
    stats.cycles = stats.cycles.saturating_add(1);

    if !*registered {
        *req_counter = req_counter.saturating_add(1);
        match client.send_request(
            *req_counter,
            IpcRequest::RegisterAgent {
                locale: locale.as_tag().to_owned(),
            },
        ) {
            Ok(IpcResponse::Ack { .. }) => {
                *registered = true;
            }
            Ok(IpcResponse::Error { code, message }) => {
                tracing::warn!(code = %code, message = %message, "agent_register_rejected");
            }
            Ok(_) => {}
            Err(err) => {
                stats.daemon_offline_cycles = stats.daemon_offline_cycles.saturating_add(1);
                tracing::warn!(error = %err, "cyrowalld_ipc_unreachable");
                return;
            }
        }
    }

    // 1. Poll daemon status to keep open-suspended / unresolved visibility persistent.
    *req_counter = req_counter.saturating_add(1);
    match client.send_request(*req_counter, IpcRequest::GetStatus) {
        Ok(IpcResponse::Status {
            open_suspended_count,
            unresolved_incidents_count,
            restart_recovery_pending,
            ..
        }) => {
            stats.last_open_suspended = open_suspended_count;
            stats.last_unresolved = unresolved_incidents_count;
            if open_suspended_count > 0 && restart_recovery_pending {
                let reminder = RedactedNotificationEvent {
                    seq: *seq_cursor,
                    wall_time_ms: 0,
                    kind: NotificationKindWire::DaemonRestarted,
                    urgency: NotificationUrgencyWire::Critical,
                    suppressible: true,
                    incident_id: None,
                    process_comm_sanitized: format!("{open_suspended_count} suspended"),
                    risk_level: "HIGH".to_owned(),
                    confidence: cyrowall_events::AttributionConfidence::High,
                    protected_root_label: "system".to_owned(),
                    affected_file_count: u32::from(open_suspended_count),
                    reasons: vec!["open_suspended_after_restart".to_owned()],
                    safe_actions: vec!["status".to_owned()],
                };
                dispatch_notification(transport, &reminder, locale, dry_run, limiter, stats);
            }
        }
        Ok(IpcResponse::Error { code, message }) => {
            tracing::warn!(code = %code, message = %message, "agent_status_error");
        }
        Ok(_) => {}
        Err(err) => {
            *registered = false;
            stats.daemon_offline_cycles = stats.daemon_offline_cycles.saturating_add(1);
            tracing::warn!(error = %err, "cyrowalld_ipc_status_unreachable");
            return;
        }
    }

    // 2. Poll redacted notification events from privileged daemon.
    *req_counter = req_counter.saturating_add(1);
    let limit = MAX_IPC_NOTIFICATIONS_PER_POLL as u8;
    match client.send_request(
        *req_counter,
        IpcRequest::PollNotifications {
            since_seq: *seq_cursor,
            limit,
        },
    ) {
        Ok(IpcResponse::Notifications { next_seq, items }) => {
            *seq_cursor = (*seq_cursor).max(next_seq);
            for event in items {
                dispatch_notification(transport, &event, locale, dry_run, limiter, stats);
            }
        }
        Ok(IpcResponse::Error { code, message }) => {
            tracing::warn!(code = %code, message = %message, "agent_poll_notifications_error");
        }
        Ok(_) => {}
        Err(err) => {
            *registered = false;
            stats.daemon_offline_cycles = stats.daemon_offline_cycles.saturating_add(1);
            tracing::warn!(error = %err, "cyrowalld_ipc_poll_unreachable");
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_structured_logging(LogFormat::Json);

    let locale = cli
        .lang
        .as_deref()
        .map(Locale::parse_tag)
        .unwrap_or_else(Locale::from_env);
    let transport = FreedesktopDbusTransport::new();

    if cli.status {
        let caps = transport.probe_capabilities();
        let out = serde_json::json!({
            "component": "cyrowall-agent",
            "privileged": false,
            "ipc_schema_version": IPC_SCHEMA_VERSION,
            "max_frame_bytes": MAX_IPC_FRAME_BYTES,
            "socket": cli.socket,
            "locale": locale.as_tag(),
            "dbus_capabilities": caps,
        });
        if let Ok(json) = serde_json::to_string_pretty(&out) {
            println!("{json}");
        }
        return ExitCode::SUCCESS;
    }

    let expected_owner = resolve_expected_owner(&cli);
    let client = LocalIpcClient::new(cli.socket.clone(), expected_owner);
    let poll_interval = Duration::from_millis(cli.poll_interval_ms.clamp(100, 10_000));
    let mut limiter = NotificationRateLimiter::new(
        Duration::from_secs(DEFAULT_SAME_INCIDENT_COOLDOWN_SECS),
        Duration::from_secs(DEFAULT_CRITICAL_DEDUP_SECS),
        DEFAULT_MAX_NOTIFICATIONS_PER_MINUTE,
        Instant::now(),
    );
    let mut seq_cursor: u64 = 0;
    let mut req_counter: u64 = 0;
    let mut registered = false;
    let mut stats = AgentRunStats::default();

    if cli.once {
        run_single_cycle(
            &client,
            &transport,
            locale,
            cli.dry_run,
            &mut seq_cursor,
            &mut req_counter,
            &mut limiter,
            &mut stats,
            &mut registered,
        );
        if stats.daemon_offline_cycles > 0 {
            eprintln!("{}", format_daemon_offline_guidance(locale, &cli.socket));
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let deadline = cli
        .run_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms.min(600_000)));
    let mut offline_guidance_printed = false;

    loop {
        let prev_offline = stats.daemon_offline_cycles;
        run_single_cycle(
            &client,
            &transport,
            locale,
            cli.dry_run,
            &mut seq_cursor,
            &mut req_counter,
            &mut limiter,
            &mut stats,
            &mut registered,
        );
        if stats.daemon_offline_cycles > prev_offline && !offline_guidance_printed {
            eprintln!("{}", format_daemon_offline_guidance(locale, &cli.socket));
            offline_guidance_printed = true;
        } else if stats.daemon_offline_cycles == prev_offline {
            offline_guidance_printed = false;
        }

        if let Some(end) = deadline {
            if Instant::now() >= end {
                break;
            }
            let remaining = end.saturating_duration_since(Instant::now());
            thread::sleep(poll_interval.min(remaining));
        } else {
            thread::sleep(poll_interval);
        }
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use cyrowall_core::{CyroWallError, DesktopNotification};
    use cyrowall_events::AttributionConfidence;
    use cyrowall_platform::{DesktopEnvironment, NotificationBackendCapabilities};

    use super::*;

    struct RecordingTransport {
        sent: Mutex<Vec<DesktopNotification>>,
    }

    impl NotificationTransport for RecordingTransport {
        fn probe_capabilities(&self) -> NotificationBackendCapabilities {
            NotificationBackendCapabilities {
                desktop_env: DesktopEnvironment::KdePlasma,
                session_bus_present: true,
                gdbus_available: true,
                notify_send_available: true,
                server_reachable: true,
                supports_actions: true,
                supports_body: true,
                supports_body_markup: true,
                supports_persistence: true,
                transport_name: "recording".to_owned(),
            }
        }

        fn send(&self, notif: &DesktopNotification) -> Result<u32, CyroWallError> {
            let mut guard = self.sent.lock().expect("lock");
            guard.push(notif.clone());
            Ok(guard.len() as u32)
        }
    }

    #[test]
    fn agent_dispatch_enforces_rate_limit_and_markup_escape() {
        let transport = RecordingTransport {
            sent: Mutex::new(Vec::new()),
        };
        let mut limiter = NotificationRateLimiter::new(
            Duration::from_secs(30),
            Duration::from_secs(5),
            4,
            Instant::now(),
        );
        let mut stats = AgentRunStats::default();
        let ev = RedactedNotificationEvent {
            seq: 1,
            wall_time_ms: 1000,
            kind: NotificationKindWire::AlertOnly,
            urgency: NotificationUrgencyWire::Normal,
            suppressible: true,
            incident_id: Some("inc-agent-1".to_owned()),
            process_comm_sanitized: "tool<img>".to_owned(),
            risk_level: "HIGH".to_owned(),
            confidence: AttributionConfidence::Medium,
            protected_root_label: "Documents".to_owned(),
            affected_file_count: 7,
            reasons: vec!["burst_write".to_owned()],
            safe_actions: vec!["inspect".to_owned(), "false_positive".to_owned()],
        };

        dispatch_notification(&transport, &ev, Locale::Tr, false, &mut limiter, &mut stats);
        // Immediate duplicate must be suppressed.
        dispatch_notification(&transport, &ev, Locale::Tr, false, &mut limiter, &mut stats);

        assert_eq!(stats.delivered_notifications, 1);
        assert_eq!(stats.suppressed_notifications, 1);
        let sent = transport.sent.lock().expect("lock");
        assert_eq!(sent.len(), 1);
        assert!(sent[0].summary.contains("tool&lt;img&gt;"));
    }
}
