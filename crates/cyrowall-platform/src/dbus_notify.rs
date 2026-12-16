//! Freedesktop D-Bus desktop notification transport (`org.freedesktop.Notifications`)
//! compatible with KDE Plasma and GNOME (`Faz 10`, `ADR-003`).
//!
//! Security & privilege separation invariants:
//! - Strictly used ONLY by unprivileged `cyrowall-agent` inside the user session — NEVER called
//!   from privileged `cyrowalld`.
//! - Zero shell invocation: invokes `/usr/bin/gdbus` (with `/usr/bin/notify-send` fallback) using
//!   explicit argument arrays and escaped GVariant literals.
//! - Untrusted text is pre-sanitized and markup-escaped before reaching KDE Plasma / GNOME.
//! - Missing session D-Bus fails safely with `PlatformFeatureFallback` so CLI recovery remains
//!   unimpaired.

use std::path::PathBuf;
use std::process::Command;

use cyrowall_core::{CyroWallError, DesktopNotification};
use cyrowall_events::NotificationUrgencyWire;
use serde::{Deserialize, Serialize};

/// Detected desktop environment hint from `XDG_CURRENT_DESKTOP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopEnvironment {
    KdePlasma,
    Gnome,
    Other(String),
}

impl DesktopEnvironment {
    pub fn detect_from_env() -> Self {
        let raw = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
        Self::parse(&raw)
    }

    pub fn parse(raw: &str) -> Self {
        let upper = raw.to_ascii_uppercase();
        if upper.contains("KDE") || upper.contains("PLASMA") {
            Self::KdePlasma
        } else if upper.contains("GNOME") {
            Self::Gnome
        } else if raw.trim().is_empty() {
            Self::Other("unknown".to_owned())
        } else {
            Self::Other(cyrowall_events::sanitize_untrusted_text(raw, 48))
        }
    }
}

/// Probed capabilities of the active freedesktop `org.freedesktop.Notifications` server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationBackendCapabilities {
    pub desktop_env: DesktopEnvironment,
    pub session_bus_present: bool,
    pub gdbus_available: bool,
    pub notify_send_available: bool,
    pub server_reachable: bool,
    pub supports_actions: bool,
    pub supports_body: bool,
    pub supports_body_markup: bool,
    pub supports_persistence: bool,
    pub transport_name: String,
}

/// Pluggable desktop notification delivery transport.
pub trait NotificationTransport: Send + Sync {
    fn probe_capabilities(&self) -> NotificationBackendCapabilities;
    fn send(&self, notif: &DesktopNotification) -> Result<u32, CyroWallError>;
}

/// Freedesktop D-Bus notification transport using `/usr/bin/gdbus` (`org.freedesktop.Notifications`)
/// with safe fallback to `/usr/bin/notify-send`.
#[derive(Debug, Clone)]
pub struct FreedesktopDbusTransport {
    gdbus_bin: PathBuf,
    notify_send_bin: PathBuf,
}

impl Default for FreedesktopDbusTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl FreedesktopDbusTransport {
    pub fn new() -> Self {
        Self {
            gdbus_bin: PathBuf::from("/usr/bin/gdbus"),
            notify_send_bin: PathBuf::from("/usr/bin/notify-send"),
        }
    }

    pub fn with_binaries(gdbus_bin: PathBuf, notify_send_bin: PathBuf) -> Self {
        Self {
            gdbus_bin,
            notify_send_bin,
        }
    }
}

/// Escapes a string as a single-quoted GVariant string literal (`'...'`), eliminating injection.
pub fn format_gvariant_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Builds exact argument list for `gdbus call --session ... org.freedesktop.Notifications.Notify`.
pub fn build_gdbus_notify_args(notif: &DesktopNotification) -> Vec<String> {
    let urgency_byte: u8 = match notif.urgency {
        NotificationUrgencyWire::Low => 0,
        NotificationUrgencyWire::Normal => 1,
        NotificationUrgencyWire::Critical => 2,
    };

    let actions_gvariant = if notif.actions.is_empty() {
        "@as []".to_owned()
    } else {
        let mut parts = Vec::with_capacity(notif.actions.len() * 2);
        for act in &notif.actions {
            parts.push(format_gvariant_string(&act.id));
            parts.push(format_gvariant_string(&act.label));
        }
        format!("[{}]", parts.join(", "))
    };

    let hints_gvariant = format!(
        "{{'urgency': <byte {urgency_byte}>, 'category': <{}>, 'desktop-entry': <'cyrowall'>, 'resident': <{}>}}",
        format_gvariant_string(&notif.category),
        if notif.resident { "true" } else { "false" }
    );

    vec![
        "call".to_owned(),
        "--session".to_owned(),
        "--dest".to_owned(),
        "org.freedesktop.Notifications".to_owned(),
        "--object-path".to_owned(),
        "/org/freedesktop/Notifications".to_owned(),
        "--method".to_owned(),
        "org.freedesktop.Notifications.Notify".to_owned(),
        notif.app_name.clone(),
        notif.replaces_id.to_string(),
        notif.app_icon.clone(),
        notif.summary.clone(),
        notif.body.clone(),
        actions_gvariant,
        hints_gvariant,
        notif.expire_timeout_ms.to_string(),
    ]
}

/// Parses the notification ID returned by `gdbus call ... Notify` (e.g. `"(uint32 42,)"`).
pub fn parse_gdbus_notify_id(stdout: &str) -> Option<u32> {
    let trimmed = stdout.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))?
        .trim()
        .trim_end_matches(',')
        .trim();
    let num_str = inner.strip_prefix("uint32").map(str::trim).unwrap_or(inner);
    num_str.parse::<u32>().ok()
}

/// Parses capability names from `gdbus call ... GetCapabilities` output.
pub fn parse_gdbus_capabilities(stdout: &str) -> Vec<String> {
    let mut caps = Vec::new();
    let mut rest = stdout;
    while let Some(start) = rest.find('\'') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('\'') {
            caps.push(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    caps
}

impl NotificationTransport for FreedesktopDbusTransport {
    fn probe_capabilities(&self) -> NotificationBackendCapabilities {
        let desktop_env = DesktopEnvironment::detect_from_env();
        let session_bus_present = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
            || std::env::var("XDG_RUNTIME_DIR")
                .map(|dir| PathBuf::from(dir).join("bus").exists())
                .unwrap_or(false);
        let gdbus_available = self.gdbus_bin.is_file();
        let notify_send_available = self.notify_send_bin.is_file();

        let mut server_reachable = false;
        let mut supports_actions = false;
        let mut supports_body = false;
        let mut supports_body_markup = false;
        let mut supports_persistence = false;

        if session_bus_present
            && gdbus_available
            && let Ok(out) = Command::new(&self.gdbus_bin)
                .args([
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.Notifications",
                    "--object-path",
                    "/org/freedesktop/Notifications",
                    "--method",
                    "org.freedesktop.Notifications.GetCapabilities",
                ])
                .output()
            && out.status.success()
        {
            server_reachable = true;
            let caps = parse_gdbus_capabilities(&String::from_utf8_lossy(&out.stdout));
            supports_actions = caps.iter().any(|c| c == "actions");
            supports_body = caps.iter().any(|c| c == "body");
            supports_body_markup = caps.iter().any(|c| c == "body-markup");
            supports_persistence = caps.iter().any(|c| c == "persistence");
        }

        let transport_name = if gdbus_available {
            "gdbus(org.freedesktop.Notifications)".to_owned()
        } else if notify_send_available {
            "notify-send(fallback)".to_owned()
        } else {
            "unavailable(cli_fallback)".to_owned()
        };

        NotificationBackendCapabilities {
            desktop_env,
            session_bus_present,
            gdbus_available,
            notify_send_available,
            server_reachable,
            supports_actions,
            supports_body,
            supports_body_markup,
            supports_persistence,
            transport_name,
        }
    }

    fn send(&self, notif: &DesktopNotification) -> Result<u32, CyroWallError> {
        if self.gdbus_bin.is_file() {
            let args = build_gdbus_notify_args(notif);
            let output = Command::new(&self.gdbus_bin)
                .args(&args)
                .output()
                .map_err(|e| {
                    CyroWallError::PlatformFeatureFallback(format!(
                        "failed to invoke gdbus for desktop notification: {e}"
                    ))
                })?;
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return Ok(parse_gdbus_notify_id(&stdout).unwrap_or(1));
            }
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(CyroWallError::PlatformFeatureFallback(format!(
                "freedesktop D-Bus Notifications.Notify unavailable ({stderr}); CLI recovery remains active"
            )));
        }

        if self.notify_send_bin.is_file() {
            let urgency = match notif.urgency {
                NotificationUrgencyWire::Low => "low",
                NotificationUrgencyWire::Normal => "normal",
                NotificationUrgencyWire::Critical => "critical",
            };
            let output = Command::new(&self.notify_send_bin)
                .arg("--app-name")
                .arg(&notif.app_name)
                .arg("--urgency")
                .arg(urgency)
                .arg("--icon")
                .arg(&notif.app_icon)
                .arg("--category")
                .arg(&notif.category)
                .arg("--")
                .arg(&notif.summary)
                .arg(&notif.body)
                .output()
                .map_err(|e| {
                    CyroWallError::PlatformFeatureFallback(format!(
                        "notify-send fallback failed: {e}"
                    ))
                })?;
            if output.status.success() {
                return Ok(1);
            }
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(CyroWallError::PlatformFeatureFallback(format!(
                "notify-send fallback failed ({stderr})"
            )));
        }

        Err(CyroWallError::PlatformFeatureFallback(
            "no freedesktop notification backend (gdbus/notify-send) found; use `cyrowallctl status` / `emergency-status`".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cyrowall_core::NotificationAction;

    #[test]
    fn detects_kde_plasma_and_gnome_environments() {
        assert_eq!(
            DesktopEnvironment::parse("KDE"),
            DesktopEnvironment::KdePlasma
        );
        assert_eq!(
            DesktopEnvironment::parse("ubuntu:GNOME"),
            DesktopEnvironment::Gnome
        );
        assert_eq!(
            DesktopEnvironment::parse("sway"),
            DesktopEnvironment::Other("sway".to_owned())
        );
    }

    #[test]
    fn builds_safe_gdbus_args_and_parses_notify_id() {
        let notif = DesktopNotification {
            app_name: "CyroWall".to_owned(),
            replaces_id: 0,
            app_icon: "security-high".to_owned(),
            summary: "[CRITICAL] CyroWall".to_owned(),
            body: "Process: evil'proc".to_owned(),
            urgency: NotificationUrgencyWire::Critical,
            category: "security.alert".to_owned(),
            resident: true,
            expire_timeout_ms: 0,
            actions: vec![
                NotificationAction {
                    id: "inspect".to_owned(),
                    label: "Inspect".to_owned(),
                },
                NotificationAction {
                    id: "resume".to_owned(),
                    label: "Safe Resume".to_owned(),
                },
            ],
        };
        let args = build_gdbus_notify_args(&notif);
        assert!(args.contains(&"org.freedesktop.Notifications.Notify".to_owned()));
        assert!(args.iter().any(|a| a.contains("'urgency': <byte 2>")));
        assert!(args.iter().any(|a| a.contains("'resident': <true>")));
        assert!(args.iter().any(|a| a.contains("'inspect', 'Inspect'")));

        assert_eq!(parse_gdbus_notify_id("(uint32 42,)"), Some(42));
        assert_eq!(parse_gdbus_notify_id("(uint32 7,)\n"), Some(7));
        assert_eq!(
            parse_gdbus_capabilities("(['actions', 'body', 'body-markup', 'persistence'],)"),
            vec!["actions", "body", "body-markup", "persistence"]
        );
    }

    #[test]
    fn escapes_gvariant_quotes_and_backslashes() {
        assert_eq!(
            format_gvariant_string("a'b\\c\nd"),
            "'a\\'b\\\\c\\nd'".to_owned()
        );
    }
}
