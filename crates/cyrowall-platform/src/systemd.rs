//! Minimal, zero-dependency systemd `sd_notify` / watchdog client, read-only SELinux
//! runtime probe, POSIX shutdown signal flag, and local socket audit helpers (`Faz 13`).
//!
//! Security invariants:
//! - Never disables or weakens SELinux, Secure Boot, or kernel lockdown.
//! - Uses only `AF_UNIX` datagrams for `NOTIFY_SOCKET` (zero network sockets).
//! - Signal handler only flips a lock-free `AtomicBool` (strictly async-signal-safe).

use std::collections::HashSet;
use std::env;
use std::fs;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde::Serialize;

/// Global async-signal-safe shutdown flag set by `SIGTERM` / `SIGINT`.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Minimum and maximum clamped watchdog heartbeat intervals.
const MIN_WATCHDOG_INTERVAL: Duration = Duration::from_millis(100);
const MAX_WATCHDOG_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum length of a single-line `STATUS=` string sent to `systemd`.
const MAX_SD_STATUS_BYTES: usize = 128;

/// Read-only runtime SELinux enforcement state probed from `/sys/fs/selinux`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelinuxRuntimeMode {
    Enforcing,
    Permissive,
    Disabled,
    Unknown,
}

impl SelinuxRuntimeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforcing => "enforcing",
            Self::Permissive => "permissive",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
        }
    }
}

/// Probes read-only SELinux state from `/sys/fs/selinux/enforce` without mutating system policy.
pub fn probe_selinux_runtime_mode() -> SelinuxRuntimeMode {
    probe_selinux_from_root(Path::new("/sys/fs/selinux"))
}

/// Testable read-only SELinux probe against a supplied sysfs root.
pub fn probe_selinux_from_root(selinux_root: &Path) -> SelinuxRuntimeMode {
    let enforce_path = selinux_root.join("enforce");
    match fs::read_to_string(&enforce_path) {
        Ok(raw) => match raw.trim() {
            "1" => SelinuxRuntimeMode::Enforcing,
            "0" => SelinuxRuntimeMode::Permissive,
            _ => SelinuxRuntimeMode::Unknown,
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if selinux_root.exists() {
                SelinuxRuntimeMode::Unknown
            } else {
                SelinuxRuntimeMode::Disabled
            }
        }
        Err(_) => SelinuxRuntimeMode::Unknown,
    }
}

/// Minimal `sd_notify` client speaking systemd's local `AF_UNIX` `SOCK_DGRAM` protocol.
#[derive(Debug, Clone)]
pub struct SdNotifyClient {
    socket_addr: Option<NotifySocketTarget>,
    watchdog_interval: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NotifySocketTarget {
    Filesystem(PathBuf),
    #[cfg(target_os = "linux")]
    Abstract(Vec<u8>),
}

impl SdNotifyClient {
    /// Reads `NOTIFY_SOCKET`, `WATCHDOG_USEC`, and `WATCHDOG_PID` from the process environment.
    pub fn from_env() -> Self {
        let socket_addr = env::var_os("NOTIFY_SOCKET")
            .and_then(|v| v.into_string().ok())
            .and_then(|s| parse_notify_socket(&s));
        let watchdog_interval = parse_watchdog_env(
            env::var("WATCHDOG_USEC").ok().as_deref(),
            env::var("WATCHDOG_PID").ok().as_deref(),
            std::process::id(),
        );
        Self {
            socket_addr,
            watchdog_interval,
        }
    }

    /// Creates a client pointing at an explicit filesystem `NOTIFY_SOCKET` path (for tests).
    pub fn with_filesystem_socket(path: PathBuf, watchdog_interval: Option<Duration>) -> Self {
        Self {
            socket_addr: Some(NotifySocketTarget::Filesystem(path)),
            watchdog_interval,
        }
    }

    /// Returns true if a valid `NOTIFY_SOCKET` endpoint is configured.
    pub fn is_enabled(&self) -> bool {
        self.socket_addr.is_some()
    }

    /// Returns the recommended watchdog ping interval (half of `WATCHDOG_USEC`, clamped).
    pub fn watchdog_interval(&self) -> Option<Duration> {
        self.watchdog_interval
    }

    /// Signals `READY=1` with a redacted single-line status message.
    pub fn notify_ready(&self, status: &str) -> bool {
        let clean = sanitize_sd_status(status);
        let payload = format!("READY=1\nSTATUS={clean}\n");
        self.send_raw(&payload)
    }

    /// Signals `WATCHDOG=1` to systemd.
    pub fn notify_watchdog(&self) -> bool {
        self.send_raw("WATCHDOG=1\n")
    }

    /// Signals `STOPPING=1` with a redacted single-line status message.
    pub fn notify_stopping(&self, status: &str) -> bool {
        let clean = sanitize_sd_status(status);
        let payload = format!("STOPPING=1\nSTATUS={clean}\n");
        self.send_raw(&payload)
    }

    /// Sends a sanitized single-line `STATUS=` update to systemd.
    pub fn notify_status(&self, status: &str) -> bool {
        let clean = sanitize_sd_status(status);
        let payload = format!("STATUS={clean}\n");
        self.send_raw(&payload)
    }

    fn send_raw(&self, payload: &str) -> bool {
        let Some(ref target) = self.socket_addr else {
            return false;
        };
        let Ok(sock) = UnixDatagram::unbound() else {
            return false;
        };
        let _ = sock.set_nonblocking(true);
        match target {
            NotifySocketTarget::Filesystem(path) => sock.send_to(payload.as_bytes(), path).is_ok(),
            #[cfg(target_os = "linux")]
            NotifySocketTarget::Abstract(name) => {
                use std::os::linux::net::SocketAddrExt;
                use std::os::unix::net::SocketAddr;
                match SocketAddr::from_abstract_name(name) {
                    Ok(addr) => sock.send_to_addr(payload.as_bytes(), &addr).is_ok(),
                    Err(_) => false,
                }
            }
        }
    }
}

fn parse_notify_socket(raw: &str) -> Option<NotifySocketTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('@') {
        if rest.is_empty() {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            return Some(NotifySocketTarget::Abstract(rest.as_bytes().to_vec()));
        }
        #[cfg(not(target_os = "linux"))]
        {
            return None;
        }
    }
    if trimmed.starts_with('/') {
        return Some(NotifySocketTarget::Filesystem(PathBuf::from(trimmed)));
    }
    None
}

fn parse_watchdog_env(
    watchdog_usec: Option<&str>,
    watchdog_pid: Option<&str>,
    current_pid: u32,
) -> Option<Duration> {
    if let Some(pid_str) = watchdog_pid {
        let parsed_pid = pid_str.trim().parse::<u32>().ok()?;
        if parsed_pid != current_pid {
            return None;
        }
    }
    let usec = watchdog_usec?.trim().parse::<u64>().ok()?;
    if usec == 0 {
        return None;
    }
    let half = Duration::from_micros(usec / 2);
    Some(half.clamp(MIN_WATCHDOG_INTERVAL, MAX_WATCHDOG_INTERVAL))
}

fn sanitize_sd_status(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SD_STATUS_BYTES));
    for ch in raw.chars() {
        if out.len() >= MAX_SD_STATUS_BYTES {
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Resets and checks the process-wide graceful shutdown flag (`SIGTERM` / `SIGINT`).
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::Acquire)
}

/// Resets the shutdown flag (useful for tests or before entering a daemon loop).
pub fn reset_shutdown_flag() {
    SHUTDOWN_REQUESTED.store(false, Ordering::Release);
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    // Strictly async-signal-safe: single atomic store.
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

/// Installs async-signal-safe `SIGTERM` and `SIGINT` handlers that set `shutdown_requested()`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn install_shutdown_signal_handlers() {
    reset_shutdown_flag();
    // SAFETY: `sigaction` with a pure atomic-store C callback and zeroed `sa_mask` is POSIX
    // async-signal-safe and does not dereference any heap or Rust-managed state.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = libc::SA_RESTART;
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

/// Non-Linux no-op fallback.
#[cfg(not(target_os = "linux"))]
pub fn install_shutdown_signal_handlers() {
    reset_shutdown_flag();
}

/// Read-only audit of open `AF_INET` / `AF_INET6` sockets held by a given Linux PID.
///
/// Used by `cyrowallctl diagnose` and packaging verification tests to confirm zero inbound
/// network listeners (`README §4 #19`, `SR-NET-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessNetworkSocketAudit {
    pub pid: u32,
    pub total_socket_fds: usize,
    pub inet_tcp_sockets: usize,
    pub inet_udp_sockets: usize,
    pub listening_inet_sockets: usize,
}

/// Audits `/proc/<pid>/fd` against `/proc/net/{tcp,tcp6,udp,udp6}` for a process.
pub fn audit_process_inet_sockets(pid: u32) -> Result<ProcessNetworkSocketAudit, std::io::Error> {
    let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
    let mut socket_inodes: HashSet<u64> = HashSet::new();
    for entry in fs::read_dir(&fd_dir)? {
        let Ok(entry) = entry else { continue };
        let Ok(link) = fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(s) = link.to_str()
            && let Some(inode) = parse_socket_fd_inode(s)
        {
            socket_inodes.insert(inode);
        }
    }

    let mut inet_tcp_sockets = 0usize;
    let mut inet_udp_sockets = 0usize;
    let mut listening_inet_sockets = 0usize;

    for proc_net in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(raw) = fs::read_to_string(proc_net) {
            for (inode, is_listen) in parse_proc_net_inodes(&raw) {
                if socket_inodes.contains(&inode) {
                    inet_tcp_sockets += 1;
                    if is_listen {
                        listening_inet_sockets += 1;
                    }
                }
            }
        }
    }
    for proc_net in ["/proc/net/udp", "/proc/net/udp6"] {
        if let Ok(raw) = fs::read_to_string(proc_net) {
            for (inode, _state) in parse_proc_net_inodes(&raw) {
                if socket_inodes.contains(&inode) {
                    inet_udp_sockets += 1;
                }
            }
        }
    }

    Ok(ProcessNetworkSocketAudit {
        pid,
        total_socket_fds: socket_inodes.len(),
        inet_tcp_sockets,
        inet_udp_sockets,
        listening_inet_sockets,
    })
}

fn parse_socket_fd_inode(target: &str) -> Option<u64> {
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

/// Parses `(inode, is_tcp_listen_0A)` pairs from `/proc/net/{tcp,tcp6,udp,udp6}`.
fn parse_proc_net_inodes(raw: &str) -> Vec<(u64, bool)> {
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10
            && let Ok(inode) = cols[9].parse::<u64>()
            && inode > 0
        {
            let is_listen = cols[3].eq_ignore_ascii_case("0A");
            out.push((inode, is_listen));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn selinux_probe_reads_enforcing_permissive_and_disabled() {
        let dir = tempdir().expect("tempdir");
        let missing = dir.path().join("absent");
        assert_eq!(
            probe_selinux_from_root(&missing),
            SelinuxRuntimeMode::Disabled
        );

        let root = dir.path().join("selinux");
        fs::create_dir(&root).expect("mkdir");
        fs::write(root.join("enforce"), "1\n").expect("write");
        assert_eq!(
            probe_selinux_from_root(&root),
            SelinuxRuntimeMode::Enforcing
        );

        fs::write(root.join("enforce"), "0\n").expect("write");
        assert_eq!(
            probe_selinux_from_root(&root),
            SelinuxRuntimeMode::Permissive
        );
    }

    #[test]
    fn sd_notify_delivers_ready_watchdog_and_stopping_to_unix_dgram_socket() {
        let dir = tempdir().expect("tempdir");
        let sock_path = dir.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&sock_path).expect("bind dgram");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");

        let client =
            SdNotifyClient::with_filesystem_socket(sock_path, Some(Duration::from_millis(500)));
        assert!(client.is_enabled());
        assert!(client.notify_ready("mode=ALERT_ONLY\ninjected=1"));
        assert!(client.notify_watchdog());
        assert!(client.notify_stopping("graceful shutdown"));

        let mut buf = [0u8; 512];
        let n1 = receiver.recv(&mut buf).expect("recv ready");
        let msg1 = String::from_utf8_lossy(&buf[..n1]);
        assert!(msg1.contains("READY=1"));
        assert!(msg1.contains("STATUS=mode=ALERT_ONLY injected=1"));

        let n2 = receiver.recv(&mut buf).expect("recv watchdog");
        assert_eq!(&buf[..n2], b"WATCHDOG=1\n");

        let n3 = receiver.recv(&mut buf).expect("recv stopping");
        let msg3 = String::from_utf8_lossy(&buf[..n3]);
        assert!(msg3.contains("STOPPING=1"));
    }

    #[test]
    fn watchdog_env_parser_respects_pid_and_clamping() {
        assert_eq!(
            parse_watchdog_env(Some("30000000"), Some("42"), 42),
            Some(Duration::from_secs(15))
        );
        assert_eq!(parse_watchdog_env(Some("30000000"), Some("99"), 42), None);
        assert_eq!(
            parse_watchdog_env(Some("1000"), None, 42),
            Some(MIN_WATCHDOG_INTERVAL)
        );
    }

    #[test]
    fn self_process_has_zero_inet_listeners() {
        let audit = audit_process_inet_sockets(std::process::id()).expect("audit self");
        assert_eq!(audit.listening_inet_sockets, 0);
        assert_eq!(audit.inet_tcp_sockets, 0);
    }
}
