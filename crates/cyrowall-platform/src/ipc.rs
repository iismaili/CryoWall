//! Local Unix domain socket IPC server/client with `SO_PEERCRED`, socket permission verification,
//! bounded per-UID rate limiting, and fail-closed `polkit` authorization (`ADR-003`, `Faz 10`).
//!
//! Safety invariants:
//! - Minimal audited `unsafe` block restricted strictly to `getsockopt(SOL_SOCKET, SO_PEERCRED)`
//!   and `geteuid(2)`.
//! - Zero network listeners (`UnixListener` only; never TCP/UDP).
//! - Every frame is bounded to `MAX_IPC_FRAME_BYTES` (`4096 B`) with strict socket read/write timeouts.
//! - Socket parent directory and endpoint reject symlinks and world-writable directories.
//! - Privileged requests (`IpcPrivilegeScope::PrivilegedPolkit`) fail CLOSED when `polkit` denies
//!   or is unavailable.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{CyroWallError, ErrorCode};
use cyrowall_events::{
    IPC_LENGTH_PREFIX_BYTES, IpcFrame, IpcPrivilegeScope, IpcRequest, IpcResponse,
    MAX_IPC_FRAME_BYTES, ipc::IpcBody,
};

use crate::response::parse_live_proc_stat;

/// Default privileged runtime Unix domain socket path exposed by `cyrowalld` (`ADR-003`).
pub const DEFAULT_IPC_SOCKET_PATH: &str = "/run/cyrowall/cyrowalld.sock";

/// Hard timeout for reading/writing a single bounded IPC frame (`SR-DOS-01`).
pub const DEFAULT_IPC_IO_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Maximum distinct UIDs tracked by the bounded per-UID IPC rate limiter.
pub const MAX_TRACKED_IPC_UIDS: usize = 64;

/// Default maximum IPC requests allowed per UID within a single sliding window.
pub const DEFAULT_IPC_RATE_LIMIT_REQUESTS: u32 = 60;

/// Default sliding rate-limit window duration in seconds.
pub const DEFAULT_IPC_RATE_LIMIT_WINDOW_SECS: u64 = 10;

/// Verified kernel peer credentials obtained via `SO_PEERCRED` plus `/proc/<pid>/stat` start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time_ticks: Option<u64>,
}

/// Socket file access mode policy applied when binding `cyrowalld.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketAccessPolicy {
    /// `0600` — only the owning user (ideal for single-user isolated tests).
    OwnerOnly,
    /// `0660` — owning user and group.
    OwnerAndGroup,
    /// `0666` inside a non-world-writable `0755 root:root` runtime directory (`ADR-003`),
    /// relying on `SO_PEERCRED` UID isolation + `polkit` for every privileged request.
    LocalUsersWithPeerCred,
}

impl SocketAccessPolicy {
    pub const fn file_mode(self) -> u32 {
        match self {
            Self::OwnerOnly => 0o600,
            Self::OwnerAndGroup => 0o660,
            Self::LocalUsersWithPeerCred => 0o666,
        }
    }
}

/// Result of a `polkit` authorization check for a privileged IPC request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolkitAuthDecision {
    Authorized,
    Denied { reason: String },
    UnavailableFailClosed { reason: String },
}

impl PolkitAuthDecision {
    pub fn is_authorized(&self) -> bool {
        matches!(self, Self::Authorized)
    }
}

/// Pluggable authorization policy for privileged IPC actions (`ADR-003`).
pub trait PolkitAuthorizer: Send + Sync {
    fn authorize(
        &self,
        peer: &PeerCredentials,
        action_id: &str,
        allow_interaction: bool,
    ) -> PolkitAuthDecision;
}

/// Live Linux `polkit` authorizer invoking `/usr/bin/pkcheck` with verified `(pid, start_time, uid)`.
///
/// Always fails CLOSED if `pkcheck` is absent, returns non-zero, or `start_time_ticks` could not
/// be verified for a non-root caller (defending against PID reuse races).
#[derive(Debug, Clone, Default)]
pub struct LinuxPolkitAuthorizer {
    pkcheck_bin: PathBuf,
}

impl LinuxPolkitAuthorizer {
    pub fn new() -> Self {
        Self {
            pkcheck_bin: PathBuf::from("/usr/bin/pkcheck"),
        }
    }

    pub fn with_binary(pkcheck_bin: PathBuf) -> Self {
        Self { pkcheck_bin }
    }
}

impl PolkitAuthorizer for LinuxPolkitAuthorizer {
    fn authorize(
        &self,
        peer: &PeerCredentials,
        action_id: &str,
        allow_interaction: bool,
    ) -> PolkitAuthDecision {
        // Root already holds administrative authority; caller action is still audited by handler.
        if peer.uid == 0 {
            return PolkitAuthDecision::Authorized;
        }

        let Some(start_ticks) = peer.start_time_ticks else {
            return PolkitAuthDecision::Denied {
                reason:
                    "could not verify peer start_time from /proc (fail-closed against PID reuse)"
                        .to_owned(),
            };
        };

        if !action_id.starts_with("org.cyrowall.")
            || !action_id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '.' || c == '-')
        {
            return PolkitAuthDecision::Denied {
                reason: "invalid polkit action identifier".to_owned(),
            };
        }

        let subject = format!("{},{},{}", peer.pid, start_ticks, peer.uid);
        let mut cmd = Command::new(&self.pkcheck_bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .arg("--action-id")
            .arg(action_id)
            .arg("--process")
            .arg(&subject);
        if allow_interaction {
            cmd.arg("--allow-user-interaction");
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                return PolkitAuthDecision::UnavailableFailClosed {
                    reason: format!(
                        "polkit verifier '{}' unavailable ({err}); failing closed per ADR-003",
                        self.pkcheck_bin.display()
                    ),
                };
            }
        };

        let stderr_handle = child.stderr.take().map(|stderr| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.take(1024).read_to_end(&mut buf);
                buf
            })
        });

        let timeout = if allow_interaction {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(5)
        };
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if started.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return PolkitAuthDecision::UnavailableFailClosed {
                            reason: format!(
                                "polkit verifier timed out after {}ms; failing closed per ADR-003",
                                timeout.as_millis()
                            ),
                        };
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return PolkitAuthDecision::UnavailableFailClosed {
                        reason: format!(
                            "polkit verifier poll failed ({err}); failing closed per ADR-003"
                        ),
                    };
                }
            }
        };

        if status.success() {
            PolkitAuthDecision::Authorized
        } else {
            let code = status.code().unwrap_or(-1);
            let stderr_bytes = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
            let summary = if stderr.is_empty() {
                format!("polkit denied action '{action_id}' (exit={code})")
            } else {
                format!("polkit denied action '{action_id}' (exit={code}): {stderr}")
            };
            PolkitAuthDecision::Denied { reason: summary }
        }
    }
}

/// Deterministic mock `polkit` authorizer for sandbox unit and integration tests.
#[derive(Debug, Clone)]
pub struct StaticPolkitAuthorizer {
    decision: PolkitAuthDecision,
}

impl StaticPolkitAuthorizer {
    pub fn allow_all() -> Self {
        Self {
            decision: PolkitAuthDecision::Authorized,
        }
    }

    pub fn deny_all(reason: impl Into<String>) -> Self {
        Self {
            decision: PolkitAuthDecision::Denied {
                reason: reason.into(),
            },
        }
    }

    pub fn unavailable_fail_closed(reason: impl Into<String>) -> Self {
        Self {
            decision: PolkitAuthDecision::UnavailableFailClosed {
                reason: reason.into(),
            },
        }
    }
}

impl PolkitAuthorizer for StaticPolkitAuthorizer {
    fn authorize(
        &self,
        _peer: &PeerCredentials,
        _action_id: &str,
        _allow_interaction: bool,
    ) -> PolkitAuthDecision {
        self.decision.clone()
    }
}

/// Bounded per-UID monotonic rate limiter for local Unix socket traffic (`ADR-003`, `SR-DOS-01`).
#[derive(Debug, Clone)]
pub struct IpcRateLimiter {
    max_requests: u32,
    window: Duration,
    buckets: HashMap<u32, (Instant, u32)>,
}

impl IpcRateLimiter {
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window: window.max(Duration::from_secs(1)),
            buckets: HashMap::new(),
        }
    }

    /// Records one request for `uid` at `now` and returns `true` if allowed, `false` if throttled.
    pub fn check_and_record(&mut self, uid: u32, now: Instant) -> bool {
        if self.buckets.len() >= MAX_TRACKED_IPC_UIDS && !self.buckets.contains_key(&uid) {
            self.buckets
                .retain(|_, (window_start, _)| now.duration_since(*window_start) < self.window);
            if self.buckets.len() >= MAX_TRACKED_IPC_UIDS {
                return false;
            }
        }
        let entry = self.buckets.entry(uid).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= self.max_requests {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }
}

impl Default for IpcRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_IPC_RATE_LIMIT_REQUESTS,
            Duration::from_secs(DEFAULT_IPC_RATE_LIMIT_WINDOW_SECS),
        )
    }
}

/// Extracts kernel-verified `SO_PEERCRED` (`pid`, `uid`, `gid`) and `/proc/<pid>/stat` start time
/// from a connected Unix domain stream.
pub fn extract_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, CyroWallError> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` is a properly aligned `libc::ucred` and `len` matches its exact size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(CyroWallError::PlatformPermissionDenied(format!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if len as usize != std::mem::size_of::<libc::ucred>() || cred.pid <= 0 {
            return Err(CyroWallError::PlatformPermissionDenied(
                "SO_PEERCRED returned invalid peer credentials".to_owned(),
            ));
        }
        let pid = cred.pid as u32;
        let start_time_ticks = read_proc_start_time_ticks(pid);
        Ok(PeerCredentials {
            pid,
            uid: cred.uid,
            gid: cred.gid,
            start_time_ticks,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        Err(CyroWallError::PlatformFeatureFallback(
            "SO_PEERCRED is only supported on Linux".to_owned(),
        ))
    }
}

fn read_proc_start_time_ticks(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_live_proc_stat(&raw).map(|parsed| parsed.start_time_ticks)
}

/// Returns current effective UID (`geteuid(2)`).
pub fn current_effective_uid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(target_os = "linux"))]
    {
        u32::MAX
    }
}

/// Verifies that the parent directory of `socket_path` exists, is not a symlink, is not
/// world-writable (`mode & 0o002 == 0`), and optionally matches `expected_owner_uid`.
pub fn verify_socket_parent_dir(
    socket_path: &Path,
    expected_owner_uid: Option<u32>,
) -> Result<(), CyroWallError> {
    let parent = socket_path.parent().ok_or_else(|| {
        CyroWallError::ConfigSafetyViolation("IPC socket path must have a parent directory".into())
    })?;
    let meta = fs::symlink_metadata(parent).map_err(|e| {
        CyroWallError::PlatformPermissionDenied(format!(
            "cannot inspect IPC socket directory '{}': {e}",
            parent.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "IPC socket parent '{}' must be a real directory (symlinks forbidden)",
            parent.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if (mode & 0o002) != 0 {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "IPC socket parent '{}' is world-writable (mode {:04o}); refusing unsafe socket directory",
            parent.display(),
            mode
        )));
    }
    if let Some(uid) = expected_owner_uid
        && meta.uid() != uid
    {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "IPC socket parent '{}' owned by uid={}, expected uid={uid}",
            parent.display(),
            meta.uid()
        )));
    }
    Ok(())
}

/// Verifies that an existing IPC socket endpoint is a non-symlink Unix socket inside a safe parent
/// directory and optionally owned by `expected_owner_uid`.
pub fn verify_socket_endpoint(
    socket_path: &Path,
    expected_owner_uid: Option<u32>,
) -> Result<(), CyroWallError> {
    verify_socket_parent_dir(socket_path, expected_owner_uid)?;
    let meta = fs::symlink_metadata(socket_path).map_err(|e| {
        CyroWallError::Io(std::io::Error::new(
            e.kind(),
            format!("IPC socket '{}' unavailable: {e}", socket_path.display()),
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "IPC endpoint '{}' must be a real Unix domain socket (symlinks/regular files forbidden)",
            socket_path.display()
        )));
    }
    if let Some(uid) = expected_owner_uid
        && meta.uid() != uid
    {
        return Err(CyroWallError::PlatformPermissionDenied(format!(
            "IPC socket '{}' owned by uid={}, expected uid={uid}",
            socket_path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

/// Reads a single bounded length-prefixed v1 [`IpcFrame`] from a Unix stream.
pub fn read_framed_ipc(stream: &mut UnixStream) -> Result<IpcFrame, CyroWallError> {
    let mut header = [0u8; IPC_LENGTH_PREFIX_BYTES];
    stream.read_exact(&mut header)?;
    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 {
        return Err(CyroWallError::IpcInvalid(
            cyrowall_events::IpcError::TruncatedFrame,
        ));
    }
    if declared_len > MAX_IPC_FRAME_BYTES {
        return Err(CyroWallError::IpcInvalid(
            cyrowall_events::IpcError::FrameTooLarge {
                actual: declared_len,
                max: MAX_IPC_FRAME_BYTES,
            },
        ));
    }
    let mut payload = vec![0u8; declared_len];
    stream.read_exact(&mut payload)?;
    Ok(IpcFrame::from_json_bytes(&payload)?)
}

/// Writes a single bounded length-prefixed v1 [`IpcFrame`] to a Unix stream.
pub fn write_framed_ipc(stream: &mut UnixStream, frame: &IpcFrame) -> Result<(), CyroWallError> {
    let wire = frame.to_length_prefixed_bytes()?;
    stream.write_all(&wire)?;
    stream.flush()?;
    Ok(())
}

/// Application callback invoked by [`LocalIpcServer`] after `SO_PEERCRED`, rate-limit, schema,
/// and `polkit` checks have succeeded.
pub trait IpcRequestHandler {
    fn handle_request(
        &mut self,
        peer: &PeerCredentials,
        request: IpcRequest,
        polkit_action: Option<&'static str>,
    ) -> IpcResponse;

    /// Optional hook to record an audit trail entry whenever a privileged action is denied by polkit.
    fn record_auth_denial(
        &mut self,
        _peer: &PeerCredentials,
        _action_id: &'static str,
        _reason: &str,
    ) {
    }
}

/// Local Unix domain socket IPC server with peer-credential verification, rate limiting, and polkit gate.
pub struct LocalIpcServer {
    socket_path: PathBuf,
    listener: UnixListener,
    authorizer: Box<dyn PolkitAuthorizer>,
    rate_limiter: IpcRateLimiter,
    io_timeout: Duration,
    allow_polkit_interaction: bool,
}

impl std::fmt::Debug for LocalIpcServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalIpcServer")
            .field("socket_path", &self.socket_path)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl LocalIpcServer {
    /// Binds a non-blocking Unix domain socket listener at `socket_path` after verifying parent
    /// directory permissions and removing only a stale non-symlink socket file.
    pub fn bind(
        socket_path: PathBuf,
        access_policy: SocketAccessPolicy,
        expected_dir_owner: Option<u32>,
        authorizer: Box<dyn PolkitAuthorizer>,
    ) -> Result<Self, CyroWallError> {
        verify_socket_parent_dir(&socket_path, expected_dir_owner)?;
        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(CyroWallError::PlatformPermissionDenied(format!(
                    "refusing to overwrite non-socket or symlink at '{}'",
                    socket_path.display()
                )));
            }
            fs::remove_file(&socket_path)?;
        }

        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(
            &socket_path,
            fs::Permissions::from_mode(access_policy.file_mode()),
        )?;
        listener.set_nonblocking(true)?;

        Ok(Self {
            socket_path,
            listener,
            authorizer,
            rate_limiter: IpcRateLimiter::default(),
            io_timeout: DEFAULT_IPC_IO_TIMEOUT,
            allow_polkit_interaction: false,
        })
    }

    pub fn with_rate_limiter(mut self, limiter: IpcRateLimiter) -> Self {
        self.rate_limiter = limiter;
        self
    }

    pub fn with_polkit_interaction(mut self, allow: bool) -> Self {
        self.allow_polkit_interaction = allow;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Accepts and processes up to `max_connections` pending IPC connections without blocking.
    /// Returns the number of connections handled.
    pub fn poll_connections(
        &mut self,
        handler: &mut dyn IpcRequestHandler,
        max_connections: usize,
    ) -> usize {
        let mut handled = 0usize;
        while handled < max_connections {
            match self.listener.accept() {
                Ok((mut stream, _addr)) => {
                    handled = handled.saturating_add(1);
                    self.handle_single_connection(&mut stream, handler);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        handled
    }

    fn handle_single_connection(
        &mut self,
        stream: &mut UnixStream,
        handler: &mut dyn IpcRequestHandler,
    ) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let peer = match extract_peer_credentials(stream) {
            Ok(p) => p,
            Err(err) => {
                let _ = Self::send_error(stream, 0, err.code(), &err.to_string());
                return;
            }
        };

        if !self.rate_limiter.check_and_record(peer.uid, Instant::now()) {
            let _ = Self::send_error(
                stream,
                0,
                ErrorCode::IpcInvalid,
                "IPC rate limit exceeded for caller UID; retry later",
            );
            return;
        }

        let frame = match read_framed_ipc(stream) {
            Ok(f) => f,
            Err(err) => {
                let _ = Self::send_error(stream, 0, err.code(), &err.to_string());
                return;
            }
        };

        let request_id = frame.request_id;
        let req = match frame.body {
            IpcBody::Request(req) => req,
            IpcBody::Response(_) => {
                let _ = Self::send_error(
                    stream,
                    request_id,
                    ErrorCode::IpcInvalid,
                    "server received IPC response frame where request was expected",
                );
                return;
            }
        };

        let polkit_action = match req.privilege_scope() {
            IpcPrivilegeScope::UserReadOnly => None,
            IpcPrivilegeScope::PrivilegedPolkit { action_id } => {
                match self
                    .authorizer
                    .authorize(&peer, action_id, self.allow_polkit_interaction)
                {
                    PolkitAuthDecision::Authorized => Some(action_id),
                    PolkitAuthDecision::Denied { reason } => {
                        handler.record_auth_denial(&peer, action_id, &reason);
                        let _ = Self::send_error(
                            stream,
                            request_id,
                            ErrorCode::PlatformPermissionDenied,
                            &reason,
                        );
                        return;
                    }
                    PolkitAuthDecision::UnavailableFailClosed { reason } => {
                        handler.record_auth_denial(&peer, action_id, &reason);
                        let _ = Self::send_error(
                            stream,
                            request_id,
                            ErrorCode::PlatformPermissionDenied,
                            &reason,
                        );
                        return;
                    }
                }
            }
        };

        let response = handler.handle_request(&peer, req, polkit_action);
        match IpcFrame::response(request_id, response) {
            Ok(resp_frame) => {
                let _ = write_framed_ipc(stream, &resp_frame);
            }
            Err(err) => {
                let _ =
                    Self::send_error(stream, request_id, ErrorCode::IpcInvalid, &err.to_string());
            }
        }
    }

    fn send_error(
        stream: &mut UnixStream,
        request_id: u64,
        code: ErrorCode,
        message: &str,
    ) -> Result<(), CyroWallError> {
        let safe_msg = cyrowall_events::sanitize_untrusted_text(message, 240);
        let frame = IpcFrame::response(
            request_id,
            IpcResponse::Error {
                code: code.as_str().to_owned(),
                message: safe_msg,
            },
        )?;
        write_framed_ipc(stream, &frame)
    }
}

impl Drop for LocalIpcServer {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

/// Local Unix domain socket IPC client used by `cyrowallctl` and `cyrowall-agent`.
#[derive(Debug, Clone)]
pub struct LocalIpcClient {
    socket_path: PathBuf,
    expected_owner_uid: Option<u32>,
    io_timeout: Duration,
}

impl LocalIpcClient {
    pub fn new(socket_path: PathBuf, expected_owner_uid: Option<u32>) -> Self {
        Self {
            socket_path,
            expected_owner_uid,
            io_timeout: DEFAULT_IPC_IO_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Sends one validated v1 request frame and returns the validated v1 response payload.
    pub fn send_request(
        &self,
        request_id: u64,
        request: IpcRequest,
    ) -> Result<IpcResponse, CyroWallError> {
        verify_socket_endpoint(&self.socket_path, self.expected_owner_uid)?;
        let is_privileged = matches!(
            request.privilege_scope(),
            IpcPrivilegeScope::PrivilegedPolkit { .. }
        );
        let read_timeout = if is_privileged {
            self.io_timeout.max(Duration::from_secs(35))
        } else {
            self.io_timeout
        };
        let req_frame = IpcFrame::request(request_id, request)?;
        let mut stream = UnixStream::connect(&self.socket_path)?;
        stream.set_read_timeout(Some(read_timeout))?;
        stream.set_write_timeout(Some(self.io_timeout))?;
        write_framed_ipc(&mut stream, &req_frame)?;
        let resp_frame = read_framed_ipc(&mut stream)?;
        if resp_frame.request_id != 0 && resp_frame.request_id != request_id {
            return Err(CyroWallError::IpcInvalid(
                cyrowall_events::IpcError::ValidationFailed {
                    field: "request_id",
                    reason: "mismatched IPC response request_id",
                },
            ));
        }
        match resp_frame.body {
            IpcBody::Response(resp) => Ok(resp),
            IpcBody::Request(_) => Err(CyroWallError::IpcInvalid(
                cyrowall_events::IpcError::ValidationFailed {
                    field: "body",
                    reason: "expected IPC response frame",
                },
            )),
        }
    }
}
