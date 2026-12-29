//! Minimal audited Linux `fanotify` syscall wrapper (`ADR-001`, `ADR-004`, `ADR-008`).
//!
//! This is the ONLY file in the workspace that uses `unsafe` FFI calls. Every raw kernel
//! descriptor (`fanotify_fd`, `meta.fd`, `pidfd`) is wrapped immediately in [`OwnedFd`] so
//! descriptor leaks are structurally impossible on every error or early-return branch.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use cyrowall_core::CyroWallError;

use super::parser::{
    FAN_ACCESS, FAN_CLOSE_WRITE, FAN_DELETE_SELF, FAN_MODIFY, FAN_MOVE_SELF, MAX_FILE_HANDLE_BYTES,
    ParseBatchResult, ParsedFanotifyRecord, ParsedFidInfo, ParsedPidfd, parse_event_buffer,
    sanitize_notify_mask,
};

/// 8-byte aligned reusable read buffer allocated once per observer (`performance.md`).
#[derive(Debug)]
pub struct AlignedEventBuffer {
    words: Vec<u64>,
}

impl AlignedEventBuffer {
    /// Allocates a single reusable 8-byte aligned buffer of at least `byte_len` bytes.
    pub fn with_byte_capacity(byte_len: usize) -> Self {
        let clamped = byte_len.clamp(4096, 65_536);
        let word_count = clamped.div_ceil(8);
        Self {
            words: vec![0u64; word_count],
        }
    }

    pub fn byte_capacity(&self) -> usize {
        self.words.len() * 8
    }

    fn as_mut_ptr_and_len(&mut self) -> (*mut libc::c_void, usize) {
        (
            self.words.as_mut_ptr().cast::<libc::c_void>(),
            self.byte_capacity(),
        )
    }

    fn as_bytes(&self, len: usize) -> &[u8] {
        let clamped = len.min(self.byte_capacity());
        // SAFETY: `self.words` is initialized, contiguous, and valid for `self.byte_capacity()` bytes.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), clamped) }
    }
}

/// Owned `fanotify` record whose kernel descriptors (`event_fd`, `pidfd`) are RAII-closed on drop.
#[derive(Debug)]
pub struct OwnedFanotifyRecord {
    pub mask: u64,
    pub pid: i32,
    pub event_fd: Option<OwnedFd>,
    pub pidfd: Option<OwnedFd>,
    pub pidfd_exited_or_failed: bool,
    pub fid_info: Option<ParsedFidInfo>,
    pub fs_error: Option<(i32, u32)>,
}

/// Owned batch returned from a single non-blocking `read(fan_fd, ...)` call.
#[derive(Debug)]
pub struct OwnedEventBatch {
    pub records: Vec<OwnedFanotifyRecord>,
    pub parse_errors: usize,
    pub bytes_read: usize,
}

/// Result of probing Linux `fanotify` runtime flags without modifying system state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FanotifySysProbe {
    pub notif_dfid_name_ok: bool,
    pub report_pidfd_ok: bool,
    pub permission_class_ok: bool,
}

/// Non-invasive runtime probe of supported `fanotify_init` flag combinations.
pub fn probe_fanotify_init_flags() -> FanotifySysProbe {
    let probe_one = |flags: libc::c_uint| -> bool {
        let ev_flags = (libc::O_RDONLY | libc::O_CLOEXEC) as libc::c_uint;
        // SAFETY: `fanotify_init` takes integer flags only and returns an fd or -1.
        let fd = unsafe { libc::fanotify_init(flags, ev_flags) };
        if fd >= 0 {
            // SAFETY: `fd` is a newly created valid file descriptor; wrap immediately to close.
            let _owned = unsafe { OwnedFd::from_raw_fd(fd) };
            true
        } else {
            false
        }
    };

    let base = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
    let notif_dfid_name_ok = probe_one(base | libc::FAN_REPORT_DFID_NAME);
    let report_pidfd_ok = probe_one(base | libc::FAN_REPORT_DFID_NAME | libc::FAN_REPORT_PIDFD);
    let permission_class_ok =
        probe_one(libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK);

    FanotifySysProbe {
        notif_dfid_name_ok,
        report_pidfd_ok,
        permission_class_ok,
    }
}

/// Result of initializing a strictly non-blocking notification `fanotify` group (`FAN_CLASS_NOTIF`).
#[derive(Debug)]
pub struct NotifyGroupInit {
    pub fd: OwnedFd,
    pub pidfd_enabled: bool,
    pub dfid_name_enabled: bool,
}

/// Initializes a `FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK` group (never `FAN_CLASS_CONTENT`
/// and never `FAN_UNLIMITED_QUEUE` per ADR-004 & ADR-008).
pub fn init_notify_group(prefer_pidfd: bool) -> Result<NotifyGroupInit, CyroWallError> {
    let base = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
    let ev_flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_uint;

    let attempts: &[(libc::c_uint, bool, bool)] = if prefer_pidfd {
        &[
            (
                base | libc::FAN_REPORT_DFID_NAME | libc::FAN_REPORT_PIDFD,
                true,
                true,
            ),
            (base | libc::FAN_REPORT_DFID_NAME, false, true),
            (base, false, false),
        ]
    } else {
        &[
            (base | libc::FAN_REPORT_DFID_NAME, false, true),
            (base, false, false),
        ]
    };

    let mut last_err = io::Error::other("fanotify_init failed");
    for &(flags, pidfd_enabled, dfid_name_enabled) in attempts {
        // SAFETY: `fanotify_init` takes integer flags only and returns fd >= 0 or -1 with errno.
        let raw_fd = unsafe { libc::fanotify_init(flags, ev_flags) };
        if raw_fd >= 0 {
            // SAFETY: `raw_fd` is a freshly allocated valid file descriptor owned by this process.
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            return Ok(NotifyGroupInit {
                fd,
                pidfd_enabled,
                dfid_name_enabled,
            });
        }
        let err = io::Error::last_os_error();
        let raw_errno = err.raw_os_error();
        last_err = err;
        // Retry next fallback only on EPERM/EINVAL/ENOSYS; other errors fail immediately.
        if !matches!(raw_errno, Some(libc::EPERM | libc::EINVAL | libc::ENOSYS)) {
            break;
        }
    }

    if last_err.raw_os_error() == Some(libc::EPERM) {
        Err(CyroWallError::PlatformPermissionDenied(format!(
            "fanotify_init(FAN_CLASS_NOTIF) denied: {last_err}"
        )))
    } else {
        Err(CyroWallError::Io(last_err))
    }
}

/// Scope actually installed in the kernel for a protected root mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledMarkScope {
    /// Privileged `FAN_MARK_FILESYSTEM` (covers subdirectories and bind mounts; filtered in user space).
    Filesystem,
    /// Directory-scoped `FAN_MARK_INODE | FAN_MARK_ONLYDIR` (selected explicitly or when
    /// `FAN_MARK_FILESYSTEM` is rejected by a subvolume filesystem such as Fedora Btrfs with `EXDEV`).
    InodeDirectory,
    /// Unprivileged fallback `FAN_MARK_INODE | FAN_MARK_ONLYDIR` after `FAN_MARK_FILESYSTEM` returned `EPERM`.
    InodeDirectoryPrivilegeFallback,
}

/// Installs a strictly notify-only mark on `path` (`FAN_MARK_DONT_FOLLOW` always enforced).
///
/// Strips any permission bits from `mask` before invoking the syscall (`SR-FAIL-01`).
pub fn add_notify_mark(
    fan_fd: &OwnedFd,
    path: &Path,
    prefer_filesystem: bool,
    fs_mask: u64,
    inode_mask: u64,
) -> Result<InstalledMarkScope, CyroWallError> {
    let c_path = path_to_cstring(path)?;
    let safe_fs_mask = sanitize_notify_mask(fs_mask);
    let safe_inode_mask = sanitize_notify_mask(inode_mask);

    let mut privilege_fallback = false;
    if prefer_filesystem {
        let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM | libc::FAN_MARK_DONT_FOLLOW;
        // SAFETY: `fan_fd` is a valid open fanotify descriptor and `c_path` is NUL-terminated.
        let rc = unsafe {
            libc::fanotify_mark(
                fan_fd.as_raw_fd(),
                flags,
                safe_fs_mask,
                libc::AT_FDCWD,
                c_path.as_ptr(),
            )
        };
        if rc == 0 {
            return Ok(InstalledMarkScope::Filesystem);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EPERM) => {
                // On EPERM, fall through explicitly to unprivileged inode directory mark.
                privilege_fallback = true;
            }
            Some(libc::EXDEV | libc::EOPNOTSUPP | libc::ENODEV) => {
                // On Btrfs subvolumes (Fedora default `/home`), Linux forbids `FAN_MARK_FILESYSTEM`
                // with `FAN_REPORT_DFID_NAME` (`EXDEV`). Fall back cleanly to directory-scoped inode marks.
            }
            _ => return Err(CyroWallError::Io(err)),
        }
    }

    let inode_flags = libc::FAN_MARK_ADD | libc::FAN_MARK_ONLYDIR | libc::FAN_MARK_DONT_FOLLOW;
    // SAFETY: `fan_fd` is a valid open fanotify descriptor and `c_path` is NUL-terminated.
    let rc = unsafe {
        libc::fanotify_mark(
            fan_fd.as_raw_fd(),
            inode_flags,
            safe_inode_mask,
            libc::AT_FDCWD,
            c_path.as_ptr(),
        )
    };
    if rc == 0 {
        if privilege_fallback {
            Ok(InstalledMarkScope::InodeDirectoryPrivilegeFallback)
        } else {
            Ok(InstalledMarkScope::InodeDirectory)
        }
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EPERM) {
            Err(CyroWallError::PlatformPermissionDenied(format!(
                "fanotify_mark failed with EPERM: {err}"
            )))
        } else {
            Err(CyroWallError::Io(err))
        }
    }
}

/// Kernel ignore-mark variant successfully applied for an excluded path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstalledIgnoreMode {
    /// Modern Linux 6.0+ `FAN_MARK_IGNORE_SURV` (survives modify, supports directory events).
    FanMarkIgnoreSurv,
    /// Legacy `FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY`.
    LegacyIgnoredMask,
    /// Path does not exist or kernel rejected ignore mark; enforced in user-space scope filter only.
    UserspaceOnly,
}

/// Applies an ignore mark on an excluded path (`FAN_MARK_IGNORE_SURV` -> legacy fallback -> userspace).
pub fn add_ignore_mark(fan_fd: &OwnedFd, path: &Path, mask: u64) -> InstalledIgnoreMode {
    if !path.exists() {
        return InstalledIgnoreMode::UserspaceOnly;
    }
    let Ok(c_path) = path_to_cstring(path) else {
        return InstalledIgnoreMode::UserspaceOnly;
    };
    let safe_mask = sanitize_notify_mask(mask);

    // 1. Prefer modern FAN_MARK_IGNORE_SURV (Linux 6.0+)
    let modern_flags = libc::FAN_MARK_ADD | libc::FAN_MARK_IGNORE_SURV | libc::FAN_MARK_DONT_FOLLOW;
    // SAFETY: `fan_fd` is valid and `c_path` is NUL-terminated.
    let rc = unsafe {
        libc::fanotify_mark(
            fan_fd.as_raw_fd(),
            modern_flags,
            safe_mask,
            libc::AT_FDCWD,
            c_path.as_ptr(),
        )
    };
    if rc == 0 {
        return InstalledIgnoreMode::FanMarkIgnoreSurv;
    }

    // 2. Fallback to legacy FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY
    let legacy_flags = libc::FAN_MARK_ADD
        | libc::FAN_MARK_IGNORED_MASK
        | libc::FAN_MARK_IGNORED_SURV_MODIFY
        | libc::FAN_MARK_DONT_FOLLOW;
    // SAFETY: `fan_fd` is valid and `c_path` is NUL-terminated.
    let rc_legacy = unsafe {
        libc::fanotify_mark(
            fan_fd.as_raw_fd(),
            legacy_flags,
            safe_mask,
            libc::AT_FDCWD,
            c_path.as_ptr(),
        )
    };
    if rc_legacy == 0 {
        InstalledIgnoreMode::LegacyIgnoredMask
    } else {
        InstalledIgnoreMode::UserspaceOnly
    }
}

/// Polls (optionally up to `timeout_ms`) and drains one batch from `fan_fd` into the reusable
/// aligned buffer, immediately wrapping EVERY returned kernel fd/pidfd into [`OwnedFd`].
pub fn poll_and_read_batch(
    fan_fd: &OwnedFd,
    buffer: &mut AlignedEventBuffer,
    timeout_ms: i32,
) -> Result<Option<OwnedEventBatch>, CyroWallError> {
    if timeout_ms > 0 {
        let mut pfd = libc::pollfd {
            fd: fan_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd` struct.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready == 0 {
            return Ok(None);
        }
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(None);
            }
            return Err(CyroWallError::Io(err));
        }
    }

    let (ptr, cap) = buffer.as_mut_ptr_and_len();
    // SAFETY: `ptr` points to a valid writable aligned buffer of `cap` bytes.
    let n = unsafe { libc::read(fan_fd.as_raw_fd(), ptr, cap) };
    if n < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) {
            return Ok(None);
        }
        return Err(CyroWallError::Io(err));
    }
    if n == 0 {
        return Ok(None);
    }

    let bytes_read = n as usize;
    let parsed: ParseBatchResult = parse_event_buffer(buffer.as_bytes(bytes_read));
    let records = parsed
        .records
        .into_iter()
        .map(wrap_record_fds_raii)
        .collect();

    Ok(Some(OwnedEventBatch {
        records,
        parse_errors: parsed.parse_errors,
        bytes_read,
    }))
}

/// Immediately wraps every kernel-allocated descriptor in `ParsedFanotifyRecord` into `OwnedFd`.
fn wrap_record_fds_raii(rec: ParsedFanotifyRecord) -> OwnedFanotifyRecord {
    let event_fd = if rec.raw_fd >= 0 {
        // SAFETY: Kernel fanotify `read()` transferred ownership of `rec.raw_fd` to this process.
        Some(unsafe { OwnedFd::from_raw_fd(rec.raw_fd) })
    } else {
        None
    };

    let (pidfd, pidfd_exited_or_failed) = match rec.pidfd {
        Some(ParsedPidfd::Fd(pfd)) if pfd >= 0 => {
            // SAFETY: Kernel `FAN_REPORT_PIDFD` transferred ownership of `pfd` to this process.
            (Some(unsafe { OwnedFd::from_raw_fd(pfd) }), false)
        }
        Some(ParsedPidfd::ProcessExited | ParsedPidfd::AllocationFailed) => (None, true),
        _ => (None, false),
    };

    OwnedFanotifyRecord {
        mask: rec.mask,
        pid: rec.pid,
        event_fd,
        pidfd,
        pidfd_exited_or_failed,
        fid_info: rec.fid_info,
        fs_error: rec.fs_error,
    }
}

/// Captures an opaque kernel file handle `(handle_type, handle_bytes)` for a directory via
/// unprivileged `name_to_handle_at(2)` so `FAN_EVENT_INFO_TYPE_DFID_NAME` events can be matched
/// to their exact canonical directory in O(1) without calling privileged `open_by_handle_at`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirHandleKey {
    pub handle_type: i32,
    pub handle_bytes: Vec<u8>,
}

pub fn capture_dir_handle(path: &Path) -> Option<DirHandleKey> {
    let (_, handle_type, handle_bytes) = capture_file_handle_with_mount(path)?;
    Some(DirHandleKey {
        handle_type,
        handle_bytes,
    })
}

/// Captures `(mount_id, handle_type, handle_bytes)` via `name_to_handle_at(2)` without
/// following symlinks (`flags = 0`). Used for multi-factor canary file identity (`ADR-005`).
pub fn capture_file_handle_with_mount(path: &Path) -> Option<(i32, i32, Vec<u8>)> {
    let c_path = path_to_cstring(path).ok()?;
    // Allocate a zeroed aligned buffer large enough for header (8 bytes) + MAX_FILE_HANDLE_BYTES (128).
    #[repr(C)]
    struct HandleStorage {
        header: libc::file_handle,
        data: [u8; MAX_FILE_HANDLE_BYTES],
    }

    let mut storage = HandleStorage {
        header: libc::file_handle {
            handle_bytes: MAX_FILE_HANDLE_BYTES as libc::c_uint,
            handle_type: 0,
            f_handle: [],
        },
        data: [0u8; MAX_FILE_HANDLE_BYTES],
    };
    let mut mount_id: libc::c_int = 0;

    // SAFETY: `storage` is properly laid out as `struct file_handle` followed by 128 bytes;
    // `c_path` is NUL-terminated. `flags = 0` refuses to follow symlinks.
    let rc = unsafe {
        libc::name_to_handle_at(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            std::ptr::addr_of_mut!(storage.header),
            &mut mount_id,
            0,
        )
    };
    if rc != 0 {
        return None;
    }

    let len = (storage.header.handle_bytes as usize).min(MAX_FILE_HANDLE_BYTES);
    Some((
        mount_id,
        storage.header.handle_type,
        storage.data[..len].to_vec(),
    ))
}

/// Installs a targeted notify-only inode mark on a single canary file (`FAN_MARK_DONT_FOLLOW`).
///
/// Only adds `FAN_ACCESS` when `monitor_reads == true` (`SR-CAN-02`: read monitoring is opt-in
/// and strictly scoped to individual canary inodes, never directory-wide).
/// Returns `Ok(true)` if the kernel accepted the mark, or `Ok(false)` on graceful fallback.
pub fn add_canary_inode_mark(
    fan_fd: &OwnedFd,
    canary_path: &Path,
    monitor_reads: bool,
) -> Result<bool, CyroWallError> {
    let c_path = path_to_cstring(canary_path)?;
    let mut mask = FAN_MODIFY | FAN_CLOSE_WRITE | FAN_DELETE_SELF | FAN_MOVE_SELF;
    if monitor_reads {
        mask |= FAN_ACCESS;
    }
    let safe_mask = sanitize_notify_mask(mask);
    let flags = libc::FAN_MARK_ADD | libc::FAN_MARK_DONT_FOLLOW;

    // SAFETY: `fan_fd` is a valid open fanotify descriptor and `c_path` is NUL-terminated.
    let rc = unsafe {
        libc::fanotify_mark(
            fan_fd.as_raw_fd(),
            flags,
            safe_mask,
            libc::AT_FDCWD,
            c_path.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EPERM | libc::EINVAL | libc::ENOENT | libc::EXDEV | libc::EOPNOTSUPP)
        ) {
            Ok(false)
        } else {
            Err(CyroWallError::Io(err))
        }
    }
}

/// Reads `(st_dev, st_ino)` for an open event file descriptor without reading file contents.
pub fn fstat_event_fd(fd: &OwnedFd) -> Option<(u64, u64)> {
    // SAFETY: `libc::stat` is a plain C struct safe to zero-initialize before `fstat`.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open file descriptor and `st` is writable.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), &mut st) };
    if rc == 0 {
        Some((st.st_dev, st.st_ino))
    } else {
        None
    }
}

/// Resolves the untrusted kernel path of an open event fd via `/proc/self/fd/<fd>` readlink.
pub fn readlink_event_fd(fd: &OwnedFd) -> Option<Vec<u8>> {
    let link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    std::fs::read_link(link)
        .ok()
        .map(|p| p.as_os_str().as_bytes().to_vec())
}

/// Writes a synchronous permission decision (`FAN_ALLOW` or `FAN_DENY`) for an opt-in
/// `FAN_CLASS_CONTENT` group (`ADR-008`).
pub fn write_permission_response(
    fan_fd: &OwnedFd,
    event_fd: &OwnedFd,
    allow: bool,
) -> Result<(), CyroWallError> {
    let resp = libc::fanotify_response {
        fd: event_fd.as_raw_fd(),
        response: if allow {
            libc::FAN_ALLOW
        } else {
            libc::FAN_DENY
        },
    };
    // SAFETY: `resp` is a plain `#[repr(C)]` struct of size `size_of::<fanotify_response>()`.
    let written = unsafe {
        libc::write(
            fan_fd.as_raw_fd(),
            std::ptr::addr_of!(resp).cast::<libc::c_void>(),
            std::mem::size_of::<libc::fanotify_response>(),
        )
    };
    if written as usize == std::mem::size_of::<libc::fanotify_response>() {
        Ok(())
    } else {
        Err(CyroWallError::Io(io::Error::last_os_error()))
    }
}

fn path_to_cstring(path: &Path) -> Result<CString, CyroWallError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        CyroWallError::ConfigSafetyViolation(
            "filesystem path contains embedded NUL byte".to_owned(),
        )
    })
}
