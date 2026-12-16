//! Linux `pidfd_open(2)` + `pidfd_send_signal(2)` + `/proc` verified process control adapter
//! (`Faz 07`, `ADR-007`, `ADR-010`, `SR-ID-02`, `SR-REC-02`).
//!
//! Safety invariants:
//! - Minimal audited `unsafe` blocks restricted strictly to `SYS_pidfd_open`, `SYS_pidfd_send_signal`,
//!   fallback `kill(2)`, and `geteuid(2)`.
//! - Every raw `pidfd` is wrapped immediately in [`OwnedFd`] so FD leaks are impossible.
//! - Only [`ReversibleSignal::SigStop`] and [`ReversibleSignal::SigCont`] can ever be sent;
//!   `SIGKILL` is structurally absent.
//! - PID reuse race defense: `pidfd_open` is called FIRST, then `/proc/<pid>` (`starttime`, `uid`,
//!   `exe`) is verified BEFORE `pidfd_send_signal`. If the process exited or was replaced, the
//!   mismatch aborts signaling or the kernel returns `ESRCH`.

#![allow(unsafe_code)]

use std::fs;
use std::io;

use cyrowall_core::{
    LiveProcessSnapshot, ProcessControlOps, ProcessState, ReversibleSignal, SignalMechanism,
    SignalOutcome, VerifiedSignalTarget,
};
use cyrowall_events::{MAX_COMM_BYTES, sanitize_untrusted_text};

use crate::attribution::{extract_systemd_unit_from_cgroup, inspect_exe_link_public};

/// Linux kernel `PF_KTHREAD` task flag (`include/linux/sched.h`).
const PF_KTHREAD: u64 = 0x0020_0000;

/// Parsed `/proc/<pid>/stat` fields needed for pre-signal verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLiveProcStat {
    pub comm: String,
    pub state: ProcessState,
    pub ppid: u32,
    pub flags: u64,
    pub start_time_ticks: u64,
}

/// Safely parses `(comm, state, ppid, flags, starttime)` from `/proc/<pid>/stat` even when
/// `comm` contains spaces, parentheses, or control characters (`rfind(')')`).
pub fn parse_live_proc_stat(stat_raw: &str) -> Option<ParsedLiveProcStat> {
    let lparen = stat_raw.find('(')?;
    let rparen = stat_raw.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = sanitize_untrusted_text(&stat_raw[lparen + 1..rparen], MAX_COMM_BYTES);
    let rest = stat_raw.get(rparen + 2..)?;
    let mut fields = rest.split_whitespace();
    let state_char = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    // Fields after ") ": 0=state(3), 1=ppid(4), 2=pgrp(5), 3=session(6), 4=tty(7), 5=tpgid(8), 6=flags(9)
    let flags = fields.nth(4)?.parse::<u64>().ok()?;
    // Skip indices 7..=18 (12 fields) to reach index 19 = field 22 (starttime).
    let start_time_ticks = fields.nth(12)?.parse::<u64>().ok()?;
    Some(ParsedLiveProcStat {
        comm,
        state: ProcessState::from_proc_char(state_char),
        ppid,
        flags,
        start_time_ticks,
    })
}

/// Parsed `/proc/<pid>/status` fields needed for stop-ownership and kthread checks (`SR-REC-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedLiveProcStatus {
    pub state: ProcessState,
    pub tracer_pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_kthread_field: bool,
}

/// Safely parses `State:`, `TracerPid:`, `Uid:`, `Gid:`, and `Kthread:` from `/proc/<pid>/status`.
pub fn parse_live_proc_status(status_raw: &str) -> Option<ParsedLiveProcStatus> {
    let mut state: Option<ProcessState> = None;
    let mut tracer_pid: u32 = 0;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut is_kthread_field = false;

    for line in status_raw.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            if let Some(ch) = rest.trim().chars().next() {
                state = Some(ProcessState::from_proc_char(ch));
            }
        } else if let Some(rest) = line.strip_prefix("TracerPid:") {
            if let Ok(parsed) = rest.trim().parse::<u32>() {
                tracer_pid = parsed;
            }
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            gid = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Kthread:") {
            is_kthread_field = rest.trim() == "1";
        }
    }

    Some(ParsedLiveProcStatus {
        state: state?,
        tracer_pid,
        uid: uid?,
        gid: gid?,
        is_kthread_field,
    })
}

/// Real Linux `pidfd_open(2)` + `pidfd_send_signal(2)` + `/proc` process control adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxProcessControlOps {
    /// When `true`, skips `pidfd_open` and exercises the documented `FallbackKillVerified` path
    /// (for deterministic fallback testing on modern kernels).
    force_kill_fallback: bool,
}

impl LinuxProcessControlOps {
    pub const fn new() -> Self {
        Self {
            force_kill_fallback: false,
        }
    }

    /// Creates an adapter that exercises the documented `FallbackKillVerified` path (`Faz 02` fallback).
    pub const fn with_forced_fallback() -> Self {
        Self {
            force_kill_fallback: true,
        }
    }

    /// Probes whether the running Linux kernel supports `pidfd_open(2)` on the current process.
    #[cfg(target_os = "linux")]
    pub fn probe_pidfd_runtime() -> bool {
        use std::os::fd::FromRawFd;

        let self_pid = std::process::id() as libc::pid_t;
        // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int)` and returns an fd or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, self_pid, 0u32) };
        if fd >= 0 {
            // SAFETY: `fd` is a newly created valid file descriptor; wrap immediately to close.
            let _owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) };
            true
        } else {
            false
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn probe_pidfd_runtime() -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
fn open_pidfd(pid: u32) -> Result<std::os::fd::OwnedFd, io::Error> {
    use std::os::fd::FromRawFd;

    let Ok(raw_pid) = i32::try_from(pid) else {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    };
    if raw_pid <= 1 {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    // SAFETY: `SYS_pidfd_open` accepts `(pid_t, unsigned int)` and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw_pid, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly allocated kernel descriptor; RAII-closed via `OwnedFd`.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as libc::c_int) })
}

#[cfg(target_os = "linux")]
fn send_signal_via_pidfd(
    pidfd: &std::os::fd::OwnedFd,
    signal: ReversibleSignal,
) -> Result<(), io::Error> {
    use std::os::fd::AsRawFd;

    let sig = match signal {
        ReversibleSignal::SigStop => libc::SIGSTOP,
        ReversibleSignal::SigCont => libc::SIGCONT,
    };
    // SAFETY: `pidfd` is an owned valid pidfd, `sig` is strictly `SIGSTOP` or `SIGCONT`,
    // `info` is NULL (valid per `pidfd_send_signal(2)`), and `flags` is 0.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn send_signal_via_fallback_kill(pid: u32, signal: ReversibleSignal) -> Result<(), io::Error> {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    };
    if raw_pid <= 1 {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    let sig = match signal {
        ReversibleSignal::SigStop => libc::SIGSTOP,
        ReversibleSignal::SigCont => libc::SIGCONT,
    };
    // SAFETY: `raw_pid > 1` verified immediately beforehand; `sig` is strictly `SIGSTOP`/`SIGCONT`.
    let ret = unsafe { libc::kill(raw_pid, sig) };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
fn map_os_signal_error(err: io::Error) -> SignalOutcome {
    match err.raw_os_error() {
        Some(libc::ESRCH) => SignalOutcome::ProcessExited,
        Some(libc::EPERM) | Some(libc::EACCES) => SignalOutcome::PermissionDenied {
            detail: err.to_string(),
        },
        _ => SignalOutcome::Failed {
            detail: err.to_string(),
        },
    }
}

impl ProcessControlOps for LinuxProcessControlOps {
    fn inspect_live(&self, pid: u32) -> Option<LiveProcessSnapshot> {
        if pid == 0 {
            return None;
        }
        let proc_dir = format!("/proc/{pid}");
        let stat_raw = fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
        let parsed_stat = parse_live_proc_stat(&stat_raw)?;

        let status_raw = fs::read_to_string(format!("{proc_dir}/status")).ok()?;
        let parsed_status = parse_live_proc_status(&status_raw)?;

        let (exe_path_opt, exe_deleted, exe_memfd) =
            inspect_exe_link_public(&format!("{proc_dir}/exe"));

        let cgroup_raw = fs::read_to_string(format!("{proc_dir}/cgroup")).ok();
        let cgroup_path = cgroup_raw
            .as_deref()
            .and_then(|s| s.lines().next())
            .map(|l| sanitize_untrusted_text(l.trim(), 256));
        let systemd_unit = cgroup_raw
            .as_deref()
            .and_then(extract_systemd_unit_from_cgroup);

        let is_kthread = parsed_status.is_kthread_field
            || (parsed_stat.flags & PF_KTHREAD) != 0
            || pid == 2
            || (parsed_stat.ppid == 2 && exe_path_opt.is_none());

        Some(LiveProcessSnapshot {
            pid,
            uid: parsed_status.uid,
            gid: parsed_status.gid,
            ppid: parsed_stat.ppid,
            start_time_ticks: parsed_stat.start_time_ticks,
            state: parsed_status.state,
            tracer_pid: parsed_status.tracer_pid,
            is_kthread,
            untrusted_comm: parsed_stat.comm,
            exe_path: exe_path_opt,
            exe_deleted,
            exe_memfd,
            exe_sha256: None,
            cgroup_path,
            systemd_unit,
        })
    }

    #[cfg(target_os = "linux")]
    fn send_signal_verified(
        &self,
        target: &VerifiedSignalTarget,
        signal: ReversibleSignal,
    ) -> SignalOutcome {
        if target.pid <= 1 {
            return SignalOutcome::PermissionDenied {
                detail: "refusing to signal PID <= 1".to_owned(),
            };
        }

        if !self.force_kill_fallback {
            match open_pidfd(target.pid) {
                Ok(pidfd) => {
                    // Race defense: re-verify `/proc/<pid>` AFTER opening `pidfd`!
                    // If the PID was reused before `pidfd_open`, `matches_snapshot` rejects it.
                    // If the process exits after this check, `pidfd_send_signal` returns `ESRCH`.
                    let Some(live) = self.inspect_live(target.pid) else {
                        return SignalOutcome::ProcessExited;
                    };
                    if live.is_kthread {
                        return SignalOutcome::PermissionDenied {
                            detail: "refusing to signal kernel thread".to_owned(),
                        };
                    }
                    if let Err(reason) = target.matches_snapshot(&live) {
                        return SignalOutcome::IdentityMismatch { reason };
                    }
                    return match send_signal_via_pidfd(&pidfd, signal) {
                        Ok(()) => SignalOutcome::Delivered {
                            mechanism: SignalMechanism::PidfdSendSignal,
                        },
                        Err(err) => map_os_signal_error(err),
                    };
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOSYS) => {
                    // Kernel lacks `pidfd_open`; fall through to documented verified fallback.
                }
                Err(err) => return map_os_signal_error(err),
            }
        }

        // Documented fallback path (`FallbackKillVerified`, Faz 02 / ADR-007):
        // Double-verify `/proc/<pid>` immediately before `kill(2)`.
        let Some(live) = self.inspect_live(target.pid) else {
            return SignalOutcome::ProcessExited;
        };
        if live.is_kthread {
            return SignalOutcome::PermissionDenied {
                detail: "refusing to signal kernel thread".to_owned(),
            };
        }
        if let Err(reason) = target.matches_snapshot(&live) {
            return SignalOutcome::IdentityMismatch { reason };
        }
        match send_signal_via_fallback_kill(target.pid, signal) {
            Ok(()) => SignalOutcome::Delivered {
                mechanism: SignalMechanism::FallbackKillVerified,
            },
            Err(err) => map_os_signal_error(err),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn send_signal_verified(
        &self,
        _target: &VerifiedSignalTarget,
        _signal: ReversibleSignal,
    ) -> SignalOutcome {
        SignalOutcome::Failed {
            detail: "Linux process signaling is unavailable on this OS".to_owned(),
        }
    }

    fn pidfd_supported(&self) -> bool {
        !self.force_kill_fallback && Self::probe_pidfd_runtime()
    }

    #[cfg(target_os = "linux")]
    fn current_euid(&self) -> u32 {
        // SAFETY: `geteuid(2)` is always safe and cannot fail.
        unsafe { libc::geteuid() }
    }

    #[cfg(not(target_os = "linux"))]
    fn current_euid(&self) -> u32 {
        u32::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_flags_and_spaces_in_comm() {
        let stat = "4321 (bad (proc) name) T 1000 4321 1000 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 987654 0 0";
        let parsed = parse_live_proc_stat(stat).expect("parse stat");
        assert_eq!(parsed.comm, "bad (proc) name");
        assert_eq!(parsed.state, ProcessState::Stopped);
        assert_eq!(parsed.ppid, 1000);
        assert_eq!(parsed.flags, 4_194_304);
        assert_eq!(parsed.start_time_ticks, 987_654);
    }

    #[test]
    fn parses_proc_status_state_tracer_uid_and_kthread() {
        let status = "\
Name:\tworker
State:\tt (tracing stop)
Tgid:\t4321
Pid:\t4321
PPid:\t1000
TracerPid:\t9999
Uid:\t1000\t1000\t1000\t1000
Gid:\t1000\t1000\t1000\t1000
Kthread:\t0
";
        let parsed = parse_live_proc_status(status).expect("parse status");
        assert_eq!(parsed.state, ProcessState::TracingStop);
        assert_eq!(parsed.tracer_pid, 9999);
        assert_eq!(parsed.uid, 1000);
        assert_eq!(parsed.gid, 1000);
        assert!(!parsed.is_kthread_field);
    }

    #[test]
    fn inspects_current_process_and_probes_pidfd() {
        let ops = LinuxProcessControlOps::new();
        let pid = std::process::id();
        let snap = ops.inspect_live(pid).expect("inspect self");
        assert_eq!(snap.pid, pid);
        assert!(!snap.is_kthread);
        assert!(snap.start_time_ticks > 0);
        assert!(snap.exe_path.is_some());
        assert_eq!(snap.tracer_pid, 0);
        // Linux 5.3+ supports pidfd_open
        assert!(ops.pidfd_supported());
    }
}
