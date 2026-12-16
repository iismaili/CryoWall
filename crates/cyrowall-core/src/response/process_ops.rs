//! Abstract process inspection and verified signaling interface (`SR-ID-02`, `ADR-007`, `ADR-010`).
//!
//! `cyrowall-core` stays strictly `#![forbid(unsafe_code)]`; concrete Linux `pidfd_open(2)` +
//! `pidfd_send_signal(2)` and `/proc` inspection live in `cyrowall-platform`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Reversible process control signals permitted in CyroWall MVP (`README.md` §4 #4, #6).
///
/// `SIGKILL` and `SIGTERM` are intentionally absent from this enum so the type system makes
/// accidental process termination structurally impossible in MVP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReversibleSignal {
    SigStop,
    SigCont,
}

impl ReversibleSignal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SigStop => "SIGSTOP",
            Self::SigCont => "SIGCONT",
        }
    }
}

/// Kernel mechanism used to deliver a verified signal (`ADR-007`, Faz 02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalMechanism {
    /// Preferred Linux 5.3+ `pidfd_open` + post-open `/proc` verification + `pidfd_send_signal`.
    PidfdSendSignal,
    /// Documented fallback when `pidfd_open` is unavailable (`ENOSYS`): double-verified `/proc` + `kill(2)`.
    FallbackKillVerified,
}

/// Process execution state parsed from `/proc/<pid>/status` (`State:` line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    /// `R` — Running or runnable.
    Running,
    /// `S` — Interruptible sleep.
    Sleeping,
    /// `D` — Uninterruptible disk sleep.
    DiskSleep,
    /// `T` — Stopped by job control / `SIGSTOP`.
    Stopped,
    /// `t` — Tracing stop (debugger such as `gdb`/`strace`).
    TracingStop,
    /// `Z` — Zombie (terminated, awaiting parent reap).
    Zombie,
    /// `X` / `x` — Dead.
    Dead,
    /// Any other Linux state character (e.g. `I` idle kernel thread).
    Other(char),
}

impl ProcessState {
    /// Parses the leading state code character from `/proc/<pid>/status` `State:` field.
    pub fn from_proc_char(c: char) -> Self {
        match c {
            'R' => Self::Running,
            'S' => Self::Sleeping,
            'D' => Self::DiskSleep,
            'T' => Self::Stopped,
            't' => Self::TracingStop,
            'Z' => Self::Zombie,
            'X' | 'x' => Self::Dead,
            other => Self::Other(other),
        }
    }

    /// Returns true if the process is currently stopped (`T`) or tracing-stopped (`t`).
    pub const fn is_stopped_or_traced(self) -> bool {
        matches!(self, Self::Stopped | Self::TracingStop)
    }

    /// Returns true if the process is actively running or runnable/sleeping (i.e. NOT stopped or dead).
    pub const fn is_active_execution(self) -> bool {
        matches!(self, Self::Running | Self::Sleeping | Self::DiskSleep)
    }

    /// Returns true if the process has terminated (`Z` or `X`).
    pub const fn is_exited(self) -> bool {
        matches!(self, Self::Zombie | Self::Dead)
    }
}

/// Live process identity and state snapshot collected directly from `/proc/<pid>` right before
/// signaling, during evasion polling, or during `Resume` / `emergency-status` (`SR-ID-02`, `SR-REC-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveProcessSnapshot {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub ppid: u32,
    pub start_time_ticks: u64,
    pub state: ProcessState,
    /// Non-zero when attached to a ptrace debugger (`gdb`, `strace`, etc.; `SR-REC-02`).
    pub tracer_pid: u32,
    /// True for kernel threads (`PF_KTHREAD` / empty exe with `ppid == 2` or `pid == 2`).
    pub is_kthread: bool,
    /// Untrusted `/proc/<pid>/stat` `comm` (never used alone for allowlisting).
    pub untrusted_comm: String,
    /// Resolved executable path from `/proc/<pid>/exe` (if readable).
    pub exe_path: Option<PathBuf>,
    pub exe_deleted: bool,
    pub exe_memfd: bool,
    /// Optional verified SHA-256 digest of the on-disk executable.
    pub exe_sha256: Option<String>,
    /// Cgroup v2 path if readable (e.g. `0::/user.slice/user-1000.slice/...`).
    pub cgroup_path: Option<String>,
    /// Extracted systemd unit name if present (e.g. `user@1000.service`, `plasma-plasmashell.service`).
    pub systemd_unit: Option<String>,
}

/// Verified target identity passed to `ProcessControlOps::send_signal_verified` (`SR-ID-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignalTarget {
    pub pid: u32,
    pub uid: u32,
    pub start_time_ticks: u64,
    pub exe_path: Option<PathBuf>,
    pub exe_deleted: bool,
    pub exe_memfd: bool,
}

impl VerifiedSignalTarget {
    /// Checks whether a live `/proc` snapshot still matches this target's immutable identity.
    pub fn matches_snapshot(&self, live: &LiveProcessSnapshot) -> Result<(), String> {
        if live.pid != self.pid {
            return Err(format!(
                "pid mismatch (expected {}, observed {})",
                self.pid, live.pid
            ));
        }
        if live.start_time_ticks != self.start_time_ticks {
            return Err(format!(
                "PID reuse detected: start_time_ticks mismatch (expected {}, observed {})",
                self.start_time_ticks, live.start_time_ticks
            ));
        }
        if live.uid != self.uid {
            return Err(format!(
                "uid mismatch (expected {}, observed {})",
                self.uid, live.uid
            ));
        }
        if self.exe_path != live.exe_path {
            return Err(format!(
                "executable identity changed (expected {:?}, observed {:?})",
                self.exe_path, live.exe_path
            ));
        }
        if self.exe_deleted != live.exe_deleted || self.exe_memfd != live.exe_memfd {
            return Err("executable deleted/memfd status changed".to_owned());
        }
        Ok(())
    }
}

/// Outcome of a verified signal attempt (`SIGSTOP` or `SIGCONT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SignalOutcome {
    /// Signal delivered via `pidfd_send_signal` or verified fallback.
    Delivered { mechanism: SignalMechanism },
    /// Process exited before or during signaling (`ESRCH`).
    ProcessExited,
    /// Kernel denied signaling (`EPERM` / `EACCES`).
    PermissionDenied { detail: String },
    /// Identity verification failed right before signal delivery (PID reuse / execve race).
    IdentityMismatch { reason: String },
    /// Other OS failure (explicitly logged, never silent).
    Failed { detail: String },
}

impl SignalOutcome {
    pub const fn is_delivered(&self) -> bool {
        matches!(self, Self::Delivered { .. })
    }
}

/// Stop-ownership verification result computed before any `SIGCONT` (`ADR-007`, `SR-REC-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ownership", rename_all = "snake_case")]
pub enum StopOwnership {
    /// Verified CyroWall incident record, matching live identity, `State == T`, `TracerPid == 0`,
    /// and no pre-existing stop ambiguity.
    #[serde(rename = "cyrowall_owned")]
    CyroWallOwned,
    /// Process is not an open CyroWall-suspended incident (e.g. manual `Ctrl+Z` or unknown PID).
    #[serde(rename = "not_cyrowall_owned")]
    NotCyroWallOwned { reason: String },
    /// Process matches a CyroWall incident, but external stop ownership is plausible
    /// (`TracerPid != 0`, `State == t`, pre-existing stop before CyroWall acted, or crash-uncertain WAL).
    /// Requires explicit warning and double user confirmation before `SIGCONT`.
    Ambiguous { reasons: Vec<String> },
    /// Process is no longer alive (exited or zombie); `SIGCONT` is unnecessary/refused.
    ProcessExited,
    /// Live process at this PID has a different `start_time_ticks`, `uid`, or `exe` (PID reuse).
    /// `SIGCONT` is strictly refused.
    IdentityMismatch { reason: String },
    /// Process matches identity but is currently NOT stopped (already running — e.g. self-`SIGCONT`).
    NotStopped { current_state: ProcessState },
}

/// Platform abstraction for live process inspection and race-safe verified signaling.
pub trait ProcessControlOps: Send + Sync {
    /// Inspects live process metadata from `/proc/<pid>`. Returns `None` if process does not exist.
    fn inspect_live(&self, pid: u32) -> Option<LiveProcessSnapshot>;

    /// Sends a reversible signal (`SIGSTOP` or `SIGCONT`) ONLY after verifying `target` identity
    /// against an opened `pidfd` (or verified fallback when `pidfd_open` returns `ENOSYS`).
    fn send_signal_verified(
        &self,
        target: &VerifiedSignalTarget,
        signal: ReversibleSignal,
    ) -> SignalOutcome;

    /// Returns whether the current OS runtime supports `pidfd_open(2)` + `pidfd_send_signal(2)`.
    fn pidfd_supported(&self) -> bool;

    /// Returns the effective UID of the calling process (used for privilege boundary checks).
    fn current_euid(&self) -> u32;
}
