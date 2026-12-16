//! Immutable critical-process protection and verified executable allowlist (`SR-RESP-02`, `SR-ATTR-01`, `SR-ATTR-03`).
//!
//! Critical system processes, kernel threads, CyroWall components, systemd user session services,
//! display managers, and core desktop shells can NEVER be suspended automatically.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canary::SelfProcessIdentity;
use crate::detection::config::is_interpreter_basename;
use crate::response::config::AllowlistEntry;
use crate::response::process_ops::LiveProcessSnapshot;

/// Reason a process is protected from automated suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protection_kind", rename_all = "snake_case")]
pub enum ProtectionReason {
    /// PID 0 or PID 1 (`init` / `systemd`).
    PidOneOrZero,
    /// Kernel thread (`PF_KTHREAD`, `pid == 2`, or `ppid == 2` with no user-space exe).
    KernelThread,
    /// CyroWall's own daemon, session agent, or CLI binary.
    CyroWallComponent { component: String },
    /// Core OS init/systemd/D-Bus/polkit service.
    CriticalSystemService { detail: String },
    /// Display manager or desktop shell (KDE Plasma / GNOME / Wayland compositor / PipeWire).
    DesktopSessionCore { detail: String },
    /// User-configured verified allowlist entry (matched by verified `exe_path` + optional SHA-256).
    UserAllowlist { label: String },
}

/// Verified basenames of immutable critical system services (matched against resolved `exe_path`,
/// NEVER against untrusted `comm` alone unless `exe_path` is unavailable and systemd unit confirms).
const CRITICAL_SYSTEM_EXE_BASENAMES: &[&str] = &[
    "systemd",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "systemd-resolved",
    "systemd-oomd",
    "dbus-broker",
    "dbus-broker-launch",
    "dbus-daemon",
    "polkitd",
    "auditd",
    "sshd",
];

/// Verified basenames of display manager and core desktop session processes (`SR-RESP-02`).
const DESKTOP_SESSION_EXE_BASENAMES: &[&str] = &[
    "sddm",
    "sddm-helper",
    "gdm",
    "gdm-session-worker",
    "lightdm",
    "kwin_wayland",
    "kwin_wayland_wrapper",
    "kwin_x11",
    "plasmashell",
    "ksmserver",
    "kded6",
    "kded5",
    "startplasma-wayland",
    "startplasma-x11",
    "Xwayland",
    "Xorg",
    "gnome-shell",
    "gnome-session-binary",
    "mutter",
    "sway",
    "Hyprland",
    "pipewire",
    "wireplumber",
];

/// Verified basenames of CyroWall's own components (`SR-RESP-02`).
const CYROWALL_COMPONENT_BASENAMES: &[&str] = &["cyrowalld", "cyrowall-agent", "cyrowallctl"];

/// Trusted system binary prefixes where immutable OS/desktop services reside.
const TRUSTED_SYSTEM_PREFIXES: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/bin/",
    "/sbin/",
];

/// Checks whether a live process is protected by immutable critical-process rules or a verified
/// user allowlist entry.
///
/// Safety invariants:
/// - Never trusts untrusted `comm` alone (`SR-ATTR-01`): an attacker running `/tmp/plasmashell`
///   or spoofing `comm = "systemd"` is NOT treated as a protected desktop/system service!
/// - General-purpose interpreters are never matched by the user allowlist (`SR-ATTR-03`).
pub fn check_protected_process(
    live: &LiveProcessSnapshot,
    self_identity: &SelfProcessIdentity,
    allowlist: &[AllowlistEntry],
) -> Option<ProtectionReason> {
    // 1. PID 0 and PID 1 (`init` / `systemd`) are unconditionally protected.
    if live.pid <= 1 {
        return Some(ProtectionReason::PidOneOrZero);
    }

    // 2. Kernel threads (`PF_KTHREAD`, `kthreadd` PID 2, or child of PID 2 with no userspace exe).
    if live.is_kthread || live.pid == 2 || (live.ppid == 2 && live.exe_path.is_none()) {
        return Some(ProtectionReason::KernelThread);
    }

    // 3. CyroWall's own current process (PID + optional start_time match).
    if live.pid == self_identity.pid
        && self_identity
            .start_time_ticks
            .is_none_or(|st| st == live.start_time_ticks)
    {
        return Some(ProtectionReason::CyroWallComponent {
            component: "self_daemon".to_owned(),
        });
    }

    // 4. Inspect verified on-disk executable path (must NOT be deleted or memfd to qualify
    //    for trusted system/desktop/allowlist protection).
    if !live.exe_deleted
        && !live.exe_memfd
        && let Some(ref exe_path) = live.exe_path
    {
        let exe_str = exe_path.to_string_lossy();
        let basename = exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();

        // CyroWall binaries (either installed under trusted prefix or same directory as current exe).
        if CYROWALL_COMPONENT_BASENAMES.contains(&basename) && is_trusted_system_path(&exe_str) {
            return Some(ProtectionReason::CyroWallComponent {
                component: basename.to_owned(),
            });
        }

        // Critical system services under trusted OS prefixes only (prevents `/tmp/systemd` spoof).
        if is_trusted_system_path(&exe_str) && CRITICAL_SYSTEM_EXE_BASENAMES.contains(&basename) {
            return Some(ProtectionReason::CriticalSystemService {
                detail: format!("{basename} ({exe_str})"),
            });
        }

        // Core desktop session / display manager under trusted OS prefixes only.
        if is_trusted_system_path(&exe_str) && DESKTOP_SESSION_EXE_BASENAMES.contains(&basename) {
            return Some(ProtectionReason::DesktopSessionCore {
                detail: format!("{basename} ({exe_str})"),
            });
        }

        // Verified user allowlist: exact canonical `exe_path` + optional SHA-256, never interpreters.
        if !is_interpreter_basename(basename) {
            for entry in allowlist {
                if paths_equal(exe_path, &entry.exe_path) {
                    let hash_ok = match &entry.exe_sha256 {
                        Some(expected) => live
                            .exe_sha256
                            .as_deref()
                            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected)),
                        None => true,
                    };
                    if hash_ok {
                        return Some(ProtectionReason::UserAllowlist {
                            label: entry.label.clone(),
                        });
                    }
                }
            }
        }
    }

    // 5. `systemd --user` session manager unit (`user@<uid>.service` running `/usr/lib/systemd/systemd`)
    //    is already covered above; also protect core `init.scope` when PID matches root systemd.
    if let Some(ref unit) = live.systemd_unit
        && unit == "init.scope"
        && live.uid == 0
    {
        return Some(ProtectionReason::CriticalSystemService {
            detail: "init.scope".to_owned(),
        });
    }

    None
}

fn is_trusted_system_path(exe_str: &str) -> bool {
    TRUSTED_SYSTEM_PREFIXES
        .iter()
        .any(|prefix| exe_str.starts_with(prefix))
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    a == b
}
