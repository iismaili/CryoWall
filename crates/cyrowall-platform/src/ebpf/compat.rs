//! Non-invasive Linux runtime compatibility and privilege preflight for optional eBPF telemetry
//! (`ADR-001`, `ADR-002`, `SR-FAIL-04`).
//!
//! Safety invariants:
//! - Strictly read-only inspection of `/proc` and `/sys`.
//! - NEVER modifies or disables SELinux, Secure Boot, kernel lockdown, or sysctls.
//! - Audits least-privilege capabilities (`CAP_BPF` + `CAP_PERFMON`) rather than demanding root.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Minimum Linux kernel version supporting `BPF_MAP_TYPE_RINGBUF` + CO-RE (`5.8`).
pub const MIN_EBPF_KERNEL_MAJOR: u32 = 5;
pub const MIN_EBPF_KERNEL_MINOR: u32 = 8;

/// Linux capability bit positions (`include/uapi/linux/capability.h`).
const CAP_SYS_ADMIN_BIT: u32 = 21;
const CAP_PERFMON_BIT: u32 = 38;
const CAP_BPF_BIT: u32 = 39;

/// Parsed Linux kernel version tuple.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub release: String,
}

impl KernelVersion {
    /// Returns `true` when this kernel meets the minimum `5.8` ringbuf + CO-RE requirement.
    pub const fn supports_ebpf_ringbuf(&self) -> bool {
        self.major > MIN_EBPF_KERNEL_MAJOR
            || (self.major == MIN_EBPF_KERNEL_MAJOR && self.minor >= MIN_EBPF_KERNEL_MINOR)
    }
}

/// Parses a Linux `osrelease` string such as `"7.3.8-300.fc45.x86_64"` or `"5.15.0"`.
pub fn parse_kernel_release(raw: &str) -> Option<KernelVersion> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let numeric_part = trimmed.split(['-', '+', ' ']).next()?;
    let mut parts = numeric_part.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some(KernelVersion {
        major,
        minor,
        patch,
        release: trimmed.to_owned(),
    })
}

/// Effective Linux capabilities relevant to least-privilege eBPF telemetry loading.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCapabilitiesProbe {
    pub cap_bpf: bool,
    pub cap_perfmon: bool,
    pub cap_sys_admin: bool,
}

impl ProcessCapabilitiesProbe {
    /// Returns `true` if the process has sufficient Linux capabilities to load & attach
    /// read-only tracepoint eBPF programs (`CAP_BPF` + `CAP_PERFMON`, or `CAP_SYS_ADMIN`).
    pub const fn can_load_tracepoint_ebpf(&self) -> bool {
        (self.cap_bpf && self.cap_perfmon) || self.cap_sys_admin
    }
}

/// Parses the `CapEff:` hexadecimal mask from `/proc/self/status`.
pub fn parse_cap_eff_from_proc_status(status_text: &str) -> Option<ProcessCapabilitiesProbe> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex = rest.trim();
            let mask = u64::from_str_radix(hex, 16).ok()?;
            return Some(ProcessCapabilitiesProbe {
                cap_bpf: (mask & (1u64 << CAP_BPF_BIT)) != 0,
                cap_perfmon: (mask & (1u64 << CAP_PERFMON_BIT)) != 0,
                cap_sys_admin: (mask & (1u64 << CAP_SYS_ADMIN_BIT)) != 0,
            });
        }
    }
    None
}

/// Structured fallback reason surfaced to logs, `cyrowallctl probe`, and `IpcResponse::Status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EbpfFallbackReason {
    FeatureNotCompiled,
    DisabledByConfig,
    UnsupportedKernelVersion {
        found: String,
        min_required: String,
    },
    BtfUnavailable,
    KernelConfigMissingBpf {
        missing_flags: Vec<String>,
    },
    KernelLockdownConfidentiality,
    InsufficientCapabilities {
        missing: Vec<String>,
    },
    TracefsUnavailable,
    BpfObjectMissing {
        path: String,
    },
    InvalidBpfElfOrLicense {
        detail: String,
    },
    LibbpfUnavailable {
        detail: String,
    },
    VerifierRejected {
        errno: i32,
        summary: String,
    },
    AttachFailed {
        hook: String,
        errno: i32,
        detail: String,
    },
}

impl EbpfFallbackReason {
    /// Stable short machine code for `IpcResponse::Status.degraded_reasons` (`<= 128 B`).
    pub fn short_degraded_code(&self) -> String {
        match self {
            Self::FeatureNotCompiled => "CYROWALL-E3002:ebpf_feature_disabled".to_owned(),
            Self::DisabledByConfig => "CYROWALL-E3002:ebpf_disabled_by_config".to_owned(),
            Self::UnsupportedKernelVersion { .. } => {
                "CYROWALL-E3002:ebpf_kernel_unsupported_fallback".to_owned()
            }
            Self::BtfUnavailable => "CYROWALL-E3002:ebpf_btf_unavailable_fallback".to_owned(),
            Self::KernelConfigMissingBpf { .. } => {
                "CYROWALL-E3002:ebpf_kconfig_missing_fallback".to_owned()
            }
            Self::KernelLockdownConfidentiality => {
                "CYROWALL-E3002:ebpf_lockdown_confidentiality_fallback".to_owned()
            }
            Self::InsufficientCapabilities { .. } => {
                "CYROWALL-E3001:ebpf_missing_cap_bpf_perfmon".to_owned()
            }
            Self::TracefsUnavailable => "CYROWALL-E3002:ebpf_tracefs_unavailable".to_owned(),
            Self::BpfObjectMissing { .. } => "CYROWALL-E3002:ebpf_object_missing".to_owned(),
            Self::InvalidBpfElfOrLicense { .. } => {
                "CYROWALL-E3002:ebpf_invalid_elf_or_license".to_owned()
            }
            Self::LibbpfUnavailable { .. } => "CYROWALL-E3002:ebpf_libbpf_unavailable".to_owned(),
            Self::VerifierRejected { .. } => "CYROWALL-E3002:ebpf_verifier_rejected".to_owned(),
            Self::AttachFailed { .. } => "CYROWALL-E3002:ebpf_hook_attach_failed".to_owned(),
        }
    }

    /// Actionable human-readable diagnostic explaining why CyroWall fell back to `fanotify`-only.
    pub fn diagnostic_message(&self) -> String {
        match self {
            Self::FeatureNotCompiled => {
                "eBPF telemetry is compiled out (`--features ebpf` disabled); continuing in fanotify-only mode.".to_owned()
            }
            Self::DisabledByConfig => {
                "eBPF telemetry is disabled in config (`optional_features.ebpf_telemetry = false`); continuing in fanotify-only mode.".to_owned()
            }
            Self::UnsupportedKernelVersion { found, min_required } => format!(
                "Kernel '{found}' is older than minimum eBPF ringbuf requirement ({min_required}); continuing in fanotify-only mode."
            ),
            Self::BtfUnavailable => {
                "Kernel BTF (`/sys/kernel/btf/vmlinux`) is absent or unreadable; CO-RE eBPF unavailable, continuing in fanotify-only mode.".to_owned()
            }
            Self::KernelConfigMissingBpf { missing_flags } => format!(
                "Kernel build config is missing required BPF flags ({}); continuing in fanotify-only mode.",
                missing_flags.join(", ")
            ),
            Self::KernelLockdownConfidentiality => {
                "Kernel lockdown is in `confidentiality` mode (never disabled by CyroWall); continuing in fanotify-only mode.".to_owned()
            }
            Self::InsufficientCapabilities { missing } => format!(
                "Process lacks least-privilege eBPF capabilities ({}); verify systemd `AmbientCapabilities=CAP_BPF CAP_PERFMON`. Continuing in fanotify-only mode.",
                missing.join(", ")
            ),
            Self::TracefsUnavailable => {
                "Kernel tracepoint filesystem (`/sys/kernel/tracing/events/sched`) is unavailable; continuing in fanotify-only mode.".to_owned()
            }
            Self::BpfObjectMissing { path } => format!(
                "Compiled CO-RE eBPF object not found at '{path}'; continuing in fanotify-only mode."
            ),
            Self::InvalidBpfElfOrLicense { detail } => format!(
                "eBPF ELF/license verification failed ({detail}); refusing load and continuing in fanotify-only mode."
            ),
            Self::LibbpfUnavailable { detail } => format!(
                "System `libbpf.so.1` could not be loaded ({detail}); continuing in fanotify-only mode."
            ),
            Self::VerifierRejected { errno, summary } => format!(
                "BPF kernel verifier/load failed (errno={errno}): {summary}; continuing in fanotify-only mode."
            ),
            Self::AttachFailed { hook, errno, detail } => format!(
                "Failed to attach required eBPF tracepoint '{hook}' (errno={errno}: {detail}); detached cleanly and continuing in fanotify-only mode."
            ),
        }
    }
}

/// Read-only runtime compatibility snapshot exposed by `probe_ebpf_runtime()` and `cyrowallctl probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfRuntimeProbe {
    pub feature_compiled: bool,
    pub kernel_version: Option<KernelVersion>,
    pub kernel_supported: bool,
    pub btf_vmlinux_present: bool,
    pub btf_vmlinux_bytes: u64,
    pub lockdown_mode: String,
    pub lockdown_compatible: bool,
    pub unprivileged_bpf_disabled: Option<u32>,
    pub selinux_enforcing: Option<bool>,
    pub capabilities: ProcessCapabilitiesProbe,
    pub has_minimal_bpf_caps: bool,
    pub tracefs_sched_present: bool,
    pub libbpf_soname_present: bool,
    pub kernel_config_checked: bool,
    pub kernel_config_missing_flags: Vec<String>,
    pub ready_for_load: bool,
    pub primary_blocker: Option<EbpfFallbackReason>,
}

/// Raw inputs collected from `/proc` and `/sys` (separated for deterministic unit testing).
#[derive(Debug, Clone)]
pub struct RawCompatInputs {
    pub feature_compiled: bool,
    pub os_release: Option<String>,
    pub btf_vmlinux_bytes: Option<u64>,
    pub lockdown_raw: Option<String>,
    pub unprivileged_bpf_disabled: Option<u32>,
    pub selinux_enforcing: Option<bool>,
    pub proc_status: Option<String>,
    pub tracefs_sched_present: bool,
    pub libbpf_soname_present: bool,
    pub kernel_config_text: Option<String>,
}

/// Evaluates eBPF runtime compatibility purely from collected read-only inputs.
pub fn evaluate_compat_from_inputs(inputs: &RawCompatInputs) -> EbpfRuntimeProbe {
    let kernel_version = inputs.os_release.as_deref().and_then(parse_kernel_release);
    let kernel_supported = kernel_version
        .as_ref()
        .is_some_and(KernelVersion::supports_ebpf_ringbuf);

    let btf_vmlinux_bytes = inputs.btf_vmlinux_bytes.unwrap_or(0);
    let btf_vmlinux_present = btf_vmlinux_bytes > 0;

    let lockdown_mode = inputs
        .lockdown_raw
        .as_deref()
        .and_then(parse_lockdown_token)
        .unwrap_or_else(|| "unreadable".to_owned());
    let lockdown_compatible = lockdown_mode != "confidentiality";

    let capabilities = inputs
        .proc_status
        .as_deref()
        .and_then(parse_cap_eff_from_proc_status)
        .unwrap_or_default();
    let has_minimal_bpf_caps = capabilities.can_load_tracepoint_ebpf();

    let (kernel_config_checked, kernel_config_missing_flags) = match inputs.kernel_config_text {
        Some(ref cfg_text) => (true, check_required_kernel_config_flags(cfg_text)),
        None => (false, Vec::new()),
    };

    let primary_blocker = if !inputs.feature_compiled {
        Some(EbpfFallbackReason::FeatureNotCompiled)
    } else if !kernel_supported {
        Some(EbpfFallbackReason::UnsupportedKernelVersion {
            found: kernel_version
                .as_ref()
                .map(|k| k.release.clone())
                .unwrap_or_else(|| "unknown".to_owned()),
            min_required: format!("{MIN_EBPF_KERNEL_MAJOR}.{MIN_EBPF_KERNEL_MINOR}"),
        })
    } else if !lockdown_compatible {
        Some(EbpfFallbackReason::KernelLockdownConfidentiality)
    } else if !btf_vmlinux_present {
        Some(EbpfFallbackReason::BtfUnavailable)
    } else if !kernel_config_missing_flags.is_empty() {
        Some(EbpfFallbackReason::KernelConfigMissingBpf {
            missing_flags: kernel_config_missing_flags.clone(),
        })
    } else if !has_minimal_bpf_caps {
        let mut missing = Vec::new();
        if !capabilities.cap_bpf {
            missing.push("CAP_BPF".to_owned());
        }
        if !capabilities.cap_perfmon {
            missing.push("CAP_PERFMON".to_owned());
        }
        Some(EbpfFallbackReason::InsufficientCapabilities { missing })
    } else if !inputs.libbpf_soname_present {
        Some(EbpfFallbackReason::LibbpfUnavailable {
            detail: "libbpf.so.1 not found in standard system library paths".to_owned(),
        })
    } else {
        None
    };

    EbpfRuntimeProbe {
        feature_compiled: inputs.feature_compiled,
        kernel_version,
        kernel_supported,
        btf_vmlinux_present,
        btf_vmlinux_bytes,
        lockdown_mode,
        lockdown_compatible,
        unprivileged_bpf_disabled: inputs.unprivileged_bpf_disabled,
        selinux_enforcing: inputs.selinux_enforcing,
        capabilities,
        has_minimal_bpf_caps,
        tracefs_sched_present: inputs.tracefs_sched_present,
        libbpf_soname_present: inputs.libbpf_soname_present,
        kernel_config_checked,
        kernel_config_missing_flags,
        ready_for_load: primary_blocker.is_none(),
        primary_blocker,
    }
}

/// Performs a read-only live Linux compatibility preflight without changing system state.
pub fn probe_ebpf_runtime() -> EbpfRuntimeProbe {
    let os_release = fs::read_to_string("/proc/sys/kernel/osrelease").ok();
    let btf_vmlinux_bytes = fs::metadata("/sys/kernel/btf/vmlinux")
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());
    let lockdown_raw = fs::read_to_string("/sys/kernel/security/lockdown").ok();
    let unprivileged_bpf_disabled =
        fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
    let selinux_enforcing =
        fs::read_to_string("/sys/fs/selinux/enforce")
            .ok()
            .and_then(|s| match s.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
    let proc_status = fs::read_to_string("/proc/self/status").ok();
    let tracefs_sched_present = Path::new("/sys/kernel/tracing/events/sched/sched_process_exec")
        .exists()
        || Path::new("/sys/kernel/debug/tracing/events/sched/sched_process_exec").exists();
    let libbpf_soname_present = [
        "/usr/lib64/libbpf.so.1",
        "/usr/lib/libbpf.so.1",
        "/lib64/libbpf.so.1",
        "/usr/lib/x86_64-linux-gnu/libbpf.so.1",
        "/usr/lib/aarch64-linux-gnu/libbpf.so.1",
    ]
    .iter()
    .any(|p| Path::new(p).exists());

    let kernel_config_text = os_release.as_deref().and_then(|rel| {
        let path = format!("/boot/config-{}", rel.trim());
        fs::read_to_string(path).ok()
    });

    evaluate_compat_from_inputs(&RawCompatInputs {
        feature_compiled: cfg!(feature = "ebpf"),
        os_release,
        btf_vmlinux_bytes,
        lockdown_raw,
        unprivileged_bpf_disabled,
        selinux_enforcing,
        proc_status,
        tracefs_sched_present,
        libbpf_soname_present,
        kernel_config_text,
    })
}

fn parse_lockdown_token(raw: &str) -> Option<String> {
    raw.split_whitespace()
        .find(|tok| tok.starts_with('[') && tok.ends_with(']'))
        .map(|tok| tok.trim_matches(|c| c == '[' || c == ']').to_owned())
}

fn check_required_kernel_config_flags(config_text: &str) -> Vec<String> {
    const REQUIRED: &[&str] = &[
        "CONFIG_BPF_SYSCALL",
        "CONFIG_DEBUG_INFO_BTF",
        "CONFIG_BPF_EVENTS",
    ];
    let mut missing = Vec::new();
    for flag in REQUIRED {
        let enabled_y = format!("{flag}=y");
        if !config_text.lines().any(|l| l.trim() == enabled_y) {
            missing.push((*flag).to_owned());
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_inputs() -> RawCompatInputs {
        // CAP_BPF (bit 39) | CAP_PERFMON (bit 38) = 0x000000c000000000
        RawCompatInputs {
            feature_compiled: true,
            os_release: Some("6.12.4-200.fc41.x86_64\n".to_owned()),
            btf_vmlinux_bytes: Some(7_000_000),
            lockdown_raw: Some("none [integrity] confidentiality\n".to_owned()),
            unprivileged_bpf_disabled: Some(2),
            selinux_enforcing: Some(true),
            proc_status: Some("Name:\tcyrowalld\nCapEff:\t000000c000000000\n".to_owned()),
            tracefs_sched_present: true,
            libbpf_soname_present: true,
            kernel_config_text: Some(
                "CONFIG_BPF_SYSCALL=y\nCONFIG_DEBUG_INFO_BTF=y\nCONFIG_BPF_EVENTS=y\n".to_owned(),
            ),
        }
    }

    #[test]
    fn ready_when_least_privilege_caps_btf_and_integrity_lockdown_present() {
        let probe = evaluate_compat_from_inputs(&healthy_inputs());
        assert!(probe.ready_for_load);
        assert!(probe.primary_blocker.is_none());
        assert!(probe.capabilities.cap_bpf);
        assert!(probe.capabilities.cap_perfmon);
        assert!(!probe.capabilities.cap_sys_admin);
        assert_eq!(probe.lockdown_mode, "integrity");
    }

    #[test]
    fn falls_back_on_old_kernel_lockdown_confidentiality_missing_btf_or_missing_caps() {
        let mut old_kernel = healthy_inputs();
        old_kernel.os_release = Some("5.4.210-1.el8.x86_64".to_owned());
        let p1 = evaluate_compat_from_inputs(&old_kernel);
        assert!(!p1.ready_for_load);
        assert!(matches!(
            p1.primary_blocker,
            Some(EbpfFallbackReason::UnsupportedKernelVersion { .. })
        ));

        let mut conf_lockdown = healthy_inputs();
        conf_lockdown.lockdown_raw = Some("none integrity [confidentiality]".to_owned());
        let p2 = evaluate_compat_from_inputs(&conf_lockdown);
        assert!(!p2.ready_for_load);
        assert_eq!(
            p2.primary_blocker,
            Some(EbpfFallbackReason::KernelLockdownConfidentiality)
        );

        let mut no_btf = healthy_inputs();
        no_btf.btf_vmlinux_bytes = None;
        let p3 = evaluate_compat_from_inputs(&no_btf);
        assert_eq!(p3.primary_blocker, Some(EbpfFallbackReason::BtfUnavailable));

        let mut no_caps = healthy_inputs();
        no_caps.proc_status = Some("CapEff:\t0000000000000000\n".to_owned());
        let p4 = evaluate_compat_from_inputs(&no_caps);
        assert!(matches!(
            p4.primary_blocker,
            Some(EbpfFallbackReason::InsufficientCapabilities { .. })
        ));

        let mut missing_kcfg = healthy_inputs();
        missing_kcfg.kernel_config_text = Some("CONFIG_BPF_SYSCALL=y\n".to_owned());
        let p5 = evaluate_compat_from_inputs(&missing_kcfg);
        assert!(matches!(
            p5.primary_blocker,
            Some(EbpfFallbackReason::KernelConfigMissingBpf { .. })
        ));
    }
}
