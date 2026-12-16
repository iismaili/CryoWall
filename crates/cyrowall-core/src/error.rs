//! Typed error hierarchy and stable user-facing error codes (`docs/ERROR_CATALOG.md`).

use std::fmt;

use thiserror::Error;

/// Severity level for user-facing error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorSeverity {
    Warning,
    Error,
    Critical,
}

impl fmt::Display for ErrorSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Warning => f.write_str("WARNING"),
            Self::Error => f.write_str("ERROR"),
            Self::Critical => f.write_str("CRITICAL"),
        }
    }
}

/// Stable user-facing error codes documented in `docs/ERROR_CATALOG.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Configuration file parse or syntax error.
    ConfigParse,
    /// Unsupported or incompatible configuration schema version.
    ConfigSchemaVersion,
    /// Configuration violates safety invariants (e.g. root `/` in scope, invalid bounds).
    ConfigSafetyViolation,
    /// Event payload exceeded size limit or failed schema validation.
    EventInvalid,
    /// IPC frame exceeded 4096 B limit or failed validation.
    IpcInvalid,
    /// Insufficient privileges or missing Linux capability.
    PlatformPermissionDenied,
    /// Optional platform feature unavailable; daemon fell back safely.
    PlatformFeatureFallback,
    /// Kernel or user-space event queue overflowed; telemetry window incomplete.
    QueueOverflowDegraded,
    /// Process identity verification failed or PID reuse suspected; action aborted.
    ProcessIdentityUnverified,
    /// Persistent incident journal write/integrity check failed; SUSPEND blocked.
    IncidentJournalFailure,
    /// Canary registry corruption, symlink hazard, or lifecycle integrity failure.
    CanaryLifecycleFailure,
    /// Optional Btrfs snapshot or guided restore verification failed (main protection unaffected).
    SnapshotOperationFailure,
    /// Test or simulator attempted to access a path outside its isolated sandbox.
    SandboxViolation,
    /// Local I/O error.
    IoFailure,
}

impl ErrorCode {
    /// Returns the canonical string identifier (e.g. `CYROWALL-E1001`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigParse => "CYROWALL-E1001",
            Self::ConfigSchemaVersion => "CYROWALL-E1002",
            Self::ConfigSafetyViolation => "CYROWALL-E1003",
            Self::EventInvalid => "CYROWALL-E2001",
            Self::IpcInvalid => "CYROWALL-E2002",
            Self::PlatformPermissionDenied => "CYROWALL-E3001",
            Self::PlatformFeatureFallback => "CYROWALL-E3002",
            Self::QueueOverflowDegraded => "CYROWALL-E4001",
            Self::ProcessIdentityUnverified => "CYROWALL-E5001",
            Self::IncidentJournalFailure => "CYROWALL-E5002",
            Self::CanaryLifecycleFailure => "CYROWALL-E5003",
            Self::SnapshotOperationFailure => "CYROWALL-E5004",
            Self::SandboxViolation => "CYROWALL-E6001",
            Self::IoFailure => "CYROWALL-E6002",
        }
    }

    /// Returns the severity associated with this error code.
    pub const fn severity(self) -> ErrorSeverity {
        match self {
            Self::PlatformFeatureFallback => ErrorSeverity::Warning,
            Self::QueueOverflowDegraded | Self::IncidentJournalFailure => ErrorSeverity::Critical,
            Self::ConfigParse
            | Self::ConfigSchemaVersion
            | Self::ConfigSafetyViolation
            | Self::EventInvalid
            | Self::IpcInvalid
            | Self::PlatformPermissionDenied
            | Self::ProcessIdentityUnverified
            | Self::CanaryLifecycleFailure
            | Self::SnapshotOperationFailure
            | Self::SandboxViolation
            | Self::IoFailure => ErrorSeverity::Error,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static catalog metadata row for documentation and CLI inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCatalogEntry {
    pub code: ErrorCode,
    pub summary: &'static str,
    pub safe_fallback: &'static str,
    pub user_action: &'static str,
}

/// Canonical error catalog mirrored in `docs/ERROR_CATALOG.md`.
pub const fn error_catalog() -> &'static [ErrorCatalogEntry] {
    &[
        ErrorCatalogEntry {
            code: ErrorCode::ConfigParse,
            summary: "Configuration file syntax or field type is invalid.",
            safe_fallback: "Daemon refuses unsafe startup or keeps previous valid config.",
            user_action: "Run `cyrowallctl check-config <path>` and fix reported TOML syntax/fields.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::ConfigSchemaVersion,
            summary: "Configuration schema_version is unsupported by this CyroWall build.",
            safe_fallback: "No monitoring or enforcement starts.",
            user_action: "Upgrade CyroWall or migrate config to the supported schema_version.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::ConfigSafetyViolation,
            summary: "Configuration violates safety bounds (e.g. `/` protected, unbounded queue, or SUSPEND with empty scope).",
            safe_fallback: "Rejected before activation; mode remains ALERT_ONLY/OFF.",
            user_action: "Restrict protected roots to user-selected directories and valid bounds.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::EventInvalid,
            summary: "Incoming telemetry event failed schema or size validation.",
            safe_fallback: "Event is rejected and counted; no automated response triggered.",
            user_action: "Inspect daemon health metrics for malformed producer payloads.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::IpcInvalid,
            summary: "Local IPC message exceeded 4096 B or failed schema validation.",
            safe_fallback: "Request rejected without state change.",
            user_action: "Ensure `cyrowallctl`/`cyrowall-agent` and `cyrowalld` versions match.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::PlatformPermissionDenied,
            summary: "Required Linux capability or privilege is unavailable for requested adapter.",
            safe_fallback: "Degrades to unprivileged observe-only or reports startup error without bypassing OS controls.",
            user_action: "Verify `cyrowalld.service` capabilities without disabling SELinux or Secure Boot.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::PlatformFeatureFallback,
            summary: "Optional feature (eBPF/Btrfs/FAN_REPORT_PIDFD) unavailable on current kernel/filesystem.",
            safe_fallback: "Continues in documented fanotify-only or observe-only fallback mode.",
            user_action: "Check `cyrowallctl status` and `docs/SUPPORT_MATRIX.md` for kernel requirements.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::QueueOverflowDegraded,
            summary: "Kernel or user-space event queue overflowed; events were dropped.",
            safe_fallback: "Visible degraded state; automatic SUSPEND temporarily lowered to ALERT_ONLY.",
            user_action: "Inspect high-volume workload and dropped-event counter before re-enabling enforcement.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::ProcessIdentityUnverified,
            summary: "Process identity could not be verified (PID reuse, exited process, or low confidence).",
            safe_fallback: "Signal strictly aborted; incident logged as ALERT_ONLY with `unknown`/low confidence.",
            user_action: "Review incident record manually; never auto-suspend unverified processes.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::IncidentJournalFailure,
            summary: "Root-only incident journal could not be written, fsynced, or failed hash-chain verification.",
            safe_fallback: "Automatic SUSPEND blocked (`SR-REC-01`); degraded alert emitted.",
            user_action: "Check disk space, `/var/lib/cyrowall/incidents/` permissions, and run `emergency-status`.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::CanaryLifecycleFailure,
            summary: "Canary metadata store failed integrity/size validation or target path posed a symlink/safety hazard.",
            safe_fallback: "Canary mutation aborted without touching user files; visible alert emitted (`SR-CAN-03`).",
            user_action: "Run `cyrowallctl canary reconcile` and inspect `/var/lib/cyrowall/canary/` permissions.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::SnapshotOperationFailure,
            summary: "Optional Btrfs snapshot creation, pruning, or guided restore pre-check failed (e.g. low disk space, permission, nested boundary, timeout, or missing inspection/confirmation).",
            safe_fallback: "Main detection and response loop continues unblocked; snapshot error recorded and surfaced visibly (`SR-STORE-03`, `ADR-006`).",
            user_action: "Check disk free space (>= 15%), snapshot root permissions (`0700 root:root`), and `cyrowallctl snapshot status`.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::SandboxViolation,
            summary: "Synthetic test or simulator attempted to target `/`, `$HOME`, or a path outside its sandbox root.",
            safe_fallback: "Operation aborted immediately; zero host files modified.",
            user_action: "Supply an isolated temporary directory dedicated to synthetic testing.",
        },
        ErrorCatalogEntry {
            code: ErrorCode::IoFailure,
            summary: "Local filesystem or OS I/O error occurred.",
            safe_fallback: "Operation fails explicitly without silent suppression.",
            user_action: "Check local permissions, path existence, and system journal.",
        },
    ]
}

/// Top-level CyroWall core error type with stable error code mapping.
#[derive(Debug, Error)]
pub enum CyroWallError {
    #[error("[{code}] configuration parse failed: {0}", code = ErrorCode::ConfigParse)]
    ConfigParse(String),

    #[error(
        "[{code}] unsupported configuration schema version {found} (supported: 0..={max_supported})",
        code = ErrorCode::ConfigSchemaVersion
    )]
    ConfigSchemaVersion { found: u16, max_supported: u16 },

    #[error(
        "[{code}] configuration safety violation: {0}",
        code = ErrorCode::ConfigSafetyViolation
    )]
    ConfigSafetyViolation(String),

    #[error("[{code}] invalid event: {0}", code = ErrorCode::EventInvalid)]
    EventInvalid(#[from] cyrowall_events::EventError),

    #[error("[{code}] invalid IPC frame: {0}", code = ErrorCode::IpcInvalid)]
    IpcInvalid(#[from] cyrowall_events::IpcError),

    #[error(
        "[{code}] platform permission denied: {0}",
        code = ErrorCode::PlatformPermissionDenied
    )]
    PlatformPermissionDenied(String),

    #[error(
        "[{code}] platform feature fallback: {0}",
        code = ErrorCode::PlatformFeatureFallback
    )]
    PlatformFeatureFallback(String),

    #[error(
        "[{code}] queue overflow degraded state: dropped {dropped} events",
        code = ErrorCode::QueueOverflowDegraded
    )]
    QueueOverflowDegraded { dropped: u64 },

    #[error(
        "[{code}] process identity unverified: {0}",
        code = ErrorCode::ProcessIdentityUnverified
    )]
    ProcessIdentityUnverified(String),

    #[error(
        "[{code}] incident journal failure: {0}",
        code = ErrorCode::IncidentJournalFailure
    )]
    IncidentJournalFailure(String),

    #[error(
        "[{code}] canary lifecycle failure: {0}",
        code = ErrorCode::CanaryLifecycleFailure
    )]
    CanaryLifecycleFailure(String),

    #[error(
        "[{code}] snapshot operation failure: {0}",
        code = ErrorCode::SnapshotOperationFailure
    )]
    SnapshotOperationFailure(String),

    #[error("[{code}] sandbox violation: {0}", code = ErrorCode::SandboxViolation)]
    SandboxViolation(String),

    #[error("[{code}] I/O failure: {0}", code = ErrorCode::IoFailure)]
    Io(#[from] std::io::Error),
}

impl CyroWallError {
    /// Returns the stable user-facing error code for this error.
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::ConfigParse(_) => ErrorCode::ConfigParse,
            Self::ConfigSchemaVersion { .. } => ErrorCode::ConfigSchemaVersion,
            Self::ConfigSafetyViolation(_) => ErrorCode::ConfigSafetyViolation,
            Self::EventInvalid(_) => ErrorCode::EventInvalid,
            Self::IpcInvalid(_) => ErrorCode::IpcInvalid,
            Self::PlatformPermissionDenied(_) => ErrorCode::PlatformPermissionDenied,
            Self::PlatformFeatureFallback(_) => ErrorCode::PlatformFeatureFallback,
            Self::QueueOverflowDegraded { .. } => ErrorCode::QueueOverflowDegraded,
            Self::ProcessIdentityUnverified(_) => ErrorCode::ProcessIdentityUnverified,
            Self::IncidentJournalFailure(_) => ErrorCode::IncidentJournalFailure,
            Self::CanaryLifecycleFailure(_) => ErrorCode::CanaryLifecycleFailure,
            Self::SnapshotOperationFailure(_) => ErrorCode::SnapshotOperationFailure,
            Self::SandboxViolation(_) => ErrorCode::SandboxViolation,
            Self::Io(_) => ErrorCode::IoFailure,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_catalog_has_unique_codes() {
        let entries = error_catalog();
        assert!(entries.len() >= 12);
        let mut seen = std::collections::HashSet::new();
        for entry in entries {
            assert!(
                seen.insert(entry.code.as_str()),
                "duplicate code: {}",
                entry.code
            );
            assert!(entry.code.as_str().starts_with("CYROWALL-E"));
        }
    }
}
