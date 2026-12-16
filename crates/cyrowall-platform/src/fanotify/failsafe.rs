//! ADR-004 & ADR-008 fail-safe state machine for event overflow, permission timeouts,
//! privilege degradation, and daemon restart visibility.

use cyrowall_core::OperationMode;
use cyrowall_events::{IpcResponse, OperationModeWire, ServiceHealth};

/// Default monotonic cooldown duration after a queue overflow before `SUSPEND` may resume (10 s).
pub const DEFAULT_OVERFLOW_COOLDOWN_NS: u64 = 10_000_000_000;

/// ADR-008 circuit breaker sliding window (5 seconds).
pub const PERMISSION_CIRCUIT_WINDOW_NS: u64 = 5_000_000_000;

/// ADR-008 threshold of permission timeouts within [`PERMISSION_CIRCUIT_WINDOW_NS`] that trips
/// the circuit breaker and disables permission gating.
pub const PERMISSION_CIRCUIT_THRESHOLD: usize = 3;

/// Explicit machine-readable degradation reason surfaced to CLI/UI/logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DegradedReason {
    KernelQueueOverflow,
    UserspaceQueueOverflow,
    PermissionTimeoutFailOpen,
    PermissionCircuitBreakerOpen,
    PrivilegeDegradedInodeFallback,
    PidfdUnavailableFallback,
    DaemonRestartedRecoveryPending,
}

impl DegradedReason {
    pub const fn as_code_str(self) -> &'static str {
        match self {
            Self::KernelQueueOverflow => "CYROWALL-E4001:kernel_fan_q_overflow",
            Self::UserspaceQueueOverflow => "CYROWALL-E4001:userspace_queue_overflow",
            Self::PermissionTimeoutFailOpen => "CYROWALL-E4001:permission_deadline_fail_open",
            Self::PermissionCircuitBreakerOpen => "CYROWALL-E3002:permission_circuit_breaker_open",
            Self::PrivilegeDegradedInodeFallback => "CYROWALL-E3001:privilege_inode_fallback",
            Self::PidfdUnavailableFallback => "CYROWALL-E3002:fan_report_pidfd_unavailable",
            Self::DaemonRestartedRecoveryPending => {
                "CYROWALL-E3002:daemon_restarted_recovery_pending"
            }
        }
    }
}

/// Fail-safe controller enforcing ADR-004 (overflow downgrade) and ADR-008 (fail-open + circuit breaker).
#[derive(Debug, Clone)]
pub struct FailSafeController {
    configured_mode: OperationMode,
    effective_mode: OperationMode,
    health: ServiceHealth,
    degraded_reasons: Vec<DegradedReason>,
    kernel_overflows: u64,
    userspace_drops: u64,
    permission_timeouts: u64,
    ignore_excluded_events: u64,
    privilege_degraded: bool,
    restart_recovery_pending: bool,
    overflow_cooldown_until_ns: Option<u64>,
    overflow_cooldown_ns: u64,
    permission_circuit_open: bool,
    recent_perm_timeout_ns: [u64; PERMISSION_CIRCUIT_THRESHOLD],
    recent_perm_timeout_len: usize,
}

impl FailSafeController {
    /// Creates a new fail-safe controller for `configured_mode`.
    pub fn new(configured_mode: OperationMode) -> Self {
        Self {
            configured_mode,
            effective_mode: configured_mode,
            health: ServiceHealth::Healthy,
            degraded_reasons: Vec::new(),
            kernel_overflows: 0,
            userspace_drops: 0,
            permission_timeouts: 0,
            ignore_excluded_events: 0,
            privilege_degraded: false,
            restart_recovery_pending: false,
            overflow_cooldown_until_ns: None,
            overflow_cooldown_ns: DEFAULT_OVERFLOW_COOLDOWN_NS,
            permission_circuit_open: false,
            recent_perm_timeout_ns: [0; PERMISSION_CIRCUIT_THRESHOLD],
            recent_perm_timeout_len: 0,
        }
    }

    /// Configures a custom monotonic cooldown duration (useful for deterministic tests).
    pub fn with_overflow_cooldown_ns(mut self, cooldown_ns: u64) -> Self {
        self.overflow_cooldown_ns = cooldown_ns;
        self
    }

    /// Records a kernel `FAN_Q_OVERFLOW` event (`ADR-004`).
    ///
    /// - Never silences loss.
    /// - Transitions health to `Degraded`.
    /// - In `SUSPEND` mode, temporarily lowers `effective_mode` to `ALERT_ONLY`.
    pub fn record_kernel_overflow(&mut self, now_monotonic_ns: u64) {
        self.kernel_overflows = self.kernel_overflows.saturating_add(1);
        self.push_reason(DegradedReason::KernelQueueOverflow);
        self.apply_overflow_policy(now_monotonic_ns);
    }

    /// Records user-space bounded ring queue overflow drops (`ADR-004`).
    pub fn record_userspace_drop(&mut self, now_monotonic_ns: u64, dropped: u64) {
        if dropped == 0 {
            return;
        }
        self.userspace_drops = self.userspace_drops.saturating_add(dropped);
        self.push_reason(DegradedReason::UserspaceQueueOverflow);
        self.apply_overflow_policy(now_monotonic_ns);
    }

    /// Records an opt-in permission event deadline timeout or concurrency saturation (`ADR-008`).
    ///
    /// Returns `true` if this timeout tripped the circuit breaker (caller must drop permission marks
    /// and fall back to notify-only immediately).
    pub fn record_permission_timeout(&mut self, now_monotonic_ns: u64) -> bool {
        self.permission_timeouts = self.permission_timeouts.saturating_add(1);
        self.push_reason(DegradedReason::PermissionTimeoutFailOpen);
        self.health = ServiceHealth::Degraded;

        // Track timestamps inside the 5s sliding window without heap allocation.
        let mut kept = [0u64; PERMISSION_CIRCUIT_THRESHOLD];
        let mut count = 0usize;
        for &ts in &self.recent_perm_timeout_ns[..self.recent_perm_timeout_len] {
            if now_monotonic_ns.saturating_sub(ts) <= PERMISSION_CIRCUIT_WINDOW_NS
                && count < PERMISSION_CIRCUIT_THRESHOLD
            {
                kept[count] = ts;
                count += 1;
            }
        }
        if count < PERMISSION_CIRCUIT_THRESHOLD {
            kept[count] = now_monotonic_ns;
            count += 1;
        } else {
            kept.rotate_left(1);
            kept[PERMISSION_CIRCUIT_THRESHOLD - 1] = now_monotonic_ns;
        }
        self.recent_perm_timeout_ns = kept;
        self.recent_perm_timeout_len = count;

        if count >= PERMISSION_CIRCUIT_THRESHOLD && !self.permission_circuit_open {
            self.permission_circuit_open = true;
            self.push_reason(DegradedReason::PermissionCircuitBreakerOpen);
            self.health = ServiceHealth::ObserveFallback;
            return true;
        }
        false
    }

    /// Records privilege loss or unprivileged inode-mark fallback (`CYROWALL-E3001` / `CYROWALL-E3002`).
    pub fn record_privilege_degradation(&mut self, reason: DegradedReason) {
        self.privilege_degraded = true;
        self.push_reason(reason);
        if self.health == ServiceHealth::Healthy {
            self.health = ServiceHealth::ObserveFallback;
        }
        // Without full privileges, never run automated intervention silently.
        if self.effective_mode == OperationMode::Suspend
            && reason == DegradedReason::PrivilegeDegradedInodeFallback
        {
            self.effective_mode = OperationMode::AlertOnly;
        }
    }

    /// Records a daemon restart so CLI/UI explicitly displays recovery/re-sync status.
    pub fn record_daemon_restart(&mut self) {
        self.restart_recovery_pending = true;
        self.push_reason(DegradedReason::DaemonRestartedRecoveryPending);
        if self.health == ServiceHealth::Healthy {
            self.health = ServiceHealth::Degraded;
        }
    }

    /// Clears the restart banner once marks and emergency status checks are re-established.
    pub fn acknowledge_restart_recovery(&mut self) {
        self.restart_recovery_pending = false;
        self.degraded_reasons
            .retain(|r| *r != DegradedReason::DaemonRestartedRecoveryPending);
        self.recompute_health();
    }

    /// Counts an event filtered by exclusion/ignore rules so visibility reduction is never hidden.
    pub fn record_excluded_event(&mut self) {
        self.ignore_excluded_events = self.ignore_excluded_events.saturating_add(1);
    }

    /// Attempts to recover from overflow cooldown once `queue_is_empty` and cooldown elapsed.
    pub fn try_recover_overflow_cooldown(&mut self, now_monotonic_ns: u64, queue_is_empty: bool) {
        if let Some(until) = self.overflow_cooldown_until_ns
            && queue_is_empty
            && now_monotonic_ns >= until
        {
            self.overflow_cooldown_until_ns = None;
            if !self.privilege_degraded {
                self.effective_mode = self.configured_mode;
            }
            self.degraded_reasons.retain(|r| {
                !matches!(
                    r,
                    DegradedReason::KernelQueueOverflow | DegradedReason::UserspaceQueueOverflow
                )
            });
            self.recompute_health();
        }
    }

    fn apply_overflow_policy(&mut self, now_monotonic_ns: u64) {
        self.health = ServiceHealth::Degraded;
        if self.configured_mode == OperationMode::Suspend {
            self.effective_mode = OperationMode::AlertOnly;
            self.overflow_cooldown_until_ns =
                Some(now_monotonic_ns.saturating_add(self.overflow_cooldown_ns));
        }
    }

    fn push_reason(&mut self, reason: DegradedReason) {
        if !self.degraded_reasons.contains(&reason) && self.degraded_reasons.len() < 8 {
            self.degraded_reasons.push(reason);
        }
    }

    fn recompute_health(&mut self) {
        if self.degraded_reasons.is_empty() {
            self.health = ServiceHealth::Healthy;
        } else if self.permission_circuit_open || self.privilege_degraded {
            self.health = ServiceHealth::ObserveFallback;
        } else {
            self.health = ServiceHealth::Degraded;
        }
    }

    pub const fn configured_mode(&self) -> OperationMode {
        self.configured_mode
    }

    pub const fn effective_mode(&self) -> OperationMode {
        self.effective_mode
    }

    pub const fn health(&self) -> ServiceHealth {
        self.health
    }

    pub const fn kernel_overflows(&self) -> u64 {
        self.kernel_overflows
    }

    pub const fn userspace_drops(&self) -> u64 {
        self.userspace_drops
    }

    pub const fn total_dropped_events(&self) -> u64 {
        self.kernel_overflows.saturating_add(self.userspace_drops)
    }

    pub const fn permission_timeouts(&self) -> u64 {
        self.permission_timeouts
    }

    pub const fn ignore_excluded_events(&self) -> u64 {
        self.ignore_excluded_events
    }

    pub const fn permission_circuit_open(&self) -> bool {
        self.permission_circuit_open
    }

    pub const fn privilege_degraded(&self) -> bool {
        self.privilege_degraded
    }

    pub const fn restart_recovery_pending(&self) -> bool {
        self.restart_recovery_pending
    }

    pub fn degraded_reasons(&self) -> &[DegradedReason] {
        &self.degraded_reasons
    }

    /// Projects live telemetry health into a validated IPC status payload for CLI/UI (`ADR-003`).
    pub fn to_ipc_status(
        &self,
        protected_roots_count: u16,
        open_suspended_count: u16,
        ebpf_active: bool,
    ) -> IpcResponse {
        let mode = match self.effective_mode {
            OperationMode::Off => OperationModeWire::Off,
            OperationMode::Observe => OperationModeWire::Observe,
            OperationMode::AlertOnly => OperationModeWire::AlertOnly,
            OperationMode::Suspend => OperationModeWire::Suspend,
        };
        IpcResponse::Status {
            mode,
            health: self.health,
            protected_roots_count,
            open_suspended_count,
            dropped_events_total: self.total_dropped_events(),
            ebpf_active,
            ebpf_dropped_total: 0,
            kernel_overflow_total: self.kernel_overflows,
            userspace_dropped_total: self.userspace_drops,
            permission_timeouts_total: self.permission_timeouts,
            ignore_excluded_total: self.ignore_excluded_events,
            privilege_degraded: self.privilege_degraded,
            restart_recovery_pending: self.restart_recovery_pending,
            active_canaries_count: 0,
            degraded_reasons: self
                .degraded_reasons
                .iter()
                .map(|r| r.as_code_str().to_owned())
                .collect(),
            protected_root_labels: Vec::new(),
            unresolved_incidents_count: open_suspended_count,
            agent_connected: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspend_downgrades_to_alert_only_on_overflow_and_recovers_after_cooldown() {
        let mut fs = FailSafeController::new(OperationMode::Suspend)
            .with_overflow_cooldown_ns(5_000_000_000);
        assert_eq!(fs.effective_mode(), OperationMode::Suspend);
        assert_eq!(fs.health(), ServiceHealth::Healthy);

        fs.record_kernel_overflow(1_000_000_000);
        assert_eq!(fs.effective_mode(), OperationMode::AlertOnly);
        assert_eq!(fs.health(), ServiceHealth::Degraded);
        assert_eq!(fs.kernel_overflows(), 1);

        // Before cooldown expires, stays lowered even if queue is empty
        fs.try_recover_overflow_cooldown(4_000_000_000, true);
        assert_eq!(fs.effective_mode(), OperationMode::AlertOnly);

        // After cooldown with non-empty queue, stays lowered
        fs.try_recover_overflow_cooldown(7_000_000_000, false);
        assert_eq!(fs.effective_mode(), OperationMode::AlertOnly);

        // After cooldown with drained queue, recovers
        fs.try_recover_overflow_cooldown(7_000_000_000, true);
        assert_eq!(fs.effective_mode(), OperationMode::Suspend);
        assert_eq!(fs.health(), ServiceHealth::Healthy);
    }

    #[test]
    fn permission_circuit_breaker_trips_on_three_timeouts_within_5s() {
        let mut fs = FailSafeController::new(OperationMode::Suspend);
        assert!(!fs.record_permission_timeout(1_000_000_000));
        assert!(!fs.record_permission_timeout(2_000_000_000));
        assert!(fs.record_permission_timeout(3_000_000_000));
        assert!(fs.permission_circuit_open());
        assert_eq!(fs.health(), ServiceHealth::ObserveFallback);
        assert!(
            fs.degraded_reasons()
                .contains(&DegradedReason::PermissionCircuitBreakerOpen)
        );
    }
}
