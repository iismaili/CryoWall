//! Separate opt-in synchronous permission-event interface and deadline/concurrency guard (`ADR-008`).
//!
//! Strictly separated from [`super::NotificationEventStream`]:
//! - Cannot be constructed in `OFF`, `OBSERVE`, or `ALERT_ONLY` modes (`SR-FAIL-01`).
//! - Enforces hard response deadline (`<= 50 ms`) and concurrency cap (`max_in_flight`).
//! - Always fails OPEN (`AllowFailOpen`) on timeout, concurrency saturation, evaluator error,
//!   or open circuit breaker — never blocks user I/O into a deadlock (`T-04`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cyrowall_core::{CyroWallError, MAX_PERMISSION_DEADLINE_MS, OperationMode};

use super::failsafe::FailSafeController;

/// Reason a permission request failed open to `FAN_ALLOW` (`ADR-008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOpenReason {
    /// Evaluator exceeded the configured response deadline (`<= 50 ms`).
    DeadlineExceeded,
    /// Concurrent in-flight permission evaluations reached the configured ceiling.
    ConcurrencySaturated,
    /// Circuit breaker tripped after repeated timeouts; permission gating disabled.
    CircuitBreakerOpen,
    /// Policy evaluator returned an error or process identity was unverified.
    EvaluatorFallback,
}

/// Decision returned by a permission gate for a single `FAN_OPEN_PERM` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    /// Explicitly allow the file open (`FAN_ALLOW`).
    Allow,
    /// Explicitly deny the file open (`FAN_DENY`) — only allowed when policy verified within budget.
    Deny,
    /// Fail-open allow (`FAN_ALLOW`) triggered by deadline, saturation, or circuit breaker.
    AllowFailOpen { reason: FailOpenReason },
}

impl PermissionDecision {
    /// Returns true if the kernel response must be `FAN_ALLOW`.
    pub const fn is_allow(self) -> bool {
        !matches!(self, Self::Deny)
    }
}

/// Metadata supplied to an opt-in permission evaluator (zero file contents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRequest {
    pub event_fd: i32,
    pub pid: i32,
    pub monotonic_received_ns: u64,
    pub protected_root_label: Option<String>,
}

/// Separate interface for opt-in synchronous permission-event streams (`ADR-008`).
///
/// Observe-only components depend ONLY on [`super::NotificationEventStream`] and never touch this trait.
pub trait PermissionEventGate {
    /// Returns true while synchronous permission marks are armed (false once circuit breaker trips).
    fn is_armed(&self) -> bool;

    /// Evaluates a pending permission request within its strict response deadline and concurrency cap.
    fn evaluate<F>(
        &mut self,
        request: &PermissionRequest,
        now_monotonic_ns: u64,
        evaluator: F,
    ) -> PermissionDecision
    where
        F: FnOnce(&PermissionRequest) -> Result<bool, CyroWallError>;

    /// Disarms synchronous permission gating (e.g., on circuit breaker trip or mode downgrade).
    fn disarm(&mut self);

    /// Read-only access to the fail-safe controller tracking timeouts and circuit state.
    fn failsafe(&self) -> &FailSafeController;
}

/// Guarded permission-event controller implementing ADR-008 deadline, concurrency cap,
/// and automatic circuit-breaker fallback.
#[derive(Debug)]
pub struct GuardedPermissionGate {
    armed: bool,
    deadline: Duration,
    max_in_flight: usize,
    in_flight: Arc<AtomicUsize>,
    failsafe: FailSafeController,
    total_evaluated: u64,
    total_denied: u64,
    total_fail_open: u64,
}

impl GuardedPermissionGate {
    /// Constructs a guarded permission gate.
    ///
    /// Strictly refuses non-blocking modes (`OFF`, `OBSERVE`, `ALERT_ONLY`), `opt_in_enabled == false`,
    /// or deadlines exceeding `MAX_PERMISSION_DEADLINE_MS` (`50 ms`).
    pub fn new(
        mode: OperationMode,
        opt_in_enabled: bool,
        deadline_ms: u64,
        max_in_flight: usize,
    ) -> Result<Self, CyroWallError> {
        if !opt_in_enabled || mode.is_non_blocking() {
            return Err(CyroWallError::ConfigSafetyViolation(
                "permission_gating is forbidden unless mode=SUSPEND and explicit opt-in is true"
                    .to_owned(),
            ));
        }
        if deadline_ms == 0 || deadline_ms > MAX_PERMISSION_DEADLINE_MS {
            return Err(CyroWallError::ConfigSafetyViolation(format!(
                "permission deadline {deadline_ms} ms must be within 1..={MAX_PERMISSION_DEADLINE_MS} ms"
            )));
        }
        if max_in_flight == 0 {
            return Err(CyroWallError::ConfigSafetyViolation(
                "permission max_in_flight must be >= 1".to_owned(),
            ));
        }

        Ok(Self {
            armed: true,
            deadline: Duration::from_millis(deadline_ms),
            max_in_flight,
            in_flight: Arc::new(AtomicUsize::new(0)),
            failsafe: FailSafeController::new(mode),
            total_evaluated: 0,
            total_denied: 0,
            total_fail_open: 0,
        })
    }

    /// Acquires a concurrency slot, returning an owned RAII guard or `None` if saturated.
    pub fn try_acquire_slot(&self) -> Option<InFlightGuard> {
        let prev = self.in_flight.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_in_flight {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(InFlightGuard {
            counter: Arc::clone(&self.in_flight),
        })
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    pub const fn total_evaluated(&self) -> u64 {
        self.total_evaluated
    }

    pub const fn total_denied(&self) -> u64 {
        self.total_denied
    }

    pub const fn total_fail_open(&self) -> u64 {
        self.total_fail_open
    }

    pub const fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// RAII guard releasing an in-flight concurrency slot on every exit branch.
#[derive(Debug)]
pub struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PermissionEventGate for GuardedPermissionGate {
    fn is_armed(&self) -> bool {
        self.armed && !self.failsafe.permission_circuit_open()
    }

    fn evaluate<F>(
        &mut self,
        request: &PermissionRequest,
        now_monotonic_ns: u64,
        evaluator: F,
    ) -> PermissionDecision
    where
        F: FnOnce(&PermissionRequest) -> Result<bool, CyroWallError>,
    {
        self.total_evaluated = self.total_evaluated.saturating_add(1);

        if !self.is_armed() {
            self.total_fail_open = self.total_fail_open.saturating_add(1);
            return PermissionDecision::AllowFailOpen {
                reason: FailOpenReason::CircuitBreakerOpen,
            };
        }

        let (elapsed, outcome) = {
            let Some(_slot) = self.try_acquire_slot() else {
                self.total_fail_open = self.total_fail_open.saturating_add(1);
                if self.failsafe.record_permission_timeout(now_monotonic_ns) {
                    self.armed = false;
                }
                return PermissionDecision::AllowFailOpen {
                    reason: FailOpenReason::ConcurrencySaturated,
                };
            };

            let started = Instant::now();
            let outcome = evaluator(request);
            (started.elapsed(), outcome)
        };

        if elapsed > self.deadline {
            self.total_fail_open = self.total_fail_open.saturating_add(1);
            if self.failsafe.record_permission_timeout(now_monotonic_ns) {
                self.armed = false;
            }
            return PermissionDecision::AllowFailOpen {
                reason: FailOpenReason::DeadlineExceeded,
            };
        }

        match outcome {
            Ok(true) => PermissionDecision::Allow,
            Ok(false) => {
                self.total_denied = self.total_denied.saturating_add(1);
                PermissionDecision::Deny
            }
            Err(_) => {
                self.total_fail_open = self.total_fail_open.saturating_add(1);
                PermissionDecision::AllowFailOpen {
                    reason: FailOpenReason::EvaluatorFallback,
                }
            }
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn failsafe(&self) -> &FailSafeController {
        &self.failsafe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_construction_in_non_blocking_modes_or_without_opt_in() {
        for mode in [
            OperationMode::Off,
            OperationMode::Observe,
            OperationMode::AlertOnly,
        ] {
            assert!(GuardedPermissionGate::new(mode, true, 25, 16).is_err());
        }
        assert!(GuardedPermissionGate::new(OperationMode::Suspend, false, 25, 16).is_err());
        assert!(GuardedPermissionGate::new(OperationMode::Suspend, true, 51, 16).is_err());
    }

    #[test]
    fn slow_evaluator_fails_open_and_trips_circuit_breaker() {
        let mut gate =
            GuardedPermissionGate::new(OperationMode::Suspend, true, 10, 4).expect("gate");
        let req = PermissionRequest {
            event_fd: 7,
            pid: 1234,
            monotonic_received_ns: 1_000,
            protected_root_label: Some("Docs".to_owned()),
        };

        // Three slow evaluations exceeding 10ms within 5s must all fail open and disarm the gate.
        for i in 0..3u64 {
            let decision = gate.evaluate(&req, (i + 1) * 100_000_000, |_| {
                std::thread::sleep(Duration::from_millis(15));
                Ok(false) // Even if evaluator wanted to deny, deadline miss MUST fail open!
            });
            assert_eq!(
                decision,
                PermissionDecision::AllowFailOpen {
                    reason: FailOpenReason::DeadlineExceeded
                }
            );
            assert!(decision.is_allow());
        }

        assert!(!gate.is_armed());
        assert!(gate.failsafe().permission_circuit_open());

        // Subsequent request fails open immediately without invoking evaluator.
        let mut called = false;
        let decision = gate.evaluate(&req, 500_000_000, |_| {
            called = true;
            Ok(false)
        });
        assert!(!called);
        assert_eq!(
            decision,
            PermissionDecision::AllowFailOpen {
                reason: FailOpenReason::CircuitBreakerOpen
            }
        );
    }

    #[test]
    fn concurrency_saturation_fails_open_without_blocking() {
        let mut gate =
            GuardedPermissionGate::new(OperationMode::Suspend, true, 25, 1).expect("gate");
        let _held = gate.try_acquire_slot().expect("first slot");
        let req = PermissionRequest {
            event_fd: 8,
            pid: 555,
            monotonic_received_ns: 1_000,
            protected_root_label: Some("Docs".to_owned()),
        };

        let decision = gate.evaluate(&req, 1_000_000, |_| Ok(false));
        assert_eq!(
            decision,
            PermissionDecision::AllowFailOpen {
                reason: FailOpenReason::ConcurrencySaturated
            }
        );
        assert!(decision.is_allow());
    }
}
