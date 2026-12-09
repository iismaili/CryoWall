//! Optional Linux `fanotify` observer adapter interface (full implementation: Faz 04).

use koru_core::{KoruError, OperationMode};

/// Contract implemented by the Linux `fanotify` observer backend.
pub trait FanotifyObserver {
    /// Returns true if permission-gating marks are active.
    ///
    /// Must always return `false` in `OFF`, `OBSERVE`, and `ALERT_ONLY` modes (`SR-FAIL-01`).
    fn permission_gating_active(&self) -> bool;

    /// Returns cumulative kernel/user-space queue overflow drop count.
    fn dropped_events(&self) -> u64;
}

/// Phase 03 compile-time/runtime placeholder that preserves non-blocking observe-only invariants.
#[derive(Debug, Default)]
pub struct FanotifyStub {
    mode: OperationMode,
}

impl FanotifyStub {
    pub fn new(mode: OperationMode) -> Result<Self, KoruError> {
        if !cfg!(feature = "fanotify") {
            return Err(KoruError::PlatformFeatureFallback(
                "fanotify feature not compiled in this build".to_owned(),
            ));
        }
        Ok(Self { mode })
    }

    pub const fn mode(&self) -> OperationMode {
        self.mode
    }
}

impl FanotifyObserver for FanotifyStub {
    fn permission_gating_active(&self) -> bool {
        // Never allow blocking permission marks in non-blocking modes (SR-FAIL-01).
        false
    }

    fn dropped_events(&self) -> u64 {
        0
    }
}
