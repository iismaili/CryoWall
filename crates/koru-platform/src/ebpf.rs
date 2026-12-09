//! Optional eBPF telemetry-only adapter interface (`ADR-001`, `ADR-002`; full implementation: Faz 08).
//!
//! eBPF is strictly telemetry-only: it never signals processes, mutates files, or blocks I/O.

use koru_core::KoruError;

/// Contract implemented by the optional `libbpf CO-RE` telemetry backend.
pub trait EbpfTelemetryAdapter {
    /// Returns true when the ring-buffer consumer is attached and active.
    fn is_attached(&self) -> bool;

    /// Returns cumulative ring-buffer drop counter (never hidden — `SR-FAIL-04`).
    fn ringbuf_dropped_events(&self) -> u64;
}

/// Safe fallback adapter used when `ebpf` feature is disabled or kernel BTF/caps are unavailable.
#[derive(Debug, Default)]
pub struct EbpfFallbackStub;

impl EbpfFallbackStub {
    pub fn try_initialize() -> Result<Self, KoruError> {
        if !cfg!(feature = "ebpf") {
            return Err(KoruError::PlatformFeatureFallback(
                "eBPF telemetry feature disabled; falling back to fanotify-only mode".to_owned(),
            ));
        }
        Ok(Self)
    }
}

impl EbpfTelemetryAdapter for EbpfFallbackStub {
    fn is_attached(&self) -> bool {
        false
    }

    fn ringbuf_dropped_events(&self) -> u64 {
        0
    }
}
