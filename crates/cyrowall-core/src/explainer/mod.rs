//! Optional local incident explainer (`Faz 11`, `ADR-014`, `SR-LLM-01..04`).
//!
//! - Deterministic template explanation is the permanent zero-token default.
//! - Local LLM explanation is strictly opt-in, on-demand, offline, read-only, token-bounded,
//!   cached by incident digest hash, rate-limited, and falls back deterministically on any fault.

pub mod config;
pub mod digest;
pub mod engine;
pub mod prompt;
pub mod template;

pub use config::{
    DEFAULT_LLM_CACHE_CAPACITY, DEFAULT_LLM_MAX_INPUT_TOKENS, DEFAULT_LLM_MAX_OUTPUT_TOKENS,
    DEFAULT_LLM_MEMORY_MIB, DEFAULT_LLM_RATE_LIMIT_CALLS, DEFAULT_LLM_RATE_LIMIT_WINDOW_SECS,
    DEFAULT_LLM_THREADS, DEFAULT_LLM_TIMEOUT_MS, LocalLlmConfig, LocalLlmRuntimeKind,
    MAX_LLM_CACHE_CAPACITY, MAX_LLM_INPUT_TOKENS_CAP, MAX_LLM_MEMORY_MIB,
    MAX_LLM_OUTPUT_TOKENS_CAP, MAX_LLM_RATE_LIMIT_CALLS, MAX_LLM_RATE_LIMIT_WINDOW_SECS,
    MAX_LLM_THREADS, MAX_LLM_TIMEOUT_MS, MIN_LLM_INPUT_TOKENS_FLOOR, MIN_LLM_MEMORY_MIB,
    MIN_LLM_OUTPUT_TOKENS_FLOOR, MIN_LLM_RATE_LIMIT_WINDOW_SECS, MIN_LLM_THREADS,
    MIN_LLM_TIMEOUT_MS, validate_offline_local_path,
};
pub use digest::{
    CompressedEvidenceItem, CompressedIncidentDigest, DIGEST_SCHEMA_VERSION,
    MAX_DIGEST_ATTRIBUTION_FLAGS, MAX_DIGEST_EVIDENCE_BYTES, MAX_DIGEST_EVIDENCE_ITEMS,
    MAX_DIGEST_IDENT_BYTES, estimate_tokens, scrub_llm_field, scrub_llm_label,
};
pub use engine::{
    BoundedExplanationCache, DisabledLlmBackend, ExplanationRateLimiter, ExplanationSource,
    ExplanationTokenMetrics, IncidentExplainerEngine, IncidentExplanation, LlmBackendError,
    LlmInferenceRequest, LlmRawResponse, LocalLlmBackend, PolicyVerifiedAction, advisory_banner,
    compute_policy_verified_actions, format_explanation_text,
};
pub use prompt::{
    FallbackReason, SanitizedLlmOutput, StructuredLlmPrompt, build_structured_prompt,
    sanitize_and_verify_llm_output,
};
pub use template::render_deterministic_explanation;
