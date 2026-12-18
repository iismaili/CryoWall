//! On-demand incident explanation orchestrator, read-only LLM backend trait, bounded digest-hash
//! cache, monotonic rate limiter, and policy-decoupled action builder (`Faz 11`, `SR-LLM-01..04`).
//!
//! Architectural guarantee (`TB5`, `README.md` §4 #12):
//! - [`LocalLlmBackend`] has ZERO access to process control, response policy, journal mutation,
//!   or configuration. It accepts a redacted text prompt and returns raw untrusted text only.
//! - [`PolicyVerifiedAction`] items are computed strictly from CyroWall's verified incident digest
//!   and NEVER read or trust LLM output.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::explainer::config::LocalLlmConfig;
use crate::explainer::digest::CompressedIncidentDigest;
use crate::explainer::prompt::{
    FallbackReason, build_structured_prompt, sanitize_and_verify_llm_output,
};
use crate::explainer::template::render_deterministic_explanation;
use crate::ux::Locale;

/// Fixed advisory banner attached to every explanation (`SR-LLM-04`).
pub fn advisory_banner(locale: Locale, is_llm: bool) -> &'static str {
    match (locale, is_llm) {
        (Locale::Tr, true) => {
            "YALNIZCA BİLGİLENDİRİCİ ÖZET (Yerel LLM — Güvenilmeyen Açıklama): Model güvenlik kararı veremez, süreç durduramaz/devam ettiremez. Aşağıdaki eylemler ayrı CyroWall politika doğrulamasına bağlıdır."
        }
        (Locale::En, true) => {
            "ADVISORY ONLY (Local LLM — Untrusted Explanation): The model cannot make security decisions or signal processes. Actions below are enforced separately by CyroWall policy."
        }
        (Locale::Tr, false) => {
            "BİLGİLENDİRİCİ ÖZET (Deterministik Şablon — 0 Token, Çevrimdışı): Aşağıdaki eylemler CyroWall politika doğrulamasıyla üretilmiştir."
        }
        (Locale::En, false) => {
            "INFORMATIONAL SUMMARY (Deterministic Template — 0 Tokens, Offline): Actions below are verified independently by CyroWall policy."
        }
    }
}

/// Source of the returned incident explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExplanationSource {
    /// Default deterministic template (zero LLM, zero token cost).
    DeterministicTemplate,
    /// Opt-in offline local LLM advisory summary (sanitized & token-bounded).
    LocalLlmAdvisory { runtime: String },
    /// Opt-in LLM was requested or enabled, but safely fell back to deterministic template.
    DeterministicFallback { reason: FallbackReason },
}

/// Measured token usage and latency for one explanation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplanationTokenMetrics {
    pub input_tokens_estimated: u32,
    pub output_tokens_estimated: u32,
    pub input_token_cap: u16,
    pub output_token_cap: u16,
    pub truncated_to_budget: bool,
    pub latency_ms: u64,
}

/// Concrete CLI action computed strictly from CyroWall policy (never from LLM output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerifiedAction {
    pub action_id: String,
    pub label: String,
    pub command_hint: String,
    pub requires_confirmation: bool,
    pub requires_polkit_or_root: bool,
}

/// Complete, structured, policy-safe explanation returned to CLI/UI callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentExplanation {
    pub incident_id: String,
    pub digest_hash: String,
    pub locale: Locale,
    pub source: ExplanationSource,
    pub advisory_banner: String,
    pub summary_text: String,
    pub deterministic_summary: String,
    pub cache_hit: bool,
    pub html_or_escape_stripped: bool,
    pub token_metrics: ExplanationTokenMetrics,
    /// Actions computed strictly by CyroWall policy — structurally isolated from LLM text.
    pub policy_verified_actions: Vec<PolicyVerifiedAction>,
}

/// Read-only inference request passed from [`IncidentExplainerEngine`] to [`LocalLlmBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmInferenceRequest {
    pub prompt: String,
    pub max_output_tokens: u16,
    pub timeout_ms: u64,
    pub max_memory_mib: u32,
    pub max_threads: u8,
}

/// Raw untrusted response returned by a [`LocalLlmBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmRawResponse {
    pub runtime_label: String,
    pub raw_text: String,
    pub latency_ms: u64,
}

/// Typed backend failure categories mapped directly to [`FallbackReason`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmBackendError {
    RuntimeUnavailable(String),
    ModelMissing(String),
    NetworkIsolationUnavailable(String),
    PrivilegedContextRefused(String),
    Timeout { timeout_ms: u64 },
    MemoryOrProcessFailed(String),
    MalformedOutput(String),
}

impl LlmBackendError {
    pub fn to_fallback_reason(&self) -> FallbackReason {
        match self {
            Self::RuntimeUnavailable(_) => FallbackReason::RuntimeUnavailable,
            Self::ModelMissing(_) => FallbackReason::ModelMissing,
            Self::NetworkIsolationUnavailable(_) => FallbackReason::NetworkIsolationUnavailable,
            Self::PrivilegedContextRefused(_) => FallbackReason::PrivilegedContextRefused,
            Self::Timeout { .. } => FallbackReason::TimeoutExceeded,
            Self::MemoryOrProcessFailed(_) => FallbackReason::MemoryOrProcessFailed,
            Self::MalformedOutput(_) => FallbackReason::MalformedOutput,
        }
    }
}

/// Read-only local LLM backend abstraction (`TB5`, `SR-LLM-01..02`).
///
/// By construction, implementations receive ONLY a redacted text prompt and can ONLY return raw
/// untrusted text. They have no handle to signal processes, mutate configs, or invoke tools.
pub trait LocalLlmBackend {
    fn generate_explanation(
        &self,
        request: &LlmInferenceRequest,
    ) -> Result<LlmRawResponse, LlmBackendError>;
}

/// No-op backend used when local LLM is disabled or not installed.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledLlmBackend;

impl LocalLlmBackend for DisabledLlmBackend {
    fn generate_explanation(
        &self,
        _request: &LlmInferenceRequest,
    ) -> Result<LlmRawResponse, LlmBackendError> {
        Err(LlmBackendError::RuntimeUnavailable(
            "local LLM explainer is disabled by default".to_owned(),
        ))
    }
}

/// Computes strictly policy-verified manual actions directly from a verified incident digest.
///
/// LLM output is NEVER inspected by this function (`SR-LLM-01`, `11-YEREL-LLM/TODO.md`).
pub fn compute_policy_verified_actions(
    digest: &CompressedIncidentDigest,
    locale: Locale,
) -> Vec<PolicyVerifiedAction> {
    let id = &digest.incident_id;
    let mut actions = Vec::new();

    actions.push(PolicyVerifiedAction {
        action_id: "inspect".to_owned(),
        label: match locale {
            Locale::Tr => "Olay ayrıntılarını incele (redakte)".to_owned(),
            Locale::En => "Inspect redacted incident details".to_owned(),
        },
        command_hint: format!("cyrowallctl incident show {id}"),
        requires_confirmation: false,
        requires_polkit_or_root: false,
    });

    if digest.is_open_suspended {
        let is_ambiguous = digest.pre_existing_stop_detected
            || digest.status == "suspend_pending_write_ahead"
            || digest.status == "suspended_ambiguous"
            || digest
                .stop_ownership
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("ambiguous"));

        let resume_cmd = if is_ambiguous {
            format!("cyrowallctl resume {id} --confirm --confirm-ambiguous")
        } else {
            format!("cyrowallctl resume {id} --confirm")
        };

        actions.push(PolicyVerifiedAction {
            action_id: "resume".to_owned(),
            label: match (locale, is_ambiguous) {
                (Locale::Tr, true) => {
                    "Süreç kimliğini ve belirsiz durdurma sahipliğini doğrulayıp devam ettir (SIGCONT)"
                        .to_owned()
                }
                (Locale::Tr, false) => {
                    "Süreç kimliğini doğrulayıp devam ettir (onaylı SIGCONT)".to_owned()
                }
                (Locale::En, true) => {
                    "Verify identity & ambiguous stop ownership, then resume (SIGCONT)".to_owned()
                }
                (Locale::En, false) => {
                    "Verify process identity, then resume (confirmed SIGCONT)".to_owned()
                }
            },
            command_hint: resume_cmd,
            requires_confirmation: true,
            requires_polkit_or_root: true,
        });

        actions.push(PolicyVerifiedAction {
            action_id: "emergency_status".to_owned(),
            label: match locale {
                Locale::Tr => "Daemon bağımsız acil kurtarma durumunu kontrol et".to_owned(),
                Locale::En => "Check daemonless emergency recovery status".to_owned(),
            },
            command_hint: "sudo cyrowallctl emergency-status".to_owned(),
            requires_confirmation: false,
            requires_polkit_or_root: true,
        });
    }

    actions.push(PolicyVerifiedAction {
        action_id: "false_positive".to_owned(),
        label: match locale {
            Locale::Tr => "Yanlış pozitif bildir (denetim kaydı)".to_owned(),
            Locale::En => "Report false positive (audited)".to_owned(),
        },
        command_hint: if digest.allowlist_suggestion_eligible {
            format!("cyrowallctl false-positive {id} --propose-allowlist")
        } else {
            format!("cyrowallctl false-positive {id}")
        },
        requires_confirmation: false,
        requires_polkit_or_root: true,
    });

    actions
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    digest_hash: String,
    locale: Locale,
}

#[derive(Debug, Clone)]
struct CachedLlmEntry {
    runtime: String,
    summary_text: String,
    html_or_escape_stripped: bool,
    token_metrics: ExplanationTokenMetrics,
}

/// Bounded in-memory cache keyed by `(incident_digest_hash, locale)` (`<= 64` entries).
#[derive(Debug)]
pub struct BoundedExplanationCache {
    capacity: usize,
    order: VecDeque<CacheKey>,
    entries: HashMap<CacheKey, CachedLlmEntry>,
}

impl BoundedExplanationCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, crate::explainer::config::MAX_LLM_CACHE_CAPACITY);
        Self {
            capacity: cap,
            order: VecDeque::with_capacity(cap),
            entries: HashMap::with_capacity(cap),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get(&self, key: &CacheKey) -> Option<&CachedLlmEntry> {
        self.entries.get(key)
    }

    fn insert(&mut self, key: CacheKey, value: CachedLlmEntry) {
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = value;
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }
}

/// Monotonic sliding-window rate limiter preventing repeated/runaway on-demand LLM calls.
#[derive(Debug)]
pub struct ExplanationRateLimiter {
    max_calls: usize,
    window_ms: u64,
    timestamps_ms: VecDeque<u64>,
}

impl ExplanationRateLimiter {
    pub fn new(max_calls: u16, window_secs: u64) -> Self {
        let cap = usize::from(max_calls.max(1));
        Self {
            max_calls: cap,
            window_ms: window_secs.saturating_mul(1_000),
            timestamps_ms: VecDeque::with_capacity(cap),
        }
    }

    /// Checks whether a new LLM call is permitted at `now_monotonic_ms`, recording it if allowed.
    pub fn try_acquire(&mut self, now_monotonic_ms: u64) -> bool {
        while let Some(&oldest) = self.timestamps_ms.front() {
            if now_monotonic_ms.saturating_sub(oldest) >= self.window_ms {
                self.timestamps_ms.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps_ms.len() >= self.max_calls {
            return false;
        }
        self.timestamps_ms.push_back(now_monotonic_ms);
        true
    }
}

/// Main on-demand incident explanation engine coordinating deterministic templates,
/// bounded digest-hash caching, rate limiting, and opt-in offline local LLM fallback.
#[derive(Debug)]
pub struct IncidentExplainerEngine<B: LocalLlmBackend> {
    feature_enabled: bool,
    config: LocalLlmConfig,
    backend: B,
    cache: BoundedExplanationCache,
    rate_limiter: ExplanationRateLimiter,
    pub total_requests: u64,
    pub llm_invocations: u64,
    pub cache_hits: u64,
    pub fallback_count: u64,
}

impl<B: LocalLlmBackend> IncidentExplainerEngine<B> {
    pub fn new(feature_enabled: bool, config: LocalLlmConfig, backend: B) -> Self {
        let cache = BoundedExplanationCache::new(config.cache_capacity);
        let rate_limiter =
            ExplanationRateLimiter::new(config.rate_limit_max_calls, config.rate_limit_window_secs);
        Self {
            feature_enabled,
            config,
            backend,
            cache,
            rate_limiter,
            total_requests: 0,
            llm_invocations: 0,
            cache_hits: 0,
            fallback_count: 0,
        }
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Explains one incident on demand.
    ///
    /// - When `use_local_llm == false`, ALWAYS returns the zero-token deterministic template.
    /// - When `use_local_llm == true`, checks opt-in config, digest-hash cache, rate limit,
    ///   redaction & token caps, invokes the read-only offline backend, and safely falls back
    ///   to the deterministic template on ANY error, timeout, OOM, or unsafe/malformed output.
    pub fn explain(
        &mut self,
        digest: &CompressedIncidentDigest,
        locale: Locale,
        use_local_llm: bool,
        now_monotonic_ms: u64,
    ) -> IncidentExplanation {
        self.total_requests = self.total_requests.saturating_add(1);
        let digest_hash = digest.content_hash();
        let deterministic_summary = render_deterministic_explanation(digest, locale);
        let policy_verified_actions = compute_policy_verified_actions(digest, locale);

        let zero_metrics = ExplanationTokenMetrics {
            input_tokens_estimated: 0,
            output_tokens_estimated: 0,
            input_token_cap: self.config.max_input_tokens,
            output_token_cap: self.config.max_output_tokens,
            truncated_to_budget: false,
            latency_ms: 0,
        };

        if !use_local_llm {
            return IncidentExplanation {
                incident_id: digest.incident_id.clone(),
                digest_hash,
                locale,
                source: ExplanationSource::DeterministicTemplate,
                advisory_banner: advisory_banner(locale, false).to_owned(),
                summary_text: deterministic_summary.clone(),
                deterministic_summary,
                cache_hit: false,
                html_or_escape_stripped: false,
                token_metrics: zero_metrics,
                policy_verified_actions,
            };
        }

        if !self.feature_enabled {
            self.fallback_count = self.fallback_count.saturating_add(1);
            return self.build_fallback(
                digest,
                digest_hash,
                locale,
                deterministic_summary,
                policy_verified_actions,
                FallbackReason::FeatureDisabled,
                zero_metrics,
            );
        }

        let cache_key = CacheKey {
            digest_hash: digest_hash.clone(),
            locale,
        };
        if let Some(cached) = self.cache.get(&cache_key) {
            self.cache_hits = self.cache_hits.saturating_add(1);
            return IncidentExplanation {
                incident_id: digest.incident_id.clone(),
                digest_hash,
                locale,
                source: ExplanationSource::LocalLlmAdvisory {
                    runtime: cached.runtime.clone(),
                },
                advisory_banner: advisory_banner(locale, true).to_owned(),
                summary_text: cached.summary_text.clone(),
                deterministic_summary,
                cache_hit: true,
                html_or_escape_stripped: cached.html_or_escape_stripped,
                token_metrics: cached.token_metrics,
                policy_verified_actions,
            };
        }

        if !self.rate_limiter.try_acquire(now_monotonic_ms) {
            self.fallback_count = self.fallback_count.saturating_add(1);
            return self.build_fallback(
                digest,
                digest_hash,
                locale,
                deterministic_summary,
                policy_verified_actions,
                FallbackReason::RateLimited,
                zero_metrics,
            );
        }

        let prompt = match build_structured_prompt(
            digest,
            locale,
            self.config.max_input_tokens,
            self.config.max_output_tokens,
        ) {
            Ok(p) => p,
            Err(reason) => {
                self.fallback_count = self.fallback_count.saturating_add(1);
                return self.build_fallback(
                    digest,
                    digest_hash,
                    locale,
                    deterministic_summary,
                    policy_verified_actions,
                    reason,
                    zero_metrics,
                );
            }
        };

        self.llm_invocations = self.llm_invocations.saturating_add(1);
        let req = LlmInferenceRequest {
            prompt: prompt.full_prompt,
            max_output_tokens: prompt.max_output_tokens,
            timeout_ms: self.config.timeout_ms,
            max_memory_mib: self.config.max_memory_mib,
            max_threads: self.config.max_threads,
        };

        let raw = match self.backend.generate_explanation(&req) {
            Ok(r) => r,
            Err(err) => {
                self.fallback_count = self.fallback_count.saturating_add(1);
                return self.build_fallback(
                    digest,
                    digest_hash,
                    locale,
                    deterministic_summary,
                    policy_verified_actions,
                    err.to_fallback_reason(),
                    ExplanationTokenMetrics {
                        input_tokens_estimated: prompt.estimated_input_tokens,
                        ..zero_metrics
                    },
                );
            }
        };

        let sanitized = match sanitize_and_verify_llm_output(
            &raw.raw_text,
            digest,
            self.config.max_output_tokens,
        ) {
            Ok(s) => s,
            Err(reason) => {
                self.fallback_count = self.fallback_count.saturating_add(1);
                return self.build_fallback(
                    digest,
                    digest_hash,
                    locale,
                    deterministic_summary,
                    policy_verified_actions,
                    reason,
                    ExplanationTokenMetrics {
                        input_tokens_estimated: prompt.estimated_input_tokens,
                        latency_ms: raw.latency_ms,
                        ..zero_metrics
                    },
                );
            }
        };

        let metrics = ExplanationTokenMetrics {
            input_tokens_estimated: prompt.estimated_input_tokens,
            output_tokens_estimated: sanitized.estimated_output_tokens,
            input_token_cap: self.config.max_input_tokens,
            output_token_cap: self.config.max_output_tokens,
            truncated_to_budget: sanitized.truncated_to_budget,
            latency_ms: raw.latency_ms,
        };

        self.cache.insert(
            cache_key,
            CachedLlmEntry {
                runtime: raw.runtime_label.clone(),
                summary_text: sanitized.text.clone(),
                html_or_escape_stripped: sanitized.html_or_escape_stripped,
                token_metrics: metrics,
            },
        );

        IncidentExplanation {
            incident_id: digest.incident_id.clone(),
            digest_hash,
            locale,
            source: ExplanationSource::LocalLlmAdvisory {
                runtime: raw.runtime_label,
            },
            advisory_banner: advisory_banner(locale, true).to_owned(),
            summary_text: sanitized.text,
            deterministic_summary,
            cache_hit: false,
            html_or_escape_stripped: sanitized.html_or_escape_stripped,
            token_metrics: metrics,
            policy_verified_actions,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fallback(
        &self,
        digest: &CompressedIncidentDigest,
        digest_hash: String,
        locale: Locale,
        deterministic_summary: String,
        policy_verified_actions: Vec<PolicyVerifiedAction>,
        reason: FallbackReason,
        token_metrics: ExplanationTokenMetrics,
    ) -> IncidentExplanation {
        IncidentExplanation {
            incident_id: digest.incident_id.clone(),
            digest_hash,
            locale,
            source: ExplanationSource::DeterministicFallback { reason },
            advisory_banner: advisory_banner(locale, false).to_owned(),
            summary_text: deterministic_summary.clone(),
            deterministic_summary,
            cache_hit: false,
            html_or_escape_stripped: false,
            token_metrics,
            policy_verified_actions,
        }
    }
}

/// Formats an [`IncidentExplanation`] as plain, accessible terminal text separating the advisory
/// explanation from CyroWall's independently policy-verified manual actions (`SR-LLM-04`).
pub fn format_explanation_text(exp: &IncidentExplanation) -> String {
    let mut out = String::new();
    out.push_str(&format!("[{}]\n", exp.advisory_banner));
    out.push_str(&format!(
        "incident={} digest_hash={} cache_hit={}\n",
        exp.incident_id,
        &exp.digest_hash[..exp.digest_hash.len().min(16)],
        exp.cache_hit
    ));
    match &exp.source {
        ExplanationSource::DeterministicTemplate => {
            out.push_str("source=deterministic_template tokens=0/0\n");
        }
        ExplanationSource::LocalLlmAdvisory { runtime } => {
            out.push_str(&format!(
                "source=local_llm_advisory runtime={} tokens_in={}/{} tokens_out={}/{} latency_ms={}\n",
                runtime,
                exp.token_metrics.input_tokens_estimated,
                exp.token_metrics.input_token_cap,
                exp.token_metrics.output_tokens_estimated,
                exp.token_metrics.output_token_cap,
                exp.token_metrics.latency_ms
            ));
        }
        ExplanationSource::DeterministicFallback { reason } => {
            out.push_str(&format!(
                "source=deterministic_fallback reason={reason:?} tokens_in={}/{} tokens_out=0/{}\n",
                exp.token_metrics.input_tokens_estimated,
                exp.token_metrics.input_token_cap,
                exp.token_metrics.output_token_cap
            ));
        }
    }
    out.push('\n');
    out.push_str(&exp.summary_text);
    out.push_str("\n\n");
    match exp.locale {
        Locale::Tr => out.push_str("Politika doğrulamalı manuel eylemler (LLM'den bağımsız):\n"),
        Locale::En => out.push_str("Policy-verified manual actions (independent of LLM):\n"),
    }
    for action in &exp.policy_verified_actions {
        out.push_str(&format!(
            "  - [{}] {} -> `{}`\n",
            action.action_id, action.label, action.command_hint
        ));
    }
    out
}
