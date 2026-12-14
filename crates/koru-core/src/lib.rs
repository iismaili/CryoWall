#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Core domain logic for KORU: versioned configuration & migration, typed error catalog,
//! redacted structured logging, bounded hot-path data structures, and sandbox test guards.

pub mod attribution;
pub mod bounded;
pub mod canary;
pub mod config;
pub mod detection;
pub mod error;
pub mod logging;
pub mod sandbox;
pub mod sha256;

pub use attribution::{
    AttributionConfig, AttributionEngineStats, AttributionEvidence, AttributionEvidenceKind,
    AttributionProvider, AttributionRequest, InterpreterContext, LaunchHint, PackageOwnership,
    ParentSummary, RawAttributionSnapshot, RawParentSnapshot, RedactedAttributionSummary,
    SourceAttribution, SourceAttributionEngine,
};
pub use bounded::{BoundedProcessMap, BoundedRingQueue, QueuePushOutcome};
pub use canary::{
    CANARY_REGISTRY_SCHEMA_VERSION, CanaryAlert, CanaryAlertKind, CanaryEvaluation, CanaryFormat,
    CanaryIndexEntry, CanaryLookupHit, CanaryLookupIndex, CanaryManager, CanaryMatchBasis,
    CanaryPosition, CanaryRecord, CanaryRegistry, CanaryRegistryStore, CanaryState, CanaryStats,
    FileHandleIdentity, FileIdentityProbe, InitReport, LiveFileIdentity, MAX_REGISTRY_JSON_BYTES,
    ReconcileFinding, ReconcileReport, RecreateOutcome, RedactedCanaryStatus, RemoveReport,
    SelfProcessIdentity, StdFileIdentityProbe,
};
pub use config::{
    CONFIG_SCHEMA_VERSION, CanaryConfig, ConfigMigrationReport, DEFAULT_CANARIES_PER_ROOT,
    DEFAULT_CANARY_SIZE_BYTES, DEFAULT_MAX_BATCH_EVENTS, DEFAULT_MAX_TOTAL_CANARIES,
    DEFAULT_PERMISSION_MAX_INFLIGHT, DEFAULT_READ_BUFFER_BYTES, DEFAULT_RECREATE_COOLDOWN_SECS,
    KoruConfig, LogFormat, MAX_BATCH_EVENTS_LIMIT, MAX_CANARIES_PER_ROOT, MAX_CANARY_SIZE_BYTES,
    MAX_CANARY_SUBDIR_BYTES, MAX_EXCLUDED_PATHS, MAX_PERMISSION_DEADLINE_MS,
    MAX_PERMISSION_INFLIGHT_LIMIT, MAX_READ_BUFFER_BYTES, MAX_RECREATE_COOLDOWN_SECS,
    MAX_TOTAL_CANARIES, MIN_CANARY_SIZE_BYTES, MIN_PERMISSION_DEADLINE_MS, MIN_READ_BUFFER_BYTES,
    MIN_RECREATE_COOLDOWN_SECS, OperationMode, OptionalFeaturesConfig, ProtectedRootConfig,
    QueueLimitsConfig, RetentionConfig, default_koru_internal_exclusions, parse_and_migrate_config,
};
pub use detection::{
    DetectionEngine, DetectionEngineStats, EntropyBudgetConfig, EntropySampler,
    EntropySamplerStats, EvidenceItem, FileTypeWeightPolicy, GroupContext, ProcessPolicyOverride,
    ReplayExpectation, ReplayScenario, ReplayStep, ReplaySummary, RiskAssessment,
    RiskDetectionConfig, RiskLevel, RiskThresholds, SampleOutcome, ScoringWeights, SignalCategory,
    SignalId, VerifiedProcessProfile, WindowMetricsSnapshot, classify_magic_bytes,
    shannon_entropy_bits, shannon_entropy_mbits,
};
pub use error::{ErrorCatalogEntry, ErrorCode, ErrorSeverity, KoruError, error_catalog};
pub use logging::{RedactedAuditRecord, init_structured_logging};
pub use sandbox::{SandboxError, SandboxRoot};
pub use sha256::{Sha256, hex_encode, sha256_bytes, sha256_file_bounded, sha256_hex};
