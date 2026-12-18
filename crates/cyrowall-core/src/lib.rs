#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Core domain logic for CyroWall: versioned configuration & migration, typed error catalog,
//! redacted structured logging, bounded hot-path data structures, and sandbox test guards.

pub mod attribution;
pub mod bounded;
pub mod canary;
pub mod config;
pub mod detection;
pub mod ebpf;
pub mod error;
pub mod explainer;
pub mod logging;
pub mod response;
pub mod sandbox;
pub mod sha256;
pub mod snapshot;
pub mod ux;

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
    CONFIG_SCHEMA_VERSION, CanaryConfig, ConfigMigrationReport, CyroWallConfig,
    DEFAULT_CANARIES_PER_ROOT, DEFAULT_CANARY_SIZE_BYTES, DEFAULT_MAX_BATCH_EVENTS,
    DEFAULT_MAX_TOTAL_CANARIES, DEFAULT_PERMISSION_MAX_INFLIGHT, DEFAULT_READ_BUFFER_BYTES,
    DEFAULT_RECREATE_COOLDOWN_SECS, LogFormat, MAX_BATCH_EVENTS_LIMIT, MAX_CANARIES_PER_ROOT,
    MAX_CANARY_SIZE_BYTES, MAX_CANARY_SUBDIR_BYTES, MAX_EXCLUDED_PATHS, MAX_PERMISSION_DEADLINE_MS,
    MAX_PERMISSION_INFLIGHT_LIMIT, MAX_READ_BUFFER_BYTES, MAX_RECREATE_COOLDOWN_SECS,
    MAX_TOTAL_CANARIES, MIN_CANARY_SIZE_BYTES, MIN_PERMISSION_DEADLINE_MS, MIN_READ_BUFFER_BYTES,
    MIN_RECREATE_COOLDOWN_SECS, OperationMode, OptionalFeaturesConfig, ProtectedRootConfig,
    QueueLimitsConfig, RetentionConfig, default_cyrowall_internal_exclusions,
    parse_and_migrate_config,
};
pub use detection::{
    DetectionEngine, DetectionEngineStats, EntropyBudgetConfig, EntropySampler,
    EntropySamplerStats, EvidenceItem, FileTypeWeightPolicy, GroupContext, ProcessPolicyOverride,
    ReplayExpectation, ReplayScenario, ReplayStep, ReplaySummary, RiskAssessment,
    RiskDetectionConfig, RiskLevel, RiskThresholds, SampleOutcome, ScoringWeights, SignalCategory,
    SignalId, VerifiedProcessProfile, WindowMetricsSnapshot, classify_magic_bytes,
    shannon_entropy_bits, shannon_entropy_mbits,
};
pub use ebpf::{
    DEFAULT_DEDUP_TABLE_CAPACITY, DEFAULT_DEDUP_WINDOW_MS, DEFAULT_EBPF_MAX_BATCH,
    DEFAULT_EBPF_OBJECT_PATH, DEFAULT_EBPF_QUEUE_CAPACITY, DEFAULT_EBPF_RINGBUF_BYTES,
    DEFAULT_PROCESS_CONTEXT_CACHE, DedupCategory, EBPF_ABI_VERSION, EBPF_CFG_ENABLE_EXEC_ARGV,
    EBPF_CFG_ENABLE_NET_CONNECT, EBPF_CFG_ENABLE_OPEN_WRITE, EBPF_CFG_ENABLE_RENAME,
    EBPF_CFG_EXCLUDE_CGROUPS, EBPF_COMM_LEN, EBPF_FILTER_CFG_SIZE_V1,
    EBPF_FLAG_ARGV_SUMMARY_PRESENT, EBPF_FLAG_HINT_TRUNCATED, EBPF_FLAG_NET_CONNECT_PRESENT,
    EBPF_FLAG_PATH_PREFIX_MATCHED, EBPF_FLAG_WRITE_INTENT, EBPF_PATH_HINT_LEN, EBPF_RECORD_SIZE_V1,
    EBPF_TELEMETRY_ROOT_LABEL, EbpfEventKind, EbpfIngestOutcome, EbpfPipelineHealth,
    EbpfProcessContext, EbpfTelemetryConfig, EbpfTelemetryPipeline, EbpfVolumeFilterConfig,
    EventDeduplicator, ExecArgvSummary, MAX_DEDUP_TABLE_CAPACITY, MAX_DEDUP_WINDOW_MS,
    MAX_EBPF_BATCH_LIMIT, MAX_EBPF_CGROUP_FILTERS, MAX_EBPF_PATH_PREFIX_BYTES,
    MAX_EBPF_QUEUE_CAPACITY, MAX_EBPF_RINGBUF_BYTES, MAX_PROCESS_CONTEXT_CACHE,
    MIN_DEDUP_TABLE_CAPACITY, MIN_DEDUP_WINDOW_MS, MIN_EBPF_QUEUE_CAPACITY, MIN_EBPF_RINGBUF_BYTES,
    MIN_PROCESS_CONTEXT_CACHE, NetConnectMetadata, NormalizedEbpfEvent, ParsedEbpfRecord,
    RawEbpfRecordV1, parse_raw_ebpf_record,
};
pub use error::{CyroWallError, ErrorCatalogEntry, ErrorCode, ErrorSeverity, error_catalog};
pub use explainer::{
    BoundedExplanationCache, CompressedEvidenceItem, CompressedIncidentDigest,
    DEFAULT_LLM_CACHE_CAPACITY, DEFAULT_LLM_MAX_INPUT_TOKENS, DEFAULT_LLM_MAX_OUTPUT_TOKENS,
    DEFAULT_LLM_MEMORY_MIB, DEFAULT_LLM_RATE_LIMIT_CALLS, DEFAULT_LLM_RATE_LIMIT_WINDOW_SECS,
    DEFAULT_LLM_THREADS, DEFAULT_LLM_TIMEOUT_MS, DIGEST_SCHEMA_VERSION, DisabledLlmBackend,
    ExplanationRateLimiter, ExplanationSource, ExplanationTokenMetrics, FallbackReason,
    IncidentExplainerEngine, IncidentExplanation, LlmBackendError, LlmInferenceRequest,
    LlmRawResponse, LocalLlmBackend, LocalLlmConfig, LocalLlmRuntimeKind,
    MAX_DIGEST_ATTRIBUTION_FLAGS, MAX_DIGEST_EVIDENCE_BYTES, MAX_DIGEST_EVIDENCE_ITEMS,
    MAX_DIGEST_IDENT_BYTES, MAX_LLM_CACHE_CAPACITY, MAX_LLM_INPUT_TOKENS_CAP, MAX_LLM_MEMORY_MIB,
    MAX_LLM_OUTPUT_TOKENS_CAP, MAX_LLM_RATE_LIMIT_CALLS, MAX_LLM_RATE_LIMIT_WINDOW_SECS,
    MAX_LLM_THREADS, MAX_LLM_TIMEOUT_MS, MIN_LLM_INPUT_TOKENS_FLOOR, MIN_LLM_MEMORY_MIB,
    MIN_LLM_OUTPUT_TOKENS_FLOOR, MIN_LLM_RATE_LIMIT_WINDOW_SECS, MIN_LLM_THREADS,
    MIN_LLM_TIMEOUT_MS, PolicyVerifiedAction, SanitizedLlmOutput, StructuredLlmPrompt,
    advisory_banner, build_structured_prompt, compute_policy_verified_actions, estimate_tokens,
    format_explanation_text, render_deterministic_explanation, sanitize_and_verify_llm_output,
    scrub_llm_field, scrub_llm_label, validate_offline_local_path,
};
pub use logging::{RedactedAuditRecord, init_structured_logging};
pub use response::{
    AllowlistEntry, DEFAULT_EVASION_POLL_INTERVAL_MS, DEFAULT_INCIDENT_DIR,
    DEFAULT_MAX_ACTIVE_SUSPENDED, DEFAULT_MAX_RE_SUSPEND_ATTEMPTS, DEFAULT_MAX_SAMPLE_PATHS,
    DisableProtectionReviewReport, EmergencyStatusReport, EvasionEvent, GENESIS_PREV_HASH,
    INCIDENT_JOURNAL_SCHEMA_VERSION, IncidentJournal, IncidentJournalEvent, IncidentStatus,
    JOURNAL_FILENAME, JournalRecord, LineageContextEntry, LiveProcessSnapshot,
    MAX_ACTIVE_SUSPENDED_CAP, MAX_ALLOWLIST_ENTRIES, MAX_EVASION_POLL_INTERVAL_MS,
    MAX_JOURNAL_BYTES_CAP, MAX_JOURNAL_LINE_BYTES, MAX_RE_SUSPEND_ATTEMPTS_CAP,
    MAX_SAMPLE_PATHS_CAP, MIN_EVASION_POLL_INTERVAL_MS, ManualReviewDecision, MvpActionBoundary,
    PersistedProcessIdentity, ProcessControlOps, ProcessState, ProtectionReason,
    ReconstructedIncident, RedactedIncidentView, ResponseConfig, ResponseContext,
    ResponseController, ResponseDecision, ResponseStats, ResumeExecutionRequest,
    ResumeExecutionResult, ReversibleSignal, SessionAlert, SessionAlertKind, SignalMechanism,
    SignalOutcome, StartupReconcileReport, StopOwnership, StopOwnershipReport,
    VerifiedJournalState, VerifiedSignalTarget, check_protected_process, evaluate_emergency_status,
    evaluate_stop_ownership, execute_verified_resume, parse_and_verify_journal_bytes,
    record_manual_review_in_journal,
};
pub use sandbox::{SandboxError, SandboxRoot};
pub use sha256::{Sha256, hex_encode, sha256_bytes, sha256_file_bounded, sha256_hex};
pub use snapshot::{
    AsyncSnapshotWorker, ConfiguredSubvolume, CorrelatedSnapshotEntry, CreatedSnapshotInfo,
    CreationHealth, DEFAULT_CGROUP_IO_WEIGHT, DEFAULT_CORRELATION_SAFETY_MARGIN_SECS,
    DEFAULT_MAX_TOTAL_SNAPSHOTS, DEFAULT_MIN_FREE_SPACE_MIB, DEFAULT_MIN_FREE_SPACE_PERCENT,
    DEFAULT_PERIODIC_INTERVAL_SECS, DEFAULT_PERIODIC_SNAPSHOTS_PER_SUBVOL,
    DEFAULT_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL, DEFAULT_SNAPSHOT_JOB_TIMEOUT_SECS,
    DEFAULT_SNAPSHOT_METADATA_DIR, DEFAULT_SNAPSHOT_QUEUE_CAPACITY,
    DEFAULT_SNAPSHOT_RETENTION_DAYS, DEFAULT_SNAPSHOT_ROOT, DiskSpaceReading, EnqueueOutcome,
    GuidedRestorePlan, INSPECTION_TOKEN_TTL_MS, IncidentTimelineBoundary, MAX_CGROUP_IO_WEIGHT,
    MAX_CORRELATION_SAFETY_MARGIN_SECS, MAX_FREE_SPACE_MIB_CEIL, MAX_FREE_SPACE_PERCENT_CEIL,
    MAX_INSPECTION_SAMPLE_ENTRIES, MAX_KNOWN_NESTED_SUBVOLUMES, MAX_PERIODIC_INTERVAL_SECS,
    MAX_PERIODIC_SNAPSHOTS_PER_SUBVOL, MAX_POST_INCIDENT_SNAPSHOTS_PER_SUBVOL, MAX_RECENT_OUTCOMES,
    MAX_SNAPSHOT_ALERTS, MAX_SNAPSHOT_CATALOG_BYTES, MAX_SNAPSHOT_JOB_TIMEOUT_SECS,
    MAX_SNAPSHOT_QUEUE_CAPACITY, MAX_SNAPSHOT_RETENTION_DAYS, MAX_SNAPSHOT_SUBVOLUMES,
    MAX_TOTAL_SNAPSHOTS_CAP, MIN_CGROUP_IO_WEIGHT, MIN_CORRELATION_SAFETY_MARGIN_SECS,
    MIN_FREE_SPACE_MIB_FLOOR, MIN_FREE_SPACE_PERCENT_FLOOR, MIN_PERIODIC_INTERVAL_SECS,
    MIN_SNAPSHOT_JOB_TIMEOUT_SECS, MIN_SNAPSHOT_RETENTION_DAYS, MVP_AUTO_RESTORE_DISABLED,
    NESTED_SUBVOLUME_WARNING, POST_INCIDENT_CORRUPTION_WARNING, PruneCandidate, PruneReason,
    ReadonlyInspectionReport, ReadonlySnapshotContentSummary, RecoveryCandidateSafety,
    RedactedSnapshotView, RestorePlanRequest, RestoreStep, RestoreStrategy, RetentionPrunePlan,
    RollbackPlan, SNAPSHOT_CATALOG_FILENAME, SNAPSHOT_CATALOG_SCHEMA_VERSION,
    SNAPSHOT_NOT_A_BACKUP_DISCLAIMER, SnapshotAlert, SnapshotAlertKind, SnapshotBackend,
    SnapshotBackendError, SnapshotCatalog, SnapshotCatalogStore, SnapshotConfig,
    SnapshotIoPriority, SnapshotJobOutcome, SnapshotJobRequest, SnapshotKind, SnapshotRecord,
    SnapshotState, SnapshotWorkerStats, SubvolumeValidation, TimelineCorrelationReport,
    build_guided_restore_plan, compute_inspection_token, correlate_snapshots_for_incident,
    inspect_snapshot_readonly, parse_snapshot_catalog_bytes, plan_retention_prune,
};
pub use ux::{
    AllowlistSuggestion, DEFAULT_CRITICAL_DEDUP_SECS, DEFAULT_MAX_NOTIFICATIONS_PER_MINUTE,
    DEFAULT_SAME_INCIDENT_COOLDOWN_SECS, DesktopNotification, EXPORT_REPORT_SCHEMA_VERSION,
    ExportEnvironmentSummary, ExportPolicySummary, ExportPrivacyAttestation,
    ExportedDiagnosticReport, Locale, MAX_EXPORTED_INCIDENTS, MAX_NOTIFICATION_KEYS,
    NotificationAction, NotificationDeliveryDecision, NotificationRateLimiter,
    Phase14TemplateSections, build_redacted_export_report, escape_dbus_markup_safe,
    format_daemon_offline_guidance, format_notification, format_status_summary,
    suggest_allowlist_for_incident,
};
