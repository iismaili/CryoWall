#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! Core domain logic for KORU: versioned configuration & migration, typed error catalog,
//! redacted structured logging, bounded hot-path data structures, and sandbox test guards.

pub mod bounded;
pub mod config;
pub mod error;
pub mod logging;
pub mod sandbox;

pub use bounded::{BoundedProcessMap, BoundedRingQueue, QueuePushOutcome};
pub use config::{
    CONFIG_SCHEMA_VERSION, ConfigMigrationReport, KoruConfig, LogFormat, OperationMode,
    OptionalFeaturesConfig, ProtectedRootConfig, QueueLimitsConfig, RetentionConfig,
    parse_and_migrate_config,
};
pub use error::{ErrorCatalogEntry, ErrorCode, ErrorSeverity, KoruError, error_catalog};
pub use logging::{RedactedAuditRecord, init_structured_logging};
pub use sandbox::{SandboxError, SandboxRoot};
