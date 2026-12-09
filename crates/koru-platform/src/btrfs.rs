//! Optional Btrfs read-only snapshot adapter interface (full implementation: Faz 09).
//!
//! Snapshots are an auxiliary local recovery layer, NEVER a backup or zero-data-loss guarantee.

use koru_core::KoruError;

/// Result metadata of a read-only local Btrfs snapshot request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotReceipt {
    pub snapshot_id: String,
    pub read_only: bool,
}

/// Contract implemented by the optional Btrfs snapshot backend.
pub trait BtrfsSnapshotAdapter {
    /// Returns true if the target path sits on a supported Btrfs subvolume.
    fn is_supported(&self) -> bool;

    /// Always returns an explicit reminder that snapshots are not backups.
    fn disclaimer(&self) -> &'static str {
        "Btrfs snapshots are a local recovery aid, not a backup and not a zero-data-loss guarantee."
    }
}

/// Safe stub used when the `btrfs` feature is disabled or unavailable.
#[derive(Debug, Default)]
pub struct BtrfsFallbackStub;

impl BtrfsFallbackStub {
    pub fn try_initialize() -> Result<Self, KoruError> {
        if !cfg!(feature = "btrfs") {
            return Err(KoruError::PlatformFeatureFallback(
                "Btrfs snapshot feature disabled; snapshot layer inactive".to_owned(),
            ));
        }
        Ok(Self)
    }
}

impl BtrfsSnapshotAdapter for BtrfsFallbackStub {
    fn is_supported(&self) -> bool {
        false
    }
}
