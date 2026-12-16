//! Optional Btrfs read-only snapshot adapter, filesystem probe, and sandbox simulator
//! (`ADR-006`, `SR-FS-03`, `SR-STORE-01`, `SR-STORE-03`).
//!
//! Snapshots are an auxiliary local recovery layer sharing the same storage pool and media as
//! live files — NEVER a backup and NEVER a zero-data-loss guarantee.

pub mod adapter;
pub mod probe;

pub use adapter::{
    BtrfsFallbackStub, BtrfsSnapshotAdapter, LinuxBtrfsSnapshotBackend, SimulatedBtrfsBackend,
    SimulatedBtrfsState, SnapshotReceipt, inspect_directory_bounded,
};
pub use probe::{
    BTRFS_SUBVOLUME_ROOT_INODE, BTRFS_SUPER_MAGIC, BtrfsFallbackReason, BtrfsMountEntry,
    BtrfsRuntimeProbe, CIFS_SUPER_MAGIC, EXT4_SUPER_MAGIC, FUSE_SUPER_MAGIC, FilesystemKind,
    MAX_NESTED_SCAN_DEPTH, MAX_NESTED_SCAN_DIRS, NFS_SUPER_MAGIC, OVERLAYFS_SUPER_MAGIC,
    PathFilesystemProbe, RawStatfsInfo, SMB2_SUPER_MAGIC, TMPFS_MAGIC, XFS_SUPER_MAGIC,
    find_trusted_binary, linux_statfs, parse_btrfs_subvolume_list_nested,
    parse_mountinfo_btrfs_mounts, probe_btrfs_runtime, probe_filesystem_path, read_linux_boot_id,
    scan_nested_subvolumes_readonly, verify_snapshot_root_isolation,
};
