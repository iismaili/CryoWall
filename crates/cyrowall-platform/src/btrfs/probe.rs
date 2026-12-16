//! Read-only Linux filesystem, Btrfs subvolume, nested-subvolume, and destination-isolation
//! probes (`ADR-006`, `SR-FS-03`, `SR-STORE-01`, `SR-STORE-03`).
//!
//! Never modifies filesystem state or disables OS security controls.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use cyrowall_core::{
    DiskSpaceReading, MAX_KNOWN_NESTED_SUBVOLUMES, SNAPSHOT_NOT_A_BACKUP_DISCLAIMER,
};
use serde::{Deserialize, Serialize};

/// Linux `statfs(2)` magic number for Btrfs (`include/uapi/linux/magic.h`).
pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;
/// Linux `statfs(2)` magic number for ext2/ext3/ext4.
pub const EXT4_SUPER_MAGIC: i64 = 0xEF53;
/// Linux `statfs(2)` magic number for XFS.
pub const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
/// Linux `statfs(2)` magic number for tmpfs.
pub const TMPFS_MAGIC: i64 = 0x0102_1994;
/// Linux `statfs(2)` magic number for NFS.
pub const NFS_SUPER_MAGIC: i64 = 0x6969;
/// Linux `statfs(2)` magic number for SMB/CIFS.
pub const CIFS_SUPER_MAGIC: i64 = 0xFF53_4D42;
/// Linux `statfs(2)` magic number for SMB2/3.
pub const SMB2_SUPER_MAGIC: i64 = 0xFE53_4D42;
/// Linux `statfs(2)` magic number for FUSE.
pub const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
/// Linux `statfs(2)` magic number for OverlayFS.
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794C_7630;

/// Canonical inode number of every Btrfs subvolume root (`BTRFS_FIRST_FREE_OBJECTID`).
pub const BTRFS_SUBVOLUME_ROOT_INODE: u64 = 256;

/// Hard bounds for read-only nested subvolume discovery to prevent unbounded tree walks.
pub const MAX_NESTED_SCAN_DEPTH: usize = 6;
pub const MAX_NESTED_SCAN_DIRS: usize = 4096;

/// Coarse filesystem classification from Linux `statfs(2)` magic values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemKind {
    Btrfs,
    Ext4,
    Xfs,
    Tmpfs,
    NfsOrSmb,
    Fuse,
    OverlayFs,
    Other(i64),
}

impl FilesystemKind {
    pub const fn from_statfs_magic(magic: i64) -> Self {
        match magic {
            BTRFS_SUPER_MAGIC => Self::Btrfs,
            EXT4_SUPER_MAGIC => Self::Ext4,
            XFS_SUPER_MAGIC => Self::Xfs,
            TMPFS_MAGIC => Self::Tmpfs,
            NFS_SUPER_MAGIC | CIFS_SUPER_MAGIC | SMB2_SUPER_MAGIC => Self::NfsOrSmb,
            FUSE_SUPER_MAGIC => Self::Fuse,
            OVERLAYFS_SUPER_MAGIC => Self::OverlayFs,
            other => Self::Other(other),
        }
    }

    pub const fn is_btrfs(self) -> bool {
        matches!(self, Self::Btrfs)
    }

    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Tmpfs => "tmpfs",
            Self::NfsOrSmb => "nfs_or_smb",
            Self::Fuse => "fuse",
            Self::OverlayFs => "overlayfs",
            Self::Other(_) => "other",
        }
    }
}

/// Structured fallback reason when optional Btrfs snapshots are unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BtrfsFallbackReason {
    FeatureDisabled,
    NonLinuxPlatform,
    BtrfsCliUnavailable,
    NonBtrfsFilesystem,
    NotASubvolumeRoot,
    InsufficientPrivileges,
    SnapshotRootNotIsolated,
}

impl BtrfsFallbackReason {
    pub const fn short_degraded_code(self) -> &'static str {
        match self {
            Self::FeatureDisabled => "CYROWALL-E3002:btrfs_feature_disabled",
            Self::NonLinuxPlatform => "CYROWALL-E3002:btrfs_non_linux_fallback",
            Self::BtrfsCliUnavailable => "CYROWALL-E3002:btrfs_cli_missing_fallback",
            Self::NonBtrfsFilesystem => "CYROWALL-E3002:btrfs_non_btrfs_fs_fallback",
            Self::NotASubvolumeRoot => "CYROWALL-E3002:btrfs_not_subvolume_root",
            Self::InsufficientPrivileges => "CYROWALL-E3001:btrfs_insufficient_privileges",
            Self::SnapshotRootNotIsolated => "CYROWALL-E5004:btrfs_snapshot_root_not_isolated",
        }
    }
}

/// Read-only runtime readiness report surfaced by `cyrowalld --probe` and `cyrowallctl probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsRuntimeProbe {
    pub btrfs_feature_compiled: bool,
    pub btrfs_cli_path: Option<String>,
    pub ionice_cli_path: Option<String>,
    pub btrfs_mounts_detected: usize,
    pub ready_for_snapshots: bool,
    pub fallback_reason: Option<BtrfsFallbackReason>,
    pub diagnostic: String,
    pub not_a_backup_disclaimer: String,
}

/// Read-only probe result for a specific filesystem path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFilesystemProbe {
    pub fs_kind: FilesystemKind,
    pub fs_magic: i64,
    pub is_btrfs: bool,
    pub is_symlink: bool,
    pub is_dir: bool,
    pub inode: u64,
    pub is_btrfs_subvolume_root: bool,
    pub owner_uid: u32,
    pub mode_octal: u32,
    pub disk_space: DiskSpaceReading,
}

/// Parsed Btrfs mount entry from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtrfsMountEntry {
    pub mount_point: PathBuf,
    pub subvol_option: Option<String>,
}

/// Raw `statfs(2)` subset returned by our tiny audited Linux syscall wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawStatfsInfo {
    pub f_type: i64,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

/// Audited Linux `statfs(2)` wrapper (read-only metadata query).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn linux_statfs(path: &Path) -> Result<RawStatfsInfo, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let block_size = u64::try_from(stat.f_bsize).unwrap_or(0);
    #[allow(clippy::useless_conversion)]
    let total_blocks: u64 = u64::try_from(stat.f_blocks).unwrap_or(0);
    #[allow(clippy::useless_conversion)]
    let avail_blocks: u64 = u64::try_from(stat.f_bavail).unwrap_or(0);
    #[allow(clippy::useless_conversion)]
    let f_type: i64 = i64::from(stat.f_type);
    Ok(RawStatfsInfo {
        f_type,
        total_bytes: total_blocks.saturating_mul(block_size),
        available_bytes: avail_blocks.saturating_mul(block_size),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn linux_statfs(_path: &Path) -> Result<RawStatfsInfo, std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "statfs is only implemented on Linux",
    ))
}

/// Probes a path read-only via `symlink_metadata` + `statfs(2)` without mutating the filesystem.
pub fn probe_filesystem_path(path: &Path) -> Result<PathFilesystemProbe, std::io::Error> {
    let meta = fs::symlink_metadata(path)?;
    let is_symlink = meta.file_type().is_symlink();
    let is_dir = meta.is_dir();
    let inode = meta.ino();
    let owner_uid = meta.uid();
    let mode_octal = meta.mode() & 0o777;

    let st = linux_statfs(path)?;
    let fs_kind = FilesystemKind::from_statfs_magic(st.f_type);
    let is_btrfs = fs_kind.is_btrfs();
    let is_btrfs_subvolume_root =
        is_btrfs && is_dir && !is_symlink && inode == BTRFS_SUBVOLUME_ROOT_INODE;

    Ok(PathFilesystemProbe {
        fs_kind,
        fs_magic: st.f_type,
        is_btrfs,
        is_symlink,
        is_dir,
        inode,
        is_btrfs_subvolume_root,
        owner_uid,
        mode_octal,
        disk_space: DiskSpaceReading {
            total_bytes: st.total_bytes,
            available_bytes: st.available_bytes,
        },
    })
}

/// Locates a standard system binary from fixed trusted paths (never relies on untrusted `$PATH`).
pub fn find_trusted_binary(candidates: &[&str]) -> Option<PathBuf> {
    for cand in candidates {
        let p = Path::new(cand);
        if let Ok(meta) = fs::metadata(p)
            && meta.is_file()
            && (meta.mode() & 0o111 != 0)
        {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Probes local Btrfs readiness read-only (`cyrowalld --probe`, `cyrowallctl probe`).
pub fn probe_btrfs_runtime() -> BtrfsRuntimeProbe {
    let compiled = cfg!(feature = "btrfs");
    let btrfs_cli = find_trusted_binary(&["/usr/bin/btrfs", "/sbin/btrfs", "/usr/sbin/btrfs"]);
    let ionice_cli = find_trusted_binary(&["/usr/bin/ionice", "/bin/ionice"]);
    let mount_count = fs::read_to_string("/proc/self/mountinfo")
        .map(|raw| parse_mountinfo_btrfs_mounts(&raw).len())
        .unwrap_or(0);

    if !compiled {
        return BtrfsRuntimeProbe {
            btrfs_feature_compiled: false,
            btrfs_cli_path: btrfs_cli.map(|p| p.display().to_string()),
            ionice_cli_path: ionice_cli.map(|p| p.display().to_string()),
            btrfs_mounts_detected: mount_count,
            ready_for_snapshots: false,
            fallback_reason: Some(BtrfsFallbackReason::FeatureDisabled),
            diagnostic: "Btrfs snapshot feature is compiled out (`--features btrfs` disabled); core protection runs without snapshots.".to_owned(),
            not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        };
    }

    if !cfg!(target_os = "linux") {
        return BtrfsRuntimeProbe {
            btrfs_feature_compiled: true,
            btrfs_cli_path: None,
            ionice_cli_path: None,
            btrfs_mounts_detected: 0,
            ready_for_snapshots: false,
            fallback_reason: Some(BtrfsFallbackReason::NonLinuxPlatform),
            diagnostic: "Non-Linux platform; Btrfs snapshots unavailable.".to_owned(),
            not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        };
    }

    let Some(cli_path) = btrfs_cli else {
        return BtrfsRuntimeProbe {
            btrfs_feature_compiled: true,
            btrfs_cli_path: None,
            ionice_cli_path: ionice_cli.map(|p| p.display().to_string()),
            btrfs_mounts_detected: mount_count,
            ready_for_snapshots: false,
            fallback_reason: Some(BtrfsFallbackReason::BtrfsCliUnavailable),
            diagnostic: "btrfs-progs binary not found in trusted paths (/usr/bin/btrfs); clean fallback without snapshots.".to_owned(),
            not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        };
    };

    if mount_count == 0 {
        return BtrfsRuntimeProbe {
            btrfs_feature_compiled: true,
            btrfs_cli_path: Some(cli_path.display().to_string()),
            ionice_cli_path: ionice_cli.map(|p| p.display().to_string()),
            btrfs_mounts_detected: 0,
            ready_for_snapshots: false,
            fallback_reason: Some(BtrfsFallbackReason::NonBtrfsFilesystem),
            diagnostic: "No mounted Btrfs filesystems detected in /proc/self/mountinfo; clean fallback without snapshots.".to_owned(),
            not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
        };
    }

    BtrfsRuntimeProbe {
        btrfs_feature_compiled: true,
        btrfs_cli_path: Some(cli_path.display().to_string()),
        ionice_cli_path: ionice_cli.map(|p| p.display().to_string()),
        btrfs_mounts_detected: mount_count,
        ready_for_snapshots: true,
        fallback_reason: None,
        diagnostic: format!(
            "Btrfs tools available and {mount_count} Btrfs mount(s) detected (opt-in required per subvolume)."
        ),
        not_a_backup_disclaimer: SNAPSHOT_NOT_A_BACKUP_DISCLAIMER.to_owned(),
    }
}

/// Parses `/proc/self/mountinfo` lines and extracts mounted Btrfs filesystems (pure & fuzz-safe).
pub fn parse_mountinfo_btrfs_mounts(raw: &str) -> Vec<BtrfsMountEntry> {
    let mut out = Vec::new();
    for line in raw.lines().take(4096) {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 5 || right_fields.len() < 3 {
            continue;
        }
        let fs_type = right_fields[0];
        if fs_type != "btrfs" {
            continue;
        }
        let mount_point = PathBuf::from(unescape_mountinfo_path(left_fields[4]));
        let super_opts = right_fields[2];
        let subvol_option = super_opts
            .split(',')
            .find_map(|opt| opt.strip_prefix("subvol=").map(str::to_owned));
        out.push(BtrfsMountEntry {
            mount_point,
            subvol_option,
        });
    }
    out
}

fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Parses `btrfs subvolume list -o <path>` output into bounded relative nested subvolume paths.
pub fn parse_btrfs_subvolume_list_nested(raw: &str, parent_prefix: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed_prefix = parent_prefix
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty());

    for line in raw.lines().take(1024) {
        let Some((_, path_part)) = line.split_once(" path ") else {
            continue;
        };
        let cleaned = path_part.trim().trim_start_matches('/');
        if cleaned.is_empty()
            || cleaned.contains("..")
            || cleaned.chars().any(|c| c.is_control() || c == '\x1b')
        {
            continue;
        }
        let relative = if let Some(prefix) = trimmed_prefix {
            if let Some(rest) = cleaned.strip_prefix(prefix) {
                rest.trim_start_matches('/')
            } else {
                cleaned
            }
        } else {
            cleaned
        };
        if !relative.is_empty() && relative.len() <= 256 && !out.iter().any(|x| x == relative) {
            out.push(relative.to_owned());
            if out.len() >= MAX_KNOWN_NESTED_SUBVOLUMES {
                break;
            }
        }
    }
    out
}

/// Bounded read-only scan inside a Btrfs subvolume detecting descendant nested subvolumes
/// (`ino == 256` on Btrfs). Never follows symlinks.
pub fn scan_nested_subvolumes_readonly(root: &Path) -> Vec<String> {
    let mut nested = Vec::new();
    let Ok(root_probe) = probe_filesystem_path(root) else {
        return nested;
    };
    if !root_probe.is_btrfs {
        return nested;
    }

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut visited_dirs = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth >= MAX_NESTED_SCAN_DEPTH || visited_dirs >= MAX_NESTED_SCAN_DIRS {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited_dirs = visited_dirs.saturating_add(1);
            if visited_dirs >= MAX_NESTED_SCAN_DIRS {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if meta.ino() == BTRFS_SUBVOLUME_ROOT_INODE {
                if let Ok(rel) = path.strip_prefix(root) {
                    let rel_str = rel.to_string_lossy().into_owned();
                    if !rel_str.is_empty()
                        && rel_str.len() <= 256
                        && !nested.contains(&rel_str)
                        && nested.len() < MAX_KNOWN_NESTED_SUBVOLUMES
                    {
                        nested.push(rel_str);
                    }
                }
                // Do not descend into a nested subvolume (it is a separate Btrfs boundary).
                continue;
            }
            stack.push((path, depth + 1));
        }
    }

    nested.sort();
    nested
}

/// Verifies that `snapshot_root` is strictly isolated from unprivileged users (`SR-STORE-01`):
/// - Must be an existing non-symlink directory
/// - Permissions must have zero group/world bits (`mode & 0o077 == 0`, i.e. `0700` or tighter)
/// - When `require_root_owner == true`, owner UID must be `0` (`root`).
pub fn verify_snapshot_root_isolation(
    snapshot_root: &Path,
    require_root_owner: bool,
) -> Result<(), String> {
    if !snapshot_root.is_absolute()
        || snapshot_root == Path::new("/")
        || snapshot_root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("snapshot_root must be a canonical non-root absolute path".to_owned());
    }

    // Check every existing ancestor component is not a symlink hazard at the leaf.
    let meta = fs::symlink_metadata(snapshot_root)
        .map_err(|e| format!("cannot stat snapshot_root: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("snapshot_root is a symlink or non-directory".to_owned());
    }
    let mode = meta.mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "snapshot_root permissions are {:04o}; must be 0700 (no group/world access)",
            mode
        ));
    }
    if require_root_owner && meta.uid() != 0 {
        return Err(format!(
            "snapshot_root owner uid={} must be 0 (root:root) per SR-STORE-01",
            meta.uid()
        ));
    }
    Ok(())
}

/// Reads `/proc/sys/kernel/random/boot_id` prefix for same-boot monotonic timeline correlation.
pub fn read_linux_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 64)
}
