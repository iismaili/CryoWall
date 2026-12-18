//! Linux Btrfs read-only snapshot backend and deterministic sandbox simulator
//! (`ADR-006`, `SR-FS-03`, `SR-STORE-01`, `SR-STORE-03`, `09-SNAPSHOT-KURTARMA/TODO.md`).
//!
//! Safety guarantees:
//! - Never executes a shell (`sh -c`); invokes fixed absolute binaries (`/usr/bin/ionice`,
//!   `/usr/bin/btrfs`) with `--` argument terminators and bounded wall-clock timeouts.
//! - Always creates read-only snapshots (`-r`) and verifies `ro=true` before reporting success.
//! - Verifies `0700 root:root` snapshot destination isolation before every mutation.
//! - Rejects symlinks and path traversal in source, destination, and delete paths.

use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cyrowall_core::{
    ConfiguredSubvolume, CreatedSnapshotInfo, CyroWallError, DiskSpaceReading,
    MAX_INSPECTION_SAMPLE_ENTRIES, ReadonlySnapshotContentSummary,
    SNAPSHOT_NOT_A_BACKUP_DISCLAIMER, SnapshotBackend, SnapshotBackendError, SnapshotIoPriority,
    SubvolumeValidation,
};
use cyrowall_events::sanitize_untrusted_text;

use crate::btrfs::probe::{
    BTRFS_SUBVOLUME_ROOT_INODE, find_trusted_binary, parse_btrfs_subvolume_list_nested,
    probe_filesystem_path, scan_nested_subvolumes_readonly, verify_snapshot_root_isolation,
};

/// Result metadata of a read-only local Btrfs snapshot request (preserved API compatibility).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotReceipt {
    pub snapshot_id: String,
    pub read_only: bool,
}

/// Contract implemented by the optional Btrfs snapshot backend (preserved API compatibility).
pub trait BtrfsSnapshotAdapter {
    /// Returns true if the target path sits on a supported Btrfs subvolume.
    fn is_supported(&self) -> bool;

    /// Always returns an explicit reminder that snapshots are not backups.
    fn disclaimer(&self) -> &'static str {
        SNAPSHOT_NOT_A_BACKUP_DISCLAIMER
    }
}

/// Safe stub used when the `btrfs` feature is disabled or unavailable.
#[derive(Debug, Default)]
pub struct BtrfsFallbackStub;

impl BtrfsFallbackStub {
    pub fn try_initialize() -> Result<Self, CyroWallError> {
        if !cfg!(feature = "btrfs") {
            return Err(CyroWallError::PlatformFeatureFallback(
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

// ---------------------------------------------------------------------------
// Live Linux Btrfs Snapshot Backend
// ---------------------------------------------------------------------------

/// Production Linux Btrfs backend invoking `/usr/bin/ionice` + `/usr/bin/btrfs` with strict
/// timeout, isolation, and read-only post-verification.
#[derive(Debug, Clone)]
pub struct LinuxBtrfsSnapshotBackend {
    btrfs_cli: Option<PathBuf>,
    ionice_cli: Option<PathBuf>,
    require_root_owner: bool,
}

impl LinuxBtrfsSnapshotBackend {
    /// Creates a production backend enforcing strict `0700 root:root` destination ownership.
    pub fn new_privileged() -> Self {
        Self {
            btrfs_cli: find_trusted_binary(&["/usr/bin/btrfs", "/sbin/btrfs", "/usr/sbin/btrfs"]),
            ionice_cli: find_trusted_binary(&["/usr/bin/ionice", "/bin/ionice"]),
            require_root_owner: true,
        }
    }

    /// Creates a backend for isolated non-system testing (still enforces `0700` and no symlinks).
    pub fn new_for_isolated_test() -> Self {
        Self {
            btrfs_cli: find_trusted_binary(&["/usr/bin/btrfs", "/sbin/btrfs", "/usr/sbin/btrfs"]),
            ionice_cli: find_trusted_binary(&["/usr/bin/ionice", "/bin/ionice"]),
            require_root_owner: false,
        }
    }

    fn require_btrfs_cli(&self) -> Result<&Path, SnapshotBackendError> {
        if !cfg!(feature = "btrfs") {
            return Err(SnapshotBackendError::UnsupportedFilesystem(
                "btrfs feature not compiled into this CyroWall build".to_owned(),
            ));
        }
        self.btrfs_cli.as_deref().ok_or_else(|| {
            SnapshotBackendError::UnsupportedFilesystem(
                "btrfs-progs binary not available in trusted system paths".to_owned(),
            )
        })
    }

    fn run_command_with_timeout(
        &self,
        mut cmd: Command,
        timeout: Duration,
    ) -> Result<std::process::Output, SnapshotBackendError> {
        cmd.env_clear()
            .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            SnapshotBackendError::CommandFailed(format!("failed to spawn command: {e}"))
        })?;

        // Drain stdout/stderr concurrently with hard byte caps so verbose btrfs output can
        // never fill the OS pipe buffer and deadlock `try_wait()` (`SEC-P12-08`).
        let stdout_handle = child.stdout.take().map(|mut stdout| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = stdout.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let rem = (64 * 1024usize).saturating_sub(buf.len());
                    if rem > 0 {
                        buf.extend_from_slice(&chunk[..n.min(rem)]);
                    }
                }
                buf
            })
        });
        let stderr_handle = child.stderr.take().map(|mut stderr| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while let Ok(n) = stderr.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let rem = 4096usize.saturating_sub(buf.len());
                    if rem > 0 {
                        buf.extend_from_slice(&chunk[..n.min(rem)]);
                    }
                }
                buf
            })
        });

        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let elapsed = started.elapsed();
                    if elapsed >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(SnapshotBackendError::TimedOut {
                            elapsed_ms: elapsed.as_millis().min(u128::from(u64::MAX)) as u64,
                            timeout_ms: timeout.as_millis().min(u128::from(u64::MAX)) as u64,
                        });
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SnapshotBackendError::CommandFailed(format!(
                        "error waiting on snapshot child process: {e}"
                    )));
                }
            }
        };

        let stdout = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    }

    fn verify_ro_property(
        &self,
        btrfs_cli: &Path,
        snapshot_path: &Path,
        timeout: Duration,
    ) -> Result<bool, SnapshotBackendError> {
        let mut cmd = Command::new(btrfs_cli);
        cmd.args(["property", "get", "-ts"])
            .arg(snapshot_path)
            .arg("ro");
        let output = self.run_command_with_timeout(cmd, timeout)?;
        if !output.status.success() {
            return Ok(false);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.lines().any(|line| line.trim() == "ro=true"))
    }

    fn query_uuid_and_gen(
        &self,
        btrfs_cli: &Path,
        snapshot_path: &Path,
        timeout: Duration,
    ) -> (Option<String>, Option<u64>) {
        let mut cmd = Command::new(btrfs_cli);
        cmd.args(["subvolume", "show"]).arg(snapshot_path);
        let Ok(output) = self.run_command_with_timeout(cmd, timeout) else {
            return (None, None);
        };
        if !output.status.success() {
            return (None, None);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut uuid = None;
        let mut generation = None;
        for line in stdout.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("UUID:") {
                let val = rest.trim();
                if !val.is_empty() && val.len() <= 64 {
                    uuid = Some(val.to_owned());
                }
            } else if let Some(rest) = trimmed.strip_prefix("Generation:")
                && let Ok(g) = rest.trim().parse::<u64>()
            {
                generation = Some(g);
            }
        }
        (uuid, generation)
    }
}

impl BtrfsSnapshotAdapter for LinuxBtrfsSnapshotBackend {
    fn is_supported(&self) -> bool {
        cfg!(all(target_os = "linux", feature = "btrfs")) && self.btrfs_cli.is_some()
    }
}

impl SnapshotBackend for LinuxBtrfsSnapshotBackend {
    fn validate_subvolume(
        &self,
        subvol: &ConfiguredSubvolume,
        snapshot_root: &Path,
    ) -> Result<SubvolumeValidation, SnapshotBackendError> {
        let btrfs_cli = self.require_btrfs_cli()?;

        let src_probe = probe_filesystem_path(&subvol.subvolume_path).map_err(|e| {
            SnapshotBackendError::CommandFailed(format!("cannot probe configured subvolume: {e}"))
        })?;
        if src_probe.is_symlink {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "configured subvolume path is a symlink (refused)".to_owned(),
            ));
        }
        if !src_probe.is_btrfs {
            return Err(SnapshotBackendError::UnsupportedFilesystem(format!(
                "configured path is on `{}` (magic=0x{:x}), not Btrfs",
                src_probe.fs_kind.as_label(),
                src_probe.fs_magic
            )));
        }
        if !src_probe.is_btrfs_subvolume_root {
            return Ok(SubvolumeValidation {
                is_btrfs: true,
                is_subvolume_root: false,
                snapshot_root_isolated_ok: false,
                detected_nested_subvolumes: Vec::new(),
                diagnostic: format!(
                    "configured path inode={} is a regular Btrfs directory, not a Btrfs subvolume root (expected inode={BTRFS_SUBVOLUME_ROOT_INODE})",
                    src_probe.inode
                ),
            });
        }

        let isolation_res = verify_snapshot_root_isolation(snapshot_root, self.require_root_owner);
        let snapshot_root_isolated_ok = isolation_res.is_ok();
        let mut diagnostic = isolation_res.err().unwrap_or_else(|| "ok".to_owned());

        // Verify snapshot_root is also on Btrfs (cross-fs snapshots are impossible in Btrfs).
        if snapshot_root_isolated_ok {
            match probe_filesystem_path(snapshot_root) {
                Ok(dest_probe) if !dest_probe.is_btrfs => {
                    return Err(SnapshotBackendError::UnsupportedFilesystem(format!(
                        "snapshot_root resides on `{}`, not Btrfs",
                        dest_probe.fs_kind.as_label()
                    )));
                }
                Err(e) => {
                    return Err(SnapshotBackendError::CommandFailed(format!(
                        "cannot probe snapshot_root: {e}"
                    )));
                }
                Ok(_) => {}
            }
        }

        // Discover nested subvolumes read-only via bounded inode-256 walk + optional `btrfs subvolume list -o`.
        let mut nested = scan_nested_subvolumes_readonly(&subvol.subvolume_path);
        let mut list_cmd = Command::new(btrfs_cli);
        list_cmd
            .args(["subvolume", "list", "-o"])
            .arg(&subvol.subvolume_path);
        if let Ok(output) = self.run_command_with_timeout(list_cmd, Duration::from_secs(3))
            && output.status.success()
        {
            let parsed =
                parse_btrfs_subvolume_list_nested(&String::from_utf8_lossy(&output.stdout), None);
            for item in parsed {
                if !nested.contains(&item)
                    && nested.len() < cyrowall_core::MAX_KNOWN_NESTED_SUBVOLUMES
                {
                    nested.push(item);
                }
            }
        }

        if snapshot_root_isolated_ok && !nested.is_empty() {
            diagnostic = format!(
                "valid Btrfs subvolume with {} nested subvolume(s) excluded by Btrfs snapshot boundary",
                nested.len()
            );
        }

        Ok(SubvolumeValidation {
            is_btrfs: true,
            is_subvolume_root: true,
            snapshot_root_isolated_ok,
            detected_nested_subvolumes: nested,
            diagnostic,
        })
    }

    fn check_disk_space(
        &self,
        snapshot_root: &Path,
    ) -> Result<DiskSpaceReading, SnapshotBackendError> {
        let probe = probe_filesystem_path(snapshot_root).map_err(|e| {
            SnapshotBackendError::CommandFailed(format!("statfs on snapshot_root failed: {e}"))
        })?;
        Ok(probe.disk_space)
    }

    fn create_readonly_snapshot(
        &self,
        source_subvolume: &Path,
        dest_path: &Path,
        io_priority: SnapshotIoPriority,
        timeout: Duration,
    ) -> Result<CreatedSnapshotInfo, SnapshotBackendError> {
        let btrfs_cli = self.require_btrfs_cli()?;
        let parent = dest_path.parent().ok_or_else(|| {
            SnapshotBackendError::PermissionOrIsolationDenied(
                "snapshot destination has no parent directory".to_owned(),
            )
        })?;
        verify_snapshot_root_isolation(parent, self.require_root_owner)
            .map_err(SnapshotBackendError::PermissionOrIsolationDenied)?;

        if dest_path.exists() || fs::symlink_metadata(dest_path).is_ok() {
            return Err(SnapshotBackendError::CommandFailed(
                "snapshot destination path already exists".to_owned(),
            ));
        }

        let started = Instant::now();
        let mut cmd = if let Some(ref ionice) = self.ionice_cli {
            let (class_arg, level_arg) = io_priority.ionice_args();
            let mut c = Command::new(ionice);
            c.args(["-c", class_arg]);
            if let Some(level) = level_arg {
                c.args(["-n", level]);
            }
            c.arg(btrfs_cli);
            c
        } else {
            Command::new(btrfs_cli)
        };
        cmd.args(["subvolume", "snapshot", "-r", "--"])
            .arg(source_subvolume)
            .arg(dest_path);

        let output = self.run_command_with_timeout(cmd, timeout)?;
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        if !output.status.success() {
            let stderr = sanitize_untrusted_text(&String::from_utf8_lossy(&output.stderr), 256);
            if stderr.contains("No space left") || stderr.contains("ENOSPC") {
                return Err(SnapshotBackendError::DiskSpaceInsufficient(stderr));
            }
            if stderr.contains("Permission denied") || stderr.contains("Operation not permitted") {
                return Err(SnapshotBackendError::PermissionOrIsolationDenied(stderr));
            }
            return Err(SnapshotBackendError::CommandFailed(format!(
                "btrfs subvolume snapshot -r exited {}: {stderr}",
                output.status
            )));
        }

        let remaining = timeout
            .checked_sub(started.elapsed())
            .unwrap_or_else(|| Duration::from_secs(2))
            .max(Duration::from_secs(2));
        let ro_verified = self.verify_ro_property(btrfs_cli, dest_path, remaining)?;
        let (btrfs_uuid, btrfs_generation) =
            self.query_uuid_and_gen(btrfs_cli, dest_path, remaining);

        Ok(CreatedSnapshotInfo {
            snapshot_path: dest_path.to_path_buf(),
            read_only_verified: ro_verified,
            btrfs_uuid,
            btrfs_generation,
            duration_ms: elapsed_ms,
            io_priority_applied: io_priority,
        })
    }

    fn delete_snapshot(
        &self,
        snapshot_root: &Path,
        snapshot_path: &Path,
        timeout: Duration,
    ) -> Result<(), SnapshotBackendError> {
        let btrfs_cli = self.require_btrfs_cli()?;
        verify_snapshot_root_isolation(snapshot_root, self.require_root_owner)
            .map_err(SnapshotBackendError::PermissionOrIsolationDenied)?;

        if snapshot_path.parent() != Some(snapshot_root)
            || snapshot_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "refusing to delete snapshot outside verified snapshot_root".to_owned(),
            ));
        }

        let meta = fs::symlink_metadata(snapshot_path).map_err(|e| {
            SnapshotBackendError::CommandFailed(format!("cannot stat snapshot to delete: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "snapshot delete target is symlink or non-directory".to_owned(),
            ));
        }

        let mut cmd = Command::new(btrfs_cli);
        cmd.args(["subvolume", "delete", "--"]).arg(snapshot_path);
        let output = self.run_command_with_timeout(cmd, timeout)?;
        if !output.status.success() {
            let stderr = sanitize_untrusted_text(&String::from_utf8_lossy(&output.stderr), 256);
            return Err(SnapshotBackendError::CommandFailed(format!(
                "btrfs subvolume delete failed: {stderr}"
            )));
        }
        Ok(())
    }

    fn inspect_readonly_snapshot(
        &self,
        snapshot_root: &Path,
        snapshot_path: &Path,
    ) -> Result<ReadonlySnapshotContentSummary, SnapshotBackendError> {
        let btrfs_cli = self.require_btrfs_cli()?;
        verify_snapshot_root_isolation(snapshot_root, self.require_root_owner)
            .map_err(SnapshotBackendError::PermissionOrIsolationDenied)?;

        if snapshot_path.parent() != Some(snapshot_root)
            || snapshot_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "refusing to inspect snapshot outside verified snapshot_root".to_owned(),
            ));
        }

        let ro_ok = self.verify_ro_property(btrfs_cli, snapshot_path, Duration::from_secs(5))?;
        inspect_directory_bounded(snapshot_path, ro_ok, &[])
    }
}

/// Shared bounded read-only directory inspection helper (never reads file contents).
pub fn inspect_directory_bounded(
    snapshot_path: &Path,
    verified_read_only_on_disk: bool,
    known_nested: &[String],
) -> Result<ReadonlySnapshotContentSummary, SnapshotBackendError> {
    let meta = fs::symlink_metadata(snapshot_path)
        .map_err(|e| SnapshotBackendError::CommandFailed(format!("cannot stat snapshot: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SnapshotBackendError::PermissionOrIsolationDenied(
            "snapshot inspection target is symlink or non-directory".to_owned(),
        ));
    }

    let entries = fs::read_dir(snapshot_path)
        .map_err(|e| SnapshotBackendError::CommandFailed(format!("read_dir failed: {e}")))?;

    let mut sample_names = Vec::new();
    let mut detected_nested_stubs = Vec::new();
    let mut total_sampled = 0usize;
    let mut truncated = false;

    for entry in entries.flatten() {
        total_sampled = total_sampled.saturating_add(1);
        let name = sanitize_untrusted_text(&entry.file_name().to_string_lossy(), 64);
        if sample_names.len() < MAX_INSPECTION_SAMPLE_ENTRIES {
            sample_names.push(name.clone());
        } else {
            truncated = true;
        }
        if known_nested.iter().any(|k| k == &name)
            && let Ok(sub_meta) = fs::symlink_metadata(entry.path())
            && sub_meta.is_dir()
            && fs::read_dir(entry.path())
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false)
        {
            detected_nested_stubs.push(name);
        }
    }

    sample_names.sort();
    detected_nested_stubs.sort();

    Ok(ReadonlySnapshotContentSummary {
        verified_read_only_on_disk,
        total_entries_sampled: total_sampled,
        truncated,
        sample_top_level_names: sample_names,
        detected_nested_stubs,
    })
}

// ---------------------------------------------------------------------------
// Deterministic Sandbox Simulator (`SimulatedBtrfsBackend`)
// ---------------------------------------------------------------------------

/// Controllable state for [`SimulatedBtrfsBackend`] used in sandbox integration & benchmark tests.
#[derive(Debug, Clone)]
pub struct SimulatedBtrfsState {
    pub is_btrfs: bool,
    pub is_subvolume_root: bool,
    pub enforce_0700_isolation: bool,
    pub disk_space: DiskSpaceReading,
    pub detected_nested_subvolumes: Vec<String>,
    pub artificial_delay: Duration,
    pub inject_enospc_on_create: bool,
    pub inject_permission_error: bool,
    pub inject_writable_ro_violation: bool,
    pub created_count: u64,
    pub deleted_count: u64,
    pub last_io_priority: Option<SnapshotIoPriority>,
}

impl Default for SimulatedBtrfsState {
    fn default() -> Self {
        Self {
            is_btrfs: true,
            is_subvolume_root: true,
            enforce_0700_isolation: true,
            disk_space: DiskSpaceReading {
                total_bytes: 100 * 1024 * 1024 * 1024,    // 100 GiB
                available_bytes: 40 * 1024 * 1024 * 1024, // 40 GiB (40%)
            },
            detected_nested_subvolumes: Vec::new(),
            artificial_delay: Duration::ZERO,
            inject_enospc_on_create: false,
            inject_permission_error: false,
            inject_writable_ro_violation: false,
            created_count: 0,
            deleted_count: 0,
            last_io_priority: None,
        }
    }
}

/// Deterministic, unprivileged sandbox Btrfs simulator operating purely inside isolated
/// `SandboxRoot` directories (copies regular files read-only and leaves nested subvolumes as
/// empty stub directories to mirror real Btrfs semantics!).
#[derive(Debug, Clone)]
pub struct SimulatedBtrfsBackend {
    pub state: Arc<Mutex<SimulatedBtrfsState>>,
}

impl SimulatedBtrfsBackend {
    pub fn new(initial: SimulatedBtrfsState) -> Self {
        Self {
            state: Arc::new(Mutex::new(initial)),
        }
    }
}

impl SnapshotBackend for SimulatedBtrfsBackend {
    fn validate_subvolume(
        &self,
        subvol: &ConfiguredSubvolume,
        snapshot_root: &Path,
    ) -> Result<SubvolumeValidation, SnapshotBackendError> {
        let st = self
            .state
            .lock()
            .map_err(|_| SnapshotBackendError::CommandFailed("simulator lock poisoned".to_owned()))?
            .clone();

        if st.inject_permission_error {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "simulated permission denied on subvolume validation".to_owned(),
            ));
        }

        if !st.is_btrfs {
            return Err(SnapshotBackendError::UnsupportedFilesystem(
                "simulated ext4/tmpfs filesystem (not Btrfs)".to_owned(),
            ));
        }

        let isolated_ok = if st.enforce_0700_isolation {
            verify_snapshot_root_isolation(snapshot_root, false).is_ok()
        } else {
            true
        };

        let mut nested = st.detected_nested_subvolumes.clone();
        for known in &subvol.known_nested_subvolumes {
            if !nested.contains(known) {
                nested.push(known.clone());
            }
        }

        Ok(SubvolumeValidation {
            is_btrfs: st.is_btrfs,
            is_subvolume_root: st.is_subvolume_root,
            snapshot_root_isolated_ok: isolated_ok,
            detected_nested_subvolumes: nested,
            diagnostic: if !st.is_subvolume_root {
                "simulated path is a plain directory, not a Btrfs subvolume root".to_owned()
            } else if !isolated_ok {
                "snapshot_root failed 0700 isolation check".to_owned()
            } else {
                "simulated Btrfs subvolume OK".to_owned()
            },
        })
    }

    fn check_disk_space(
        &self,
        _snapshot_root: &Path,
    ) -> Result<DiskSpaceReading, SnapshotBackendError> {
        let st = self.state.lock().map_err(|_| {
            SnapshotBackendError::CommandFailed("simulator lock poisoned".to_owned())
        })?;
        Ok(st.disk_space)
    }

    fn create_readonly_snapshot(
        &self,
        source_subvolume: &Path,
        dest_path: &Path,
        io_priority: SnapshotIoPriority,
        timeout: Duration,
    ) -> Result<CreatedSnapshotInfo, SnapshotBackendError> {
        let st_snapshot = self
            .state
            .lock()
            .map_err(|_| SnapshotBackendError::CommandFailed("simulator lock poisoned".to_owned()))?
            .clone();

        if st_snapshot.inject_permission_error {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "simulated EPERM creating snapshot".to_owned(),
            ));
        }
        if st_snapshot.inject_enospc_on_create {
            return Err(SnapshotBackendError::DiskSpaceInsufficient(
                "simulated ENOSPC during snapshot creation".to_owned(),
            ));
        }

        let started = Instant::now();
        if !st_snapshot.artificial_delay.is_zero() {
            if st_snapshot.artificial_delay > timeout {
                thread::sleep(timeout);
                return Err(SnapshotBackendError::TimedOut {
                    elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                    timeout_ms: timeout.as_millis().min(u128::from(u64::MAX)) as u64,
                });
            }
            thread::sleep(st_snapshot.artificial_delay);
        }

        // Materialize an isolated directory snapshot mimicking Btrfs:
        // - Regular files & normal dirs are copied
        // - Nested subvolumes become EMPTY stub directories (exact Btrfs boundary!)
        fs::create_dir_all(dest_path)
            .map_err(|e| SnapshotBackendError::CommandFailed(format!("mkdir snapshot: {e}")))?;

        if source_subvolume.is_dir() {
            copy_subvolume_mimicking_btrfs_boundary(
                source_subvolume,
                dest_path,
                &st_snapshot.detected_nested_subvolumes,
                0,
            )?;
        }

        if !st_snapshot.inject_writable_ro_violation {
            set_tree_readonly(dest_path)?;
        }

        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let generation = if let Ok(mut guard) = self.state.lock() {
            guard.created_count = guard.created_count.saturating_add(1);
            guard.last_io_priority = Some(io_priority);
            guard.created_count
        } else {
            1
        };

        Ok(CreatedSnapshotInfo {
            snapshot_path: dest_path.to_path_buf(),
            read_only_verified: !st_snapshot.inject_writable_ro_violation,
            btrfs_uuid: Some(format!("sim-uuid-{generation:08}")),
            btrfs_generation: Some(generation),
            duration_ms: elapsed_ms,
            io_priority_applied: io_priority,
        })
    }

    fn delete_snapshot(
        &self,
        snapshot_root: &Path,
        snapshot_path: &Path,
        _timeout: Duration,
    ) -> Result<(), SnapshotBackendError> {
        if snapshot_path.parent() != Some(snapshot_root) {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "refusing to delete snapshot outside snapshot_root".to_owned(),
            ));
        }
        if snapshot_path.exists() {
            set_tree_writable_for_cleanup(snapshot_path)?;
            fs::remove_dir_all(snapshot_path).map_err(|e| {
                SnapshotBackendError::CommandFailed(format!("remove simulated snapshot: {e}"))
            })?;
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.deleted_count = guard.deleted_count.saturating_add(1);
        }
        Ok(())
    }

    fn inspect_readonly_snapshot(
        &self,
        snapshot_root: &Path,
        snapshot_path: &Path,
    ) -> Result<ReadonlySnapshotContentSummary, SnapshotBackendError> {
        if snapshot_path.parent() != Some(snapshot_root) {
            return Err(SnapshotBackendError::PermissionOrIsolationDenied(
                "refusing to inspect snapshot outside snapshot_root".to_owned(),
            ));
        }
        let st = self
            .state
            .lock()
            .map_err(|_| SnapshotBackendError::CommandFailed("simulator lock poisoned".to_owned()))?
            .clone();
        let meta = fs::symlink_metadata(snapshot_path)
            .map_err(|e| SnapshotBackendError::CommandFailed(format!("stat snapshot: {e}")))?;
        let ro_on_disk = (meta.mode() & 0o222) == 0;
        inspect_directory_bounded(snapshot_path, ro_on_disk, &st.detected_nested_subvolumes)
    }
}

fn copy_subvolume_mimicking_btrfs_boundary(
    src_root: &Path,
    dst_root: &Path,
    nested_rel_paths: &[String],
    depth: usize,
) -> Result<(), SnapshotBackendError> {
    if depth > 4 {
        return Ok(());
    }
    let entries = fs::read_dir(src_root)
        .map_err(|e| SnapshotBackendError::CommandFailed(format!("read_dir: {e}")))?;
    for entry in entries.flatten() {
        let src_path = entry.path();
        let name = entry.file_name();
        let dst_path = dst_root.join(&name);
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name_str = name.to_string_lossy();
        if meta.is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|e| SnapshotBackendError::CommandFailed(format!("mkdir stub/dir: {e}")))?;
            // Btrfs boundary: nested subvolumes are left as EMPTY stub directories!
            if nested_rel_paths.iter().any(|n| n == name_str.as_ref()) {
                continue;
            }
            copy_subvolume_mimicking_btrfs_boundary(
                &src_path,
                &dst_path,
                nested_rel_paths,
                depth + 1,
            )?;
        } else if meta.is_file() {
            let _ = fs::copy(&src_path, &dst_path);
        }
    }
    Ok(())
}

fn set_tree_readonly(root: &Path) -> Result<(), SnapshotBackendError> {
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() {
                    set_tree_readonly(&p)?;
                } else if meta.is_file() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o400));
                }
            }
        }
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o500))
        .map_err(|e| SnapshotBackendError::CommandFailed(format!("chmod ro dir: {e}")))?;
    Ok(())
}

fn set_tree_writable_for_cleanup(root: &Path) -> Result<(), SnapshotBackendError> {
    let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.is_dir() {
                    set_tree_writable_for_cleanup(&p)?;
                } else if meta.is_file() {
                    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
    Ok(())
}
