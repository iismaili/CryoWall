//! Linux canary file-identity prober (`ADR-005`, zero `unsafe` in this module).
//!
//! Captures `(device_id, inode, size_bytes)` via `symlink_metadata` plus kernel `(mount_id,
//! file_handle)` via `name_to_handle_at(2)` when built with `--features fanotify`.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use cyrowall_core::{CyroWallError, FileIdentityProbe, LiveFileIdentity};

#[cfg(all(target_os = "linux", feature = "fanotify"))]
use cyrowall_core::{FileHandleIdentity, hex_encode};

#[cfg(all(target_os = "linux", feature = "fanotify"))]
use crate::fanotify::parser::fingerprint_file_handle;
#[cfg(all(target_os = "linux", feature = "fanotify"))]
use crate::fanotify::sys::capture_file_handle_with_mount;

/// Linux identity prober enriching standard `(dev, ino)` with kernel `mount_id` and `file_handle`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxFileIdentityProbe;

impl FileIdentityProbe for LinuxFileIdentityProbe {
    fn probe_regular_file(&self, path: &Path) -> Result<LiveFileIdentity, CyroWallError> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(CyroWallError::CanaryLifecycleFailure(
                "target canary path is not a regular file (symlink or special file rejected)"
                    .to_owned(),
            ));
        }

        #[cfg(all(target_os = "linux", feature = "fanotify"))]
        let file_handle =
            capture_file_handle_with_mount(path).map(|(mount_id, handle_type, handle_bytes)| {
                let fingerprint = fingerprint_file_handle(handle_type, &handle_bytes);
                FileHandleIdentity {
                    mount_id: Some(mount_id),
                    handle_type,
                    handle_hex: hex_encode(&handle_bytes),
                    fingerprint,
                }
            });

        #[cfg(not(all(target_os = "linux", feature = "fanotify")))]
        let file_handle = None;

        Ok(LiveFileIdentity {
            device_id: meta.dev(),
            inode: meta.ino(),
            size_bytes: meta.len(),
            file_handle,
        })
    }
}
