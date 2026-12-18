//! Versioned, bounded, atomic canary metadata persistence (`DATA_HANDLING.md` §2 & §4, `ADR-005`).
//!
//! Stores ONLY metadata (path inside root, inode, device, optional mount/file-handle, SHA-256,
//! timestamps, state) in root-only storage (`0700`/`0600`) capped at `1 MiB`. Never stores file
//! contents.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canary::templates::{CanaryFormat, CanaryPosition};
use crate::config::{MAX_CANARY_SIZE_BYTES, MAX_TOTAL_CANARIES, MIN_CANARY_SIZE_BYTES};
use crate::error::CyroWallError;
use crate::sha256::hex_encode;

/// Current on-disk canary registry schema version.
pub const CANARY_REGISTRY_SCHEMA_VERSION: u16 = 1;

/// Hard size cap for serialized canary metadata store (`DATA_HANDLING.md` §4: `< 1 MiB`).
pub const MAX_REGISTRY_JSON_BYTES: usize = 1024 * 1024;

/// Maximum length of a stored file handle hex string (`128` raw bytes = `256` hex chars).
pub const MAX_FILE_HANDLE_HEX_BYTES: usize = 256;

/// Canonical registry filename inside `canary.metadata_dir`.
pub const REGISTRY_FILE_NAME: &str = "canary_registry.json";

/// Temporary atomic-write filename cleaned up on startup crash recovery.
pub const REGISTRY_TMP_FILE_NAME: &str = "canary_registry.json.tmp";

/// Lifecycle state of an individual canary file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryState {
    Active,
    Tampered,
    Missing,
    Removed,
}

/// Optional kernel file-handle & mount identity captured via `name_to_handle_at(2)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileHandleIdentity {
    pub mount_id: Option<i32>,
    pub handle_type: i32,
    pub handle_hex: String,
    pub fingerprint: u64,
}

impl FileHandleIdentity {
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.handle_hex.is_empty()
            || self.handle_hex.len() > MAX_FILE_HANDLE_HEX_BYTES
            || !self.handle_hex.len().is_multiple_of(2)
            || !self.handle_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(CyroWallError::CanaryLifecycleFailure(
                "canary record file_handle.handle_hex is invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Persisted metadata for a single CyroWall-managed canary decoy file (`DATA_HANDLING.md` §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryRecord {
    /// Opaque redacted identifier surfaced in general logs instead of full paths.
    pub canary_id: String,
    /// User-configured protected root label.
    pub root_label: String,
    /// Relative path inside the protected root (root-only metadata; never emitted in general logs).
    pub relative_path_root_only: String,
    /// Owning user UID matching the protected root policy.
    pub owner_uid: u32,
    /// Slot index within the protected root (`0..canaries_per_root`).
    pub slot: u8,
    /// Monotonic generation incremented on safe recreation.
    pub generation: u32,
    /// Early/late lexical placement slot.
    pub position: CanaryPosition,
    /// Decoy document format.
    pub format: CanaryFormat,
    /// Filesystem device ID (`st_dev`).
    pub device_id: u64,
    /// Inode number (`st_ino`).
    pub inode: u64,
    /// Optional kernel mount_id + file_handle captured via `name_to_handle_at(2)`.
    #[serde(default)]
    pub file_handle: Option<FileHandleIdentity>,
    /// Exact byte size of generated decoy file.
    pub size_bytes: u64,
    /// Lowercase SHA-256 hex digest of decoy content (`64` hex chars).
    pub sha256_hex: String,
    /// Wall-clock creation timestamp (Unix ms).
    pub created_wall_ms: u64,
    /// Last successful integrity verification timestamp (Unix ms).
    pub last_verified_wall_ms: u64,
    /// Current lifecycle state.
    pub state: CanaryState,
}

impl CanaryRecord {
    /// Validates all field bounds, hex formats, and path traversal safety.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.canary_id.is_empty()
            || self.canary_id.len() > 64
            || !self
                .canary_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CyroWallError::CanaryLifecycleFailure(
                "invalid canary_id in registry".to_owned(),
            ));
        }

        if self.root_label.is_empty()
            || self.root_label.len() > 64
            || self.root_label.contains('/')
            || self.root_label.contains('\\')
            || self
                .root_label
                .chars()
                .any(|c| c.is_control() || c == '\x1b')
        {
            return Err(CyroWallError::CanaryLifecycleFailure(
                "invalid root_label in canary registry".to_owned(),
            ));
        }

        validate_safe_relative_path(&self.relative_path_root_only)?;

        if !is_valid_sha256_hex(&self.sha256_hex) {
            return Err(CyroWallError::CanaryLifecycleFailure(
                "invalid sha256_hex in canary record".to_owned(),
            ));
        }

        if self.size_bytes < MIN_CANARY_SIZE_BYTES as u64
            || self.size_bytes > MAX_CANARY_SIZE_BYTES as u64
        {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "canary size_bytes {} outside {}..={}",
                self.size_bytes, MIN_CANARY_SIZE_BYTES, MAX_CANARY_SIZE_BYTES
            )));
        }

        if let Some(ref fh) = self.file_handle {
            fh.validate()?;
        }

        Ok(())
    }
}

/// Top-level persisted canary registry (`schema_version = 1`, hard cap `< 1 MiB`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryRegistry {
    pub schema_version: u16,
    /// 256-bit per-installation seed (64 hex chars), stored root-only and NEVER logged.
    pub install_seed_hex: String,
    pub records: Vec<CanaryRecord>,
}

impl fmt::Debug for CanaryRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanaryRegistry")
            .field("schema_version", &self.schema_version)
            .field("install_seed_hex", &"<redacted>")
            .field("records_len", &self.records.len())
            .finish()
    }
}

impl CanaryRegistry {
    /// Creates an empty v1 registry initialized with the given 32-byte installation seed.
    pub fn new_with_seed(seed: [u8; 32]) -> Self {
        Self {
            schema_version: CANARY_REGISTRY_SCHEMA_VERSION,
            install_seed_hex: hex_encode(&seed),
            records: Vec::new(),
        }
    }

    /// Decodes the 32-byte installation seed after validation.
    pub fn install_seed_bytes(&self) -> Result<[u8; 32], CyroWallError> {
        decode_32_byte_hex(&self.install_seed_hex)
    }

    /// Parses and validates a bounded JSON registry payload (`<= 1 MiB`, fuzz-tested).
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, CyroWallError> {
        if bytes.len() > MAX_REGISTRY_JSON_BYTES {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "canary registry payload {} bytes exceeds {} byte cap",
                bytes.len(),
                MAX_REGISTRY_JSON_BYTES
            )));
        }
        let reg: Self = serde_json::from_slice(bytes).map_err(|e| {
            CyroWallError::CanaryLifecycleFailure(format!("corrupt canary registry JSON: {e}"))
        })?;
        reg.validate()?;
        Ok(reg)
    }

    /// Serializes the validated registry to bounded JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, CyroWallError> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| {
            CyroWallError::CanaryLifecycleFailure(format!(
                "failed to serialize canary registry: {e}"
            ))
        })?;
        if bytes.len() > MAX_REGISTRY_JSON_BYTES {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "serialized canary registry {} bytes exceeds {} byte cap",
                bytes.len(),
                MAX_REGISTRY_JSON_BYTES
            )));
        }
        Ok(bytes)
    }

    /// Validates schema version, installation seed, global canary cap, and every record.
    pub fn validate(&self) -> Result<(), CyroWallError> {
        if self.schema_version != CANARY_REGISTRY_SCHEMA_VERSION {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "unsupported canary registry schema_version {} (expected {CANARY_REGISTRY_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        let _ = self.install_seed_bytes()?;
        if self.records.len() > usize::from(MAX_TOTAL_CANARIES) {
            return Err(CyroWallError::CanaryLifecycleFailure(format!(
                "canary registry contains {} records, exceeding hard cap {MAX_TOTAL_CANARIES}",
                self.records.len()
            )));
        }
        let mut seen_ids = std::collections::HashSet::with_capacity(self.records.len());
        for rec in &self.records {
            rec.validate()?;
            if !seen_ids.insert(rec.canary_id.as_str()) {
                return Err(CyroWallError::CanaryLifecycleFailure(format!(
                    "duplicate canary_id '{}' in registry",
                    rec.canary_id
                )));
            }
        }
        Ok(())
    }
}

/// Atomic on-disk store for [`CanaryRegistry`] with `0700`/`0600` permissions and crash recovery.
#[derive(Debug, Clone)]
pub struct CanaryRegistryStore {
    dir: PathBuf,
}

impl CanaryRegistryStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn registry_path(&self) -> PathBuf {
        self.dir.join(REGISTRY_FILE_NAME)
    }

    pub fn temp_path(&self) -> PathBuf {
        self.dir.join(REGISTRY_TMP_FILE_NAME)
    }

    /// Ensures the root-only metadata directory exists with `0700` permissions (refusing symlinks
    /// and world-writable directories, `SEC-P12-05`).
    fn ensure_secure_dir(&self) -> Result<(), CyroWallError> {
        if let Ok(meta) = fs::symlink_metadata(&self.dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "canary metadata_dir must be a real directory, not a symlink".to_owned(),
                ));
            }
            let mode = meta.permissions().mode() & 0o7777;
            if (mode & 0o002) != 0 {
                return Err(CyroWallError::CanaryLifecycleFailure(format!(
                    "canary metadata_dir '{}' is world-writable (mode {:04o}); refusing unsafe directory",
                    self.dir.display(),
                    mode
                )));
            }
            if (mode & 0o077) != 0 {
                let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
            }
            return Ok(());
        }
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&self.dir)?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    /// Loads an existing registry or initializes a fresh one with a CSPRNG seed (or explicit seed).
    ///
    /// Automatically cleans up any dangling `.tmp` file left behind by a prior crash.
    pub fn load_or_init(
        &self,
        explicit_seed: Option<[u8; 32]>,
    ) -> Result<(CanaryRegistry, bool), CyroWallError> {
        self.ensure_secure_dir()?;

        // Clean up stale atomic-write temp file from a prior crash if present (never follow symlink).
        let tmp = self.temp_path();
        if let Ok(meta) = fs::symlink_metadata(&tmp) {
            if meta.file_type().is_file() {
                let _ = fs::remove_file(&tmp);
            } else {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "unexpected non-regular file at canary registry temp path".to_owned(),
                ));
            }
        }

        let reg_path = self.registry_path();
        match fs::symlink_metadata(&reg_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(CyroWallError::CanaryLifecycleFailure(
                        "canary registry path is not a regular file".to_owned(),
                    ));
                }
                if meta.len() > MAX_REGISTRY_JSON_BYTES as u64 {
                    return Err(CyroWallError::CanaryLifecycleFailure(format!(
                        "canary registry file {} bytes exceeds 1 MiB cap",
                        meta.len()
                    )));
                }
                let bytes = fs::read(&reg_path)?;
                let reg = CanaryRegistry::from_json_bytes(&bytes)?;
                Ok((reg, false))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let seed = match explicit_seed {
                    Some(s) => s,
                    None => read_os_random_seed()?,
                };
                let reg = CanaryRegistry::new_with_seed(seed);
                self.save_atomic(&reg)?;
                Ok((reg, true))
            }
            Err(err) => Err(CyroWallError::Io(err)),
        }
    }

    /// Loads an existing registry read-only without creating files (used by `cyrowallctl canary status`).
    pub fn load_existing_readonly(&self) -> Result<Option<CanaryRegistry>, CyroWallError> {
        let reg_path = self.registry_path();
        match fs::symlink_metadata(&reg_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(CyroWallError::CanaryLifecycleFailure(
                        "canary registry path is not a regular file".to_owned(),
                    ));
                }
                if meta.len() > MAX_REGISTRY_JSON_BYTES as u64 {
                    return Err(CyroWallError::CanaryLifecycleFailure(format!(
                        "canary registry file {} bytes exceeds 1 MiB cap",
                        meta.len()
                    )));
                }
                let bytes = fs::read(&reg_path)?;
                Ok(Some(CanaryRegistry::from_json_bytes(&bytes)?))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(CyroWallError::Io(err)),
        }
    }

    /// Atomically persists the registry (`0600`, `sync_all`, atomic `rename`).
    pub fn save_atomic(&self, registry: &CanaryRegistry) -> Result<(), CyroWallError> {
        self.ensure_secure_dir()?;
        let bytes = registry.to_json_bytes()?;

        let tmp = self.temp_path();
        if let Ok(meta) = fs::symlink_metadata(&tmp) {
            if meta.file_type().is_file() {
                fs::remove_file(&tmp)?;
            } else {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "refusing to overwrite non-regular file at registry temp path".to_owned(),
                ));
            }
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp, self.registry_path())?;
        if let Ok(dir_fd) = File::open(&self.dir) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    }
}

/// Reads 32 cryptographically random bytes from `/dev/urandom` (Linux CSPRNG, zero dependencies).
pub fn read_os_random_seed() -> Result<[u8; 32], CyroWallError> {
    let mut seed = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut seed)?;
    Ok(seed)
}

pub(crate) fn validate_safe_relative_path(rel: &str) -> Result<(), CyroWallError> {
    if rel.is_empty()
        || rel.len() > 1024
        || rel.contains('\0')
        || rel.chars().any(|c| c.is_control() || c == '\x1b')
    {
        return Err(CyroWallError::CanaryLifecycleFailure(
            "canary relative path failed safety validation".to_owned(),
        ));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(CyroWallError::CanaryLifecycleFailure(
            "canary relative path must not be absolute".to_owned(),
        ));
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(CyroWallError::CanaryLifecycleFailure(
                    "canary relative path contains forbidden traversal component".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_32_byte_hex(hex: &str) -> Result<[u8; 32], CyroWallError> {
    if hex.len() != 64 {
        return Err(CyroWallError::CanaryLifecycleFailure(
            "install_seed_hex must be exactly 64 hex characters".to_owned(),
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, CyroWallError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CyroWallError::CanaryLifecycleFailure(
            "invalid hex character in canary registry".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_install_seed() {
        let reg = CanaryRegistry::new_with_seed([0xAB; 32]);
        let dbg = format!("{reg:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("abababab"));
    }

    #[test]
    fn rejects_corrupt_oversized_and_traversal_registry_payloads() {
        let huge = vec![b' '; MAX_REGISTRY_JSON_BYTES + 1];
        assert!(CanaryRegistry::from_json_bytes(&huge).is_err());

        let bad_ver = br#"{"schema_version":99,"install_seed_hex":"0000000000000000000000000000000000000000000000000000000000000000","records":[]}"#;
        assert!(CanaryRegistry::from_json_bytes(bad_ver).is_err());

        let traversal = br#"{
            "schema_version": 1,
            "install_seed_hex": "0000000000000000000000000000000000000000000000000000000000000000",
            "records": [{
                "canary_id": "cnr-1234",
                "root_label": "Docs",
                "relative_path_root_only": "../etc/passwd",
                "owner_uid": 1000,
                "slot": 0,
                "generation": 1,
                "position": "early",
                "format": "plain_text",
                "device_id": 1,
                "inode": 2,
                "size_bytes": 2048,
                "sha256_hex": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "created_wall_ms": 1,
                "last_verified_wall_ms": 1,
                "state": "active"
            }]
        }"#;
        assert!(CanaryRegistry::from_json_bytes(traversal).is_err());
    }

    #[test]
    fn atomic_store_recovers_from_dangling_tmp_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = CanaryRegistryStore::new(tmp.path().join("meta"));
        let (reg, created) = store.load_or_init(Some([0x55; 32])).expect("init");
        assert!(created);

        // Simulate crash mid-write leaving a truncated `.tmp` file.
        fs::write(store.temp_path(), b"{truncated-json").expect("write stale tmp");
        let (reloaded, created_again) = store.load_or_init(None).expect("recover cleanly");
        assert!(!created_again);
        assert_eq!(reloaded, reg);
        assert!(!store.temp_path().exists());
    }
}
