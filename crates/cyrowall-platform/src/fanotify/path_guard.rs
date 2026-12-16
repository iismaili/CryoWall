//! Untrusted filesystem path normalization, scope enforcement, and symlink/traversal guard (`SR-FS-02`).
//!
//! All filenames from `FAN_EVENT_INFO_TYPE_DFID_NAME` and `/proc/self/fd/<fd>` readlink outputs
//! are treated as adversary-controlled input. File contents are never read.

use std::fs;
use std::path::{Component, Path, PathBuf};

use cyrowall_core::{CyroWallError, ProtectedRootConfig, default_cyrowall_internal_exclusions};
use cyrowall_events::{MAX_PATH_BYTES, sanitize_untrusted_text};

/// Canonicalized user-selected protected directory root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalProtectedRoot {
    pub label: String,
    pub canonical_path: PathBuf,
    pub owner_uid: u32,
}

/// Reason a candidate path was excluded before entering the detection queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionReason {
    /// Path matches CyroWall's own state/log/runtime directories.
    CyroWallInternal,
    /// Path matches an explicit user-configured ignore/cache directory.
    UserExcluded,
}

/// Outcome of validating and normalizing an untrusted event path against [`ProtectedScope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathGuardOutcome {
    /// Event path is strictly inside a user-selected protected root.
    InScope {
        root_label: String,
        relative_path_root_only: String,
        was_deleted: bool,
    },
    /// Event path fell inside an explicit exclusion (counted as visibility reduction).
    Excluded { reason: ExclusionReason },
    /// Event path is outside all configured protected roots (ignored cleanly).
    OutsideScope,
    /// Untrusted filename or path attempted traversal (`..`), NUL injection, or absolute injection.
    TraversalRejected,
    /// A path component is a symlink pointing outside the protected root.
    SymlinkEscapeRejected,
}

/// Validated monitoring scope enforcing `README.md` §4 #1 (user-selected roots only)
/// and early exclusion of CyroWall internal and user-ignored paths.
#[derive(Debug, Clone)]
pub struct ProtectedScope {
    roots: Vec<CanonicalProtectedRoot>,
    cyrowall_exclusions: Vec<PathBuf>,
    user_exclusions: Vec<PathBuf>,
}

impl ProtectedScope {
    /// Builds a validated scope by canonicalizing existing protected roots and rejecting
    /// symlinks at the root boundary, non-directories, or forbidden system roots.
    pub fn from_configs(
        roots: &[ProtectedRootConfig],
        user_exclusions: &[PathBuf],
    ) -> Result<Self, CyroWallError> {
        let mut canonical_roots = Vec::with_capacity(roots.len());
        for root in roots {
            let meta = fs::symlink_metadata(&root.path).map_err(|e| {
                CyroWallError::ConfigSafetyViolation(format!(
                    "protected root '{}' does not exist or is unreadable: {e}",
                    root.label
                ))
            })?;
            if meta.file_type().is_symlink() {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "protected root '{}' must not be a symlink",
                    root.label
                )));
            }
            if !meta.is_dir() {
                return Err(CyroWallError::ConfigSafetyViolation(format!(
                    "protected root '{}' must be a directory",
                    root.label
                )));
            }
            let canonical = fs::canonicalize(&root.path)?;
            if canonical == Path::new("/") {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "canonicalized root `/` is forbidden".to_owned(),
                ));
            }
            canonical_roots.push(CanonicalProtectedRoot {
                label: root.label.clone(),
                canonical_path: canonical,
                owner_uid: root.owner_uid,
            });
        }

        let cyrowall_exclusions = default_cyrowall_internal_exclusions()
            .into_iter()
            .map(|p| fs::canonicalize(&p).unwrap_or(p))
            .collect();

        let mut canonical_exclusions = Vec::with_capacity(user_exclusions.len());
        for ex in user_exclusions {
            if !ex.is_absolute() || ex == Path::new("/") {
                return Err(CyroWallError::ConfigSafetyViolation(
                    "excluded path must be a non-root absolute path".to_owned(),
                ));
            }
            // Canonicalize if existing on disk; otherwise preserve cleaned absolute path.
            canonical_exclusions.push(fs::canonicalize(ex).unwrap_or_else(|_| ex.clone()));
        }

        Ok(Self {
            roots: canonical_roots,
            cyrowall_exclusions,
            user_exclusions: canonical_exclusions,
        })
    }

    pub fn roots(&self) -> &[CanonicalProtectedRoot] {
        &self.roots
    }

    pub fn cyrowall_exclusions(&self) -> &[PathBuf] {
        &self.cyrowall_exclusions
    }

    pub fn user_exclusions(&self) -> &[PathBuf] {
        &self.user_exclusions
    }

    /// Validates an untrusted full path (e.g. from `readlink("/proc/self/fd/<fd>")`).
    pub fn evaluate_full_path(&self, raw_bytes: &[u8]) -> PathGuardOutcome {
        if raw_bytes.contains(&0) {
            return PathGuardOutcome::TraversalRejected;
        }
        let lossy = String::from_utf8_lossy(raw_bytes);
        let (stripped, was_deleted) = match lossy.strip_suffix(" (deleted)") {
            Some(prefix) => (prefix, true),
            None => (lossy.as_ref(), false),
        };

        let candidate = Path::new(stripped);
        if !candidate.is_absolute() {
            return PathGuardOutcome::TraversalRejected;
        }

        // Reject any `..` traversal component in untrusted path input.
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return PathGuardOutcome::TraversalRejected;
        }

        if let Some(reason) = self.check_exclusions(candidate) {
            return PathGuardOutcome::Excluded { reason };
        }

        // Match longest canonical root prefix first to support nested root definitions cleanly.
        let mut matched: Option<&CanonicalProtectedRoot> = None;
        for root in &self.roots {
            if candidate.starts_with(&root.canonical_path)
                && matched.is_none_or(|m| {
                    root.canonical_path.as_os_str().len() > m.canonical_path.as_os_str().len()
                })
            {
                matched = Some(root);
            }
        }

        let Some(root) = matched else {
            return PathGuardOutcome::OutsideScope;
        };

        let Ok(rel) = candidate.strip_prefix(&root.canonical_path) else {
            return PathGuardOutcome::OutsideScope;
        };

        // Verify no existing path component inside the root is a symlink escaping outside.
        if !was_deleted && self.has_escaping_symlink(&root.canonical_path, rel) {
            return PathGuardOutcome::SymlinkEscapeRejected;
        }

        let rel_sanitized = sanitize_relative_path(rel);
        PathGuardOutcome::InScope {
            root_label: root.label.clone(),
            relative_path_root_only: rel_sanitized,
            was_deleted,
        }
    }

    /// Validates an untrusted filename delivered by `FAN_EVENT_INFO_TYPE_DFID_NAME`
    /// under a known canonical parent directory (`parent_dir`).
    pub fn evaluate_dfid_name(
        &self,
        parent_dir: &Path,
        untrusted_name_bytes: &[u8],
    ) -> PathGuardOutcome {
        if untrusted_name_bytes.is_empty() || untrusted_name_bytes.contains(&0) {
            return PathGuardOutcome::TraversalRejected;
        }

        // A DFID_NAME child entry must be a single path segment — never contain `/` or `..`.
        if untrusted_name_bytes.contains(&b'/')
            || untrusted_name_bytes == b".."
            || untrusted_name_bytes == b"."
        {
            return PathGuardOutcome::TraversalRejected;
        }

        let name_lossy = String::from_utf8_lossy(untrusted_name_bytes);
        let full = parent_dir.join(name_lossy.as_ref());
        self.evaluate_full_path(full.as_os_str().as_encoded_bytes())
    }

    fn check_exclusions(&self, candidate: &Path) -> Option<ExclusionReason> {
        if self
            .cyrowall_exclusions
            .iter()
            .any(|ex| candidate.starts_with(ex))
        {
            return Some(ExclusionReason::CyroWallInternal);
        }
        if self
            .user_exclusions
            .iter()
            .any(|ex| candidate.starts_with(ex))
        {
            return Some(ExclusionReason::UserExcluded);
        }
        None
    }

    fn has_escaping_symlink(&self, canonical_root: &Path, rel: &Path) -> bool {
        let mut cursor = canonical_root.to_path_buf();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    cursor.push(seg);
                    if let Ok(meta) = fs::symlink_metadata(&cursor)
                        && meta.file_type().is_symlink()
                    {
                        // Check symlink target: if canonical target does not remain inside root
                        // (or is dangling/unresolvable), treat as escape risk.
                        match fs::canonicalize(&cursor) {
                            Ok(target) if target.starts_with(canonical_root) => {}
                            _ => return true,
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
            }
        }
        false
    }
}

fn sanitize_relative_path(rel: &Path) -> String {
    let raw = rel.to_string_lossy();
    let cleaned = sanitize_untrusted_text(&raw, MAX_PATH_BYTES);
    if cleaned.is_empty() {
        ".".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_in_scope_and_rejects_traversal_nul_exclusions_and_symlink_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root_dir = tmp.path().join("protected");
        let cache_dir = root_dir.join(".cache");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&cache_dir).expect("mkdir");
        fs::create_dir_all(&outside_dir).expect("mkdir");
        fs::write(root_dir.join("note.txt"), b"ok").expect("write");

        let scope = ProtectedScope::from_configs(
            &[ProtectedRootConfig {
                label: "Docs".to_owned(),
                path: root_dir.clone(),
                owner_uid: 1000,
                canary_subdir: None,
            }],
            std::slice::from_ref(&cache_dir),
        )
        .expect("scope");

        let canonical_root = fs::canonicalize(&root_dir).expect("canon");

        // Valid in-scope file
        assert_eq!(
            scope.evaluate_dfid_name(&canonical_root, b"note.txt"),
            PathGuardOutcome::InScope {
                root_label: "Docs".to_owned(),
                relative_path_root_only: "note.txt".to_owned(),
                was_deleted: false,
            }
        );

        // Traversal / slash / NUL injection in DFID_NAME
        assert_eq!(
            scope.evaluate_dfid_name(&canonical_root, b"../outside"),
            PathGuardOutcome::TraversalRejected
        );
        assert_eq!(
            scope.evaluate_dfid_name(&canonical_root, b".."),
            PathGuardOutcome::TraversalRejected
        );
        assert_eq!(
            scope.evaluate_dfid_name(&canonical_root, b"evil\0name"),
            PathGuardOutcome::TraversalRejected
        );
        assert_eq!(
            scope.evaluate_full_path(
                format!("{}/../outside/secret.txt", canonical_root.display()).as_bytes()
            ),
            PathGuardOutcome::TraversalRejected
        );

        // Excluded cache directory
        assert_eq!(
            scope.evaluate_full_path(
                format!("{}/.cache/tmp.bin", canonical_root.display()).as_bytes()
            ),
            PathGuardOutcome::Excluded {
                reason: ExclusionReason::UserExcluded
            }
        );

        // CyroWall internal directory exclusion
        assert_eq!(
            scope.evaluate_full_path(b"/var/lib/cyrowall/incidents/journal.jsonl"),
            PathGuardOutcome::Excluded {
                reason: ExclusionReason::CyroWallInternal
            }
        );

        // Deleted file path
        assert_eq!(
            scope.evaluate_full_path(
                format!("{}/gone.txt (deleted)", canonical_root.display()).as_bytes()
            ),
            PathGuardOutcome::InScope {
                root_label: "Docs".to_owned(),
                relative_path_root_only: "gone.txt".to_owned(),
                was_deleted: true,
            }
        );

        // Symlink escaping outside root
        #[cfg(unix)]
        {
            let link = canonical_root.join("escape_link");
            std::os::unix::fs::symlink(&outside_dir, &link).expect("symlink");
            assert_eq!(
                scope.evaluate_dfid_name(&canonical_root, b"escape_link"),
                PathGuardOutcome::SymlinkEscapeRejected
            );
        }
    }
}
