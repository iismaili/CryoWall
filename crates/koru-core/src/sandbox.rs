//! Isolated sandbox path guard for synthetic tests and future attack simulators (`testing.md`).
//!
//! Enforces that test/simulator file mutations NEVER target `/`, `$HOME`, system paths,
//! symlinks escaping the sandbox, or any path outside an explicitly supplied sandbox root.

use std::fs;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

/// Errors raised when a sandbox boundary check fails.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SandboxError {
    #[error("sandbox root must be an existing directory, got '{0}'")]
    NotADirectory(PathBuf),

    #[error("refusing forbidden sandbox root '{0}' (never touch `/`, `$HOME`, or host roots)")]
    ForbiddenRoot(PathBuf),

    #[error("relative path '{0}' attempts traversal or escape outside sandbox")]
    PathTraversal(PathBuf),

    #[error("path '{0}' resolved via symlink outside sandbox root")]
    SymlinkEscape(PathBuf),

    #[error("I/O error verifying sandbox path: {0}")]
    Io(String),
}

/// Validated, canonicalized temporary root directory for isolated synthetic file operations.
#[derive(Debug, Clone)]
pub struct SandboxRoot {
    canonical_root: PathBuf,
}

impl SandboxRoot {
    /// Validates and locks onto an explicit synthetic sandbox directory.
    ///
    /// Rejects `/`, `$HOME`, `/home`, `/etc`, `/usr`, `/var`, `/proc`, `/sys`, `/dev`,
    /// `/boot`, and any non-directory path.
    pub fn open(path: &Path) -> Result<Self, SandboxError> {
        let canonical = fs::canonicalize(path).map_err(|e| SandboxError::Io(e.to_string()))?;
        if !canonical.is_dir() {
            return Err(SandboxError::NotADirectory(canonical));
        }

        if is_forbidden_sandbox_root(&canonical) {
            return Err(SandboxError::ForbiddenRoot(canonical));
        }

        if let Ok(home) = std::env::var("HOME")
            && let Ok(canonical_home) = fs::canonicalize(&home)
            && canonical == canonical_home
        {
            return Err(SandboxError::ForbiddenRoot(canonical));
        }

        Ok(Self {
            canonical_root: canonical,
        })
    }

    /// Returns the canonical root path of this sandbox.
    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    /// Resolves a relative path strictly inside this sandbox, rejecting `..`, absolute paths,
    /// and symlinks pointing outside the sandbox root.
    pub fn resolve_child(&self, relative: &Path) -> Result<PathBuf, SandboxError> {
        if relative.is_absolute() {
            return Err(SandboxError::PathTraversal(relative.to_path_buf()));
        }

        let mut candidate = self.canonical_root.clone();
        for comp in relative.components() {
            match comp {
                Component::Normal(seg) => {
                    candidate.push(seg);
                    if candidate.exists() || candidate.symlink_metadata().is_ok() {
                        let meta = fs::symlink_metadata(&candidate)
                            .map_err(|e| SandboxError::Io(e.to_string()))?;
                        if meta.file_type().is_symlink() {
                            return Err(SandboxError::SymlinkEscape(candidate));
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SandboxError::PathTraversal(relative.to_path_buf()));
                }
            }
        }

        if !candidate.starts_with(&self.canonical_root) {
            return Err(SandboxError::PathTraversal(relative.to_path_buf()));
        }

        Ok(candidate)
    }
}

fn is_forbidden_sandbox_root(canonical: &Path) -> bool {
    const FORBIDDEN: &[&str] = &[
        "/", "/home", "/root", "/etc", "/usr", "/var", "/proc", "/sys", "/dev", "/boot", "/opt",
        "/bin", "/sbin", "/lib", "/lib64",
    ];
    FORBIDDEN.iter().any(|p| canonical == Path::new(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_root_and_home_as_sandbox() {
        assert!(matches!(
            SandboxRoot::open(Path::new("/")),
            Err(SandboxError::ForbiddenRoot(_))
        ));

        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(&home);
            if home_path.is_dir() {
                assert!(matches!(
                    SandboxRoot::open(&home_path),
                    Err(SandboxError::ForbiddenRoot(_))
                ));
            }
        }
    }

    #[test]
    fn allows_temp_sandbox_and_blocks_traversal_and_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sandbox = SandboxRoot::open(tmp.path()).expect("valid sandbox");

        let ok = sandbox
            .resolve_child(Path::new("nested/dummy.txt"))
            .expect("safe child");
        assert!(ok.starts_with(sandbox.root()));

        assert!(matches!(
            sandbox.resolve_child(Path::new("../escape.txt")),
            Err(SandboxError::PathTraversal(_))
        ));
        assert!(matches!(
            sandbox.resolve_child(Path::new("/etc/passwd")),
            Err(SandboxError::PathTraversal(_))
        ));

        #[cfg(unix)]
        {
            let link_path = sandbox.root().join("bad_link");
            std::os::unix::fs::symlink("/etc", &link_path).expect("create symlink");
            assert!(matches!(
                sandbox.resolve_child(Path::new("bad_link/passwd")),
                Err(SandboxError::SymlinkEscape(_))
            ));
        }
    }
}
