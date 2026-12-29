"""Typed fail-closed errors and path masking utilities for CyroWall TestLab."""

from __future__ import annotations

import os
import pwd
from pathlib import Path


def mask_path(path: str | os.PathLike[str]) -> str:
    """Mask user home directory prefixes so reports and errors do not leak user paths."""
    raw = os.fspath(path)
    candidates: list[str] = []

    env_home = os.environ.get("HOME")
    if env_home:
        candidates.append(env_home.rstrip("/"))
    try:
        pw_home = pwd.getpwuid(os.getuid()).pw_dir
        if pw_home:
            candidates.append(pw_home.rstrip("/"))
    except KeyError:
        pass

    # Replace longest matching home prefix first.
    for home in sorted({c for c in candidates if c and c != "/"}, key=len, reverse=True):
        if raw == home:
            return "<HOME>"
        if raw.startswith(home + "/"):
            return "<HOME>" + raw[len(home) :]

    # Mask any generic /home/<user> prefix as well.
    parts = Path(raw).parts
    if len(parts) >= 3 and parts[0] == "/" and parts[1] == "home":
        rest = "/".join(parts[3:])
        return f"/home/<user>/{rest}" if rest else "/home/<user>"

    return raw


class TestLabError(Exception):
    """Base exception for all fail-closed CyroWall TestLab errors."""


class ForbiddenRootError(TestLabError):
    """Raised when a sandbox root is in a forbidden location (Home, Desktop, Documents, system)."""


class NonEmptyDirectoryError(TestLabError):
    """Raised when attempting to adopt or initialize a non-empty directory."""


class PathGuardError(TestLabError):
    """Base exception for path-guard violations."""


class ExternalPathError(PathGuardError):
    """Raised when a path resolves outside the sandbox root."""


class TraversalError(PathGuardError):
    """Raised when a path contains traversal segments, null bytes, or reserved names."""


class SymlinkError(PathGuardError):
    """Raised when a symlink is encountered in the sandbox root or any target component."""


class HardlinkError(PathGuardError):
    """Raised when a target file has link count != 1 (hardlink)."""


class MountEscapeError(PathGuardError):
    """Raised when a target resides on a different device/mount than the sandbox root."""


class MarkerError(TestLabError):
    """Raised when `.cyrowall-testlab-root` is missing, unreadable, or invalid."""


class ManifestError(TestLabError):
    """Raised when `.cyrowall-testlab-manifest.json` is missing, corrupt, or inconsistent."""


class UntrackedFileError(ManifestError):
    """Raised when an operation or cleanup encounters a file/dir not owned by the manifest."""


class LimitError(TestLabError):
    """Raised when any resource or safety limit is exceeded."""


class InvalidLimitError(LimitError):
    """Raised when configured limits are invalid or exceed hardcoded upper ceilings."""


class DurationLimitExceededError(LimitError):
    """Raised when elapsed monotonic runtime exceeds the configured duration limit."""


class RateLimitExceededError(LimitError):
    """Raised when the operation event rate exceeds the configured events/sec limit."""


class ProcessInterventionError(TestLabError):
    """Base error for Phase 4 opt-in child process intervention tests."""


class OptInRequiredError(ProcessInterventionError):
    """Raised when child process intervention is invoked without explicit opt-in."""


class HostExecutionRefusedError(ProcessInterventionError):
    """Raised when child process intervention is attempted on a host or without VM snapshot."""


class IdentityMismatchError(ProcessInterventionError):
    """Raised when pidfd or (PID, start_time_ticks, UID) verification fails (fail-closed abort)."""


class WatchdogError(ProcessInterventionError):
    """Raised when the independent child watchdog crashes, fails startup, or times out."""


class CollateralStopError(ProcessInterventionError):
    """Raised when CyroWall affects any process other than the harness child (e.g. parent/terminal/IDE)."""
