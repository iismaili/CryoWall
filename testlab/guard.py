"""Fail-closed path guard, root policy, and fd-based symlink/hardlink/mount checks."""

from __future__ import annotations

import ctypes
import errno
import os
import posixpath
import pwd
import stat
from pathlib import Path
from typing import Final

from .errors import (
    ExternalPathError,
    ForbiddenRootError,
    HardlinkError,
    MountEscapeError,
    PathGuardError,
    SymlinkError,
    TraversalError,
    UntrackedFileError,
    mask_path,
)

MARKER_FILENAME: Final[str] = ".cyrowall-testlab-root"
MANIFEST_FILENAME: Final[str] = ".cyrowall-testlab-manifest.json"
RESERVED_PREFIX: Final[str] = ".cyrowall-testlab-"

FORBIDDEN_EXACT_ROOTS: Final[frozenset[str]] = frozenset(
    {
        "/",
        "/tmp",
        "/var/tmp",
    }
)

FORBIDDEN_PREFIX_ROOTS: Final[tuple[str, ...]] = (
    "/home",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/etc",
    "/usr",
    "/var",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/opt",
    "/srv",
    "/mnt",
    "/media",
)

FORBIDDEN_COMPONENTS_LOWER: Final[frozenset[str]] = frozenset(
    {
        "desktop",
        "documents",
    }
)


def _is_under_or_equal(path: str, prefix: str) -> bool:
    prefix_norm = prefix.rstrip("/") or "/"
    path_norm = path.rstrip("/") or "/"
    if prefix_norm == "/":
        return True
    return path_norm == prefix_norm or path_norm.startswith(prefix_norm + "/")


def _collect_user_forbidden_paths() -> list[str]:
    paths: set[str] = set()
    for env_key in ("HOME", "XDG_DESKTOP_DIR", "XDG_DOCUMENTS_DIR"):
        val = os.environ.get(env_key)
        if val and os.path.isabs(val):
            paths.add(posixpath.normpath(val))
            paths.add(os.path.realpath(val))

    for uid in {os.getuid(), os.geteuid()}:
        try:
            home = pwd.getpwuid(uid).pw_dir
            if home and os.path.isabs(home):
                paths.add(posixpath.normpath(home))
                paths.add(os.path.realpath(home))
        except KeyError:
            pass

    return [p for p in paths if p and p != "/"]


def _reject_symlink_ancestors(raw_path: str) -> None:
    """Reject if any existing component along raw_path is a symlink."""
    parts = Path(raw_path).parts
    if not parts or parts[0] != "/":
        raise ForbiddenRootError(f"Sandbox root must be an absolute path: {mask_path(raw_path)}")

    current = "/"
    for part in parts[1:]:
        current = posixpath.join(current, part)
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            # Remaining components do not exist yet; stop walking ancestors.
            break
        except OSError as exc:
            raise PathGuardError(f"Cannot inspect path component {mask_path(current)}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SymlinkError(f"Symlink component forbidden in sandbox path: {mask_path(current)}")


def validate_sandbox_root_path(candidate: str | os.PathLike[str]) -> Path:
    """Validate that a sandbox root path is strictly outside Home/Desktop/Documents/system dirs."""
    raw = os.fspath(candidate)
    if not raw or "\x00" in raw:
        raise TraversalError("Sandbox root path is empty or contains null byte")
    if not os.path.isabs(raw):
        raise ForbiddenRootError(f"Sandbox root must be an absolute path: {mask_path(raw)}")

    raw_parts = Path(raw).parts
    if ".." in raw_parts:
        raise TraversalError(f"Path traversal forbidden in sandbox root: {mask_path(raw)}")

    # Reject symlink components before resolution as well.
    _reject_symlink_ancestors(raw)

    norm_raw = posixpath.normpath(raw)
    real_path = os.path.realpath(norm_raw)
    if real_path != norm_raw:
        raise SymlinkError(
            f"Sandbox root canonical path differs from raw path: {mask_path(norm_raw)}"
        )

    user_forbidden = _collect_user_forbidden_paths()

    for check_path in (norm_raw, real_path):
        if check_path in FORBIDDEN_EXACT_ROOTS:
            raise ForbiddenRootError(
                f"Sandbox root cannot be a top-level shared/root directory: {mask_path(check_path)}"
            )
        for prefix in FORBIDDEN_PREFIX_ROOTS:
            if _is_under_or_equal(check_path, prefix):
                raise ForbiddenRootError(
                    f"Sandbox root forbidden under {prefix}: {mask_path(check_path)}"
                )
        for user_dir in user_forbidden:
            if _is_under_or_equal(check_path, user_dir):
                raise ForbiddenRootError(
                    f"Sandbox root forbidden inside user directory: {mask_path(check_path)}"
                )
        for comp in Path(check_path).parts:
            if comp.lower() in FORBIDDEN_COMPONENTS_LOWER:
                raise ForbiddenRootError(
                    f"Sandbox root forbidden under Desktop/Documents: {mask_path(check_path)}"
                )

    return Path(real_path)


def validate_relative_path(
    rel_path: str | os.PathLike[str],
    *,
    allow_reserved: bool = False,
) -> str:
    """Validate a fixture relative path inside the sandbox and return its canonical POSIX form."""
    if not isinstance(rel_path, (str, os.PathLike)):
        raise TraversalError("Relative path must be a string or PathLike")
    raw = os.fspath(rel_path)
    if not raw or "\x00" in raw:
        raise TraversalError("Fixture path is empty or contains null byte")
    if "\\" in raw:
        raise TraversalError(f"Backslashes are forbidden in fixture paths: {raw!r}")
    if raw.startswith("/") or os.path.isabs(raw):
        raise ExternalPathError(f"Absolute/external path is forbidden: {mask_path(raw)}")

    raw_parts = raw.split("/")
    cleaned: list[str] = []
    for part in raw_parts:
        if part in ("", ".", ".."):
            raise TraversalError(f"Invalid or traversal segment {part!r} in path: {raw!r}")
        if not allow_reserved and (
            part in (MARKER_FILENAME, MANIFEST_FILENAME) or part.startswith(RESERVED_PREFIX)
        ):
            raise TraversalError(f"Reserved testlab filename forbidden: {part!r}")
        cleaned.append(part)

    if not cleaned:
        raise TraversalError("Fixture path resolved to empty path")

    return "/".join(cleaned)


def ensure_canonical_inside_root(canonical_root: Path, rel_path: str) -> Path:
    """Perform canonical realpath containment check inside canonical_root."""
    root_str = str(canonical_root)
    candidate = posixpath.join(root_str, rel_path)
    _reject_symlink_ancestors(candidate)
    real_target = os.path.realpath(candidate)

    try:
        common = os.path.commonpath([root_str, real_target])
    except ValueError as exc:
        raise ExternalPathError(f"Target outside sandbox root: {mask_path(candidate)}") from exc

    if common != root_str or real_target == root_str:
        raise ExternalPathError(
            f"Canonical target escapes sandbox root: {mask_path(real_target)}"
        )

    # Because symlinks are forbidden everywhere inside the sandbox, canonical path must match lexical path.
    if real_target != candidate:
        raise SymlinkError(
            f"Canonical path differs from expected sandbox path (symlink detected): {rel_path!r}"
        )

    return Path(real_target)


def open_root_dir_fd(canonical_root: Path, expected_dev: int, expected_ino: int) -> int:
    """Re-open and verify the sandbox root directory without following symlinks."""
    _reject_symlink_ancestors(str(canonical_root))
    if os.path.realpath(str(canonical_root)) != str(canonical_root):
        raise SymlinkError(f"Sandbox root became a symlink: {mask_path(canonical_root)}")

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(str(canonical_root), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            try:
                if stat.S_ISLNK(os.lstat(str(canonical_root)).st_mode):
                    raise SymlinkError(
                        f"Sandbox root is a symlink: {mask_path(canonical_root)}"
                    ) from exc
            except OSError:
                pass
        raise PathGuardError(f"Cannot open sandbox root: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PathGuardError("Sandbox root is not a directory")
        if st.st_dev != expected_dev:
            raise MountEscapeError("Sandbox root device changed (mount escape detected)")
        if st.st_ino != expected_ino:
            raise PathGuardError("Sandbox root inode changed unexpectedly")
        return fd
    except Exception:
        os.close(fd)
        raise


def rollback_created_dirs(root_fd: int, root_dev: int, created_dirs: list[str]) -> None:
    """Best-effort rollback of newly created empty directories deepest-first via dir_fd."""
    for rel_dir in sorted(created_dirs, key=lambda d: (d.count("/"), d), reverse=True):
        parts = rel_dir.split("/")
        try:
            parent_fd, _ = open_parent_dir_fd(root_fd, root_dev, parts[:-1], create_missing=False)
        except Exception:
            continue
        try:
            os.rmdir(parts[-1], dir_fd=parent_fd)
        except OSError:
            pass
        finally:
            os.close(parent_fd)


def open_parent_dir_fd(
    root_fd: int,
    root_dev: int,
    parts: tuple[str, ...] | list[str],
    *,
    create_missing: bool = False,
    allowed_existing_dirs: set[str] | frozenset[str] | None = None,
) -> tuple[int, list[str]]:
    """Walk directory components from root_fd with O_NOFOLLOW + st_dev checks.

    Returns (parent_fd, newly_created_rel_dirs). Caller owns parent_fd (it is always a fresh dup/open).
    """
    created_dirs: list[str] = []
    cur_fd = os.dup(root_fd)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    rel_acc: list[str] = []

    try:
        for part in parts:
            rel_acc.append(part)
            rel_dir = "/".join(rel_acc)
            was_created = False
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    try:
                        if stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode):
                            raise SymlinkError(
                                f"Symlink directory encountered: {rel_dir!r}"
                            ) from exc
                    except OSError:
                        pass
                if exc.errno == errno.ELOOP:
                    raise SymlinkError(f"Symlink directory encountered: {rel_dir!r}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise PathGuardError(
                        f"Expected directory but found non-directory: {rel_dir!r}"
                    ) from exc
                if exc.errno == errno.ENOENT and create_missing:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    next_fd = os.open(part, flags, dir_fd=cur_fd)
                    created_dirs.append(rel_dir)
                    was_created = True
                else:
                    raise PathGuardError(
                        f"Cannot open directory {rel_dir!r}: {exc}"
                    ) from exc

            try:
                st = os.fstat(next_fd)
                if not stat.S_ISDIR(st.st_mode):
                    raise PathGuardError(f"Component is not a directory: {rel_dir!r}")
                if st.st_dev != root_dev:
                    raise MountEscapeError(
                        f"Mount escape detected at directory {rel_dir!r}"
                    )
                if (
                    not was_created
                    and allowed_existing_dirs is not None
                    and rel_dir not in allowed_existing_dirs
                ):
                    raise UntrackedFileError(
                        f"Refusing to traverse untracked directory inside sandbox: {rel_dir!r}"
                    )
            except Exception:
                os.close(next_fd)
                raise

            os.close(cur_fd)
            cur_fd = next_fd

        return cur_fd, created_dirs
    except Exception:
        os.close(cur_fd)
        if created_dirs:
            rollback_created_dirs(root_fd, root_dev, created_dirs)
        raise


def verify_regular_file_stat(
    st: os.stat_result,
    *,
    root_dev: int,
    label: str,
) -> None:
    """Verify a stat_result represents a safe regular file without hardlinks or mount escape."""
    if stat.S_ISLNK(st.st_mode):
        raise SymlinkError(f"Symlink forbidden: {label!r}")
    if not stat.S_ISREG(st.st_mode):
        raise PathGuardError(f"Non-regular file forbidden: {label!r}")
    if st.st_dev != root_dev:
        raise MountEscapeError(f"Mount escape detected (st_dev mismatch): {label!r}")
    if st.st_nlink != 1:
        raise HardlinkError(
            f"Hardlink detected (st_nlink={st.st_nlink} != 1): {label!r}"
        )


def open_regular_file_nofollow(
    parent_fd: int,
    name: str,
    *,
    root_dev: int,
    flags: int,
    label: str,
) -> tuple[int, os.stat_result]:
    """Open an existing file with O_NOFOLLOW and verify regular/no-hardlink/same-device."""
    open_flags = flags | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(name, open_flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkError(f"Symlink forbidden: {label!r}") from exc
        raise PathGuardError(f"Cannot open file {label!r}: {exc}") from exc

    try:
        st = os.fstat(fd)
        verify_regular_file_stat(st, root_dev=root_dev, label=label)
        return fd, st
    except Exception:
        os.close(fd)
        raise


_RENAME_NOREPLACE: Final[int] = 1
_LIBC = ctypes.CDLL(None, use_errno=True)
_RENAMEAT2 = getattr(_LIBC, "renameat2", None)
if _RENAMEAT2 is not None:
    _RENAMEAT2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    _RENAMEAT2.restype = ctypes.c_int


def rename_noreplace_at(
    src_parent_fd: int,
    src_name: str,
    dst_parent_fd: int,
    dst_name: str,
    *,
    dst_label: str,
) -> None:
    """Atomically rename without overwriting destination via Linux renameat2(RENAME_NOREPLACE)."""
    if _RENAMEAT2 is None:
        raise PathGuardError("Atomic renameat2(RENAME_NOREPLACE) is unavailable on this platform")

    ctypes.set_errno(0)
    res = _RENAMEAT2(
        src_parent_fd,
        os.fsencode(src_name),
        dst_parent_fd,
        os.fsencode(dst_name),
        _RENAME_NOREPLACE,
    )
    if res != 0:
        err = ctypes.get_errno()
        if err == errno.EEXIST:
            raise UntrackedFileError(
                f"Refusing to overwrite existing destination path: {dst_label!r}"
            )
        raise PathGuardError(
            f"Atomic rename failed for {dst_label!r}: [Errno {err}] {os.strerror(err)}"
        )
