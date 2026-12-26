"""Fail-closed sandbox lifecycle, guarded fixture operations, and verified cleanup."""

from __future__ import annotations

import errno
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Final

from .errors import (
    ForbiddenRootError,
    HardlinkError,
    ManifestError,
    MountEscapeError,
    NonEmptyDirectoryError,
    PathGuardError,
    SymlinkError,
    UntrackedFileError,
    mask_path,
)
from .guard import (
    MANIFEST_FILENAME,
    MARKER_FILENAME,
    ensure_canonical_inside_root,
    open_parent_dir_fd,
    open_regular_file_nofollow,
    open_root_dir_fd,
    rename_noreplace_at,
    rollback_created_dirs,
    validate_relative_path,
    validate_sandbox_root_path,
    verify_regular_file_stat,
)
from .limits import (
    DEFAULT_LIMITS,
    ExecutionPolicy,
    LimitEnforcer,
    SandboxLimits,
)
from .manifest import (
    ManifestEntry,
    SandboxManifest,
    SandboxMarker,
    load_and_verify_manifest,
    load_and_verify_marker,
    sha256_bytes,
    sha256_fd,
    write_marker_exclusive,
)

DEFAULT_SANDBOX_BASE: Final[Path] = Path("/tmp")


def generate_run_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{ts}-{secrets.token_hex(6)}"


class Sandbox:
    """Guarded, manifest-tracked testlab sandbox.

    Defaults to `ExecutionPolicy(dry_run=True, response_mode="ALERT_ONLY")`.
    Pass `policy=ExecutionPolicy(dry_run=False)` to execute real filesystem operations.
    """

    def __init__(
        self,
        *,
        root_path: Path,
        run_id: str,
        root_dev: int,
        root_ino: int,
        limits: SandboxLimits,
        policy: ExecutionPolicy,
        enforcer: LimitEnforcer,
    ) -> None:
        self._root_path = root_path
        self._run_id = run_id
        self._root_dev = root_dev
        self._root_ino = root_ino
        self._limits = limits
        self._policy = policy
        self._enforcer = enforcer
        self._cleaned_up = False
        # Used only in dry-run mode to validate limits & manifest logic without disk I/O.
        self._dry_entries: dict[str, ManifestEntry] = {}
        self._dry_dirs: set[str] = set()

    @property
    def root_path(self) -> Path:
        return self._root_path

    @property
    def masked_root_path(self) -> str:
        return mask_path(self._root_path)

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def limits(self) -> SandboxLimits:
        return self._limits

    @property
    def policy(self) -> ExecutionPolicy:
        return self._policy

    @property
    def dry_run(self) -> bool:
        return self._policy.dry_run

    @classmethod
    def create(
        cls,
        *,
        parent_dir: str | os.PathLike[str] = DEFAULT_SANDBOX_BASE,
        root_dir: str | os.PathLike[str] | None = None,
        limits: SandboxLimits = DEFAULT_LIMITS,
        policy: ExecutionPolicy | None = None,
        clock: Callable[[], float] | None = None,
    ) -> Sandbox:
        """Create a new guarded sandbox root. Never adopts a non-empty directory."""
        active_policy = policy if policy is not None else ExecutionPolicy()
        enforcer = LimitEnforcer(limits=limits, clock=clock)
        run_id = generate_run_id()

        if root_dir is not None:
            candidate = Path(os.fspath(root_dir))
        else:
            parent_raw = os.fspath(parent_dir)
            if not parent_raw or "\x00" in parent_raw or not os.path.isabs(parent_raw):
                raise ForbiddenRootError(
                    f"Sandbox parent_dir must be an absolute path: {mask_path(parent_raw)}"
                )
            candidate = Path(parent_raw) / f"cyrowall-testlab-{run_id}"

        canonical_root = validate_sandbox_root_path(candidate)

        if active_policy.dry_run:
            # Check non-empty rule even in dry-run if the target directory already exists.
            if os.path.lexists(canonical_root):
                st = os.lstat(canonical_root)
                if stat.S_ISLNK(st.st_mode):
                    raise SymlinkError(f"Sandbox root is a symlink: {mask_path(canonical_root)}")
                if not stat.S_ISDIR(st.st_mode):
                    raise PathGuardError(
                        f"Sandbox root exists and is not a directory: {mask_path(canonical_root)}"
                    )
                if os.listdir(canonical_root):
                    raise NonEmptyDirectoryError(
                        f"Refusing to adopt non-empty directory: {mask_path(canonical_root)}"
                    )
            return cls(
                root_path=canonical_root,
                run_id=run_id,
                root_dev=0,
                root_ino=0,
                limits=limits,
                policy=active_policy,
                enforcer=enforcer,
            )

        # Real creation: never adopt a non-empty directory.
        created_fresh = False
        try:
            os.mkdir(canonical_root, 0o700)
            created_fresh = True
        except FileExistsError:
            pass

        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            root_fd = os.open(str(canonical_root), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SymlinkError(f"Sandbox root is a symlink: {mask_path(canonical_root)}") from exc
            raise PathGuardError(f"Cannot open sandbox root: {exc}") from exc

        try:
            st = os.fstat(root_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise PathGuardError("Sandbox root is not a directory")
            if st.st_uid != os.geteuid():
                raise ForbiddenRootError("Sandbox root is not owned by the current user")

            # Enforce: NEVER adopt a non-empty directory (checked on opened fd).
            if os.listdir(root_fd):
                raise NonEmptyDirectoryError(
                    f"Refusing to adopt non-empty directory: {mask_path(canonical_root)}"
                )

            if not created_fresh:
                os.fchmod(root_fd, 0o700)

            created_at = datetime.now(timezone.utc).isoformat()
            marker = SandboxMarker(
                run_id=run_id,
                created_at_utc=created_at,
                root_dev=st.st_dev,
                root_ino=st.st_ino,
                creator_pid=os.getpid(),
            )
            write_marker_exclusive(root_fd, st.st_dev, marker)

            manifest = SandboxManifest(
                run_id=run_id,
                root_dev=st.st_dev,
                root_ino=st.st_ino,
                limits=limits,
                directories=[],
                entries={},
            )
            manifest.save(root_fd)

            root_dev = st.st_dev
            root_ino = st.st_ino
        except Exception:
            os.close(root_fd)
            if created_fresh:
                # Best-effort remove only if still completely empty.
                try:
                    os.rmdir(canonical_root)
                except OSError:
                    pass
            raise
        os.close(root_fd)

        return cls(
            root_path=canonical_root,
            run_id=run_id,
            root_dev=root_dev,
            root_ino=root_ino,
            limits=limits,
            policy=active_policy,
            enforcer=enforcer,
        )

    def _require_active(self) -> None:
        if self._cleaned_up:
            raise ManifestError("Sandbox has already been cleaned up")

    def _open_verified_state(self) -> tuple[int, SandboxMarker, SandboxManifest]:
        """Re-verify root, marker, and manifest before any real operation (fail-closed)."""
        self._require_active()
        root_fd = open_root_dir_fd(self._root_path, self._root_dev, self._root_ino)
        try:
            marker = load_and_verify_marker(
                root_fd,
                expected_run_id=self._run_id,
                expected_root_dev=self._root_dev,
                expected_root_ino=self._root_ino,
            )
            manifest = load_and_verify_manifest(
                root_fd,
                expected_run_id=self._run_id,
                expected_root_dev=self._root_dev,
                expected_root_ino=self._root_ino,
                expected_limits=self._limits,
            )
            return root_fd, marker, manifest
        except Exception:
            os.close(root_fd)
            raise

    def _verify_existing_fixture_fd(
        self,
        fd: int,
        st: os.stat_result,
        entry: ManifestEntry,
    ) -> None:
        verify_regular_file_stat(st, root_dev=self._root_dev, label=entry.rel_path)
        if st.st_dev != entry.dev or st.st_ino != entry.inode:
            raise ManifestError(
                f"Fixture {entry.rel_path!r} identity mismatch "
                f"(expected inode {entry.inode}, got {st.st_ino})"
            )
        if st.st_size != entry.size:
            raise ManifestError(
                f"Fixture {entry.rel_path!r} size mismatch "
                f"(expected {entry.size}, got {st.st_size})"
            )
        digest, read_size = sha256_fd(fd, max_bytes=self._limits.max_file_bytes)
        if read_size != entry.size or digest != entry.sha256:
            raise ManifestError(f"Fixture {entry.rel_path!r} content hash mismatch")

    def _collect_parent_dirs(self, parts: list[str]) -> list[str]:
        dirs: list[str] = []
        for idx in range(1, len(parts)):
            dirs.append("/".join(parts[:idx]))
        return dirs

    def create_directory(self, rel_dir: str | os.PathLike[str]) -> str:
        """Create a manifest-tracked subdirectory inside the sandbox (fail-closed)."""
        self._require_active()
        norm_rel = validate_relative_path(rel_dir)
        parts = norm_rel.split("/")
        all_dirs = ["/".join(parts[: idx + 1]) for idx in range(len(parts))]

        self._enforcer.check_duration()

        if self._policy.dry_run:
            new_dirs = [d for d in all_dirs if d not in self._dry_dirs]
            self._enforcer.check_dir_count(len(self._dry_dirs) + len(new_dirs))
            self._dry_dirs.update(new_dirs)
            return norm_rel

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            tracked_dirs = frozenset(manifest.directories)
            needed_dirs = [d for d in all_dirs if d not in tracked_dirs]
            self._enforcer.check_dir_count(len(manifest.directories) + len(needed_dirs))

            dir_fd, created_dirs = open_parent_dir_fd(
                root_fd,
                self._root_dev,
                parts,
                create_missing=True,
                allowed_existing_dirs=tracked_dirs,
            )
            try:
                ensure_canonical_inside_root(self._root_path, norm_rel)
                os.fsync(dir_fd)
            except Exception:
                os.close(dir_fd)
                if created_dirs:
                    rollback_created_dirs(root_fd, self._root_dev, created_dirs)
                raise
            os.close(dir_fd)

            if created_dirs:
                manifest.directories = sorted(set(manifest.directories).union(created_dirs))
                manifest.save(root_fd)
            return norm_rel
        finally:
            os.close(root_fd)

    def create_fixture(self, rel_path: str | os.PathLike[str], data: bytes) -> ManifestEntry:
        """Create a new fixture file inside the sandbox and register it in the manifest."""
        self._require_active()
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Fixture data must be bytes")
        payload = bytes(data)

        norm_rel = validate_relative_path(rel_path)
        parts = norm_rel.split("/")
        parent_parts = parts[:-1]
        filename = parts[-1]

        self._enforcer.record_event()

        if self._policy.dry_run:
            if norm_rel in self._dry_entries:
                raise ManifestError(f"Fixture already exists in manifest: {norm_rel!r}")
            new_dirs = [d for d in self._collect_parent_dirs(parts) if d not in self._dry_dirs]
            self._enforcer.check_dir_count(len(self._dry_dirs) + len(new_dirs))
            self._enforcer.check_file_write(
                new_file_size=len(payload),
                current_file_count=len(self._dry_entries),
                current_total_bytes=sum(e.size for e in self._dry_entries.values()),
                is_new_file=True,
            )
            self._dry_dirs.update(new_dirs)
            entry = ManifestEntry(
                rel_path=norm_rel,
                dev=0,
                inode=len(self._dry_entries) + 1,
                size=len(payload),
                sha256=sha256_bytes(payload),
                run_id=self._run_id,
            )
            self._dry_entries[norm_rel] = entry
            return entry

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            if norm_rel in manifest.entries:
                raise ManifestError(f"Fixture already exists in manifest: {norm_rel!r}")

            needed_dirs = [
                d for d in self._collect_parent_dirs(parts) if d not in set(manifest.directories)
            ]
            self._enforcer.check_dir_count(len(manifest.directories) + len(needed_dirs))
            self._enforcer.check_file_write(
                new_file_size=len(payload),
                current_file_count=len(manifest.entries),
                current_total_bytes=manifest.total_bytes(),
                is_new_file=True,
            )

            tracked_dirs = frozenset(manifest.directories)
            parent_fd, created_dirs = open_parent_dir_fd(
                root_fd,
                self._root_dev,
                parent_parts,
                create_missing=True,
                allowed_existing_dirs=tracked_dirs,
            )
            try:
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                try:
                    file_fd = os.open(filename, flags, 0o600, dir_fd=parent_fd)
                except OSError as exc:
                    if exc.errno == errno.EEXIST:
                        raise UntrackedFileError(
                            f"Refusing to overwrite pre-existing untracked path: {norm_rel!r}"
                        ) from exc
                    if exc.errno == errno.ELOOP:
                        raise SymlinkError(f"Symlink target forbidden: {norm_rel!r}") from exc
                    raise PathGuardError(f"Cannot create fixture {norm_rel!r}: {exc}") from exc

                try:
                    view = memoryview(payload)
                    written = 0
                    while written < len(payload):
                        n = os.write(file_fd, view[written:])
                        if n <= 0:
                            raise OSError("Short write creating fixture")
                        written += n
                    os.fsync(file_fd)
                    st = os.fstat(file_fd)
                    verify_regular_file_stat(st, root_dev=self._root_dev, label=norm_rel)
                    ensure_canonical_inside_root(self._root_path, norm_rel)
                except Exception:
                    os.close(file_fd)
                    try:
                        os.unlink(filename, dir_fd=parent_fd)
                    except OSError:
                        pass
                    raise
                os.close(file_fd)
                os.fsync(parent_fd)
            except Exception:
                os.close(parent_fd)
                if created_dirs:
                    rollback_created_dirs(root_fd, self._root_dev, created_dirs)
                raise
            os.close(parent_fd)

            entry = ManifestEntry(
                rel_path=norm_rel,
                dev=st.st_dev,
                inode=st.st_ino,
                size=st.st_size,
                sha256=sha256_bytes(payload),
                run_id=self._run_id,
            )
            manifest.directories = sorted(set(manifest.directories).union(created_dirs))
            manifest.entries[norm_rel] = entry
            manifest.save(root_fd)
            return entry
        finally:
            os.close(root_fd)

    def read_fixture(self, rel_path: str | os.PathLike[str]) -> bytes:
        """Read and verify a manifest-registered fixture file."""
        self._require_active()
        norm_rel = validate_relative_path(rel_path)
        self._enforcer.record_event()

        if self._policy.dry_run:
            if norm_rel not in self._dry_entries:
                raise UntrackedFileError(f"Fixture not registered in manifest: {norm_rel!r}")
            return b""

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            entry = manifest.entries.get(norm_rel)
            if entry is None:
                raise UntrackedFileError(f"Fixture not registered in manifest: {norm_rel!r}")

            ensure_canonical_inside_root(self._root_path, norm_rel)
            parts = norm_rel.split("/")
            parent_fd, _ = open_parent_dir_fd(root_fd, self._root_dev, parts[:-1], create_missing=False)
            try:
                file_fd, st = open_regular_file_nofollow(
                    parent_fd,
                    parts[-1],
                    root_dev=self._root_dev,
                    flags=os.O_RDONLY,
                    label=norm_rel,
                )
                try:
                    self._verify_existing_fixture_fd(file_fd, st, entry)
                    os.lseek(file_fd, 0, os.SEEK_SET)
                    chunks: list[bytes] = []
                    total = 0
                    while True:
                        chunk = os.read(file_fd, 65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > self._limits.max_file_bytes:
                            raise ManifestError("Fixture size grew past max_file_bytes during read")
                        chunks.append(chunk)
                    content = b"".join(chunks)
                    if len(content) != entry.size or sha256_bytes(content) != entry.sha256:
                        raise ManifestError(f"Fixture {norm_rel!r} changed during read")
                    return content
                finally:
                    os.close(file_fd)
            finally:
                os.close(parent_fd)
        finally:
            os.close(root_fd)

    def modify_fixture(self, rel_path: str | os.PathLike[str], data: bytes) -> ManifestEntry:
        """Overwrite a manifest-registered fixture after full canonical, fd, and hash checks."""
        self._require_active()
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Fixture data must be bytes")
        payload = bytes(data)

        norm_rel = validate_relative_path(rel_path)
        self._enforcer.record_event()

        if self._policy.dry_run:
            entry = self._dry_entries.get(norm_rel)
            if entry is None:
                raise UntrackedFileError(f"Fixture not registered in manifest: {norm_rel!r}")
            self._enforcer.check_file_write(
                new_file_size=len(payload),
                current_file_count=len(self._dry_entries),
                current_total_bytes=sum(e.size for e in self._dry_entries.values()),
                is_new_file=False,
                previous_file_size=entry.size,
            )
            updated = ManifestEntry(
                rel_path=norm_rel,
                dev=entry.dev,
                inode=entry.inode,
                size=len(payload),
                sha256=sha256_bytes(payload),
                run_id=self._run_id,
            )
            self._dry_entries[norm_rel] = updated
            return updated

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            entry = manifest.entries.get(norm_rel)
            if entry is None:
                raise UntrackedFileError(f"Fixture not registered in manifest: {norm_rel!r}")

            self._enforcer.check_file_write(
                new_file_size=len(payload),
                current_file_count=len(manifest.entries),
                current_total_bytes=manifest.total_bytes(),
                is_new_file=False,
                previous_file_size=entry.size,
            )

            ensure_canonical_inside_root(self._root_path, norm_rel)
            parts = norm_rel.split("/")
            parent_fd, _ = open_parent_dir_fd(root_fd, self._root_dev, parts[:-1], create_missing=False)
            try:
                file_fd, st = open_regular_file_nofollow(
                    parent_fd,
                    parts[-1],
                    root_dev=self._root_dev,
                    flags=os.O_RDWR,
                    label=norm_rel,
                )
                try:
                    self._verify_existing_fixture_fd(file_fd, st, entry)
                    os.ftruncate(file_fd, 0)
                    os.lseek(file_fd, 0, os.SEEK_SET)
                    view = memoryview(payload)
                    written = 0
                    while written < len(payload):
                        n = os.write(file_fd, view[written:])
                        if n <= 0:
                            raise OSError("Short write modifying fixture")
                        written += n
                    os.fsync(file_fd)
                    st_after = os.fstat(file_fd)
                    verify_regular_file_stat(st_after, root_dev=self._root_dev, label=norm_rel)
                finally:
                    os.close(file_fd)
            finally:
                os.close(parent_fd)

            updated = ManifestEntry(
                rel_path=norm_rel,
                dev=st_after.st_dev,
                inode=st_after.st_ino,
                size=st_after.st_size,
                sha256=sha256_bytes(payload),
                run_id=self._run_id,
            )
            manifest.entries[norm_rel] = updated
            manifest.save(root_fd)
            return updated
        finally:
            os.close(root_fd)

    def rename_fixture(
        self,
        src_rel_path: str | os.PathLike[str],
        dst_rel_path: str | os.PathLike[str],
    ) -> ManifestEntry:
        """Rename a manifest-registered fixture within the sandbox without clobbering."""
        self._require_active()
        src_rel = validate_relative_path(src_rel_path)
        dst_rel = validate_relative_path(dst_rel_path)
        if src_rel == dst_rel:
            raise ManifestError("Source and destination fixture paths are identical")

        self._enforcer.record_event()

        if self._policy.dry_run:
            entry = self._dry_entries.get(src_rel)
            if entry is None:
                raise UntrackedFileError(f"Source fixture not registered in manifest: {src_rel!r}")
            if dst_rel in self._dry_entries:
                raise ManifestError(f"Destination fixture already exists: {dst_rel!r}")
            dst_parts = dst_rel.split("/")
            new_dirs = [d for d in self._collect_parent_dirs(dst_parts) if d not in self._dry_dirs]
            self._enforcer.check_dir_count(len(self._dry_dirs) + len(new_dirs))
            self._dry_dirs.update(new_dirs)
            moved = ManifestEntry(
                rel_path=dst_rel,
                dev=entry.dev,
                inode=entry.inode,
                size=entry.size,
                sha256=entry.sha256,
                run_id=self._run_id,
            )
            del self._dry_entries[src_rel]
            self._dry_entries[dst_rel] = moved
            return moved

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            entry = manifest.entries.get(src_rel)
            if entry is None:
                raise UntrackedFileError(f"Source fixture not registered in manifest: {src_rel!r}")
            if dst_rel in manifest.entries:
                raise ManifestError(f"Destination fixture already registered: {dst_rel!r}")

            ensure_canonical_inside_root(self._root_path, src_rel)
            src_parts = src_rel.split("/")
            dst_parts = dst_rel.split("/")
            needed_dirs = [
                d for d in self._collect_parent_dirs(dst_parts) if d not in set(manifest.directories)
            ]
            self._enforcer.check_dir_count(len(manifest.directories) + len(needed_dirs))

            src_parent_fd, _ = open_parent_dir_fd(
                root_fd, self._root_dev, src_parts[:-1], create_missing=False
            )
            try:
                # Verify source integrity before rename.
                src_fd, src_st = open_regular_file_nofollow(
                    src_parent_fd,
                    src_parts[-1],
                    root_dev=self._root_dev,
                    flags=os.O_RDONLY,
                    label=src_rel,
                )
                try:
                    self._verify_existing_fixture_fd(src_fd, src_st, entry)
                finally:
                    os.close(src_fd)

                tracked_dirs = frozenset(manifest.directories)
                dst_parent_fd, created_dirs = open_parent_dir_fd(
                    root_fd,
                    self._root_dev,
                    dst_parts[:-1],
                    create_missing=True,
                    allowed_existing_dirs=tracked_dirs,
                )
                try:
                    # Atomically refuse overwriting any pre-existing path via RENAME_NOREPLACE.
                    rename_noreplace_at(
                        src_parent_fd,
                        src_parts[-1],
                        dst_parent_fd,
                        dst_parts[-1],
                        dst_label=dst_rel,
                    )
                    os.fsync(src_parent_fd)
                    os.fsync(dst_parent_fd)

                    ensure_canonical_inside_root(self._root_path, dst_rel)
                    dst_fd, dst_st = open_regular_file_nofollow(
                        dst_parent_fd,
                        dst_parts[-1],
                        root_dev=self._root_dev,
                        flags=os.O_RDONLY,
                        label=dst_rel,
                    )
                    try:
                        self._verify_existing_fixture_fd(
                            dst_fd,
                            dst_st,
                            ManifestEntry(
                                rel_path=dst_rel,
                                dev=entry.dev,
                                inode=entry.inode,
                                size=entry.size,
                                sha256=entry.sha256,
                                run_id=entry.run_id,
                            ),
                        )
                    finally:
                        os.close(dst_fd)
                except Exception:
                    os.close(dst_parent_fd)
                    if created_dirs:
                        rollback_created_dirs(root_fd, self._root_dev, created_dirs)
                    raise
                os.close(dst_parent_fd)
            finally:
                os.close(src_parent_fd)

            moved = ManifestEntry(
                rel_path=dst_rel,
                dev=entry.dev,
                inode=entry.inode,
                size=entry.size,
                sha256=entry.sha256,
                run_id=self._run_id,
            )
            del manifest.entries[src_rel]
            manifest.entries[dst_rel] = moved
            manifest.directories = sorted(set(manifest.directories).union(created_dirs))
            manifest.save(root_fd)
            return moved
        finally:
            os.close(root_fd)

    def delete_fixture(self, rel_path: str | os.PathLike[str]) -> None:
        """Delete a manifest-registered fixture after full verification."""
        self._require_active()
        norm_rel = validate_relative_path(rel_path)
        self._enforcer.record_event()

        if self._policy.dry_run:
            if norm_rel not in self._dry_entries:
                raise UntrackedFileError(f"Fixture not registered in manifest: {norm_rel!r}")
            del self._dry_entries[norm_rel]
            return

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            entry = manifest.entries.get(norm_rel)
            if entry is None:
                raise UntrackedFileError(f"Fixture not registered in manifest: {norm_rel!r}")

            ensure_canonical_inside_root(self._root_path, norm_rel)
            parts = norm_rel.split("/")
            parent_fd, _ = open_parent_dir_fd(root_fd, self._root_dev, parts[:-1], create_missing=False)
            try:
                file_fd, st = open_regular_file_nofollow(
                    parent_fd,
                    parts[-1],
                    root_dev=self._root_dev,
                    flags=os.O_RDONLY,
                    label=norm_rel,
                )
                try:
                    self._verify_existing_fixture_fd(file_fd, st, entry)
                finally:
                    os.close(file_fd)

                os.unlink(parts[-1], dir_fd=parent_fd)
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)

            del manifest.entries[norm_rel]
            manifest.save(root_fd)
        finally:
            os.close(root_fd)

    def _audit_tree_for_cleanup(
        self,
        dir_fd: int,
        rel_prefix: str,
        manifest: SandboxManifest,
        seen_files: set[str],
        seen_dirs: set[str],
    ) -> None:
        """Recursively verify every entry in the sandbox matches the manifest (fail-closed)."""
        tracked_dirs = set(manifest.directories)
        for name in sorted(os.listdir(dir_fd)):
            rel = f"{rel_prefix}/{name}" if rel_prefix else name

            if not rel_prefix and name in (MARKER_FILENAME, MANIFEST_FILENAME):
                st = os.lstat(name, dir_fd=dir_fd)
                verify_regular_file_stat(st, root_dev=self._root_dev, label=name)
                continue

            st = os.lstat(name, dir_fd=dir_fd)
            if stat.S_ISLNK(st.st_mode):
                raise SymlinkError(f"Symlink found inside sandbox during cleanup: {rel!r}")
            if st.st_dev != self._root_dev:
                raise MountEscapeError(f"Mount escape found inside sandbox during cleanup: {rel!r}")

            if stat.S_ISDIR(st.st_mode):
                if rel not in tracked_dirs:
                    raise UntrackedFileError(
                        f"Untracked directory found during cleanup (refusing to delete): {rel!r}"
                    )
                seen_dirs.add(rel)
                child_fd = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=dir_fd,
                )
                try:
                    child_st = os.fstat(child_fd)
                    if child_st.st_dev != self._root_dev:
                        raise MountEscapeError(f"Mount escape at directory {rel!r}")
                    self._audit_tree_for_cleanup(
                        child_fd, rel, manifest, seen_files, seen_dirs
                    )
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    raise HardlinkError(
                        f"Hardlink found during cleanup (st_nlink={st.st_nlink}): {rel!r}"
                    )
                entry = manifest.entries.get(rel)
                if entry is None:
                    raise UntrackedFileError(
                        f"Untracked file found during cleanup (refusing to delete): {rel!r}"
                    )
                file_fd, open_st = open_regular_file_nofollow(
                    dir_fd,
                    name,
                    root_dev=self._root_dev,
                    flags=os.O_RDONLY,
                    label=rel,
                )
                try:
                    self._verify_existing_fixture_fd(file_fd, open_st, entry)
                finally:
                    os.close(file_fd)
                seen_files.add(rel)
            else:
                raise PathGuardError(f"Unsupported special file found during cleanup: {rel!r}")

    def cleanup(self) -> None:
        """Delete the sandbox ONLY after marker, manifest, and every entry are verified."""
        self._require_active()
        if self._policy.dry_run:
            self._dry_entries.clear()
            self._dry_dirs.clear()
            self._cleaned_up = True
            return

        root_fd, _marker, manifest = self._open_verified_state()
        try:
            seen_files: set[str] = set()
            seen_dirs: set[str] = set()
            self._audit_tree_for_cleanup(root_fd, "", manifest, seen_files, seen_dirs)

            missing_files = set(manifest.entries.keys()) - seen_files
            if missing_files:
                raise ManifestError(
                    f"Manifest entries missing on disk during cleanup: {sorted(missing_files)!r}"
                )
            missing_dirs = set(manifest.directories) - seen_dirs
            if missing_dirs:
                raise ManifestError(
                    f"Manifest directories missing on disk during cleanup: {sorted(missing_dirs)!r}"
                )

            # All entries verified. Remove manifest-tracked files first via dir_fd.
            for rel_path in sorted(manifest.entries.keys()):
                parts = rel_path.split("/")
                parent_fd, _ = open_parent_dir_fd(
                    root_fd, self._root_dev, parts[:-1], create_missing=False
                )
                try:
                    os.unlink(parts[-1], dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)

            # Remove manifest-tracked subdirectories deepest-first via dir_fd.
            for rel_dir in sorted(
                manifest.directories, key=lambda d: (d.count("/"), d), reverse=True
            ):
                parts = rel_dir.split("/")
                parent_fd, _ = open_parent_dir_fd(
                    root_fd, self._root_dev, parts[:-1], create_missing=False
                )
                try:
                    os.rmdir(parts[-1], dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)

            # Remove manifest and marker last.
            os.unlink(MANIFEST_FILENAME, dir_fd=root_fd)
            os.unlink(MARKER_FILENAME, dir_fd=root_fd)
            os.fsync(root_fd)
        finally:
            os.close(root_fd)

        # Remove the now-empty sandbox root directory.
        os.rmdir(self._root_path)
        self._cleaned_up = True

    def load_manifest(self) -> SandboxManifest:
        """Load and verify the current manifest from disk (or dry-run memory)."""
        self._require_active()
        if self._policy.dry_run:
            return SandboxManifest(
                run_id=self._run_id,
                root_dev=0,
                root_ino=0,
                limits=self._limits,
                directories=sorted(self._dry_dirs),
                entries=dict(self._dry_entries),
            )
        root_fd, _marker, manifest = self._open_verified_state()
        os.close(root_fd)
        return manifest
