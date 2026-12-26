"""Marker (.cyrowall-testlab-root) and manifest (.cyrowall-testlab-manifest.json) handling."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from typing import Any, Final

from .errors import ManifestError, MarkerError, PathGuardError
from .guard import (
    MANIFEST_FILENAME,
    MARKER_FILENAME,
    open_regular_file_nofollow,
    validate_relative_path,
    verify_regular_file_stat,
)
from .limits import SandboxLimits

SCHEMA_VERSION: Final[int] = 1
MARKER_MAGIC: Final[str] = "cyrowall-testlab-sandbox-root-v1"
MAX_METADATA_FILE_BYTES: Final[int] = 1024 * 1024  # 1 MiB ceiling on marker/manifest JSON

_MARKER_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "marker",
        "run_id",
        "created_at_utc",
        "root_dev",
        "root_ino",
        "creator_pid",
    }
)

_MANIFEST_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "run_id",
        "root_dev",
        "root_ino",
        "limits",
        "directories",
        "entries",
    }
)

_ENTRY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "rel_path",
        "dev",
        "inode",
        "size",
        "sha256",
        "run_id",
    }
)


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_valid_sha256(val: object) -> bool:
    if not isinstance(val, str) or len(val) != 64:
        return False
    try:
        int(val, 16)
    except ValueError:
        return False
    return val == val.lower()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_fd(fd: int, max_bytes: int | None = None) -> tuple[str, int]:
    """Read an open fd from offset 0 and return (sha256_hex, byte_count)."""
    os.lseek(fd, 0, os.SEEK_SET)
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise ManifestError(f"File exceeded maximum readable size ({max_bytes} B)")
        hasher.update(chunk)
    return hasher.hexdigest(), total


def _read_metadata_json(
    root_fd: int,
    root_dev: int,
    filename: str,
    error_cls: type[MarkerError] | type[ManifestError],
) -> dict[str, Any]:
    try:
        fd, st = open_regular_file_nofollow(
            root_fd,
            filename,
            root_dev=root_dev,
            flags=os.O_RDONLY,
            label=filename,
        )
    except PathGuardError:
        raise
    except Exception as exc:
        raise error_cls(f"Failed to open {filename}: {exc}") from exc

    try:
        if st.st_size > MAX_METADATA_FILE_BYTES:
            raise error_cls(f"{filename} exceeds max metadata size ({MAX_METADATA_FILE_BYTES} B)")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_METADATA_FILE_BYTES:
                raise error_cls(f"{filename} exceeded max metadata size while reading")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise error_cls(f"Corrupt JSON in {filename}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise error_cls(f"{filename} JSON root must be an object")
    return parsed


def _write_json_atomic(root_fd: int, root_dev: int, filename: str, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
    tmp_name = f".cyrowall-testlab-{secrets.token_hex(8)}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp_name, flags, 0o600, dir_fd=root_fd)
    try:
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write while writing metadata")
            written += n
        os.fsync(fd)
        st = os.fstat(fd)
        verify_regular_file_stat(st, root_dev=root_dev, label=tmp_name)
    except Exception:
        os.close(fd)
        try:
            os.unlink(tmp_name, dir_fd=root_fd)
        except OSError:
            pass
        raise
    os.close(fd)

    os.replace(tmp_name, filename, src_dir_fd=root_fd, dst_dir_fd=root_fd)
    os.fsync(root_fd)


@dataclass(frozen=True)
class SandboxMarker:
    """Validated `.cyrowall-testlab-root` marker metadata."""

    run_id: str
    created_at_utc: str
    root_dev: int
    root_ino: int
    creator_pid: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "marker": MARKER_MAGIC,
            "run_id": self.run_id,
            "created_at_utc": self.created_at_utc,
            "root_dev": self.root_dev,
            "root_ino": self.root_ino,
            "creator_pid": self.creator_pid,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SandboxMarker:
        keys = set(data.keys())
        if keys != _MARKER_KEYS:
            raise MarkerError(
                f"Marker keys mismatch (missing={sorted(_MARKER_KEYS - keys)}, "
                f"extra={sorted(keys - _MARKER_KEYS)})"
            )
        if data["schema_version"] != SCHEMA_VERSION or not _is_strict_int(data["schema_version"]):
            raise MarkerError("Unsupported marker schema_version")
        if data["marker"] != MARKER_MAGIC:
            raise MarkerError("Invalid marker magic string")
        run_id = data["run_id"]
        if not isinstance(run_id, str) or not run_id or len(run_id) > 128:
            raise MarkerError("Invalid run_id in marker")
        created_at_utc = data["created_at_utc"]
        if not isinstance(created_at_utc, str) or not created_at_utc:
            raise MarkerError("Invalid created_at_utc in marker")
        for field in ("root_dev", "root_ino", "creator_pid"):
            val = data[field]
            if not _is_strict_int(val) or val < 0:
                raise MarkerError(f"Invalid integer field {field!r} in marker")
        return cls(
            run_id=run_id,
            created_at_utc=created_at_utc,
            root_dev=data["root_dev"],
            root_ino=data["root_ino"],
            creator_pid=data["creator_pid"],
        )


def write_marker_exclusive(root_fd: int, root_dev: int, marker: SandboxMarker) -> None:
    """Create `.cyrowall-testlab-root` exclusively (fails if already present)."""
    encoded = (json.dumps(marker.to_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(MARKER_FILENAME, flags, 0o600, dir_fd=root_fd)
    except OSError as exc:
        if exc.errno == errno.EEXIST:
            raise MarkerError("Sandbox marker already exists") from exc
        raise MarkerError(f"Cannot create sandbox marker: {exc}") from exc

    try:
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise MarkerError("Short write creating sandbox marker")
            written += n
        os.fsync(fd)
        st = os.fstat(fd)
        verify_regular_file_stat(st, root_dev=root_dev, label=MARKER_FILENAME)
    finally:
        os.close(fd)
    os.fsync(root_fd)


def load_and_verify_marker(
    root_fd: int,
    *,
    expected_run_id: str,
    expected_root_dev: int,
    expected_root_ino: int,
) -> SandboxMarker:
    try:
        data = _read_metadata_json(root_fd, expected_root_dev, MARKER_FILENAME, MarkerError)
    except PathGuardError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            raise MarkerError(f"Sandbox marker missing: {exc}") from exc
        raise

    marker = SandboxMarker.from_dict(data)
    if marker.run_id != expected_run_id:
        raise MarkerError(
            f"Marker run_id mismatch (expected {expected_run_id!r}, got {marker.run_id!r})"
        )
    if marker.root_dev != expected_root_dev or marker.root_ino != expected_root_ino:
        raise MarkerError("Marker root (dev, ino) does not match sandbox root")
    return marker


@dataclass(frozen=True)
class ManifestEntry:
    """Single simulator-created fixture record in the manifest."""

    rel_path: str
    dev: int
    inode: int
    size: int
    sha256: str
    run_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "dev": self.dev,
            "inode": self.inode,
            "size": self.size,
            "sha256": self.sha256,
            "run_id": self.run_id,
        }

    @classmethod
    def from_dict(cls, data: object, *, expected_root_dev: int, expected_run_id: str) -> ManifestEntry:
        if not isinstance(data, dict):
            raise ManifestError("Manifest entry must be a JSON object")
        keys = set(data.keys())
        if keys != _ENTRY_KEYS:
            raise ManifestError(
                f"Manifest entry keys mismatch (missing={sorted(_ENTRY_KEYS - keys)}, "
                f"extra={sorted(keys - _ENTRY_KEYS)})"
            )
        rel_path = validate_relative_path(data["rel_path"])
        for field in ("dev", "inode", "size"):
            if not _is_strict_int(data[field]) or data[field] < 0:
                raise ManifestError(f"Invalid integer field {field!r} in manifest entry {rel_path!r}")
        if data["dev"] != expected_root_dev:
            raise ManifestError(f"Manifest entry {rel_path!r} dev does not match sandbox root_dev")
        if not _is_valid_sha256(data["sha256"]):
            raise ManifestError(f"Invalid sha256 in manifest entry {rel_path!r}")
        if data["run_id"] != expected_run_id:
            raise ManifestError(
                f"Manifest entry {rel_path!r} run_id mismatch "
                f"(expected {expected_run_id!r}, got {data['run_id']!r})"
            )
        return cls(
            rel_path=rel_path,
            dev=data["dev"],
            inode=data["inode"],
            size=data["size"],
            sha256=data["sha256"],
            run_id=data["run_id"],
        )


@dataclass
class SandboxManifest:
    """Manifest tracking all directories and fixture files created by the simulator."""

    run_id: str
    root_dev: int
    root_ino: int
    limits: SandboxLimits
    directories: list[str]
    entries: dict[str, ManifestEntry]

    def total_bytes(self) -> int:
        return sum(entry.size for entry in self.entries.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "root_dev": self.root_dev,
            "root_ino": self.root_ino,
            "limits": self.limits.to_dict(),
            "directories": sorted(set(self.directories)),
            "entries": [self.entries[k].to_dict() for k in sorted(self.entries.keys())],
        }

    def save(self, root_fd: int) -> None:
        _write_json_atomic(root_fd, self.root_dev, MANIFEST_FILENAME, self.to_dict())

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        expected_run_id: str,
        expected_root_dev: int,
        expected_root_ino: int,
    ) -> SandboxManifest:
        keys = set(data.keys())
        if keys != _MANIFEST_KEYS:
            raise ManifestError(
                f"Manifest keys mismatch (missing={sorted(_MANIFEST_KEYS - keys)}, "
                f"extra={sorted(keys - _MANIFEST_KEYS)})"
            )
        if data["schema_version"] != SCHEMA_VERSION or not _is_strict_int(data["schema_version"]):
            raise ManifestError("Unsupported manifest schema_version")
        if data["run_id"] != expected_run_id:
            raise ManifestError(
                f"Manifest run_id mismatch (expected {expected_run_id!r}, got {data['run_id']!r})"
            )
        if not _is_strict_int(data["root_dev"]) or data["root_dev"] != expected_root_dev:
            raise ManifestError("Manifest root_dev mismatch")
        if not _is_strict_int(data["root_ino"]) or data["root_ino"] != expected_root_ino:
            raise ManifestError("Manifest root_ino mismatch")

        limits_raw = data["limits"]
        if not isinstance(limits_raw, dict):
            raise ManifestError("Manifest limits must be an object")
        expected_limit_keys = set(SandboxLimits().to_dict().keys())
        if set(limits_raw.keys()) != expected_limit_keys:
            raise ManifestError("Manifest limits keys mismatch")
        try:
            limits = SandboxLimits(**limits_raw)
        except Exception as exc:
            raise ManifestError(f"Invalid limits in manifest: {exc}") from exc

        dirs_raw = data["directories"]
        if not isinstance(dirs_raw, list):
            raise ManifestError("Manifest directories must be a list")
        directories: list[str] = []
        seen_dirs: set[str] = set()
        for raw_dir in dirs_raw:
            norm_dir = validate_relative_path(raw_dir)
            if norm_dir in seen_dirs:
                raise ManifestError(f"Duplicate directory in manifest: {norm_dir!r}")
            seen_dirs.add(norm_dir)
            directories.append(norm_dir)

        entries_raw = data["entries"]
        if not isinstance(entries_raw, list):
            raise ManifestError("Manifest entries must be a list")

        entries: dict[str, ManifestEntry] = {}
        seen_inodes: set[tuple[int, int]] = set()
        for raw_entry in entries_raw:
            entry = ManifestEntry.from_dict(
                raw_entry,
                expected_root_dev=expected_root_dev,
                expected_run_id=expected_run_id,
            )
            if entry.rel_path in entries:
                raise ManifestError(f"Duplicate path in manifest: {entry.rel_path!r}")
            inode_key = (entry.dev, entry.inode)
            if inode_key in seen_inodes:
                raise ManifestError(
                    f"Duplicate inode in manifest (hardlink/corrupt): {entry.rel_path!r}"
                )
            seen_inodes.add(inode_key)
            entries[entry.rel_path] = entry

        if len(entries) > limits.max_files:
            raise ManifestError("Manifest entry count exceeds manifest max_files")
        if len(directories) > limits.max_dirs:
            raise ManifestError("Manifest directory count exceeds manifest max_dirs")
        if sum(e.size for e in entries.values()) > limits.max_total_bytes:
            raise ManifestError("Manifest total bytes exceeds manifest max_total_bytes")

        return cls(
            run_id=expected_run_id,
            root_dev=expected_root_dev,
            root_ino=expected_root_ino,
            limits=limits,
            directories=directories,
            entries=entries,
        )


def load_and_verify_manifest(
    root_fd: int,
    *,
    expected_run_id: str,
    expected_root_dev: int,
    expected_root_ino: int,
    expected_limits: SandboxLimits | None = None,
) -> SandboxManifest:
    try:
        data = _read_metadata_json(root_fd, expected_root_dev, MANIFEST_FILENAME, ManifestError)
    except PathGuardError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            raise ManifestError(f"Sandbox manifest missing: {exc}") from exc
        raise

    manifest = SandboxManifest.from_dict(
        data,
        expected_run_id=expected_run_id,
        expected_root_dev=expected_root_dev,
        expected_root_ino=expected_root_ino,
    )
    if expected_limits is not None and manifest.limits != expected_limits:
        raise ManifestError("Manifest limits do not match active sandbox limits")
    return manifest
