"""Fail-closed unit tests for CyroWall TestLab Phase 1 (sandbox, guard, manifest, limits)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from testlab import (
    DEFAULT_DRY_RUN,
    DEFAULT_LIMITS,
    DEFAULT_RESPONSE_MODE,
    HARD_MAX_DIRS,
    HARD_MAX_DURATION_SECS,
    HARD_MAX_EVENTS_PER_SEC,
    HARD_MAX_FILE_BYTES,
    HARD_MAX_FILES,
    HARD_MAX_TOTAL_BYTES,
    HARD_MAX_TOTAL_OPS,
    MANIFEST_FILENAME,
    MARKER_FILENAME,
    DurationLimitExceededError,
    ExecutionPolicy,
    ExternalPathError,
    ForbiddenRootError,
    HardlinkError,
    InvalidLimitError,
    LimitError,
    ManifestError,
    MarkerError,
    MountEscapeError,
    NonEmptyDirectoryError,
    PathGuardError,
    RateLimitExceededError,
    Sandbox,
    SandboxLimits,
    SymlinkError,
    TraversalError,
    UntrackedFileError,
    mask_path,
)
from testlab.guard import verify_regular_file_stat


ACTIVE_POLICY = ExecutionPolicy(dry_run=False, response_mode="ALERT_ONLY")


class FakeClock:
    """Deterministic monotonic clock for duration and rate-limit testing."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class SandboxTestCase(unittest.TestCase):
    """Base test case that tracks raw temp paths for tearDown cleanup of intentional failure tests."""

    def setUp(self) -> None:
        self._raw_cleanup_paths: list[Path] = []

    def tearDown(self) -> None:
        for path in reversed(self._raw_cleanup_paths):
            if os.path.islink(path):
                os.unlink(path)
            elif path.exists():
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    path.unlink(missing_ok=True)

    def _track_raw(self, path: Path) -> Path:
        self._raw_cleanup_paths.append(path)
        return path

    def _new_active_sandbox(
        self,
        *,
        limits: SandboxLimits = DEFAULT_LIMITS,
        clock: FakeClock | None = None,
    ) -> Sandbox:
        sb = Sandbox.create(limits=limits, policy=ACTIVE_POLICY, clock=clock)
        self._track_raw(sb.root_path)
        return sb


class TestDefaultsAndRootPolicy(SandboxTestCase):
    def test_default_policy_is_dry_run_and_alert_only(self) -> None:
        self.assertTrue(DEFAULT_DRY_RUN)
        self.assertEqual(DEFAULT_RESPONSE_MODE, "ALERT_ONLY")
        sb = Sandbox.create()
        self.assertTrue(sb.dry_run)
        self.assertEqual(sb.policy.response_mode, "ALERT_ONLY")
        self.assertFalse(sb.root_path.exists())
        entry = sb.create_fixture("doc.txt", b"hello")
        self.assertEqual(entry.rel_path, "doc.txt")
        self.assertEqual(entry.size, 5)
        self.assertFalse(sb.root_path.exists())
        sb.cleanup()

    def test_default_limits_and_hard_ceilings_match_spec(self) -> None:
        self.assertEqual(DEFAULT_LIMITS.max_files, 24)
        self.assertEqual(DEFAULT_LIMITS.max_file_bytes, 256 * 1024)
        self.assertEqual(DEFAULT_LIMITS.max_total_bytes, 4 * 1024 * 1024)
        self.assertEqual(DEFAULT_LIMITS.max_duration_secs, 10.0)
        self.assertGreater(DEFAULT_LIMITS.max_events_per_sec, 0.0)

        # Hardcoded ceilings must exceed Phase 0 detection thresholds (DISCOVERY.md):
        # distinct_files >= 25, write_burst >= 40, distinct_dirs >= 8, window_secs = 30.
        self.assertGreaterEqual(HARD_MAX_FILES, 25)
        self.assertGreaterEqual(HARD_MAX_EVENTS_PER_SEC, 40.0)
        self.assertGreaterEqual(HARD_MAX_DIRS, 8)
        self.assertGreaterEqual(HARD_MAX_DURATION_SECS, 30.0)

    def test_rejects_home_desktop_documents_and_system_roots(self) -> None:
        home = os.path.expanduser("~")
        forbidden_targets = [
            "/",
            "/tmp",
            "/var/tmp",
            home,
            f"{home}/sandbox-attempt",
            f"{home}/Desktop/sandbox",
            f"{home}/Documents/sandbox",
            "/home/otheruser/lab",
            "/root/lab",
            "/tmp/Desktop/lab",
            "/tmp/Documents/lab",
            "/tmp/nested/documents/lab",
            "/etc/cyrowall-lab",
            "/usr/cyrowall-lab",
            "/var/cyrowall-lab",
            "/proc/cyrowall-lab",
            "/sys/cyrowall-lab",
            "/dev/cyrowall-lab",
            "/run/cyrowall-lab",
            "/mnt/cyrowall-lab",
            "/media/usb/cyrowall-lab",
            "relative/path",
        ]
        for target in forbidden_targets:
            with self.subTest(target=target):
                with self.assertRaises(ForbiddenRootError):
                    Sandbox.create(root_dir=target, policy=ACTIVE_POLICY)

        with self.assertRaises(TraversalError):
            Sandbox.create(root_dir="/tmp/a/../b", policy=ACTIVE_POLICY)

    def test_rejects_symlink_in_sandbox_root_path(self) -> None:
        real_base = Path(tempfile.mkdtemp(prefix="cyrowall-real-base-", dir="/tmp"))
        self._track_raw(real_base)
        link_base = Path(f"{real_base}-link")
        os.symlink(real_base, link_base)
        self._track_raw(link_base)

        with self.assertRaises(SymlinkError):
            Sandbox.create(root_dir=link_base / "child", policy=ACTIVE_POLICY)
        with self.assertRaises(SymlinkError):
            Sandbox.create(root_dir=link_base, policy=ACTIVE_POLICY)

    def test_refuses_to_adopt_non_empty_directory(self) -> None:
        non_empty = Path(tempfile.mkdtemp(prefix="cyrowall-nonempty-", dir="/tmp"))
        self._track_raw(non_empty)
        sentinel = non_empty / "existing.txt"
        sentinel.write_bytes(b"do not touch")

        with self.assertRaises(NonEmptyDirectoryError):
            Sandbox.create(root_dir=non_empty, policy=ACTIVE_POLICY)
        with self.assertRaises(NonEmptyDirectoryError):
            Sandbox.create(root_dir=non_empty, policy=ExecutionPolicy(dry_run=True))

        # Existing file must be untouched and no marker/manifest written.
        self.assertEqual(sentinel.read_bytes(), b"do not touch")
        self.assertFalse((non_empty / MARKER_FILENAME).exists())
        self.assertFalse((non_empty / MANIFEST_FILENAME).exists())

    def test_refuses_to_adopt_dir_with_only_hidden_file(self) -> None:
        non_empty = Path(tempfile.mkdtemp(prefix="cyrowall-hidden-", dir="/tmp"))
        self._track_raw(non_empty)
        (non_empty / ".hidden").write_bytes(b"secret")

        with self.assertRaises(NonEmptyDirectoryError):
            Sandbox.create(root_dir=non_empty, policy=ACTIVE_POLICY)

    def test_mask_path_redacts_home_and_generic_home(self) -> None:
        home = os.environ.get("HOME", "/home/ismail")
        self.assertEqual(mask_path(f"{home}/work/file.txt"), "<HOME>/work/file.txt")
        self.assertEqual(mask_path("/home/alice/docs/a.txt"), "/home/<user>/docs/a.txt")
        self.assertEqual(mask_path("/tmp/cyrowall-testlab-run/a.txt"), "/tmp/cyrowall-testlab-run/a.txt")


class TestLifecycleAndManifest(SandboxTestCase):
    def test_full_valid_lifecycle_and_verified_cleanup(self) -> None:
        sb = self._new_active_sandbox()
        root = sb.root_path

        # Marker & manifest exist with 0o700 / 0o600 permissions.
        self.assertEqual(stat.S_IMODE(os.lstat(root).st_mode), 0o700)
        marker_path = root / MARKER_FILENAME
        manifest_path = root / MANIFEST_FILENAME
        self.assertTrue(marker_path.is_file())
        self.assertTrue(manifest_path.is_file())
        marker_data = json.loads(marker_path.read_text("utf-8"))
        self.assertEqual(marker_data["run_id"], sb.run_id)

        # Create, read, modify, rename into subdir, delete.
        e1 = sb.create_fixture("alpha.txt", b"initial-content")
        self.assertEqual(e1.run_id, sb.run_id)
        self.assertEqual(e1.size, len(b"initial-content"))
        self.assertEqual(sb.read_fixture("alpha.txt"), b"initial-content")

        e1_mod = sb.modify_fixture("alpha.txt", b"updated-content-123")
        self.assertEqual(e1_mod.inode, e1.inode)
        self.assertNotEqual(e1_mod.sha256, e1.sha256)
        self.assertEqual(sb.read_fixture("alpha.txt"), b"updated-content-123")

        e1_moved = sb.rename_fixture("alpha.txt", "sub/dir/beta.txt")
        self.assertEqual(e1_moved.rel_path, "sub/dir/beta.txt")
        self.assertEqual(e1_moved.inode, e1.inode)
        self.assertEqual(sb.read_fixture("sub/dir/beta.txt"), b"updated-content-123")

        e2 = sb.create_fixture("sub/gamma.bin", b"\x00\x01\x02\x03")
        manifest = sb.load_manifest()
        self.assertEqual(set(manifest.entries.keys()), {"sub/dir/beta.txt", "sub/gamma.bin"})
        self.assertEqual(manifest.entries["sub/gamma.bin"].inode, e2.inode)
        self.assertEqual(set(manifest.directories), {"sub", "sub/dir"})

        sb.delete_fixture("sub/gamma.bin")
        self.assertEqual(set(sb.load_manifest().entries.keys()), {"sub/dir/beta.txt"})

        # Verified cleanup removes everything including root dir.
        sb.cleanup()
        self.assertFalse(root.exists())

        # Any further operation after cleanup fails closed.
        with self.assertRaises(ManifestError):
            sb.create_fixture("after.txt", b"nope")


class TestPathGuardFailClosed(SandboxTestCase):
    def test_external_paths_and_traversal_rejected(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("ok.txt", b"ok")

        for ext in ("/etc/passwd", "/tmp/outside.txt", str(sb.root_path / "ok.txt")):
            with self.subTest(external=ext):
                with self.assertRaises(ExternalPathError):
                    sb.create_fixture(ext, b"x")
                with self.assertRaises(ExternalPathError):
                    sb.read_fixture(ext)

        for bad in (
            "",
            ".",
            "..",
            "../escape.txt",
            "a/../../escape.txt",
            "./ok.txt",
            "a//b.txt",
            "a\\b.txt",
            "bad\x00name.txt",
            MARKER_FILENAME,
            MANIFEST_FILENAME,
            ".cyrowall-testlab-temp.tmp",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(TraversalError):
                    sb.create_fixture(bad, b"x")
                with self.assertRaises(TraversalError):
                    sb.read_fixture(bad)

        sb.cleanup()

    def test_symlink_file_dir_root_and_metadata_fail_closed(self) -> None:
        sb = self._new_active_sandbox()
        outside = Path(tempfile.mkstemp(prefix="cyrowall-outside-", dir="/tmp")[1])
        self._track_raw(outside)
        outside.write_bytes(b"external-secret")

        # 1. Symlink file pointing outside inside sandbox blocks create & cleanup.
        sym_file = sb.root_path / "escape.txt"
        os.symlink(outside, sym_file)
        with self.assertRaises(UntrackedFileError):
            sb.read_fixture("escape.txt")
        with self.assertRaises(SymlinkError):
            sb.cleanup()
        os.unlink(sym_file)

        # 2. Replacing tracked fixture with a symlink fails closed.
        sb.create_fixture("tracked.txt", b"original")
        os.unlink(sb.root_path / "tracked.txt")
        os.symlink(outside, sb.root_path / "tracked.txt")
        with self.assertRaises(SymlinkError):
            sb.read_fixture("tracked.txt")
        with self.assertRaises(SymlinkError):
            sb.modify_fixture("tracked.txt", b"hacked")
        with self.assertRaises(SymlinkError):
            sb.delete_fixture("tracked.txt")
        with self.assertRaises(SymlinkError):
            sb.cleanup()
        self.assertEqual(outside.read_bytes(), b"external-secret")

        # 3. Symlink directory inside sandbox fails closed.
        os.unlink(sb.root_path / "tracked.txt")
        sb2 = self._new_active_sandbox()
        outside_dir = Path(tempfile.mkdtemp(prefix="cyrowall-outside-dir-", dir="/tmp"))
        self._track_raw(outside_dir)
        os.symlink(outside_dir, sb2.root_path / "symdir")
        with self.assertRaises(SymlinkError):
            sb2.create_fixture("symdir/file.txt", b"data")
        with self.assertRaises(SymlinkError):
            sb2.cleanup()

        # 4. Symlink marker fails closed.
        sb3 = self._new_active_sandbox()
        marker_copy = Path(tempfile.mkstemp(prefix="cyrowall-marker-copy-", dir="/tmp")[1])
        self._track_raw(marker_copy)
        marker_copy.write_bytes((sb3.root_path / MARKER_FILENAME).read_bytes())
        os.unlink(sb3.root_path / MARKER_FILENAME)
        os.symlink(marker_copy, sb3.root_path / MARKER_FILENAME)
        with self.assertRaises(SymlinkError):
            sb3.create_fixture("a.txt", b"x")
        with self.assertRaises(SymlinkError):
            sb3.cleanup()

        # 5. Replacing sandbox root itself with a symlink fails closed.
        sb4 = self._new_active_sandbox()
        sb4.create_fixture("inside.txt", b"safe")
        moved_root = Path(f"{sb4.root_path}-moved")
        self._track_raw(moved_root)
        os.rename(sb4.root_path, moved_root)
        os.symlink(moved_root, sb4.root_path)
        with self.assertRaises(SymlinkError):
            sb4.read_fixture("inside.txt")
        with self.assertRaises(SymlinkError):
            sb4.cleanup()

    def test_hardlink_fails_closed_on_ops_and_cleanup(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("target.txt", b"hello")

        # Create a hardlink outside the sandbox pointing to the tracked fixture (st_nlink -> 2).
        ext_link = Path(f"{sb.root_path}-hardlink")
        self._track_raw(ext_link)
        os.link(sb.root_path / "target.txt", ext_link)

        with self.assertRaises(HardlinkError):
            sb.read_fixture("target.txt")
        with self.assertRaises(HardlinkError):
            sb.modify_fixture("target.txt", b"changed")
        with self.assertRaises(HardlinkError):
            sb.rename_fixture("target.txt", "moved.txt")
        with self.assertRaises(HardlinkError):
            sb.delete_fixture("target.txt")
        with self.assertRaises(HardlinkError):
            sb.cleanup()

        # External hardlink must remain untouched.
        self.assertEqual(ext_link.read_bytes(), b"hello")

        # Removing external hardlink restores st_nlink == 1 so cleanup succeeds cleanly.
        os.unlink(ext_link)
        sb.cleanup()
        self.assertFalse(sb.root_path.exists())

    def test_hardlink_on_marker_fails_closed(self) -> None:
        sb = self._new_active_sandbox()
        marker_link = Path(f"{sb.root_path}-marker-hl")
        self._track_raw(marker_link)
        os.link(sb.root_path / MARKER_FILENAME, marker_link)

        with self.assertRaises(HardlinkError):
            sb.create_fixture("a.txt", b"data")
        with self.assertRaises(HardlinkError):
            sb.cleanup()

    def test_mount_escape_detected_on_st_dev_mismatch(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("f.txt", b"hello")

        # Direct unit check of verify_regular_file_stat with mismatched st_dev.
        real_st = os.lstat(sb.root_path / "f.txt")
        with self.assertRaises(MountEscapeError):
            verify_regular_file_stat(real_st, root_dev=real_st.st_dev + 1, label="f.txt")

        # Simulated mount change on sandbox root via patched fstat.
        fake_root_st = os.stat_result(
            (
                stat.S_IFDIR | 0o700,
                sb._root_ino,
                sb._root_dev + 999,
                2,
                os.geteuid(),
                os.getegid(),
                0,
                0,
                0,
                0,
            )
        )
        with mock.patch("testlab.guard.os.fstat", return_value=fake_root_st):
            with self.assertRaises(MountEscapeError):
                sb.read_fixture("f.txt")
            with self.assertRaises(MountEscapeError):
                sb.cleanup()

        sb.cleanup()


class TestCorruptManifestAndUntrackedFiles(SandboxTestCase):
    def test_missing_and_corrupt_marker_fails_closed(self) -> None:
        sb = self._new_active_sandbox()
        marker_file = sb.root_path / MARKER_FILENAME

        # Corrupt JSON
        marker_file.write_text("{not json", encoding="utf-8")
        with self.assertRaises(MarkerError):
            sb.create_fixture("a.txt", b"1")
        with self.assertRaises(MarkerError):
            sb.cleanup()

        # Wrong run_id
        marker_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "marker": "cyrowall-testlab-sandbox-root-v1",
                    "run_id": "run-wrong",
                    "created_at_utc": "2026-01-01T00:00:00+00:00",
                    "root_dev": sb._root_dev,
                    "root_ino": sb._root_ino,
                    "creator_pid": os.getpid(),
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaises(MarkerError):
            sb.cleanup()

        # Missing marker
        marker_file.unlink()
        with self.assertRaises(MarkerError):
            sb.cleanup()
        self.assertTrue(sb.root_path.exists())

    def test_corrupt_manifest_variants_fail_closed(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("a.txt", b"valid")
        manifest_file = sb.root_path / MANIFEST_FILENAME
        original = json.loads(manifest_file.read_text("utf-8"))

        # 1. Invalid JSON
        manifest_file.write_text("{broken", encoding="utf-8")
        with self.assertRaises(ManifestError):
            sb.read_fixture("a.txt")
        with self.assertRaises(ManifestError):
            sb.cleanup()

        # 2. Extra unknown field (strict schema)
        bad_extra = dict(original)
        bad_extra["extra_field"] = True
        manifest_file.write_text(json.dumps(bad_extra), encoding="utf-8")
        with self.assertRaises(ManifestError):
            sb.cleanup()

        # 3. Wrong run_id
        bad_run = dict(original)
        bad_run["run_id"] = "run-other"
        manifest_file.write_text(json.dumps(bad_run), encoding="utf-8")
        with self.assertRaises(ManifestError):
            sb.cleanup()

        # 4. Tampered sha256 in manifest
        bad_hash = json.loads(json.dumps(original))
        bad_hash["entries"][0]["sha256"] = "0" * 64
        manifest_file.write_text(json.dumps(bad_hash), encoding="utf-8")
        with self.assertRaises(ManifestError):
            sb.read_fixture("a.txt")
        with self.assertRaises(ManifestError):
            sb.cleanup()

        # 5. Tampered limits in manifest (even within hardcoded ceilings)
        bad_limits = json.loads(json.dumps(original))
        bad_limits["limits"]["max_files"] = 40
        manifest_file.write_text(json.dumps(bad_limits), encoding="utf-8")
        with self.assertRaises(ManifestError):
            sb.read_fixture("a.txt")
        with self.assertRaises(ManifestError):
            sb.cleanup()

        # 6. Missing manifest
        manifest_file.unlink()
        with self.assertRaises(ManifestError):
            sb.cleanup()
        self.assertTrue((sb.root_path / "a.txt").exists())

    def test_untracked_file_and_dir_refuse_ops_and_cleanup(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("owned.txt", b"mine")

        # External actor drops an untracked file inside sandbox.
        stranger = sb.root_path / "stranger.txt"
        stranger.write_bytes(b"not created by simulator")

        with self.assertRaises(UntrackedFileError):
            sb.read_fixture("stranger.txt")
        with self.assertRaises(UntrackedFileError):
            sb.modify_fixture("stranger.txt", b"overwrite")
        with self.assertRaises(UntrackedFileError):
            sb.delete_fixture("stranger.txt")
        with self.assertRaises(UntrackedFileError):
            sb.create_fixture("stranger.txt", b"overwrite")
        with self.assertRaises(UntrackedFileError):
            sb.rename_fixture("owned.txt", "stranger.txt")
        with self.assertRaises(UntrackedFileError):
            sb.cleanup()

        # Stranger file and owned file must still be intact.
        self.assertEqual(stranger.read_bytes(), b"not created by simulator")
        self.assertEqual((sb.root_path / "owned.txt").read_bytes(), b"mine")
        stranger.unlink()

        # External actor drops an untracked directory inside sandbox.
        stranger_dir = sb.root_path / "untracked_dir"
        stranger_dir.mkdir()
        with self.assertRaises(UntrackedFileError):
            sb.create_fixture("untracked_dir/nested/file.txt", b"nope")
        # Must NOT have created nested dir inside untracked_dir!
        self.assertFalse((stranger_dir / "nested").exists())
        with self.assertRaises(UntrackedFileError):
            sb.cleanup()

        stranger_dir.rmdir()
        sb.cleanup()
        self.assertFalse(sb.root_path.exists())

    def test_external_tampering_of_tracked_fixture_fails_closed(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("owned.txt", b"original")

        # Modify content externally (same length, different hash).
        (sb.root_path / "owned.txt").write_bytes(b"tampered")
        with self.assertRaises(ManifestError):
            sb.read_fixture("owned.txt")
        with self.assertRaises(ManifestError):
            sb.modify_fixture("owned.txt", b"new")
        with self.assertRaises(ManifestError):
            sb.delete_fixture("owned.txt")
        with self.assertRaises(ManifestError):
            sb.cleanup()

    def test_rename_noreplace_never_clobbers_existing_symlink_or_file(self) -> None:
        sb = self._new_active_sandbox()
        sb.create_fixture("src.txt", b"source-data")

        # Pre-existing symlink at destination must never be overwritten by renameat2(RENAME_NOREPLACE).
        dst_link = sb.root_path / "dst.txt"
        os.symlink("/etc/passwd", dst_link)
        with self.assertRaises(UntrackedFileError):
            sb.rename_fixture("src.txt", "dst.txt")
        self.assertTrue(os.path.islink(dst_link))
        self.assertEqual(sb.read_fixture("src.txt"), b"source-data")
        os.unlink(dst_link)
        sb.cleanup()

    def test_partial_dir_creation_rolls_back_on_mid_path_failure(self) -> None:
        sb = self._new_active_sandbox()
        real_mkdir = os.mkdir
        call_count = 0

        def fail_on_second_mkdir(*args: object, **kwargs: object) -> None:
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise OSError(os.errno.ENOSPC if hasattr(os, "errno") else 28, "No space left")
            real_mkdir(*args, **kwargs)  # type: ignore[arg-type]

        with mock.patch("testlab.guard.os.mkdir", side_effect=fail_on_second_mkdir):
            with self.assertRaises(OSError):
                sb.create_fixture("dir1/dir2/file.txt", b"hello")

        # Newly created dir1 must have been rolled back so cleanup still passes cleanly.
        self.assertFalse((sb.root_path / "dir1").exists())
        sb.cleanup()
        self.assertFalse(sb.root_path.exists())


class TestLimitsEnforcement(SandboxTestCase):
    def test_hardcoded_ceilings_cannot_be_exceeded(self) -> None:
        cases = [
            {"max_files": HARD_MAX_FILES + 1},
            {"max_file_bytes": HARD_MAX_FILE_BYTES + 1},
            {"max_total_bytes": HARD_MAX_TOTAL_BYTES + 1},
            {"max_duration_secs": HARD_MAX_DURATION_SECS + 0.1},
            {"max_events_per_sec": HARD_MAX_EVENTS_PER_SEC + 1.0},
            {"max_dirs": HARD_MAX_DIRS + 1},
            {"max_total_ops": HARD_MAX_TOTAL_OPS + 1},
            {"max_files": 0},
            {"max_files": -5},
            {"max_files": True},
            {"max_duration_secs": float("nan")},
            {"max_duration_secs": float("inf")},
            {"max_file_bytes": 4096, "max_total_bytes": 2048},
        ]
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(InvalidLimitError):
                    SandboxLimits(**kwargs)

    def test_file_count_limit_enforced(self) -> None:
        clock = FakeClock()
        limits = SandboxLimits(max_files=24, max_events_per_sec=100.0)
        sb = self._new_active_sandbox(limits=limits, clock=clock)

        for i in range(24):
            sb.create_fixture(f"f{i:02d}.txt", b"x")
        with self.assertRaises(LimitError):
            sb.create_fixture("f24.txt", b"x")

        self.assertFalse((sb.root_path / "f24.txt").exists())
        sb.cleanup()

    def test_file_size_and_total_bytes_limits_enforced(self) -> None:
        clock = FakeClock()
        sb = self._new_active_sandbox(
            limits=SandboxLimits(max_events_per_sec=100.0),
            clock=clock,
        )

        # Single file > 256 KiB fails closed.
        with self.assertRaises(LimitError):
            sb.create_fixture("too_big.bin", b"A" * (256 * 1024 + 1))

        # Exactly 256 KiB * 16 = 4 MiB succeeds; +1 byte fails closed.
        chunk = b"B" * (256 * 1024)
        for i in range(16):
            sb.create_fixture(f"c{i:02d}.bin", chunk)
        with self.assertRaises(LimitError):
            sb.create_fixture("overflow.bin", b"X")

        sb.cleanup()

    def test_duration_limit_and_non_monotonic_clock_enforced(self) -> None:
        clock = FakeClock(start=50.0)
        sb = self._new_active_sandbox(limits=SandboxLimits(max_duration_secs=10.0), clock=clock)
        sb.create_fixture("a.txt", b"ok")

        clock.advance(10.001)
        with self.assertRaises(DurationLimitExceededError):
            sb.create_fixture("b.txt", b"late")

        # Non-monotonic clock going backward also fails closed.
        clock2 = FakeClock(start=50.0)
        sb2 = self._new_active_sandbox(limits=SandboxLimits(max_duration_secs=10.0), clock=clock2)
        clock2.now = 49.0
        with self.assertRaises(DurationLimitExceededError):
            sb2.create_fixture("a.txt", b"backwards")

        sb.cleanup()
        sb2.cleanup()

    def test_event_rate_limit_enforced(self) -> None:
        clock = FakeClock(start=10.0)
        limits = SandboxLimits(max_files=30, max_events_per_sec=5.0)
        sb = self._new_active_sandbox(limits=limits, clock=clock)

        for i in range(5):
            sb.create_fixture(f"r{i}.txt", b"ok")

        # 6th event in same 1-second window must fail closed.
        with self.assertRaises(RateLimitExceededError):
            sb.create_fixture("r5.txt", b"too_fast")

        # Advancing past the 1-second sliding window allows operations again.
        clock.advance(1.01)
        sb.create_fixture("r5.txt", b"ok_now")
        sb.cleanup()

    def test_dir_and_total_ops_limits_enforced(self) -> None:
        clock = FakeClock()
        sb = self._new_active_sandbox(
            limits=SandboxLimits(max_dirs=2, max_total_ops=4, max_events_per_sec=100.0),
            clock=clock,
        )
        sb.create_fixture("d1/a.txt", b"1")
        sb.create_fixture("d2/b.txt", b"2")
        with self.assertRaises(LimitError):
            sb.create_fixture("d3/c.txt", b"3")
        # 4th op (modifying d1/a.txt) succeeds, 5th op exceeds max_total_ops=4.
        sb.modify_fixture("d1/a.txt", b"11")
        with self.assertRaises(LimitError):
            sb.read_fixture("d1/a.txt")
        sb.cleanup()


if __name__ == "__main__":
    unittest.main()
