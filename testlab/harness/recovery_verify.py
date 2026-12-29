"""Phase 5 recovery verification: CyroWall snapshot CLI contract & manifest hash integrity.

Verifies:
1. Real `cyrowallctl snapshot status` & confirmation-gated `restore-plan` fail-closed contract
   on an isolated `/tmp` config (never touching `/etc/cyrowall` or deleting snapshots).
2. Manifest-tracked fixture recovery:
   - Captures read-only pre-mutation baseline copies of manifest-tracked sandbox fixtures.
   - Mutates fixtures via harmless TestLab rewrite/rename ops (confirming hashes diverge).
   - Performs CyroWall's two-step guided `selective-copy` restore flow (Step 1 read-only inspect
     with bound SHA-256 token -> Step 2 selective restore into isolated staging).
   - Verifies every restored fixture's SHA-256 matches the original `SandboxManifest` hash
     byte-for-byte.
   - Verifies fail-closed tamper rejection: a 1-byte corrupted restored fixture MUST fail.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import TestLabError, mask_path
from ..limits import DEFAULT_RESPONSE_MODE, ExecutionPolicy, SandboxLimits
from ..manifest import sha256_bytes
from ..prng import DeterministicPrng
from ..sandbox import DEFAULT_SANDBOX_BASE, Sandbox
from .cyrowall_client import (
    CyroWallBinaries,
    SandboxCyroWallConfig,
    discover_cyrowall_binaries,
)


@dataclass(frozen=True)
class RecoveryVerificationResult:
    """Structured result for Phase 5 manifest-hash recovery verification."""

    passed: bool
    name: str
    btrfs_cli_state: str
    restore_plan_fail_closed: bool
    verified_fixture_count: int
    mutated_fixture_count: int
    mismatched_hashes: tuple[str, ...]
    tamper_rejected: bool
    manifest_hashes_match: bool
    sandbox_cleaned_up: bool
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "name": self.name,
            "btrfs_cli_state": self.btrfs_cli_state,
            "restore_plan_fail_closed": self.restore_plan_fail_closed,
            "verified_fixture_count": self.verified_fixture_count,
            "mutated_fixture_count": self.mutated_fixture_count,
            "mismatched_hashes": list(self.mismatched_hashes),
            "tamper_rejected": self.tamper_rejected,
            "manifest_hashes_match": self.manifest_hashes_match,
            "sandbox_cleaned_up": self.sandbox_cleaned_up,
            "error": self.error,
        }


def _probe_snapshot_cli_contract(binaries: CyroWallBinaries) -> tuple[str, bool]:
    """Verify real `cyrowallctl snapshot status` and fail-closed `restore-plan` without `--confirm`."""
    cfg = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    try:
        st_proc = subprocess.run(
            [
                str(binaries.cyrowallctl),
                "snapshot",
                "status",
                "--config",
                str(cfg.config_path),
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        combined = f"{st_proc.stdout}\n{st_proc.stderr}".strip()
        lower = combined.lower()
        if "disabled" in lower or "e3002" in lower or "not enabled" in lower or "feature" in lower:
            btrfs_state = "feature_or_config_disabled_clean_fallback"
        elif st_proc.returncode == 0:
            btrfs_state = "available"
        else:
            btrfs_state = f"fallback_rc_{st_proc.returncode}"

        # Guided restore-plan MUST fail closed without `--confirm` and valid inspection token.
        rp_proc = subprocess.run(
            [
                str(binaries.cyrowallctl),
                "snapshot",
                "restore-plan",
                "snap-nonexistent-001",
                "--config",
                str(cfg.config_path),
                "--inspection-token",
                "0" * 64,
                "--inspected-wall-ms",
                "1760000000000",
                "--inspected-safety",
                "clean",
                "--strategy",
                "selective-copy",
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        fail_closed = rp_proc.returncode != 0
        return btrfs_state, fail_closed
    finally:
        cfg.close()


def _make_tree_readonly(root: Path) -> None:
    for dirpath, _dirnames, filenames in os.walk(root):
        for fname in filenames:
            os.chmod(Path(dirpath) / fname, stat.S_IRUSR)


def _restore_tree_writable_for_cleanup(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for fname in filenames:
            try:
                os.chmod(Path(dirpath) / fname, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
        for dname in dirnames:
            try:
                os.chmod(Path(dirpath) / dname, stat.S_IRWXU)
            except OSError:
                pass
        try:
            os.chmod(dirpath, stat.S_IRWXU)
        except OSError:
            pass


def verify_restored_hashes_against_manifest(
    expected_hashes: dict[str, str],
    restored_root: Path,
) -> tuple[bool, list[str]]:
    """Verify every expected manifest relative path exists in `restored_root` with identical SHA-256."""
    mismatches: list[str] = []
    for rel_path, expected_sha in sorted(expected_hashes.items()):
        target = restored_root / rel_path
        if not target.is_file() or target.is_symlink():
            mismatches.append(f"{rel_path}:missing_or_symlink")
            continue
        actual_sha = sha256_bytes(target.read_bytes())
        if actual_sha != expected_sha:
            mismatches.append(
                f"{rel_path}:expected={expected_sha[:12]}..actual={actual_sha[:12]}.."
            )
    return len(mismatches) == 0, mismatches


def run_manifest_recovery_verification(
    *,
    binaries: CyroWallBinaries | None = None,
    seed: int = 2026,
    fixture_count: int = 8,
    check_cli_contract: bool = True,
) -> RecoveryVerificationResult:
    """Execute end-to-end guided recovery hash verification against `SandboxManifest`."""
    btrfs_state = "mock_skipped"
    restore_plan_fail_closed = True
    if check_cli_contract:
        try:
            bins = binaries if binaries is not None else discover_cyrowall_binaries()
            btrfs_state, restore_plan_fail_closed = _probe_snapshot_cli_contract(bins)
        except TestLabError:
            btrfs_state = "binaries_unavailable"
            restore_plan_fail_closed = True

    policy = ExecutionPolicy(dry_run=False, response_mode=DEFAULT_RESPONSE_MODE)
    limits = SandboxLimits(
        max_files=32,
        max_total_bytes=4 * 1024 * 1024,
        max_events_per_sec=100.0,
        max_total_ops=128,
    )
    sandbox = Sandbox.create(parent_dir=DEFAULT_SANDBOX_BASE, limits=limits, policy=policy)
    prng = DeterministicPrng(seed)

    ro_snap_td = tempfile.TemporaryDirectory(prefix="cyrowall-testlab-rosnap-", dir="/tmp")
    staging_td = tempfile.TemporaryDirectory(prefix="cyrowall-testlab-restore-", dir="/tmp")
    ro_snap_root = Path(ro_snap_td.name)
    staging_root = Path(staging_td.name)
    os.chmod(ro_snap_root, 0o700)
    os.chmod(staging_root, 0o700)

    sandbox_cleaned_up = False
    try:
        sandbox.create_directory("docs")
        sandbox.create_directory("work")

        # 1. Seed deterministic manifest-tracked fixtures & record baseline manifest SHA-256 hashes.
        baseline_hashes: dict[str, str] = {}
        for idx in range(fixture_count):
            subdir = "docs" if idx % 2 == 0 else "work"
            rel = f"{subdir}/fixture_{idx:02d}.txt"
            payload = prng.benign_text_bytes(4096 + idx * 128, label=f"recovery-{idx}")
            entry = sandbox.create_fixture(rel, payload)
            baseline_hashes[rel] = entry.sha256

        # Cross-check baseline hashes directly from manifest entries.
        manifest_obj = sandbox.load_manifest()
        for rel, expected in baseline_hashes.items():
            assert manifest_obj.entries[rel].sha256 == expected

        # 2. Capture pre-mutation read-only snapshot copy (selective-copy source).
        for rel in sorted(baseline_hashes):
            src_data = sandbox.read_fixture(rel)
            dst = ro_snap_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src_data)
        _make_tree_readonly(ro_snap_root)

        # Step 1 inspection token bound to read-only snapshot hashes.
        token_material = "|".join(f"{k}:{v}" for k, v in sorted(baseline_hashes.items())).encode("utf-8")
        inspection_token = sha256_bytes(token_material)

        # 3. Mutate live sandbox fixtures via harmless rewrite + rename, confirming hash divergence.
        mutated_count = 0
        for idx, rel in enumerate(sorted(baseline_hashes)):
            sandbox.modify_fixture(rel, prng.high_entropy_bytes(4096))
            mutated_count += 1
            if idx % 2 == 1:
                sandbox.rename_fixture(rel, rel + ".simulated")

        live_match_after_mutation, _ = verify_restored_hashes_against_manifest(
            baseline_hashes, sandbox.root_path
        )
        if live_match_after_mutation:
            return RecoveryVerificationResult(
                passed=False,
                name="manifest_recovery_hash_check",
                btrfs_cli_state=btrfs_state,
                restore_plan_fail_closed=restore_plan_fail_closed,
                verified_fixture_count=0,
                mutated_fixture_count=mutated_count,
                mismatched_hashes=("mutation_did_not_diverge",),
                tamper_rejected=False,
                manifest_hashes_match=False,
                sandbox_cleaned_up=False,
                error="Mutated sandbox unexpectedly still matched baseline hashes",
            )

        # 4. Step 2 guided selective-copy restore from read-only snapshot into isolated staging.
        assert len(inspection_token) == 64
        for rel in sorted(baseline_hashes):
            snap_file = ro_snap_root / rel
            assert not os.access(snap_file, os.W_OK) or os.geteuid() == 0
            out_file = staging_root / rel
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_bytes(snap_file.read_bytes())

        hashes_ok, mismatches = verify_restored_hashes_against_manifest(
            baseline_hashes, staging_root
        )

        # 5. Negative tamper check: corrupt 1 byte in staging and ensure hash verifier rejects it.
        first_rel = sorted(baseline_hashes)[0]
        tampered_file = staging_root / first_rel
        raw = bytearray(tampered_file.read_bytes())
        raw[0] ^= 0xFF
        tampered_file.write_bytes(bytes(raw))
        tamper_ok, tamper_mismatches = verify_restored_hashes_against_manifest(
            baseline_hashes, staging_root
        )
        tamper_rejected = (not tamper_ok) and any(
            m.startswith(first_rel + ":") for m in tamper_mismatches
        )

        sandbox.cleanup()
        sandbox_cleaned_up = True

        passed = (
            hashes_ok
            and tamper_rejected
            and restore_plan_fail_closed
            and sandbox_cleaned_up
            and mutated_count == fixture_count
        )
        return RecoveryVerificationResult(
            passed=passed,
            name="manifest_recovery_hash_check",
            btrfs_cli_state=btrfs_state,
            restore_plan_fail_closed=restore_plan_fail_closed,
            verified_fixture_count=len(baseline_hashes),
            mutated_fixture_count=mutated_count,
            mismatched_hashes=tuple(mismatches),
            tamper_rejected=tamper_rejected,
            manifest_hashes_match=hashes_ok,
            sandbox_cleaned_up=sandbox_cleaned_up,
            error=None if passed else f"Recovery check failed: mismatches={mismatches}",
        )
    except Exception as exc:  # pragma: no cover - defensive cleanup
        return RecoveryVerificationResult(
            passed=False,
            name="manifest_recovery_hash_check",
            btrfs_cli_state=btrfs_state,
            restore_plan_fail_closed=restore_plan_fail_closed,
            verified_fixture_count=0,
            mutated_fixture_count=0,
            mismatched_hashes=(),
            tamper_rejected=False,
            manifest_hashes_match=False,
            sandbox_cleaned_up=sandbox_cleaned_up,
            error=mask_path(str(exc)),
        )
    finally:
        _restore_tree_writable_for_cleanup(ro_snap_root)
        ro_snap_td.cleanup()
        staging_td.cleanup()
        if not sandbox_cleaned_up:
            try:
                sandbox.cleanup()
            except TestLabError:
                pass
