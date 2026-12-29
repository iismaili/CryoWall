"""Phase 5 recovery tests: manifest SHA-256 equality after restore + tamper rejection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from testlab.harness.recovery_verify import (
    run_manifest_recovery_verification,
    verify_restored_hashes_against_manifest,
)
from testlab.manifest import sha256_bytes


class TestRecoveryManifestHashVerification(unittest.TestCase):
    def test_restored_fixture_hashes_match_manifest_and_tamper_is_rejected(self) -> None:
        res = run_manifest_recovery_verification(seed=2026, fixture_count=8, check_cli_contract=True)
        self.assertTrue(res.passed, res.error)
        self.assertTrue(res.manifest_hashes_match)
        self.assertEqual(res.verified_fixture_count, 8)
        self.assertEqual(res.mutated_fixture_count, 8)
        self.assertEqual(res.mismatched_hashes, ())
        self.assertTrue(res.tamper_rejected)
        self.assertTrue(res.restore_plan_fail_closed)
        self.assertTrue(res.sandbox_cleaned_up)

    def test_verify_restored_hashes_rejects_missing_symlink_and_corrupted_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cyrowall-rec-unit-") as td:
            root = Path(td)
            ok_data = b"clean-fixture-content-v1\n"
            (root / "a.txt").write_bytes(ok_data)
            (root / "b.txt").write_bytes(b"corrupted-bytes\n")
            (root / "c.txt").symlink_to(root / "a.txt")

            expected = {
                "a.txt": sha256_bytes(ok_data),
                "b.txt": sha256_bytes(b"original-bytes\n"),
                "c.txt": sha256_bytes(ok_data),
                "missing.txt": sha256_bytes(ok_data),
            }
            matched, mismatches = verify_restored_hashes_against_manifest(expected, root)
            self.assertFalse(matched)
            self.assertEqual(len(mismatches), 3)
            self.assertTrue(any(m.startswith("b.txt:expected=") for m in mismatches))
            self.assertTrue(any(m == "c.txt:missing_or_symlink" for m in mismatches))
            self.assertTrue(any(m == "missing.txt:missing_or_symlink" for m in mismatches))


if __name__ == "__main__":
    unittest.main()
