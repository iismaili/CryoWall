"""Phase 5 production packaging tests: verify simulator/testlab is absent from production packages."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_PACKAGE_TOKENS = (
    "testlab",
    "safe-simulator",
    "safe_simulator",
    "cyrowall-testlab",
)


class TestProductionPackagingExcludesSimulator(unittest.TestCase):
    def test_rpm_spec_excludes_testlab_and_simulator(self) -> None:
        spec_path = REPO_ROOT / "packaging" / "rpm" / "cyrowall.spec"
        self.assertTrue(spec_path.is_file(), "packaging/rpm/cyrowall.spec missing")
        text = spec_path.read_text(encoding="utf-8").lower()
        for tok in FORBIDDEN_PACKAGE_TOKENS:
            self.assertNotIn(tok, text, f"Production RPM spec must not package {tok!r}")

    def test_rpm_build_script_excludes_testlab_and_simulator(self) -> None:
        script_path = REPO_ROOT / "scripts" / "build_fedora_rpm.sh"
        self.assertTrue(script_path.is_file(), "scripts/build_fedora_rpm.sh missing")
        text = script_path.read_text(encoding="utf-8").lower()
        for tok in FORBIDDEN_PACKAGE_TOKENS:
            self.assertNotIn(tok, text, f"RPM build script must not stage {tok!r}")

    def test_cargo_workspace_and_ui_pyproject_exclude_testlab(self) -> None:
        cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8").lower()
        ui_pyproject = (REPO_ROOT / "ui" / "pyproject.toml").read_text(encoding="utf-8").lower()
        for tok in FORBIDDEN_PACKAGE_TOKENS:
            self.assertNotIn(tok, cargo_toml, f"Cargo.toml must not include {tok!r}")
            self.assertNotIn(tok, ui_pyproject, f"ui/pyproject.toml must not include {tok!r}")

    def test_production_ui_sources_never_import_testlab(self) -> None:
        ui_pkg_dir = REPO_ROOT / "ui" / "cyrowall_ui"
        self.assertTrue(ui_pkg_dir.is_dir())
        for py_file in sorted(ui_pkg_dir.rglob("*.py")):
            content = py_file.read_text(encoding="utf-8").lower()
            for tok in FORBIDDEN_PACKAGE_TOKENS:
                self.assertNotIn(
                    tok,
                    content,
                    f"Production UI file {py_file.name} must not reference {tok!r}",
                )

    def test_generated_sbom_contains_no_testlab_or_simulator(self) -> None:
        sbom_script = REPO_ROOT / "scripts" / "generate_sbom.py"
        self.assertTrue(sbom_script.is_file())
        with tempfile.TemporaryDirectory(prefix="cyrowall-sbom-chk-") as td:
            out_path = Path(td) / "sbom.cdx.json"
            proc = subprocess.run(
                [sys.executable, str(sbom_script), "--repo-root", str(REPO_ROOT), "--output", str(out_path)],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            raw = out_path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            self.assertEqual(parsed.get("bomFormat"), "CycloneDX")
            lowered = raw.lower()
            for tok in FORBIDDEN_PACKAGE_TOKENS:
                self.assertNotIn(tok, lowered, f"Production SBOM must not contain {tok!r}")

    def test_installed_production_rpms_contain_zero_simulator_files(self) -> None:
        rpm_bin = "/usr/bin/rpm"
        if not (os.path.isfile(rpm_bin) and os.access(rpm_bin, os.X_OK)):
            self.skipTest("rpm binary not installed in this environment")
        checked_any = False
        for pkg in ("cyrowall", "cyrowall-ui"):
            q = subprocess.run(
                [rpm_bin, "-ql", pkg],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if q.returncode != 0:
                continue
            checked_any = True
            for line in q.stdout.splitlines():
                low = line.lower()
                for tok in FORBIDDEN_PACKAGE_TOKENS:
                    self.assertNotIn(
                        tok,
                        low,
                        f"Installed production RPM {pkg!r} unexpectedly contains {line!r}",
                    )
        if not checked_any:
            self.skipTest("cyrowall / cyrowall-ui RPMs not installed on this runner")

    def test_ci_workflow_excludes_live_child_process_intervention(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "testlab-ci.yml"
        self.assertTrue(wf_path.is_file(), ".github/workflows/testlab-ci.yml missing")
        text = wf_path.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            self.assertNotIn(
                "--enable-child-process-test",
                stripped,
                "CI workflow must NEVER invoke live --enable-child-process-test (manual VM only)",
            )


if __name__ == "__main__":
    unittest.main()
