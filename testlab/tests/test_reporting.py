"""Phase 5 reporting tests: JSON + Markdown report, CPU/RAM/IO idle vs test, masking, failures."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from testlab.harness.report_builder import (
    PHASE5_REPORT_SCHEMA_VERSION,
    ProcSample,
    build_phase5_report,
    collect_cyrowall_commit_info,
    collect_vm_and_host_info,
    extract_failures,
    measure_idle_vs_test_resources,
    render_markdown_report,
    sample_proc_resources,
    summarize_proc_samples,
    write_phase5_reports,
)


class TestPhase5Reporting(unittest.TestCase):
    def test_sample_and_summarize_proc_resources(self) -> None:
        live = sample_proc_resources(os.getpid())
        self.assertIsNotNone(live)
        assert live is not None
        self.assertGreater(live.rss_kib, 0)

        samples = [
            ProcSample(
                monotonic_secs=10.0,
                cpu_total_secs=0.20,
                rss_kib=10_240,
                hwm_kib=12_288,
                rchar_bytes=1024,
                wchar_bytes=2048,
                read_bytes=0,
                write_bytes=0,
                syscr=10,
                syscw=5,
            ),
            ProcSample(
                monotonic_secs=12.0,
                cpu_total_secs=0.70,
                rss_kib=20_480,
                hwm_kib=24_576,
                rchar_bytes=5120,
                wchar_bytes=10240,
                read_bytes=4096,
                write_bytes=8192,
                syscr=35,
                syscw=20,
            ),
        ]
        summary = summarize_proc_samples("test", samples)
        self.assertEqual(summary.samples_collected, 2)
        self.assertAlmostEqual(summary.duration_secs, 2.0, places=3)
        self.assertAlmostEqual(summary.cpu_percent, 25.0, places=3)
        self.assertAlmostEqual(summary.rss_avg_mib, 15.0, places=3)
        self.assertAlmostEqual(summary.rss_peak_mib, 20.0, places=3)
        self.assertAlmostEqual(summary.hwm_peak_mib, 24.0, places=3)
        self.assertAlmostEqual(summary.io_rchar_kib_delta or 0.0, 4.0, places=3)
        self.assertAlmostEqual(summary.io_wchar_kib_delta or 0.0, 8.0, places=3)
        self.assertEqual(summary.io_syscr_delta, 25)
        self.assertEqual(summary.io_syscw_delta, 15)

    def test_build_json_and_markdown_masks_user_paths_and_lists_failures(self) -> None:
        fake_p3 = {
            "response_mode": "ALERT_ONLY",
            "duration_secs": 12.5,
            "precheck": {"passed": True, "observation_layout": "single_root_fallback"},
            "matrix_config": {
                "repetitions_per_scenario": 20,
                "total_runs": 40,
                "valid_runs": 40,
                "invalid_runs": 0,
            },
            "scope_restoration": {"all_scopes_restored": True},
            "overall_metrics": {
                "false_positive_rate": 0.0,
                "detection_rate_sus1_to_sus5": 0.0,
                "event_latency_ms": {"p50": 1.1, "p95": 2.4, "max": 4.9},
                "event_loss": {
                    "expected_mutating_ops": 100,
                    "matched_mutating_ops": 100,
                    "loss_rate": 0.0,
                },
                "duplicates": {"duplicate_rate": 0.0},
                "sys_all_passed": True,
                "targets": {
                    "detection_gte_95pct": {"target": 0.95, "measured": 0.0, "met": False},
                    "false_positive_lte_5pct": {"target": 0.05, "measured": 0.0, "met": True},
                    "latency_p95_lte_2000ms": {"target": 2000.0, "measured": 2.4, "met": True},
                    "event_loss_0pct": {"target": 0.0, "measured": 0.0, "met": True},
                },
            },
            "scenarios": [
                {"scenario_id": "BEN-1", "category": "benign", "invalid_runs": 0, "alert_rate": 0.0},
                {"scenario_id": "SUS-1", "category": "suspicious", "invalid_runs": 0, "alert_rate": 0.0},
            ],
            "sys": {"SYS-1a": {"passed": True}},
            "integration_observations": ["Sample leak /home/alice/secret/path should be masked"],
        }
        fake_p4 = {
            "verdict": "PASS",
            "attempts": 1,
            "auto_retry_enabled": False,
            "isolation_mode": "cgroup_and_pgroup",
            "pidfd_used": True,
            "suspended_observed": True,
            "service_api_verified": True,
            "vm_snapshot_ref": "snap-pre-test",
            "vm_environment": {
                "is_vm": True,
                "is_container": False,
                "virt_type": "oracle",
                "detection_source": "systemd-detect-virt --vm",
                "dmi_hint": "VirtualBox",
            },
            "watchdog_report": {"collateral_parent_stopped": False},
        }
        fake_res = {
            "target_process": "cyrowalld",
            "workload": "SUS-5_watched_sandbox",
            "workload_ops": 36,
            "scope_restored": True,
            "idle": {
                "duration_secs": 0.5,
                "cpu_percent": 0.1,
                "rss_avg_mib": 6.2,
                "rss_peak_mib": 6.4,
                "io_rchar_kib_delta": 1.0,
                "io_wchar_kib_delta": 0.5,
                "io_syscr_delta": 2,
                "io_syscw_delta": 1,
            },
            "test": {
                "duration_secs": 0.8,
                "cpu_percent": 4.2,
                "rss_avg_mib": 7.1,
                "rss_peak_mib": 7.5,
                "io_rchar_kib_delta": 42.0,
                "io_wchar_kib_delta": 18.0,
                "io_syscr_delta": 64,
                "io_syscw_delta": 32,
            },
            "delta": {
                "cpu_percent_delta": 4.1,
                "rss_peak_mib_delta": 1.1,
                "io_rchar_kib_delta": 41.0,
                "io_wchar_kib_delta": 17.5,
            },
        }

        report = build_phase5_report(
            phase3_report=fake_p3,
            phase4_report=fake_p4,
            resource_profile=fake_res,
            recovery_report={
                "passed": True,
                "verified_fixture_count": 8,
                "tamper_rejected": True,
                "btrfs_cli_state": "feature_or_config_disabled_clean_fallback",
            },
            gui_report={"passed": True, "checks_passed": 4, "checks_total": 4},
            packaging_report={"passed": True, "simulator_absent": True},
        )
        self.assertEqual(report["schema_version"], PHASE5_REPORT_SCHEMA_VERSION)
        self.assertNotEqual(report["cyrowall_commit"]["commit"], "unknown")
        self.assertIn("current_environment", report["vm_info"])
        self.assertIsNotNone(report["vm_info"]["phase4_disposable_vm"])
        self.assertGreaterEqual(report["failures_count"], 2)

        with tempfile.TemporaryDirectory(prefix="cyrowall-p5-rep-") as td:
            out_json = Path(td) / "report.json"
            out_md = Path(td) / "report.md"
            write_phase5_reports(report, output_json=out_json, output_md=out_md)

            raw_json = out_json.read_text(encoding="utf-8")
            raw_md = out_md.read_text(encoding="utf-8")
            parsed = json.loads(raw_json)
            self.assertEqual(parsed["failures_count"], report["failures_count"])

            # Strict path masking verification
            self.assertNotIn("/home/alice", raw_json)
            self.assertNotIn("/home/alice", raw_md)
            home_user = Path.home().name
            self.assertNotIn(f"/home/{home_user}", raw_json)
            self.assertNotIn(f"/home/{home_user}", raw_md)

            # Markdown contains all required Phase 5 sections
            for token in (
                "CyroWall Commit",
                "Ortam / VM Bilgisi",
                "Metrikler",
                "CPU / RAM / IO (Boşta vs Test)",
                "Başarısızlar",
                "detection_gte_95pct",
            ):
                self.assertIn(token, raw_md)

    def test_extract_failures_flags_failed_phase4_and_phase5_checks(self) -> None:
        fails = extract_failures(
            phase4_report={"verdict": "FAIL", "abort_or_fail_reason": "timeout"},
            recovery_report={"passed": False, "name": "rec", "error": "hash mismatch"},
            gui_report={"passed": False, "name": "gui", "error": "disconnect"},
            packaging_report={"passed": False, "name": "pkg", "error": "testlab leaked"},
        )
        sources = {f["source"] for f in fails}
        self.assertEqual(
            sources,
            {
                "phase4.process_intervention",
                "phase5.recovery",
                "phase5.gui",
                "phase5.packaging",
            },
        )

    def test_live_idle_vs_test_resource_measurement(self) -> None:
        from testlab.harness.cyrowall_client import CyroWallClientError, discover_cyrowall_binaries

        try:
            bins = discover_cyrowall_binaries()
        except CyroWallClientError:
            self.skipTest("CyroWall binaries not installed in this CI container")

        profile = measure_idle_vs_test_resources(bins, idle_duration_secs=0.35)
        self.assertTrue(profile["scope_restored"])
        self.assertGreater(profile["workload_ops"], 0)
        self.assertGreaterEqual(profile["idle"]["samples_collected"], 2)
        self.assertGreaterEqual(profile["test"]["samples_collected"], 2)
        self.assertGreater(profile["idle"]["rss_peak_mib"], 0.0)
        self.assertGreater(profile["test"]["rss_peak_mib"], 0.0)


if __name__ == "__main__":
    unittest.main()
