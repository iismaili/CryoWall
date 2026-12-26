"""Phase 3 integration tests: read-only client, fail-closed precheck, correlation, SYS, and security scan."""

from __future__ import annotations

import ast
import json
import os
import unittest
from pathlib import Path

from testlab import ExecutionPolicy, Sandbox, SandboxLimits, run_scenario
from testlab.harness import (
    CYROWALL_SYSTEM_PATHS,
    CyroWallPermissionError,
    ObserveRunResult,
    ParsedAuditEvent,
    ParsedJournalEntry,
    ParsedRiskEvent,
    SandboxCyroWallConfig,
    check_config_readonly,
    compute_percentile,
    correlate_run_with_cyrowall,
    discover_cyrowall_binaries,
    execute_single_integrated_run,
    get_health_check_readonly,
    get_status_readonly,
    list_events_readonly,
    probe_platform_readonly,
    run_integration_matrix,
    run_precheck,
    run_sys_suite,
)
from testlab.harness.cyrowall_client import (
    parse_protected_root_labels_from_toml,
    stop_daemon_process,
)

HARNESS_DIR = Path(__file__).resolve().parent.parent / "harness"


class TestReadOnlyClientAndScopeRestoration(unittest.TestCase):
    def setUp(self) -> None:
        self.binaries = discover_cyrowall_binaries()

    def test_refuses_production_cyrowall_paths_fail_closed(self) -> None:
        for sys_path in CYROWALL_SYSTEM_PATHS:
            with self.subTest(sys_path=sys_path):
                with self.assertRaises(CyroWallPermissionError):
                    check_config_readonly(self.binaries, Path(sys_path) / "cyrowall.toml")
                with self.assertRaises(CyroWallPermissionError):
                    get_status_readonly(self.binaries, Path(sys_path) / "cyrowalld.sock")

    def test_readonly_probe_status_health_events_and_scope_restore(self) -> None:
        probe = probe_platform_readonly(self.binaries)
        self.assertEqual(probe["os"], "linux")
        self.assertIn("fanotify_state", probe)

        sandbox = Sandbox.create(policy=ExecutionPolicy(dry_run=False))
        cfg = SandboxCyroWallConfig.create(self.binaries, canary_enabled=False)
        ipc_proc = None
        try:
            self.assertEqual(parse_protected_root_labels_from_toml(cfg.config_path), [])
            cfg.protect_root(sandbox.root_path, "Sandbox")
            self.assertEqual(parse_protected_root_labels_from_toml(cfg.config_path), ["Sandbox"])

            ipc_proc = cfg.start_ipc_daemon(serve_ms=5000, polkit_mode="allow")
            status = get_status_readonly(self.binaries, cfg.socket_path)
            self.assertEqual(status["mode"], "ALERT_ONLY")
            self.assertEqual(status["health"], "healthy")
            self.assertEqual(status["protected_roots_count"], 1)
            self.assertIn("Sandbox", status["protected_root_labels"])

            hc_rc, hc = get_health_check_readonly(
                self.binaries,
                config_path=cfg.config_path,
                journal_path=cfg.journal_path,
                socket_path=cfg.socket_path,
                require_daemon=True,
            )
            self.assertEqual(hc_rc, 0)
            self.assertTrue(hc["daemon_ipc"]["reachable"])
            self.assertTrue(hc["config"]["valid"])

            events = list_events_readonly(self.binaries, socket_path=cfg.socket_path, limit=10)
            self.assertIsInstance(events, list)

            stop_daemon_process(ipc_proc)
            ipc_proc = None

            restoration = cfg.close()
            self.assertTrue(restoration["config_restored"])
            self.assertEqual(restoration["initial_protected_roots"], [])
            self.assertEqual(restoration["final_protected_roots"], [])
            self.assertTrue(restoration["production_config_untouched"])
        finally:
            if ipc_proc is not None:
                stop_daemon_process(ipc_proc)
            if cfg._tempdir is not None:
                cfg.close()
            sandbox.cleanup()


class TestPrecheckFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self.binaries = discover_cyrowall_binaries()

    def test_precheck_passes_with_live_positive_control(self) -> None:
        res = run_precheck(self.binaries)
        self.assertTrue(res.passed, res.failure_reason)
        self.assertTrue(res.daemon_healthy)
        self.assertTrue(res.sandbox_watched)
        self.assertEqual(res.mode, "ALERT_ONLY")
        self.assertGreater(res.positive_control_events_seen, 0)
        self.assertEqual(res.dropped_events_total, 0)
        self.assertTrue(res.scope_restored)

    def test_precheck_fails_closed_when_daemon_down_or_no_positive_control(self) -> None:
        down = run_precheck(self.binaries, simulate_daemon_down=True)
        self.assertFalse(down.passed)
        self.assertFalse(down.daemon_healthy)
        self.assertTrue(down.scope_restored)

        no_evt = run_precheck(self.binaries, emit_positive_control=False, observe_ms=400)
        self.assertFalse(no_evt.passed)
        self.assertFalse(no_evt.sandbox_watched)
        self.assertEqual(no_evt.positive_control_events_seen, 0)
        self.assertTrue(no_evt.scope_restored)

    def test_failed_precheck_or_zero_correlated_events_is_always_invalid_never_pass(self) -> None:
        rep = run_scenario("BEN-1", seed=42)
        empty_obs = ObserveRunResult(
            returncode=0,
            stderr="",
            audit_events=(),
            risk_events=(),
            canary_alerts=(),
            session_alerts=(),
            summary={"fanotify_health": {"counters": {}}, "detection_stats": {}},
        )
        # Case 1: precheck failed -> MUST be INVALID even with 0 alerts on BEN-1.
        c1 = correlate_run_with_cyrowall(
            rep,
            empty_obs,
            repetition=1,
            simulator_pid=os.getpid(),
            watched_labels=["Sandbox"],
            precheck_passed=False,
            scope_restored=True,
        )
        self.assertEqual(c1.verdict, "INVALID")
        self.assertFalse(c1.alert_triggered)

        # Case 2: precheck passed, but 0 events correlated for mutating run -> MUST be INVALID.
        c2 = correlate_run_with_cyrowall(
            rep,
            empty_obs,
            repetition=1,
            simulator_pid=os.getpid(),
            watched_labels=["Sandbox"],
            precheck_passed=True,
            scope_restored=True,
        )
        self.assertEqual(c2.verdict, "INVALID")
        self.assertIn("Zero CyroWall events correlated", c2.invalid_reason or "")


class TestCorrelationMetricsAndBetweenRunIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self.binaries = discover_cyrowall_binaries()

    def test_percentile_and_synthetic_correlation_with_duplicates_and_incidents(self) -> None:
        self.assertEqual(compute_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50.0), 3.0)
        self.assertEqual(compute_percentile([10.0, 20.0, 30.0, 40.0], 95.0), 38.5)
        self.assertIsNone(compute_percentile([], 95.0))

        rep = run_scenario("BEN-1", seed=101)
        ts = rep.finished_at_utc
        # Synthetic audit stream with 6 creates + 1 duplicate sequence_id + 1 journal incident.
        audit = tuple(
            ParsedAuditEvent(
                timestamp_utc=rep.events[min(seq - 1, len(rep.events) - 1)].timestamp_utc,
                sequence_id=seq,
                source="fanotify_notify",
                kind="create",
                redacted_root="<root:Sandbox_work>",
                pid=os.getpid(),
                uid=os.getuid(),
                sanitized_comm="python3",
                confidence="High",
                is_canary=False,
                canary_id=None,
                dropped_before=0,
            )
            for seq in (1, 2, 3, 4, 5, 6, 6)
        )
        obs = ObserveRunResult(
            returncode=0,
            stderr="",
            audit_events=audit,
            risk_events=(
                ParsedRiskEvent(
                    timestamp_utc=ts,
                    score=65,
                    level="High",
                    confidence="High",
                    telemetry_degraded=False,
                    action_eligible=False,
                    decision="AlertRecorded",
                ),
            ),
            canary_alerts=(),
            session_alerts=(),
            summary={
                "fanotify_health": {"counters": {"kernel_overflow_events": 0, "userspace_dropped_events": 0}},
                "detection_stats": {"tracked_processes": 1},
                "high_or_critical_risk_events": 1,
                "canary_alerts_count": 0,
            },
            journal_entries=(
                ParsedJournalEntry(
                    seq=1,
                    incident_id="inc-test-1",
                    wall_time_ms=1000,
                    event_type="alert_recorded",
                    risk_score=65,
                    risk_level="HIGH",
                    protected_root_label="Sandbox_work",
                    affected_file_count=6,
                    reason="test",
                ),
            ),
        )
        corr = correlate_run_with_cyrowall(
            rep,
            obs,
            repetition=1,
            simulator_pid=os.getpid(),
            watched_labels=["Sandbox_work"],
            precheck_passed=True,
            scope_restored=True,
        )
        self.assertEqual(corr.verdict, "VALID")
        self.assertEqual(corr.run_id, rep.run_id)
        self.assertEqual(corr.correlated_incident_ids, ("inc-test-1",))
        self.assertEqual(corr.matched_mutating_ops, 6)
        self.assertEqual(corr.duplicate_sequence_ids, 1)
        self.assertEqual(corr.unexpected_duplicate_events, 1)
        self.assertTrue(corr.alert_triggered)
        self.assertEqual(corr.peak_risk_score, 65)

    def test_live_correlation_latency_and_between_run_reset(self) -> None:
        pre = run_precheck(self.binaries)
        self.assertTrue(pre.passed, pre.failure_reason)

        # Run SUS-5 followed by BEN-1 to verify fresh engine reset + positive latency measurement.
        _r1, c1 = execute_single_integrated_run(
            self.binaries,
            "SUS-5",
            repetition=1,
            seed=701,
            precheck_passed=True,
            multi_root_supported=pre.multi_root_fanotify_supported,
        )
        _r2, c2 = execute_single_integrated_run(
            self.binaries,
            "BEN-1",
            repetition=2,
            seed=702,
            precheck_passed=True,
            multi_root_supported=pre.multi_root_fanotify_supported,
        )
        for c in (c1, c2):
            self.assertEqual(c.verdict, "VALID", c.invalid_reason)
            self.assertEqual(c.matched_mutating_ops, c.expected_mutating_ops)
            self.assertEqual(c.kernel_overflow_events, 0)
            self.assertEqual(c.userspace_dropped_events, 0)
            self.assertEqual(c.duplicate_sequence_ids, 0)
            self.assertTrue(c.scope_restored)
            self.assertTrue(c.engine_reset_verified)
            self.assertGreater(len(c.correlated_event_ids), 0)
            self.assertGreater(len(c.event_latencies_ms), 0)
            self.assertGreater(max(c.event_latencies_ms), 0.0)
        self.assertFalse(c2.alert_triggered)


class TestSysResilienceSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.binaries = discover_cyrowall_binaries()

    def test_all_sys_cases_pass(self) -> None:
        sys_res = run_sys_suite(self.binaries, burst_files=24)
        expected_keys = {
            "SYS-1a_daemon_stopped",
            "SYS-1b_daemon_restart",
            "SYS-1c_permission_denied",
            "SYS-1d_timeout",
            "SYS-2_event_burst",
        }
        self.assertEqual(set(sys_res.keys()), expected_keys)
        for name, item in sys_res.items():
            with self.subTest(sys_case=name):
                self.assertTrue(item["passed"], json.dumps(item, indent=2))
        self.assertEqual(sys_res["SYS-2_event_burst"]["loss_rate"], 0.0)
        self.assertTrue(sys_res["SYS-2_event_burst"]["scope_restored"])


class TestHarnessSecurityScan(unittest.TestCase):
    """Ensure Phase 3 harness contains zero network, crypto, shell=True, or SUSPEND mutations."""

    FORBIDDEN_MODULES = frozenset(
        {
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "OpenSSL",
            "ssl",
            "http",
            "urllib",
            "requests",
            "httpx",
            "aiohttp",
            "ftplib",
            "smtplib",
            "telnetlib",
            "xmlrpc",
            "webbrowser",
            "paramiko",
            "shutil",
        }
    )

    FORBIDDEN_LITERALS = (
        "af_inet",
        "af_inet6",
        "vssadmin",
        "btrfs subvolume delete",
        "send bitcoin",
        "your files have been encrypted",
    )

    def test_harness_static_security_invariants(self) -> None:
        files = sorted(HARNESS_DIR.glob("*.py"))
        self.assertGreaterEqual(len(files), 3)
        for path in files:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, self.FORBIDDEN_MODULES, f"{alias.name} in {path.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, self.FORBIDDEN_MODULES, f"{node.module} in {path.name}")
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            self.assertFalse(
                                bool(kw.value.value), f"shell=True forbidden in {path.name}"
                            )
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(
                        node.attr,
                        {"AF_INET", "AF_INET6"},
                        f"Network socket family {node.attr} forbidden in {path.name}",
                    )
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    low = node.value.lower()
                    for bad in self.FORBIDDEN_LITERALS:
                        self.assertNotIn(bad, low, f"Forbidden literal {bad!r} in {path.name}")


if __name__ == "__main__":
    unittest.main()
