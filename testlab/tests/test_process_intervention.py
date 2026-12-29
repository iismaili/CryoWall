"""Phase 4 tests: opt-in, VM/snapshot refusal, isolation, pidfd, watchdog, service API, and faults."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from testlab.errors import (
    HostExecutionRefusedError,
    IdentityMismatchError,
    OptInRequiredError,
    ProcessInterventionError,
)
from testlab.harness.cli import build_integration_parser
from testlab.harness.cyrowall_client import (
    discover_cyrowall_binaries,
    emergency_status_readonly,
)
from testlab.harness.process_identity import (
    ProcessSnapshot,
    VerifiedChildIdentity,
    VmEnvironment,
    assert_disposable_vm_with_snapshot,
    detect_collateral_stops,
    inspect_process,
    open_verified_pidfd,
    send_signal_verified,
    thaw_dedicated_cgroup_official_api,
    verify_process_identity,
)
from testlab.harness.process_intervention import (
    AUTO_RETRY_ENABLED,
    DEFAULT_CHILD_TEST_ENABLED,
    ChildProcessTestConfig,
    build_process_test_parser,
    run_child_process_intervention_test,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
HARNESS_DIR = REPO_ROOT / "testlab" / "harness"
GENESIS_PREV_HASH = "0" * 64


def _fake_vm_probe() -> VmEnvironment:
    return VmEnvironment(
        is_vm=True,
        is_container=False,
        virt_type="kvm",
        detection_source="unit-test-vm",
        dmi_hint="QEMU Standard PC",
    )


def _fake_host_probe() -> VmEnvironment:
    return VmEnvironment(
        is_vm=False,
        is_container=False,
        virt_type="none",
        detection_source="unit-test-host",
        dmi_hint="BareMetal Workstation",
    )


def _fake_container_probe() -> VmEnvironment:
    return VmEnvironment(
        is_vm=False,
        is_container=True,
        virt_type="podman",
        detection_source="unit-test-container",
        dmi_hint=None,
    )


def _append_valid_cyrowall_journal_record(
    journal_path: Path,
    *,
    seq: int,
    incident_id: str,
    wall_time_ms: int,
    monotonic_ns: int,
    event: dict[str, Any],
    prev_hash: str,
) -> str:
    """Append a valid SHA-256 hash-chained CyroWall v1 journal record for real cyrowallctl API tests."""
    payload = {
        "schema_version": 1,
        "seq": seq,
        "incident_id": incident_id,
        "wall_time_ms": wall_time_ms,
        "monotonic_ns": monotonic_ns,
        "event": event,
        "prev_hash": prev_hash,
    }
    raw_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    record_hash = hashlib.sha256(raw_bytes).hexdigest()
    full_record = {**payload, "record_hash": record_hash}
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    with open(journal_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(full_record, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(journal_path, 0o600)
    return record_hash


def _write_cyrowall_suspend_journal_for_child(
    journal_path: Path,
    *,
    incident_id: str,
    target_pid: int,
    target_uid: int,
    target_start_time_ticks: int,
    target_comm: str = "python3",
    exe_path: str | None = None,
) -> None:
    """Write a verified SuspendIntent + SuspendOutcome pair matching CyroWall's exact WAL schema."""
    now_ms = int(time.time() * 1000)
    resolved_exe = exe_path
    if resolved_exe is None:
        try:
            resolved_exe = os.readlink(f"/proc/{target_pid}/exe")
        except OSError:
            resolved_exe = sys.executable

    intent_event = {
        "event_type": "suspend_intent",
        "target": {
            "pid": target_pid,
            "uid": target_uid,
            "gid": os.getgid(),
            "start_time_ticks": target_start_time_ticks,
            "untrusted_comm": target_comm,
            "exe_path_root_only": resolved_exe,
            "exe_deleted": False,
            "exe_memfd": False,
            "exe_sha256": None,
            "cgroup_path": None,
            "systemd_unit": None,
        },
        "cyrowall_action": "SUSPEND",
        "risk_score": 95,
        "risk_level": "CRITICAL",
        "confidence": "high",
        "protected_root_label": "P4_work_00",
        "affected_file_count": 6,
        "evidence": [],
        "sample_paths_root_only": [],
        "attribution_root_only": None,
        "lineage_context": [],
        "pre_existing_stop_detected": False,
        "fan_out_active_peers": 0,
    }
    h1 = _append_valid_cyrowall_journal_record(
        journal_path,
        seq=1,
        incident_id=incident_id,
        wall_time_ms=now_ms,
        monotonic_ns=1_000_000,
        event=intent_event,
        prev_hash=GENESIS_PREV_HASH,
    )
    outcome_event = {
        "event_type": "suspend_outcome",
        "signal_outcome": {
            "outcome": "delivered",
            "mechanism": "pidfd_send_signal",
        },
        "observed_state_after": "stopped",
        "stop_latency_ns": 12_000_000,
        "files_lost_before_stop": 3,
    }
    _append_valid_cyrowall_journal_record(
        journal_path,
        seq=2,
        incident_id=incident_id,
        wall_time_ms=now_ms + 5,
        monotonic_ns=13_000_000,
        event=outcome_event,
        prev_hash=h1,
    )


class TestOptInAndVmSnapshotPreconditions(unittest.TestCase):
    def test_default_opt_in_is_disabled_and_refuses_without_flag(self) -> None:
        self.assertFalse(DEFAULT_CHILD_TEST_ENABLED)
        self.assertFalse(AUTO_RETRY_ENABLED)

        p4_args = build_process_test_parser().parse_args([])
        self.assertFalse(p4_args.enable_child_process_test)

        int_args = build_integration_parser().parse_args([])
        self.assertFalse(int_args.enable_child_process_test)

        with self.assertRaises(OptInRequiredError):
            run_child_process_intervention_test(
                ChildProcessTestConfig(enable_child_process_test=False, vm_snapshot_ref="snap-01"),
                vm_probe=_fake_vm_probe,
            )

    def test_cli_forbids_external_targets_and_vm_bypass_flags(self) -> None:
        forbidden = {
            "--pid",
            "--process",
            "--process-name",
            "--target",
            "--path",
            "--glob",
            "--bypass-vm",
            "--force-host",
            "--skip-vm-check",
            "--allow-host",
            "--retry",
        }
        for parser in (build_process_test_parser(), build_integration_parser()):
            opts = set(parser._option_string_actions.keys())
            self.assertTrue(opts.isdisjoint(forbidden), f"Forbidden CLI option(s): {opts & forbidden}")

    def test_host_container_and_missing_snapshot_refused_fail_closed(self) -> None:
        # Bare-metal host -> refused
        with self.assertRaises(HostExecutionRefusedError):
            assert_disposable_vm_with_snapshot("vm-snap-2026-01", vm_probe=_fake_host_probe)

        # Container -> refused
        with self.assertRaises(HostExecutionRefusedError):
            assert_disposable_vm_with_snapshot("vm-snap-2026-01", vm_probe=_fake_container_probe)

        # VM without snapshot ref -> refused
        for bad_ref in (None, "", "   ", "../escape", "x"):
            with self.assertRaises(HostExecutionRefusedError):
                assert_disposable_vm_with_snapshot(bad_ref, vm_probe=_fake_vm_probe)

        # Real CLI invocation on this non-VM environment MUST refuse with exit code 2!
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "testlab.harness.process_intervention",
                "--enable-child-process-test",
                "--vm-snapshot-ref",
                "vm-snap-2026-pre-p4",
            ],
            capture_output=True,
            text=True,
            shell=False,
            env=env,
            timeout=5.0,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        err_doc = json.loads(proc.stderr)
        self.assertEqual(err_doc["verdict"], "REFUSED")
        self.assertEqual(err_doc["error_type"], "HostExecutionRefusedError")
        self.assertEqual(err_doc["attempts"], 0)
        self.assertFalse(err_doc["auto_retry_enabled"])

    def test_valid_disposable_vm_with_snapshot_passes_precondition(self) -> None:
        env, ref = assert_disposable_vm_with_snapshot("vm-snap-2026-12-26", vm_probe=_fake_vm_probe)
        self.assertTrue(env.is_vm)
        self.assertFalse(env.is_container)
        self.assertEqual(ref, "vm-snap-2026-12-26")


class TestChildIsolationAndServiceApiVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.binaries = discover_cyrowall_binaries()

    def test_child_suspicious_writes_isolated_and_verified_via_real_cyrowallctl_api(self) -> None:
        def _simulate_cyrowall_suspend(ctx: dict[str, Any]) -> None:
            stream = ctx["stream"]
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline and stream.snapshot_writes() < 3:
                time.sleep(0.02)
            self.assertGreaterEqual(stream.snapshot_writes(), 3)

            ident: VerifiedChildIdentity = ctx["child_identity"]
            pidfd: int | None = ctx["child_pidfd"]
            send_signal_verified(ident, signal.SIGSTOP, pidfd=pidfd)

            # Wait until kernel reflects State: T before persisting verified CyroWall WAL.
            stop_deadline = time.monotonic() + 2.0
            while time.monotonic() < stop_deadline:
                snap = inspect_process(ident.pid)
                if snap is not None and snap.is_stopped:
                    break
                time.sleep(0.01)

            _write_cyrowall_suspend_journal_for_child(
                ctx["journal_path"],
                incident_id="inc-p4-child-001",
                target_pid=ident.pid,
                target_uid=ident.uid,
                target_start_time_ticks=ident.start_time_ticks,
            )

        cfg = ChildProcessTestConfig(
            enable_child_process_test=True,
            vm_snapshot_ref="vm-snap-p4-happy",
            timeout_secs=8.0,
            post_suspend_verify_secs=0.35,
            max_rounds=40,
            step_delay_secs=0.04,
        )
        res = run_child_process_intervention_test(
            cfg,
            binaries=self.binaries,
            vm_probe=_fake_vm_probe,
            start_cyrowall_observer=False,
            parent_resumes_on_suspend=True,
            on_child_active=_simulate_cyrowall_suspend,
        )

        self.assertEqual(res.verdict, "PASS", res.abort_or_fail_reason)
        self.assertEqual(res.attempts, 1)
        self.assertFalse(res.auto_retry_enabled)
        self.assertTrue(res.child_pgroup_isolated)
        self.assertTrue(res.child_session_isolated)
        self.assertTrue(res.pidfd_used)
        self.assertTrue(res.watchdog_isolated)
        self.assertTrue(res.suspended_observed)
        self.assertTrue(res.service_api_verified)
        self.assertEqual(res.service_api_incident_id, "inc-p4-child-001")
        self.assertIsNotNone(res.service_api_emergency_status_before)
        self.assertEqual(res.service_api_emergency_status_before["open_suspended_count"], 1)
        self.assertIsNotNone(res.service_api_incident_show)
        self.assertEqual(
            res.service_api_incident_show["incident_redacted"]["incident_id"], "inc-p4-child-001"
        )
        self.assertIsNotNone(res.service_api_resume_result)
        self.assertEqual(
            res.service_api_resume_result["signal_outcome"]["outcome"], "delivered"
        )
        self.assertIsNotNone(res.service_api_emergency_status_after)
        self.assertEqual(res.service_api_emergency_status_after["open_suspended_count"], 0)
        self.assertGreaterEqual(res.writes_before_suspend, 3)
        self.assertEqual(res.writes_after_suspend, 0)
        self.assertTrue(res.writes_stopped_while_suspended)
        self.assertFalse(res.collateral_damage_detected)
        self.assertTrue(res.no_suspended_processes_remaining)
        self.assertTrue(res.scope_restored)
        self.assertTrue(res.child_cleanup_ok)

    def test_collateral_stop_on_parent_or_non_child_pid_fails_immediately(self) -> None:
        # 1. Direct collateral-stop detector test: parent/terminal/IDE transitions to State 'T'.
        me = inspect_process(os.getpid())
        self.assertIsNotNone(me)
        assert me is not None
        fake_stopped_baseline = ProcessSnapshot(
            pid=me.pid,
            comm=me.comm,
            state="S",
            ppid=me.ppid,
            pgid=me.pgid,
            sid=me.sid,
            start_time_ticks=me.start_time_ticks,
            uid=me.uid,
            tracer_pid=0,
            cgroup_path=me.cgroup_path,
        )
        # Non-child incident PID must always trigger collateral failure.
        findings = detect_collateral_stops(
            [fake_stopped_baseline],
            child_pid=999_999,
            journal_open_incidents=[{"incident_id": "inc-bad", "expected_pid": me.pid}],
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "non_child_incident_pid")

        # 2. Live harness test: CyroWall journal targets parent PID instead of child PID -> FAIL!
        def _inject_collateral_incident(ctx: dict[str, Any]) -> None:
            parent_snap = inspect_process(os.getpid())
            assert parent_snap is not None
            _write_cyrowall_suspend_journal_for_child(
                ctx["journal_path"],
                incident_id="inc-collateral-parent",
                target_pid=parent_snap.pid,
                target_uid=parent_snap.uid,
                target_start_time_ticks=parent_snap.start_time_ticks,
            )

        cfg = ChildProcessTestConfig(
            enable_child_process_test=True,
            vm_snapshot_ref="vm-snap-p4-collateral",
            timeout_secs=6.0,
            post_suspend_verify_secs=0.2,
            max_rounds=20,
            step_delay_secs=0.05,
        )
        res = run_child_process_intervention_test(
            cfg,
            binaries=self.binaries,
            vm_probe=_fake_vm_probe,
            start_cyrowall_observer=False,
            on_child_active=_inject_collateral_incident,
        )
        self.assertEqual(res.verdict, "FAIL")
        self.assertTrue(res.collateral_damage_detected)
        self.assertEqual(res.attempts, 1)
        self.assertFalse(res.auto_retry_enabled)
        self.assertTrue(res.scope_restored)


class TestFaultHandlingAndNoAutoRetry(unittest.TestCase):
    def setUp(self) -> None:
        self.binaries = discover_cyrowall_binaries()

    def test_timeout_triggers_independent_watchdog_resume_and_leaves_zero_suspended(self) -> None:
        def _suspend_child_and_leave_for_watchdog(ctx: dict[str, Any]) -> None:
            stream = ctx["stream"]
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and stream.snapshot_writes() < 2:
                time.sleep(0.02)
            ident: VerifiedChildIdentity = ctx["child_identity"]
            send_signal_verified(ident, signal.SIGSTOP, pidfd=ctx["child_pidfd"])
            _write_cyrowall_suspend_journal_for_child(
                ctx["journal_path"],
                incident_id="inc-p4-timeout-001",
                target_pid=ident.pid,
                target_uid=ident.uid,
                target_start_time_ticks=ident.start_time_ticks,
            )

        cfg = ChildProcessTestConfig(
            enable_child_process_test=True,
            vm_snapshot_ref="vm-snap-p4-timeout",
            timeout_secs=1.2,
            post_suspend_verify_secs=0.2,
            max_rounds=40,
            step_delay_secs=0.05,
        )
        res = run_child_process_intervention_test(
            cfg,
            binaries=self.binaries,
            vm_probe=_fake_vm_probe,
            start_cyrowall_observer=False,
            parent_resumes_on_suspend=False,
            on_child_active=_suspend_child_and_leave_for_watchdog,
        )
        self.assertEqual(res.verdict, "ABORTED")
        self.assertEqual(res.attempts, 1)
        self.assertFalse(res.auto_retry_enabled)
        self.assertIsNotNone(res.watchdog_report)
        self.assertEqual(res.watchdog_report["trigger"], "timeout")
        self.assertTrue(res.watchdog_report["recovery"]["recovered"])
        self.assertTrue(res.watchdog_report["recovery"]["official_api_used"])
        self.assertTrue(res.no_suspended_processes_remaining)
        self.assertTrue(res.scope_restored)

    def test_parent_crash_sigkill_independent_watchdog_still_resumes_child(self) -> None:
        """SIGKILL a real parent process while child is SIGSTOPed -> watchdog resumes ONLY child."""
        with tempfile.TemporaryDirectory(prefix="cyrowall-p4-pcrash-", dir="/tmp") as td:
            state_dir = Path(td)
            info_path = state_dir / "parent_state.json"
            wd_report = state_dir / "wd_report.json"
            wd_ready = state_dir / "wd_ready.json"
            wd_disarm = state_dir / "wd_disarm"

            parent_script = f"""
import json, os, signal, subprocess, sys, time
from pathlib import Path
from testlab.harness.process_identity import inspect_process, open_verified_pidfd, send_signal_verified, VerifiedChildIdentity

env = dict(os.environ)
env["PYTHONPATH"] = {str(REPO_ROOT)!r}
child = subprocess.Popen(
    [sys.executable, "-m", "testlab.harness._child_worker"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    start_new_session=True,
    env=env,
)
child.stdin.write(json.dumps({{"seed": 4409, "max_rounds": 40, "step_delay_secs": 0.05}}) + "\\n")
child.stdin.flush()
ready_line = child.stdout.readline()
ready = json.loads(ready_line)
csnap = inspect_process(child.pid)
psnap = inspect_process(os.getpid())
ident = VerifiedChildIdentity.from_snapshot(csnap, run_id=ready["run_id"])
pidfd = open_verified_pidfd(ident)

wd_cfg = {{
    "report_path": {str(wd_report)!r},
    "ready_path": {str(wd_ready)!r},
    "disarm_path": {str(wd_disarm)!r},
    "timeout_secs": 15.0,
    "child_pid": ident.pid,
    "child_start_time_ticks": ident.start_time_ticks,
    "child_pgid": ident.pgid,
    "child_sid": ident.sid,
    "child_uid": ident.uid,
    "child_cgroup_path": ident.cgroup_path,
    "child_pidfd": pidfd,
    "run_id": ident.run_id,
    "parent_pid": psnap.pid,
    "parent_start_time_ticks": psnap.start_time_ticks,
    "terminate_after_resume": True,
}}
wd = subprocess.Popen(
    [sys.executable, "-m", "testlab.harness._watchdog"],
    stdin=subprocess.PIPE,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    text=True,
    start_new_session=True,
    pass_fds=(pidfd,) if pidfd is not None else (),
    env=env,
)
wd.stdin.write(json.dumps(wd_cfg) + "\\n")
wd.stdin.flush()
wd.stdin.close()
while not Path({str(wd_ready)!r}).is_file():
    time.sleep(0.02)

child.stdin.write("GO\\n")
child.stdin.flush()
time.sleep(0.15)
send_signal_verified(ident, signal.SIGSTOP, pidfd=pidfd)
while True:
    s = inspect_process(ident.pid)
    if s is not None and s.is_stopped:
        break
    time.sleep(0.01)

Path({str(info_path)!r}).write_text(json.dumps({{
    "parent_pid": psnap.pid,
    "child_pid": ident.pid,
    "child_start_time_ticks": ident.start_time_ticks,
    "watchdog_pid": wd.pid,
}}))
# Sleep until test harness SIGKILLs this parent process.
time.sleep(30.0)
"""
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT)
            parent_proc = subprocess.Popen(
                [sys.executable, "-c", parent_script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False,
                env=env,
            )
            try:
                deadline = time.monotonic() + 6.0
                while time.monotonic() < deadline and not info_path.is_file():
                    if parent_proc.poll() is not None:
                        out, err = parent_proc.communicate(timeout=1.0)
                        self.fail(f"Parent helper exited early: out={out} err={err}")
                    time.sleep(0.02)
                self.assertTrue(info_path.is_file(), "Parent helper failed to reach suspended state")
                info = json.loads(info_path.read_text(encoding="utf-8"))

                # Confirm child is genuinely stopped (`State: T`) before killing parent.
                c_before = inspect_process(info["child_pid"])
                self.assertIsNotNone(c_before)
                assert c_before is not None
                self.assertTrue(c_before.is_stopped)

                # Simulate catastrophic parent crash via SIGKILL!
                parent_proc.kill()
                parent_proc.wait(timeout=2.0)

                # Wait for parent-independent watchdog to detect parent crash and recover child.
                wd_deadline = time.monotonic() + 6.0
                while time.monotonic() < wd_deadline and not wd_report.is_file():
                    time.sleep(0.03)
                self.assertTrue(wd_report.is_file(), "Watchdog did not produce recovery report after parent SIGKILL")
                rep = json.loads(wd_report.read_text(encoding="utf-8"))
                self.assertEqual(rep["trigger"], "parent_crash")
                self.assertTrue(rep["recovery"]["recovered"])
                self.assertEqual(rep["recovery"]["final_child_state"], "exited")

                # Verify ONLY child was signaled and zero suspended child remains!
                sig_pids = {s["pid"] for s in rep["recovery"]["signals_sent"]}
                self.assertEqual(sig_pids, {info["child_pid"]})
                c_after = inspect_process(info["child_pid"])
                self.assertTrue(
                    c_after is None
                    or c_after.start_time_ticks != info["child_start_time_ticks"]
                    or not c_after.is_stopped
                )
            finally:
                if parent_proc.poll() is None:
                    parent_proc.kill()
                    parent_proc.wait(timeout=2.0)
                for pipe in (parent_proc.stdout, parent_proc.stderr):
                    if pipe is not None:
                        pipe.close()

    def test_watchdog_crash_sigkill_aborts_immediately_without_retry(self) -> None:
        def _kill_watchdog(ctx: dict[str, Any]) -> None:
            wd_proc: subprocess.Popen[str] = ctx["watchdog_proc"]
            wd_proc.kill()
            wd_proc.wait(timeout=2.0)

        cfg = ChildProcessTestConfig(
            enable_child_process_test=True,
            vm_snapshot_ref="vm-snap-p4-wdcrash",
            timeout_secs=8.0,
            post_suspend_verify_secs=0.2,
            max_rounds=40,
            step_delay_secs=0.05,
        )
        res = run_child_process_intervention_test(
            cfg,
            binaries=self.binaries,
            vm_probe=_fake_vm_probe,
            start_cyrowall_observer=False,
            on_child_active=_kill_watchdog,
        )
        self.assertEqual(res.verdict, "ABORTED")
        self.assertIsNotNone(res.abort_or_fail_reason)
        self.assertIn("watchdog", res.abort_or_fail_reason.lower())
        self.assertEqual(res.attempts, 1)
        self.assertFalse(res.auto_retry_enabled)
        self.assertTrue(res.no_suspended_processes_remaining)
        self.assertTrue(res.scope_restored)

    def test_identity_mismatch_aborts_with_zero_signals_sent(self) -> None:
        # Spawn a harmless sleeping process and construct a mismatched start_time_ticks identity.
        victim = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            start_new_session=True,
        )
        try:
            snap = inspect_process(victim.pid)
            self.assertIsNotNone(snap)
            assert snap is not None
            bad_ident = VerifiedChildIdentity(
                pid=snap.pid,
                start_time_ticks=snap.start_time_ticks + 999_999,
                pgid=snap.pgid,
                sid=snap.sid,
                uid=snap.uid,
                cgroup_path=snap.cgroup_path,
                run_id="mismatch-test",
            )
            # 1. Direct identity check and signal helper must fail closed with ZERO signals sent.
            with self.assertRaises(IdentityMismatchError):
                open_verified_pidfd(bad_ident)
            with self.assertRaises(IdentityMismatchError):
                verify_process_identity(bad_ident, pidfd=None)
            with self.assertRaises(IdentityMismatchError):
                send_signal_verified(bad_ident, signal.SIGSTOP, pidfd=None)

            # Confirm process was untouched (still alive and not stopped).
            after_direct = inspect_process(victim.pid)
            self.assertIsNotNone(after_direct)
            assert after_direct is not None
            self.assertFalse(after_direct.is_stopped)

            # 2. Independent watchdog must ALSO abort immediately on identity mismatch with 0 signals!
            with tempfile.TemporaryDirectory(prefix="cyrowall-p4-mismatch-", dir="/tmp") as td:
                report_path = Path(td) / "report.json"
                ready_path = Path(td) / "ready.json"
                disarm_path = Path(td) / "disarm"
                me = inspect_process(os.getpid())
                assert me is not None
                env = dict(os.environ)
                env["PYTHONPATH"] = str(REPO_ROOT)
                wd_proc = subprocess.Popen(
                    [sys.executable, "-m", "testlab.harness._watchdog"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    shell=False,
                    start_new_session=True,
                    env=env,
                )
                assert wd_proc.stdin is not None
                wd_proc.stdin.write(
                    json.dumps(
                        {
                            "report_path": str(report_path),
                            "ready_path": str(ready_path),
                            "disarm_path": str(disarm_path),
                            "timeout_secs": 2.0,
                            "child_pid": bad_ident.pid,
                            "child_start_time_ticks": bad_ident.start_time_ticks,
                            "child_pgid": bad_ident.pgid,
                            "child_sid": bad_ident.sid,
                            "child_uid": bad_ident.uid,
                            "child_cgroup_path": bad_ident.cgroup_path,
                            "child_pidfd": None,
                            "run_id": bad_ident.run_id,
                            "parent_pid": me.pid,
                            "parent_start_time_ticks": me.start_time_ticks,
                        }
                    )
                    + "\n"
                )
                wd_proc.stdin.flush()
                wd_proc.stdin.close()
                wd_proc.wait(timeout=3.0)
                if wd_proc.stderr is not None:
                    wd_proc.stderr.close()
                self.assertEqual(wd_proc.returncode, 3)
                self.assertFalse(ready_path.exists())
                rep = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(rep["status"], "aborted_identity_mismatch")
                self.assertEqual(rep["signals_sent"], [])
        finally:
            victim.terminate()
            victim.wait(timeout=2.0)

    def test_cgroup_thaw_refuses_non_testlab_cgroups(self) -> None:
        for bad_cg in (Path("/sys/fs/cgroup"), Path("/sys/fs/cgroup/user.slice"), Path("/tmp/fake")):
            with self.assertRaises(ProcessInterventionError):
                thaw_dedicated_cgroup_official_api(bad_cg)


class TestPhase4SecurityInvariants(unittest.TestCase):
    """Static security checks across Phase 4 modules (audit gate)."""

    def test_phase4_modules_never_use_sigkill_or_network_or_shell_true(self) -> None:
        phase4_files = [
            HARNESS_DIR / "process_identity.py",
            HARNESS_DIR / "_child_worker.py",
            HARNESS_DIR / "_watchdog.py",
            HARNESS_DIR / "process_intervention.py",
        ]
        for path in phase4_files:
            self.assertTrue(path.is_file(), f"Missing {path}")
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute):
                    self.assertNotEqual(node.attr, "SIGKILL", f"SIGKILL forbidden in {path.name}")
                    self.assertNotIn(node.attr, {"AF_INET", "AF_INET6"})
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant):
                            self.assertFalse(bool(kw.value.value), f"shell=True forbidden in {path.name}")


if __name__ == "__main__":
    unittest.main()
