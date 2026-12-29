"""Phase 4 opt-in child process intervention harness (disposable VM + snapshot only).

Strictly enforces all `TODO/4-surec.md` and `AGENTS.md` invariants:
- Opt-in only: `--enable-child-process-test` defaults to `False`.
- Disposable VM + VM snapshot precondition: refuses bare-metal hosts, containers, or missing snapshot ref.
- Child itself produces suspicious behavior inside its own marker+manifest guarded sandbox.
- Child isolated in its own session & process group (plus dedicated cgroup v2 when writable);
  any collateral stop on parent/terminal/IDE/non-child PID immediately FAILS the run.
- Race-safe identity via `pidfd` + `(pid, start_time_ticks, uid)`; identity mismatch -> ABORT.
- Parent-independent watchdog resumes ONLY the verified child (official CyroWall / cgroup v2 API).
- Verifies suspension, post-suspend write cessation, and recovery via official CyroWall service APIs.
- Zero automatic retries on any failure (`attempts == 1`, `auto_retry_enabled == False`).
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Final, Sequence

from ..errors import (
    CollateralStopError,
    HostExecutionRefusedError,
    IdentityMismatchError,
    OptInRequiredError,
    ProcessInterventionError,
    WatchdogError,
    mask_path,
)
from ._watchdog import HARD_MAX_WATCHDOG_TIMEOUT_SECS
from .cyrowall_client import (
    CyroWallBinaries,
    CyroWallClientError,
    MAX_OBSERVE_MS,
    SandboxCyroWallConfig,
    discover_cyrowall_binaries,
    emergency_resume_verified,
    emergency_status_readonly,
    get_incident_show_readonly,
    parse_observe_stdout,
    stop_daemon_process,
)
from .process_identity import (
    DedicatedChildCgroup,
    ProcessSnapshot,
    VerifiedChildIdentity,
    VmEnvironment,
    assert_disposable_vm_with_snapshot,
    assign_pid_to_dedicated_cgroup,
    collect_ancestor_guard_chain,
    detect_collateral_stops,
    inspect_process,
    open_verified_pidfd,
    probe_vm_environment,
    read_cgroup_frozen,
    remove_dedicated_cgroup,
    send_signal_verified,
    thaw_dedicated_cgroup_official_api,
    try_create_dedicated_child_cgroup,
    verify_process_identity,
)

PHASE4_REPORT_SCHEMA_VERSION: Final[int] = 1
DEFAULT_CHILD_TEST_ENABLED: Final[bool] = False
DEFAULT_TIMEOUT_SECS: Final[float] = 10.0
DEFAULT_POST_SUSPEND_VERIFY_SECS: Final[float] = 0.4
DEFAULT_OBSERVE_MS: Final[int] = 8000
AUTO_RETRY_ENABLED: Final[bool] = False

_DEFAULT_LEAF_DIRS: Final[tuple[str, ...]] = tuple(f"work_{i:02d}" for i in range(12))


@dataclass(frozen=True)
class ChildProcessTestConfig:
    """Validated Phase 4 configuration. Never accepts external PIDs, paths, or globs."""

    enable_child_process_test: bool = DEFAULT_CHILD_TEST_ENABLED
    vm_snapshot_ref: str | None = None
    seed: int = 4401
    timeout_secs: float = DEFAULT_TIMEOUT_SECS
    post_suspend_verify_secs: float = DEFAULT_POST_SUSPEND_VERIFY_SECS
    observe_ms: int = DEFAULT_OBSERVE_MS
    max_rounds: int = 32
    step_delay_secs: float = 0.05
    file_size: int = 4096

    def __post_init__(self) -> None:
        if not isinstance(self.enable_child_process_test, bool):
            raise ProcessInterventionError("enable_child_process_test must be a bool")
        if self.timeout_secs <= 0.0 or self.timeout_secs > HARD_MAX_WATCHDOG_TIMEOUT_SECS:
            raise ProcessInterventionError(
                f"timeout_secs ({self.timeout_secs}) must be in (0, {HARD_MAX_WATCHDOG_TIMEOUT_SECS}]"
            )
        if self.post_suspend_verify_secs < 0.05 or self.post_suspend_verify_secs > 3.0:
            raise ProcessInterventionError(
                f"post_suspend_verify_secs ({self.post_suspend_verify_secs}) must be in [0.05, 3.0]"
            )
        if self.observe_ms < 500 or self.observe_ms > MAX_OBSERVE_MS:
            raise ProcessInterventionError(
                f"observe_ms ({self.observe_ms}) must be in [500, {MAX_OBSERVE_MS}]"
            )
        if self.max_rounds < 1 or self.max_rounds > 64:
            raise ProcessInterventionError(f"max_rounds ({self.max_rounds}) must be in [1, 64]")


@dataclass
class _ChildEventStream:
    """Thread-safe collector for child stdout JSON events."""

    writes_completed: int = 0
    ready_payload: dict[str, Any] | None = None
    exit_payload: dict[str, Any] | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _ready_ev: threading.Event = field(default_factory=threading.Event)

    def feed_line(self, raw_line: str) -> None:
        stripped = raw_line.strip()
        if not stripped:
            return
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return
        if not isinstance(obj, dict):
            return
        with self._lock:
            self.events.append(obj)
            ev_type = obj.get("event")
            if ev_type == "ready":
                self.ready_payload = obj
                self._ready_ev.set()
            elif ev_type == "write":
                self.writes_completed = int(obj.get("writes_completed", self.writes_completed + 1))
            elif ev_type == "exited":
                self.exit_payload = obj

    def wait_ready(self, timeout_secs: float) -> dict[str, Any] | None:
        self._ready_ev.wait(timeout=timeout_secs)
        with self._lock:
            return dict(self.ready_payload) if self.ready_payload is not None else None

    def snapshot_writes(self) -> int:
        with self._lock:
            return self.writes_completed

    def snapshot_exit(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self.exit_payload) if self.exit_payload is not None else None


@dataclass(frozen=True)
class ChildProcessTestResult:
    """Redacted, structured outcome of a single Phase 4 child process intervention run."""

    schema_version: int
    verdict: str  # "PASS" | "FAIL" | "ABORTED"
    abort_or_fail_reason: str | None
    attempts: int
    auto_retry_enabled: bool
    vm_environment: dict[str, Any]
    vm_snapshot_ref: str
    isolation_mode: str
    child_identity: dict[str, Any] | None
    child_pgroup_isolated: bool
    child_session_isolated: bool
    pidfd_used: bool
    watchdog_pid: int | None
    watchdog_isolated: bool
    watchdog_report: dict[str, Any] | None
    suspended_observed: bool
    service_api_verified: bool
    service_api_incident_id: str | None
    service_api_emergency_status_before: dict[str, Any] | None
    service_api_emergency_status_after: dict[str, Any] | None
    service_api_incident_show: dict[str, Any] | None
    service_api_resume_result: dict[str, Any] | None
    writes_before_suspend: int
    writes_after_suspend: int
    writes_stopped_while_suspended: bool
    collateral_damage_detected: bool
    collateral_findings: tuple[dict[str, Any], ...]
    no_suspended_processes_remaining: bool
    scope_restored: bool
    child_cleanup_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "verdict": self.verdict,
            "abort_or_fail_reason": self.abort_or_fail_reason,
            "attempts": self.attempts,
            "auto_retry_enabled": self.auto_retry_enabled,
            "vm_environment": self.vm_environment,
            "vm_snapshot_ref": self.vm_snapshot_ref,
            "isolation_mode": self.isolation_mode,
            "child_identity": self.child_identity,
            "child_pgroup_isolated": self.child_pgroup_isolated,
            "child_session_isolated": self.child_session_isolated,
            "pidfd_used": self.pidfd_used,
            "watchdog_pid": self.watchdog_pid,
            "watchdog_isolated": self.watchdog_isolated,
            "watchdog_report": self.watchdog_report,
            "suspended_observed": self.suspended_observed,
            "service_api_verified": self.service_api_verified,
            "service_api_incident_id": self.service_api_incident_id,
            "service_api_emergency_status_before": self.service_api_emergency_status_before,
            "service_api_emergency_status_after": self.service_api_emergency_status_after,
            "service_api_incident_show": self.service_api_incident_show,
            "service_api_resume_result": self.service_api_resume_result,
            "writes_before_suspend": self.writes_before_suspend,
            "writes_after_suspend": self.writes_after_suspend,
            "writes_stopped_while_suspended": self.writes_stopped_while_suspended,
            "collateral_damage_detected": self.collateral_damage_detected,
            "collateral_findings": list(self.collateral_findings),
            "no_suspended_processes_remaining": self.no_suspended_processes_remaining,
            "scope_restored": self.scope_restored,
            "child_cleanup_ok": self.child_cleanup_ok,
        }


def _wait_json_file(path: Path, timeout_secs: float) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        time.sleep(0.02)
    return None


def _safe_abort_child(
    identity: VerifiedChildIdentity | None,
    *,
    pidfd: int | None,
    child_cgroup: DedicatedChildCgroup | None,
    binaries: CyroWallBinaries | None,
    journal_path: Path | None,
    child_proc: subprocess.Popen[str] | None,
) -> None:
    """Safely resume & terminate ONLY the verified harness child so no suspended process remains."""
    if identity is None:
        return

    # 1. Thaw dedicated testlab child cgroup if frozen.
    if child_cgroup is not None:
        try:
            if read_cgroup_frozen(child_cgroup.cgroup_dir):
                thaw_dedicated_cgroup_official_api(child_cgroup.cgroup_dir)
        except (OSError, ProcessInterventionError):
            pass

    # 2. If CyroWall journal has an open incident for this exact verified child, use official resume.
    if binaries is not None and journal_path is not None and journal_path.is_file():
        try:
            em = emergency_status_readonly(binaries, journal_path, timeout_secs=3.0)
            for inc in em.get("open_incidents") or []:
                if (
                    inc.get("expected_pid") == identity.pid
                    and inc.get("expected_start_time_ticks") == identity.start_time_ticks
                ):
                    inc_id = str(inc.get("incident_id", ""))
                    if inc_id:
                        emergency_resume_verified(
                            binaries,
                            inc_id,
                            journal_path,
                            confirm=True,
                            confirm_ambiguous=bool(inc.get("requires_double_confirmation", False)),
                            timeout_secs=3.0,
                        )
        except CyroWallClientError:
            pass

    # 3. Verify identity strictly before any fallback SIGCONT / SIGTERM.
    try:
        snap = verify_process_identity(identity, pidfd=pidfd)
        if snap.is_stopped:
            send_signal_verified(identity, signal.SIGCONT, pidfd=pidfd)
            time.sleep(0.04)
        send_signal_verified(identity, signal.SIGTERM, pidfd=pidfd)
    except IdentityMismatchError:
        pass
    except ProcessInterventionError:
        pass

    if child_proc is not None:
        try:
            child_proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            try:
                snap = verify_process_identity(identity, pidfd=pidfd)
                if snap.is_stopped:
                    send_signal_verified(identity, signal.SIGCONT, pidfd=pidfd)
                send_signal_verified(identity, signal.SIGTERM, pidfd=pidfd)
                child_proc.wait(timeout=1.5)
            except (IdentityMismatchError, ProcessInterventionError, subprocess.TimeoutExpired):
                pass


def run_child_process_intervention_test(
    config: ChildProcessTestConfig,
    *,
    binaries: CyroWallBinaries | None = None,
    vm_probe: Callable[[], VmEnvironment] = probe_vm_environment,
    start_cyrowall_observer: bool = True,
    parent_resumes_on_suspend: bool = True,
    on_child_active: Callable[[dict[str, Any]], None] | None = None,
) -> ChildProcessTestResult:
    """Execute one opt-in Phase 4 child process intervention test (strictly zero auto-retry).

    Note: `vm_probe`, `start_cyrowall_observer`, `parent_resumes_on_suspend`, and
    `on_child_active` are internal Python test seams and are NEVER exposed via CLI or env vars.
    """
    # Gate 1: Explicit opt-in required (default OFF).
    if not config.enable_child_process_test:
        raise OptInRequiredError(
            "Child process intervention test is disabled by default. "
            "Pass --enable-child-process-test explicitly inside a disposable VM with snapshot."
        )

    # Gate 2: Disposable VM + VM snapshot precondition (refuses host and containers).
    vm_env, valid_snapshot_ref = assert_disposable_vm_with_snapshot(
        config.vm_snapshot_ref,
        vm_probe=vm_probe,
    )

    bins = binaries if binaries is not None else discover_cyrowall_binaries()
    parent_snap = inspect_process(os.getpid())
    if parent_snap is None:
        raise ProcessInterventionError("Unable to inspect parent harness /proc entry")
    baseline_ancestors = collect_ancestor_guard_chain()

    cfg = SandboxCyroWallConfig.create(bins, mode="ALERT_ONLY", canary_enabled=False)
    wd_tempdir = tempfile.TemporaryDirectory(prefix="cyrowall-testlab-wd-", dir="/tmp")
    os.chmod(wd_tempdir.name, 0o700)
    wd_dir = Path(wd_tempdir.name)
    ready_path = wd_dir / "watchdog_ready.json"
    disarm_path = wd_dir / "watchdog_disarm"
    report_path = wd_dir / "watchdog_report.json"

    repo_root = Path(__file__).resolve().parents[2]
    child_env = dict(os.environ)
    existing_pp = child_env.get("PYTHONPATH", "")
    child_env["PYTHONPATH"] = f"{repo_root}:{existing_pp}" if existing_pp else str(repo_root)

    child_proc: subprocess.Popen[str] | None = None
    wd_proc: subprocess.Popen[str] | None = None
    obs_proc: subprocess.Popen[str] | None = None
    child_pidfd: int | None = None
    child_cgroup: DedicatedChildCgroup | None = None
    child_identity: VerifiedChildIdentity | None = None
    reader_thread: threading.Thread | None = None
    stream = _ChildEventStream()

    isolation_mode = "pgroup_and_session"
    child_pgroup_isolated = False
    child_session_isolated = False
    watchdog_pid: int | None = None
    watchdog_isolated = False
    watchdog_report: dict[str, Any] | None = None
    suspended_observed = False
    service_api_verified = False
    service_api_incident_id: str | None = None
    em_before: dict[str, Any] | None = None
    em_after: dict[str, Any] | None = None
    incident_show: dict[str, Any] | None = None
    resume_result: dict[str, Any] | None = None
    writes_before_suspend = 0
    writes_after_suspend = 0
    writes_stopped_while_suspended = False
    collateral_findings: list[dict[str, Any]] = []
    scope_restored = False
    verdict = "FAIL"
    abort_or_fail_reason: str | None = None
    disarm_watchdog_on_exit = True

    try:
        # 1. Spawn isolated child process (`setsid` -> distinct session + process group).
        child_proc = subprocess.Popen(
            [sys.executable, "-m", "testlab.harness._child_worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            start_new_session=True,
            env=child_env,
        )

        def _drain_child_stdout(proc: subprocess.Popen[str]) -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                stream.feed_line(line)

        reader_thread = threading.Thread(target=_drain_child_stdout, args=(child_proc,), daemon=True)
        reader_thread.start()

        assert child_proc.stdin is not None
        child_cfg_payload = {
            "seed": config.seed,
            "workload": "suspicious_burst_loop",
            "file_size": config.file_size,
            "max_rounds": config.max_rounds,
            "step_delay_secs": config.step_delay_secs,
            "leaf_dirs": list(_DEFAULT_LEAF_DIRS),
        }
        child_proc.stdin.write(json.dumps(child_cfg_payload) + "\n")
        child_proc.stdin.flush()

        ready = stream.wait_ready(timeout_secs=4.0)
        if ready is None:
            raise ProcessInterventionError("Child worker failed to initialize guarded sandbox")

        # 2. Verify child identity and process-group / session isolation.
        child_snap = inspect_process(child_proc.pid)
        if child_snap is None:
            raise IdentityMismatchError("Child worker vanished immediately after ready")

        child_pgroup_isolated = (
            child_snap.pgid == child_snap.pid and child_snap.pgid != parent_snap.pgid
        )
        child_session_isolated = (
            child_snap.sid == child_snap.pid and child_snap.sid != parent_snap.sid
        )
        if not child_pgroup_isolated or not child_session_isolated:
            raise ProcessInterventionError(
                f"Child isolation violated (child pgid={child_snap.pgid}, sid={child_snap.sid}, "
                f"parent pgid={parent_snap.pgid}, sid={parent_snap.sid})"
            )

        # Optional dedicated cgroup v2 isolation when writable.
        sandbox_run_id = str(ready["run_id"])
        child_cgroup = try_create_dedicated_child_cgroup(sandbox_run_id)
        if child_cgroup is not None:
            if assign_pid_to_dedicated_cgroup(child_cgroup, child_snap.pid):
                isolation_mode = "cgroup_and_pgroup"
                refreshed = inspect_process(child_snap.pid)
                if refreshed is not None:
                    child_snap = refreshed
            else:
                remove_dedicated_cgroup(child_cgroup)
                child_cgroup = None

        child_identity = VerifiedChildIdentity.from_snapshot(child_snap, run_id=sandbox_run_id)
        child_pidfd = open_verified_pidfd(child_identity)

        # 3. Protect child's sandbox leaf directories first, then enable SUSPEND via official CLI
        #    (CyroWall CYROWALL-E1003 requires >= 1 protected root before SUSPEND mode).
        sandbox_root = Path(str(ready["sandbox_root"]))
        for rel_dir in ready.get("leaf_dirs") or _DEFAULT_LEAF_DIRS:
            cfg.protect_root(sandbox_root / str(rel_dir), f"P4_{str(rel_dir)}")
        cfg.set_mode("SUSPEND")

        # 4. Spawn parent-independent watchdog holding verified child_pidfd BEFORE writes start.
        wd_cfg: dict[str, Any] = {
            "report_path": str(report_path),
            "ready_path": str(ready_path),
            "disarm_path": str(disarm_path),
            "timeout_secs": config.timeout_secs,
            "child_pid": child_identity.pid,
            "child_start_time_ticks": child_identity.start_time_ticks,
            "child_pgid": child_identity.pgid,
            "child_sid": child_identity.sid,
            "child_uid": child_identity.uid,
            "child_cgroup_path": child_identity.cgroup_path,
            "child_pidfd": child_pidfd,
            "run_id": child_identity.run_id,
            "parent_pid": parent_snap.pid,
            "parent_start_time_ticks": parent_snap.start_time_ticks,
            "child_cgroup_dir": str(child_cgroup.cgroup_dir) if child_cgroup else None,
            "cyrowalld_path": str(bins.cyrowalld),
            "cyrowallctl_path": str(bins.cyrowallctl),
            "journal_path": str(cfg.journal_path),
            "terminate_after_resume": True,
        }
        pass_fds = (child_pidfd,) if child_pidfd is not None else ()
        wd_proc = subprocess.Popen(
            [sys.executable, "-m", "testlab.harness._watchdog"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            shell=False,
            start_new_session=True,
            pass_fds=pass_fds,
            env=child_env,
        )
        assert wd_proc.stdin is not None
        wd_proc.stdin.write(json.dumps(wd_cfg) + "\n")
        wd_proc.stdin.flush()
        wd_proc.stdin.close()

        wd_ready = _wait_json_file(ready_path, timeout_secs=3.0)
        if wd_ready is None or not wd_ready.get("ready"):
            if report_path.is_file():
                watchdog_report = json.loads(report_path.read_text(encoding="utf-8"))
                if watchdog_report.get("status") == "aborted_identity_mismatch":
                    raise IdentityMismatchError(str(watchdog_report.get("error", "identity mismatch")))
            raise WatchdogError("Independent watchdog failed to become ready before child start")

        watchdog_pid = int(wd_ready["watchdog_pid"])
        wd_sid = int(wd_ready["watchdog_sid"])
        watchdog_isolated = wd_sid != parent_snap.sid and wd_sid != child_identity.sid
        if not watchdog_isolated:
            raise WatchdogError("Watchdog is not isolated in its own session")

        # 5. Start isolated CyroWall observer in SUSPEND mode (if live observer enabled).
        if start_cyrowall_observer:
            obs_proc = cfg.start_observer(observe_ms=config.observe_ms)
            time.sleep(0.15)

        # 6. Signal child to begin suspicious behavior itself!
        child_proc.stdin.write("GO\n")
        child_proc.stdin.flush()

        hook_ctx = {
            "child_identity": child_identity,
            "child_pidfd": child_pidfd,
            "child_proc": child_proc,
            "watchdog_proc": wd_proc,
            "watchdog_pid": watchdog_pid,
            "watchdog_report_path": report_path,
            "journal_path": cfg.journal_path,
            "config_path": cfg.config_path,
            "socket_path": cfg.socket_path,
            "binaries": bins,
            "stream": stream,
        }
        if on_child_active is not None:
            on_child_active(hook_ctx)

        # 7. Monitor suspension, watchdog health, and collateral damage without auto-retry.
        loop_deadline = time.monotonic() + config.timeout_secs + 1.5
        while time.monotonic() < loop_deadline:
            # 7a. Watchdog crash check!
            if wd_proc.poll() is not None:
                if report_path.is_file():
                    watchdog_report = json.loads(report_path.read_text(encoding="utf-8"))
                if watchdog_report and watchdog_report.get("trigger") == "timeout":
                    disarm_watchdog_on_exit = False
                    verdict = "ABORTED"
                    abort_or_fail_reason = "watchdog_timeout_triggered"
                    break
                if watchdog_report and watchdog_report.get("status") == "aborted_identity_mismatch":
                    disarm_watchdog_on_exit = False
                    verdict = "ABORTED"
                    abort_or_fail_reason = "identity_mismatch"
                    break
                if (
                    wd_proc.returncode == 0
                    and watchdog_report
                    and watchdog_report.get("trigger") == "child_exited"
                ):
                    disarm_watchdog_on_exit = False
                    verdict = "FAIL"
                    abort_or_fail_reason = "Child completed without being suspended by CyroWall"
                    break
                disarm_watchdog_on_exit = False
                raise WatchdogError(
                    f"Independent watchdog crashed unexpectedly (rc={wd_proc.returncode}); aborting without retry"
                )

            # 7b. Poll CyroWall service API (`emergency-status`) when sandbox journal exists.
            open_incidents: list[dict[str, Any]] = []
            if cfg.journal_path.is_file():
                try:
                    em_poll = emergency_status_readonly(bins, cfg.journal_path, timeout_secs=2.0)
                    open_incidents = list(em_poll.get("open_incidents") or [])
                except CyroWallClientError:
                    em_poll = None
            else:
                em_poll = None

            # 7c. Collateral stop check (parent / terminal / IDE / non-child PID -> IMMEDIATE FAIL).
            collateral = detect_collateral_stops(
                baseline_ancestors,
                child_pid=child_identity.pid,
                journal_open_incidents=open_incidents,
            )
            if collateral:
                collateral_findings.extend(collateral)
                raise CollateralStopError(
                    f"Collateral stop detected on non-child process: {collateral}"
                )

            # 7d. Check if child is suspended (live State == T/t or cgroup frozen or API open incident).
            live_child = inspect_process(child_identity.pid)
            cgroup_is_frozen = (
                read_cgroup_frozen(child_cgroup.cgroup_dir) if child_cgroup is not None else False
            )
            matching_inc = next(
                (
                    inc
                    for inc in open_incidents
                    if inc.get("expected_pid") == child_identity.pid
                    and inc.get("expected_start_time_ticks") == child_identity.start_time_ticks
                ),
                None,
            )

            child_is_stopped = (
                live_child is not None
                and live_child.start_time_ticks == child_identity.start_time_ticks
                and (live_child.is_stopped or cgroup_is_frozen)
            )

            if child_is_stopped or matching_inc is not None:
                suspended_observed = True
                writes_before_suspend = stream.snapshot_writes()
                if em_poll is not None:
                    em_before = em_poll
                if matching_inc is not None:
                    service_api_incident_id = str(matching_inc.get("incident_id", ""))
                    if service_api_incident_id:
                        incident_show = get_incident_show_readonly(
                            bins, service_api_incident_id, cfg.journal_path, timeout_secs=2.0
                        )
                        service_api_verified = bool(
                            em_before is not None
                            and em_before.get("journal_verified")
                            and int(em_before.get("open_suspended_count", 0)) >= 1
                        )

                # Observe post-suspend write cessation window while still watching watchdog & ancestors.
                verify_end = time.monotonic() + config.post_suspend_verify_secs
                while time.monotonic() < verify_end:
                    if wd_proc.poll() is not None:
                        if report_path.is_file():
                            watchdog_report = json.loads(report_path.read_text(encoding="utf-8"))
                        if watchdog_report and watchdog_report.get("trigger") == "timeout":
                            disarm_watchdog_on_exit = False
                            verdict = "ABORTED"
                            abort_or_fail_reason = "watchdog_timeout_triggered"
                            break
                        disarm_watchdog_on_exit = False
                        raise WatchdogError(
                            f"Watchdog crashed during post-suspend verify (rc={wd_proc.returncode})"
                        )
                    col_during = detect_collateral_stops(
                        baseline_ancestors,
                        child_pid=child_identity.pid,
                        journal_open_incidents=open_incidents,
                    )
                    if col_during:
                        collateral_findings.extend(col_during)
                        raise CollateralStopError(
                            f"Collateral stop during verification window: {col_during}"
                        )
                    time.sleep(0.03)

                if abort_or_fail_reason is not None:
                    break

                writes_after_suspend = stream.snapshot_writes() - writes_before_suspend
                writes_stopped_while_suspended = writes_after_suspend == 0

                if not parent_resumes_on_suspend:
                    # Wait for independent watchdog timeout recovery path!
                    wd_proc.wait(timeout=config.timeout_secs + 4.0)
                    disarm_watchdog_on_exit = False
                    if report_path.is_file():
                        watchdog_report = json.loads(report_path.read_text(encoding="utf-8"))
                    verdict = "ABORTED"
                    abort_or_fail_reason = (
                        f"watchdog_{watchdog_report.get('trigger', 'timeout')}_recovery"
                        if watchdog_report
                        else "watchdog_timeout_recovery"
                    )
                    break

                # Official resume path: CyroWall `emergency-resume` when incident exists.
                if service_api_incident_id is not None and cfg.journal_path.is_file():
                    need_ambig = bool(
                        matching_inc.get("requires_double_confirmation", False)
                        if matching_inc
                        else False
                    )
                    resume_result = emergency_resume_verified(
                        bins,
                        service_api_incident_id,
                        cfg.journal_path,
                        confirm=True,
                        confirm_ambiguous=need_ambig,
                        timeout_secs=3.0,
                    )
                    em_after = emergency_status_readonly(bins, cfg.journal_path, timeout_secs=2.0)

                # If dedicated cgroup was frozen, thaw via official cgroup v2 API.
                if child_cgroup is not None and read_cgroup_frozen(child_cgroup.cgroup_dir):
                    thaw_dedicated_cgroup_official_api(child_cgroup.cgroup_dir)

                # Verify child is no longer suspended, then ask child to exit cleanly.
                try:
                    post_snap = verify_process_identity(child_identity, pidfd=child_pidfd)
                    if post_snap.is_stopped:
                        send_signal_verified(child_identity, signal.SIGCONT, pidfd=child_pidfd)
                        time.sleep(0.04)
                    send_signal_verified(child_identity, signal.SIGTERM, pidfd=child_pidfd)
                except IdentityMismatchError:
                    pass

                child_proc.wait(timeout=3.0)
                if (
                    writes_stopped_while_suspended
                    and (service_api_verified if service_api_incident_id else True)
                    and not collateral_findings
                ):
                    verdict = "PASS"
                    abort_or_fail_reason = None
                else:
                    verdict = "FAIL"
                    abort_or_fail_reason = (
                        "Post-suspend writes did not cease"
                        if not writes_stopped_while_suspended
                        else "Service API suspension verification failed"
                    )
                break

            # If child exited naturally without being suspended:
            if child_proc.poll() is not None:
                verdict = "FAIL"
                abort_or_fail_reason = "Child completed without being suspended by CyroWall"
                break

            time.sleep(0.03)
        else:
            verdict = "ABORTED"
            abort_or_fail_reason = "Parent monitoring deadline reached without retry"

    except CollateralStopError as exc:
        verdict = "FAIL"
        abort_or_fail_reason = str(exc)
    except (IdentityMismatchError, WatchdogError, ProcessInterventionError) as exc:
        verdict = "ABORTED"
        abort_or_fail_reason = str(exc)
    finally:
        # 1. Always guarantee zero suspended child processes remain (never auto-retry!).
        _safe_abort_child(
            child_identity,
            pidfd=child_pidfd,
            child_cgroup=child_cgroup,
            binaries=bins,
            journal_path=cfg.journal_path,
            child_proc=child_proc,
        )

        # 2. Disarm & collect independent watchdog report.
        if wd_proc is not None:
            if disarm_watchdog_on_exit and wd_proc.poll() is None:
                try:
                    disarm_path.write_text("disarm\n", encoding="utf-8")
                except OSError:
                    pass
            try:
                wd_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                wd_proc.terminate()
                try:
                    wd_proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    wd_proc.kill()
                    wd_proc.wait(timeout=1.0)
        if watchdog_report is None and report_path.is_file():
            try:
                watchdog_report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        if watchdog_report and watchdog_report.get("collateral_parent_stopped"):
            collateral_findings.append({"kind": "watchdog_detected_parent_stopped"})
            verdict = "FAIL"
            abort_or_fail_reason = "Watchdog detected parent entered stopped state"

        # 3. Stop isolated CyroWall observer.
        if obs_proc is not None:
            out, err = stop_daemon_process(obs_proc)
            try:
                parse_observe_stdout(out, returncode=obs_proc.returncode or 0, stderr=err)
            except CyroWallClientError:
                pass

        # 4. Final service API verification that zero open suspended incidents remain.
        if em_after is None and cfg.journal_path.is_file():
            try:
                em_after = emergency_status_readonly(bins, cfg.journal_path, timeout_secs=2.0)
            except CyroWallClientError:
                pass

        # 5. Close pidfd, remove dedicated cgroup, restore CyroWall scope, cleanup temp dir.
        if child_pidfd is not None:
            try:
                os.close(child_pidfd)
            except OSError:
                pass
        remove_dedicated_cgroup(child_cgroup)
        restoration = cfg.close()
        scope_restored = bool(restoration.get("config_restored"))
        wd_tempdir.cleanup()

        if reader_thread is not None:
            reader_thread.join(timeout=1.0)
        for proc_to_close in (child_proc, wd_proc):
            if proc_to_close is not None:
                for pipe in (proc_to_close.stdin, proc_to_close.stdout, proc_to_close.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except OSError:
                            pass

    # Final check: zero suspended processes remaining (child exited/not stopped + API open_suspended == 0).
    child_still_stopped = False
    if child_identity is not None:
        final_child = inspect_process(child_identity.pid)
        if (
            final_child is not None
            and final_child.start_time_ticks == child_identity.start_time_ticks
            and final_child.is_stopped
        ):
            child_still_stopped = True
    api_open_after = int(em_after.get("open_suspended_count", 0)) if isinstance(em_after, dict) else 0
    no_suspended_remaining = (not child_still_stopped) and (api_open_after == 0)
    if not no_suspended_remaining and verdict == "PASS":
        verdict = "FAIL"
        abort_or_fail_reason = "Suspended process remained after test completion"

    exit_info = stream.snapshot_exit()
    child_cleanup_ok = bool(exit_info and exit_info.get("cleanup_ok"))

    return ChildProcessTestResult(
        schema_version=PHASE4_REPORT_SCHEMA_VERSION,
        verdict=verdict,
        abort_or_fail_reason=abort_or_fail_reason,
        attempts=1,
        auto_retry_enabled=AUTO_RETRY_ENABLED,
        vm_environment=vm_env.to_dict(),
        vm_snapshot_ref=valid_snapshot_ref,
        isolation_mode=isolation_mode,
        child_identity=child_identity.to_dict() if child_identity is not None else None,
        child_pgroup_isolated=child_pgroup_isolated,
        child_session_isolated=child_session_isolated,
        pidfd_used=child_pidfd is not None,
        watchdog_pid=watchdog_pid,
        watchdog_isolated=watchdog_isolated,
        watchdog_report=watchdog_report,
        suspended_observed=suspended_observed,
        service_api_verified=service_api_verified,
        service_api_incident_id=service_api_incident_id,
        service_api_emergency_status_before=em_before,
        service_api_emergency_status_after=em_after,
        service_api_incident_show=incident_show,
        service_api_resume_result=resume_result,
        writes_before_suspend=writes_before_suspend,
        writes_after_suspend=writes_after_suspend,
        writes_stopped_while_suspended=writes_stopped_while_suspended,
        collateral_damage_detected=bool(collateral_findings),
        collateral_findings=tuple(collateral_findings),
        no_suspended_processes_remaining=no_suspended_remaining,
        scope_restored=scope_restored,
        child_cleanup_ok=child_cleanup_ok,
    )


def build_process_test_parser() -> argparse.ArgumentParser:
    """Fail-closed CLI parser for Phase 4 child process intervention tests.

    Never accepts external PIDs, process names, target paths, or globs, and never provides
    any flag to bypass the disposable VM or VM snapshot precondition.
    """
    parser = argparse.ArgumentParser(
        prog="cyrowall-testlab-process-test",
        description=(
            "Phase 4 opt-in child process intervention test (disposable VM + snapshot ONLY). "
            "Disabled by default; refuses bare-metal hosts and containers."
        ),
    )
    parser.add_argument(
        "--enable-child-process-test",
        action="store_true",
        default=False,
        help="Explicit opt-in to run the child process intervention test (default: disabled).",
    )
    parser.add_argument(
        "--vm-snapshot-ref",
        type=str,
        default=None,
        help="Mandatory VM snapshot identifier taken before executing SUSPEND tests.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=4401,
        help="Deterministic PRNG seed for child sandbox fixtures (default: 4401).",
    )
    parser.add_argument(
        "--timeout-secs",
        type=float,
        default=DEFAULT_TIMEOUT_SECS,
        help=f"Watchdog timeout ceiling in seconds (max {HARD_MAX_WATCHDOG_TIMEOUT_SECS}s).",
    )
    parser.add_argument(
        "--observe-ms",
        type=int,
        default=DEFAULT_OBSERVE_MS,
        help=f"Bounded CyroWall observe window in ms (default: {DEFAULT_OBSERVE_MS}).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_process_test_parser()
    args = parser.parse_args(argv)
    try:
        cfg = ChildProcessTestConfig(
            enable_child_process_test=bool(args.enable_child_process_test),
            vm_snapshot_ref=args.vm_snapshot_ref,
            seed=args.seed,
            timeout_secs=args.timeout_secs,
            observe_ms=args.observe_ms,
        )
        result = run_child_process_intervention_test(cfg)
    except (OptInRequiredError, HostExecutionRefusedError, ProcessInterventionError) as exc:
        print(
            json.dumps(
                {
                    "schema_version": PHASE4_REPORT_SCHEMA_VERSION,
                    "verdict": "REFUSED",
                    "error_type": type(exc).__name__,
                    "error": mask_path(str(exc)),
                    "attempts": 0,
                    "auto_retry_enabled": AUTO_RETRY_ENABLED,
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 2

    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.verdict == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
