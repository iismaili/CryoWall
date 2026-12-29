"""Parent-independent watchdog for Phase 4 child process intervention tests.

Invariants (`TODO/4-surec.md`):
- Runs in its own session/process group (`start_new_session=True`), completely independent of
  both the parent harness and the child process.
- Bound strictly to ONE verified child via inherited `pidfd` + `(pid, start_time_ticks, uid)`.
- Never sends any signal if identity verification fails (`aborted_identity_mismatch`).
- Resumes ONLY that verified child (cgroup v2 official `cgroup.freeze=0` if frozen in its
  dedicated testlab child cgroup; official CyroWall `emergency-resume` if an open incident
  matches that child; `pidfd_send_signal(SIGCONT)` fallback ONLY for that verified child).
- Detects parent crash (`parent_crash`), parent stopped (`collateral_parent_stopped`), and
  hard monotonic timeout (`timeout`) so zero suspended child processes ever remain.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any, Final

from ..errors import IdentityMismatchError, ProcessInterventionError, mask_path
from .cyrowall_client import (
    CyroWallBinaries,
    CyroWallClientError,
    emergency_resume_verified,
    emergency_status_readonly,
)
from .process_identity import (
    VerifiedChildIdentity,
    inspect_process,
    read_cgroup_frozen,
    send_signal_verified,
    thaw_dedicated_cgroup_official_api,
    verify_process_identity,
)

HARD_MAX_WATCHDOG_TIMEOUT_SECS: Final[float] = 30.0
POLL_INTERVAL_SECS: Final[float] = 0.03


def _write_report_atomic(report_path: Path, data: dict[str, Any]) -> None:
    tmp_path = report_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, report_path)


def _parent_status(parent_pid: int, parent_start_time_ticks: int) -> str:
    snap = inspect_process(parent_pid)
    if snap is None or snap.is_dead_or_zombie:
        return "dead"
    if snap.start_time_ticks != parent_start_time_ticks:
        return "reused"
    if snap.is_stopped:
        return "stopped"
    return "alive"


def _recover_verified_child(
    *,
    identity: VerifiedChildIdentity,
    pidfd: int | None,
    child_cgroup_dir: Path | None,
    cyrowalld_path: Path | None,
    cyrowallctl_path: Path | None,
    journal_path: Path | None,
    terminate_after_resume: bool,
) -> dict[str, Any]:
    """Resume ONLY the verified child (never any other process); abort on identity mismatch."""
    actions: list[str] = []
    signals_sent: list[dict[str, Any]] = []
    official_api_used = False
    cgroup_thawed = False

    # Mandatory identity verification BEFORE any recovery action.
    try:
        snap = verify_process_identity(identity, pidfd=pidfd)
    except IdentityMismatchError as exc:
        return {
            "recovered": False,
            "aborted_identity_mismatch": True,
            "reason": str(exc),
            "actions": actions,
            "signals_sent": signals_sent,
            "official_api_used": False,
            "cgroup_thawed": False,
            "final_child_state": None,
        }

    # 1. If the child resides in a dedicated testlab cgroup that is frozen, thaw via official API.
    if child_cgroup_dir is not None:
        try:
            if read_cgroup_frozen(child_cgroup_dir):
                if thaw_dedicated_cgroup_official_api(child_cgroup_dir):
                    cgroup_thawed = True
                    official_api_used = True
                    actions.append("cgroup_v2_official_thaw")
        except (OSError, ProcessInterventionError) as exc:
            actions.append(f"cgroup_thaw_skipped:{exc}")

    # 2. If CyroWall journal has an open incident for THIS exact verified child, call official API.
    if cyrowalld_path is not None and cyrowallctl_path is not None and journal_path is not None:
        if journal_path.is_file():
            try:
                bins = CyroWallBinaries(cyrowalld=cyrowalld_path, cyrowallctl=cyrowallctl_path)
                em = emergency_status_readonly(bins, journal_path, timeout_secs=3.0)
                for inc in em.get("open_incidents") or []:
                    if (
                        inc.get("expected_pid") == identity.pid
                        and inc.get("expected_start_time_ticks") == identity.start_time_ticks
                    ):
                        inc_id = str(inc.get("incident_id", ""))
                        if inc_id:
                            need_ambig = bool(inc.get("requires_double_confirmation", False))
                            emergency_resume_verified(
                                bins,
                                inc_id,
                                journal_path,
                                confirm=True,
                                confirm_ambiguous=need_ambig,
                                timeout_secs=3.0,
                            )
                            official_api_used = True
                            actions.append(f"cyrowall_emergency_resume:{inc_id}")
            except CyroWallClientError as exc:
                actions.append(f"cyrowall_api_error:{exc}")

    # 3. Re-verify identity & state: if still stopped, deliver SIGCONT strictly via verified pidfd.
    try:
        snap = verify_process_identity(identity, pidfd=pidfd)
    except IdentityMismatchError:
        return {
            "recovered": True,
            "aborted_identity_mismatch": False,
            "reason": "child_exited_after_api_resume",
            "actions": actions,
            "signals_sent": signals_sent,
            "official_api_used": official_api_used,
            "cgroup_thawed": cgroup_thawed,
            "final_child_state": "exited",
        }

    if snap.is_stopped:
        mech = send_signal_verified(identity, signal.SIGCONT, pidfd=pidfd)
        signals_sent.append({"pid": identity.pid, "signal": "SIGCONT", "mechanism": mech})
        actions.append(f"verified_sigcont:{mech}")
        time.sleep(0.05)

    # 4. On timeout or parent crash, gracefully terminate the resumed child so zero orphans remain.
    if terminate_after_resume:
        try:
            verify_process_identity(identity, pidfd=pidfd)
            mech = send_signal_verified(identity, signal.SIGTERM, pidfd=pidfd)
            signals_sent.append({"pid": identity.pid, "signal": "SIGTERM", "mechanism": mech})
            actions.append(f"verified_sigterm:{mech}")
        except IdentityMismatchError:
            pass

        # Wait briefly for child to exit cleanly; ensure it is not stopped.
        wait_deadline = time.monotonic() + 2.5
        while time.monotonic() < wait_deadline:
            cur = inspect_process(identity.pid)
            if cur is None or cur.start_time_ticks != identity.start_time_ticks or cur.is_dead_or_zombie:
                break
            if cur.is_stopped:
                try:
                    mech = send_signal_verified(identity, signal.SIGCONT, pidfd=pidfd)
                    signals_sent.append({"pid": identity.pid, "signal": "SIGCONT", "mechanism": mech})
                except IdentityMismatchError:
                    break
            time.sleep(0.03)

    final_snap = inspect_process(identity.pid)
    if (
        final_snap is None
        or final_snap.start_time_ticks != identity.start_time_ticks
        or final_snap.is_dead_or_zombie
    ):
        final_state = "exited"
    else:
        final_state = final_snap.state

    return {
        "recovered": final_state not in ("T", "t"),
        "aborted_identity_mismatch": False,
        "reason": "recovered",
        "actions": actions,
        "signals_sent": signals_sent,
        "official_api_used": official_api_used,
        "cgroup_thawed": cgroup_thawed,
        "final_child_state": final_state,
    }


def main() -> int:
    raw_cfg = sys.stdin.readline()
    if not raw_cfg:
        return 2
    cfg = json.loads(raw_cfg)

    report_path = Path(cfg["report_path"])
    ready_path = Path(cfg["ready_path"])
    disarm_path = Path(cfg["disarm_path"])

    timeout_secs = float(cfg.get("timeout_secs", 10.0))
    if timeout_secs <= 0.0 or timeout_secs > HARD_MAX_WATCHDOG_TIMEOUT_SECS:
        timeout_secs = min(max(0.5, timeout_secs), HARD_MAX_WATCHDOG_TIMEOUT_SECS)

    identity = VerifiedChildIdentity(
        pid=int(cfg["child_pid"]),
        start_time_ticks=int(cfg["child_start_time_ticks"]),
        pgid=int(cfg["child_pgid"]),
        sid=int(cfg["child_sid"]),
        uid=int(cfg["child_uid"]),
        cgroup_path=str(cfg.get("child_cgroup_path", "")),
        run_id=str(cfg.get("run_id", "")),
    )
    child_pidfd: int | None = cfg.get("child_pidfd")
    if child_pidfd is not None:
        child_pidfd = int(child_pidfd)

    parent_pid = int(cfg["parent_pid"])
    parent_start_time_ticks = int(cfg["parent_start_time_ticks"])
    terminate_after_resume = bool(cfg.get("terminate_after_resume", True))

    child_cgroup_dir = Path(cfg["child_cgroup_dir"]) if cfg.get("child_cgroup_dir") else None
    cyrowalld_path = Path(cfg["cyrowalld_path"]) if cfg.get("cyrowalld_path") else None
    cyrowallctl_path = Path(cfg["cyrowallctl_path"]) if cfg.get("cyrowallctl_path") else None
    journal_path = Path(cfg["journal_path"]) if cfg.get("journal_path") else None

    started_mono = time.monotonic()
    deadline = started_mono + timeout_secs

    # 1. Fail-closed initial identity check BEFORE signaling readiness.
    try:
        verify_process_identity(identity, pidfd=child_pidfd)
    except IdentityMismatchError as exc:
        report = {
            "status": "aborted_identity_mismatch",
            "watchdog_pid": os.getpid(),
            "watchdog_pgid": os.getpgid(0),
            "watchdog_sid": os.getsid(0),
            "trigger": "startup_identity_mismatch",
            "error": str(exc),
            "signals_sent": [],
            "collateral_parent_stopped": False,
            "elapsed_secs": round(time.monotonic() - started_mono, 4),
        }
        _write_report_atomic(report_path, report)
        return 3

    _write_report_atomic(
        ready_path,
        {
            "ready": True,
            "watchdog_pid": os.getpid(),
            "watchdog_pgid": os.getpgid(0),
            "watchdog_sid": os.getsid(0),
            "child_pid": identity.pid,
            "child_start_time_ticks": identity.start_time_ticks,
            "pidfd_inherited": child_pidfd is not None,
        },
    )

    trigger = "disarmed"
    collateral_parent_stopped = False
    recovery: dict[str, Any] | None = None

    try:
        while True:
            if disarm_path.exists():
                trigger = "disarmed"
                break

            # Check if child already exited cleanly (or PID reused -> never touch new process!).
            child_snap = inspect_process(identity.pid)
            if (
                child_snap is None
                or child_snap.start_time_ticks != identity.start_time_ticks
                or child_snap.is_dead_or_zombie
            ):
                trigger = "child_exited"
                break

            p_state = _parent_status(parent_pid, parent_start_time_ticks)
            if p_state in ("dead", "reused"):
                trigger = "parent_crash"
                recovery = _recover_verified_child(
                    identity=identity,
                    pidfd=child_pidfd,
                    child_cgroup_dir=child_cgroup_dir,
                    cyrowalld_path=cyrowalld_path,
                    cyrowallctl_path=cyrowallctl_path,
                    journal_path=journal_path,
                    terminate_after_resume=terminate_after_resume,
                )
                break

            if p_state == "stopped":
                collateral_parent_stopped = True
                trigger = "parent_stopped"
                recovery = _recover_verified_child(
                    identity=identity,
                    pidfd=child_pidfd,
                    child_cgroup_dir=child_cgroup_dir,
                    cyrowalld_path=cyrowalld_path,
                    cyrowallctl_path=cyrowallctl_path,
                    journal_path=journal_path,
                    terminate_after_resume=terminate_after_resume,
                )
                break

            if time.monotonic() >= deadline:
                trigger = "timeout"
                recovery = _recover_verified_child(
                    identity=identity,
                    pidfd=child_pidfd,
                    child_cgroup_dir=child_cgroup_dir,
                    cyrowalld_path=cyrowalld_path,
                    cyrowallctl_path=cyrowallctl_path,
                    journal_path=journal_path,
                    terminate_after_resume=terminate_after_resume,
                )
                break

            time.sleep(POLL_INTERVAL_SECS)
    finally:
        if child_pidfd is not None:
            try:
                os.close(child_pidfd)
            except OSError:
                pass

    status = trigger
    if recovery is not None and recovery.get("aborted_identity_mismatch"):
        status = "aborted_identity_mismatch"

    _write_report_atomic(
        report_path,
        {
            "status": status,
            "watchdog_pid": os.getpid(),
            "watchdog_pgid": os.getpgid(0),
            "watchdog_sid": os.getsid(0),
            "child_pid": identity.pid,
            "child_start_time_ticks": identity.start_time_ticks,
            "trigger": trigger,
            "collateral_parent_stopped": collateral_parent_stopped,
            "recovery": recovery,
            "report_path_masked": mask_path(report_path),
            "elapsed_secs": round(time.monotonic() - started_mono, 4),
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
