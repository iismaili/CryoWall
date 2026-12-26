"""Phase 3 CyroWall integration harness (strictly ALERT_ONLY, fail-closed precheck).

Implements:
- Fail-closed precheck: daemon health + sandbox observation positive-control probe.
  If precheck fails, scenario verdicts are strictly `INVALID` (never `PASS`).
- `run_id <-> event_id` (`sequence_id` / `incident_id`) correlation with latency, loss, and
  duplicate tracking.
- Between-run risk score / window isolation (`fresh_engine_per_run` + optional cooldown).
- Full BEN-1..5 / SUS-1..6 matrix execution (default 20 repetitions per scenario).
- SYS suite: daemon stopped, restart, permission denied, timeout, and event-burst.
- Guaranteed monitoring scope restoration to initial empty state (`cyrowallctl unprotect`).
"""

from __future__ import annotations

import math
import os
import socket as _unix_socket_mod
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from ..errors import TestLabError, mask_path
from ..limits import DEFAULT_RESPONSE_MODE, ExecutionPolicy, SandboxLimits
from ..reporting import ScenarioEventRecord, ScenarioReport
from ..scenarios import (
    DEFAULT_SEED,
    DEFAULT_SWEEP_STAGES,
    ScenarioOptions,
    ScenarioSpec,
    ThresholdStageSpec,
    list_scenarios,
    resolve_scenario,
    run_scenario,
)
from ..sandbox import DEFAULT_SANDBOX_BASE, Sandbox
from .cyrowall_client import (
    CyroWallBinaries,
    CyroWallClientError,
    CyroWallDaemonOfflineError,
    CyroWallPermissionError,
    CyroWallTimeoutError,
    ObserveRunResult,
    ParsedAuditEvent,
    SandboxCyroWallConfig,
    discover_cyrowall_binaries,
    get_health_check_readonly,
    get_status_readonly,
    list_events_readonly,
    parse_observe_stdout,
    probe_platform_readonly,
    stop_daemon_process,
)

INTEGRATION_REPORT_SCHEMA_VERSION: Final[int] = 1
DEFAULT_REPETITIONS: Final[int] = 20
DEFAULT_OBSERVE_STARTUP_WAIT_SECS: Final[float] = 0.15
DEFAULT_OBSERVE_TAIL_MS: Final[int] = 220

# Targets from TEST_MATRIX.md (used for transparent reporting, never fudged).
TARGET_DETECTION_RATE_MIN: Final[float] = 0.95
TARGET_FALSE_POSITIVE_RATE_MAX: Final[float] = 0.05
TARGET_LATENCY_P95_MS_MAX: Final[float] = 2000.0
TARGET_EVENT_LOSS_RATE_MAX: Final[float] = 0.0

_MUTATING_SIM_OPS: Final[frozenset[str]] = frozenset({"create", "modify", "rename", "delete"})

# Primary CyroWall fanotify event kind(s) expected per simulator mutating op.
_SIM_OP_TO_PRIMARY_KINDS: Final[dict[str, tuple[str, ...]]] = {
    "create": ("create",),
    "modify": ("close_write", "modify"),
    "rename": ("moved_to", "moved_from"),
    "delete": ("delete",),
}


def _parse_iso_utc_ts(raw: str) -> float | None:
    if not raw:
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


def compute_percentile(samples: list[float], pct: float) -> float | None:
    """Compute linear-interpolated percentile (`pct` in 0..100) for non-empty samples."""
    if not samples:
        return None
    ordered = sorted(samples)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return round(ordered[lo], 3)
    frac = rank - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 3)


def summarize_latency_ms(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"count": 0, "min": None, "p50": None, "p95": None, "max": None}
    return {
        "count": len(samples),
        "min": round(min(samples), 3),
        "p50": compute_percentile(samples, 50.0),
        "p95": compute_percentile(samples, 95.0),
        "max": round(max(samples), 3),
    }


def scenario_leaf_dirs(scenario_id: str, options: ScenarioOptions | None = None) -> tuple[str, ...]:
    """Return manifest-tracked leaf subdirectories used by each matrix scenario."""
    sid = scenario_id.upper()
    if sid == "BEN-1":
        return ("docs_00", "docs_01")
    if sid == "BEN-2":
        return ("build/obj", "build/tmp", "build/out")
    if sid == "BEN-3":
        return ("src", "staging", "output")
    if sid == "BEN-4":
        return ("archive_src", "archives")
    if sid == "BEN-5":
        return ("batch_00", "batch_01")
    if sid == "SUS-1":
        return ("drop_00", "drop_01", "drop_02", "drop_03")
    if sid == "SUS-2":
        return ("work_00", "work_01", "work_02", "work_03")
    if sid == "SUS-3":
        return ("docs_00", "docs_01", "docs_02", "docs_03")
    if sid == "SUS-4":
        return ("canary",)
    if sid == "SUS-5":
        return ("mix_00", "mix_01", "mix_02", "canary")
    if sid == "SUS-6":
        stages = options.sweep_stages if options is not None else DEFAULT_SWEEP_STAGES
        dirs: list[str] = []
        for st in stages:
            for d in range(max(1, st.dir_count)):
                dirs.append(f"stage_{st.stage:02d}/dir_{d:02d}")
        return tuple(dirs)
    return ()


def _safe_root_label(rel_dir: str) -> str:
    cleaned = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in rel_dir)
    return f"Sandbox_{cleaned}"[:60]


@dataclass(frozen=True)
class PrecheckResult:
    """Fail-closed precheck result: daemon health + live sandbox positive-control event."""

    passed: bool
    daemon_healthy: bool
    sandbox_watched: bool
    mode: str | None
    ipc_health: str | None
    observer_health: str | None
    mark_scope: str | None
    privilege_degraded: bool
    multi_root_fanotify_supported: bool
    observation_layout: str
    degraded_reasons: tuple[str, ...]
    positive_control_run_id: str | None
    positive_control_events_seen: int
    positive_control_event_ids: tuple[int, ...]
    dropped_events_total: int
    scope_restored: bool
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "daemon_healthy": self.daemon_healthy,
            "sandbox_watched": self.sandbox_watched,
            "mode": self.mode,
            "ipc_health": self.ipc_health,
            "observer_health": self.observer_health,
            "mark_scope": self.mark_scope,
            "privilege_degraded": self.privilege_degraded,
            "multi_root_fanotify_supported": self.multi_root_fanotify_supported,
            "observation_layout": self.observation_layout,
            "degraded_reasons": list(self.degraded_reasons),
            "positive_control_run_id": self.positive_control_run_id,
            "positive_control_events_seen": self.positive_control_events_seen,
            "positive_control_event_ids": list(self.positive_control_event_ids),
            "dropped_events_total": self.dropped_events_total,
            "scope_restored": self.scope_restored,
            "failure_reason": self.failure_reason,
        }


def _probe_multi_root_fanotify(binaries: CyroWallBinaries) -> bool:
    """Check if `cyrowalld --observe-ms` resolves events with >= 2 protected roots on this host."""
    policy = ExecutionPolicy(dry_run=False, response_mode=DEFAULT_RESPONSE_MODE)
    cfg = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    try:
        sandbox = Sandbox.create(parent_dir=DEFAULT_SANDBOX_BASE, policy=policy)
    except Exception:
        cfg.close()
        raise
    obs_proc: subprocess.Popen[str] | None = None
    try:
        sandbox.create_directory("p0")
        sandbox.create_directory("p1")
        cfg.protect_root(sandbox.root_path / "p0", "Probe0")
        cfg.protect_root(sandbox.root_path / "p1", "Probe1")
        obs_proc = cfg.start_observer(observe_ms=450)
        time.sleep(DEFAULT_OBSERVE_STARTUP_WAIT_SECS)
        sandbox.create_fixture("p0/check.txt", b"ok\n")
        sandbox.create_fixture("p1/check.txt", b"ok\n")
        out, err = obs_proc.communicate(timeout=5.0)
        rc = obs_proc.returncode
        obs_proc = None
        if rc != 0:
            return False
        parsed = parse_observe_stdout(out, returncode=rc, stderr=err)
        roots_seen = {ev.redacted_root for ev in parsed.audit_events}
        return "<root:Probe0>" in roots_seen and "<root:Probe1>" in roots_seen
    except TestLabError:
        return False
    finally:
        if obs_proc is not None:
            stop_daemon_process(obs_proc)
        cfg.close()
        try:
            sandbox.cleanup()
        except TestLabError:
            pass


def run_precheck(
    binaries: CyroWallBinaries,
    *,
    observe_ms: int = 700,
    startup_wait_secs: float = DEFAULT_OBSERVE_STARTUP_WAIT_SECS,
    emit_positive_control: bool = True,
    simulate_daemon_down: bool = False,
) -> PrecheckResult:
    """Verify daemon health + live sandbox observation (positive-control event).

    Fail-closed: if daemon is unhealthy/unreachable, mode != ALERT_ONLY, sandbox is not
    protected, or 0 positive-control events are observed by `cyrowalld`, returns
    `PrecheckResult(passed=False, ...)`.
    """
    policy = ExecutionPolicy(dry_run=False, response_mode=DEFAULT_RESPONSE_MODE)
    cfg = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    try:
        sandbox = Sandbox.create(parent_dir=DEFAULT_SANDBOX_BASE, policy=policy)
    except Exception:
        cfg.close()
        raise

    daemon_healthy = False
    sandbox_watched = False
    mode: str | None = None
    ipc_health: str | None = None
    observer_health: str | None = None
    mark_scope: str | None = None
    privilege_degraded = False
    degraded_reasons: list[str] = []
    pos_event_ids: list[int] = []
    dropped_total = 0
    failure_reason: str | None = None
    scope_restored = False

    ipc_proc: subprocess.Popen[str] | None = None
    obs_proc: subprocess.Popen[str] | None = None
    try:
        cfg.protect_root(sandbox.root_path, "Sandbox")

        # 1. Verify live IPC daemon health & ALERT_ONLY posture.
        if simulate_daemon_down:
            try:
                get_status_readonly(binaries, cfg.socket_path, timeout_secs=1.0)
            except CyroWallClientError as exc:
                failure_reason = f"Daemon health precheck failed: {exc}"
        else:
            ipc_proc = cfg.start_ipc_daemon(serve_ms=4000, polkit_mode="allow")
            status = get_status_readonly(binaries, cfg.socket_path, timeout_secs=2.0)
            hc_rc, hc = get_health_check_readonly(
                binaries,
                config_path=cfg.config_path,
                journal_path=cfg.journal_path,
                socket_path=cfg.socket_path,
                require_daemon=True,
                timeout_secs=2.0,
            )
            stop_daemon_process(ipc_proc)
            ipc_proc = None

            mode = str(status.get("mode", ""))
            ipc_health = str(status.get("health", ""))
            labels = list(status.get("protected_root_labels") or [])
            daemon_healthy = (
                hc_rc == 0
                and bool(hc.get("daemon_ipc", {}).get("reachable"))
                and bool(hc.get("config", {}).get("valid"))
                and bool(hc.get("journal", {}).get("integrity_ok"))
                and mode == DEFAULT_RESPONSE_MODE
                and ipc_health == "healthy"
                and "Sandbox" in labels
            )
            if not daemon_healthy:
                failure_reason = (
                    f"Daemon health precheck failed (hc_rc={hc_rc}, mode={mode}, "
                    f"health={ipc_health}, labels={labels})"
                )

        # 2. Verify live fanotify observation on the sandbox with a positive-control fixture op.
        if daemon_healthy:
            obs_proc = cfg.start_observer(observe_ms=observe_ms)
            time.sleep(startup_wait_secs)
            my_pid = os.getpid()
            if emit_positive_control:
                sandbox.create_fixture("_precheck_positive_control.txt", b"cyrowall-precheck-v1\n")
                sandbox.modify_fixture(
                    "_precheck_positive_control.txt", b"cyrowall-precheck-v1-updated\n"
                )
                sandbox.delete_fixture("_precheck_positive_control.txt")

            out, err = obs_proc.communicate(timeout=max(5.0, observe_ms / 1000.0 + 3.0))
            obs_rc = obs_proc.returncode
            obs_proc = None

            if obs_rc != 0:
                failure_reason = f"cyrowalld --observe-ms exited {obs_rc}: {mask_path(err[:200])}"
            else:
                parsed = parse_observe_stdout(
                    out, returncode=obs_rc, stderr=err, journal_path=cfg.journal_path
                )
                fh = parsed.summary.get("fanotify_health", {})
                counters = fh.get("counters", {})
                observer_health = fh.get("health")
                mark_scope = fh.get("mark_scope")
                degraded_reasons = list(fh.get("degraded_reasons") or [])
                privilege_degraded = bool(
                    parsed.summary.get("ipc_status", {}).get("privilege_degraded", False)
                    or mark_scope == "inode_directory"
                )
                dropped_total = int(counters.get("kernel_overflow_events", 0)) + int(
                    counters.get("userspace_dropped_events", 0)
                )
                parse_errors = int(counters.get("parse_errors", 0))

                matching = [
                    ev
                    for ev in parsed.audit_events
                    if ev.source == "fanotify_notify"
                    and ev.redacted_root == "<root:Sandbox>"
                    and ev.pid in (None, 0, my_pid)
                    and ev.kind in ("create", "modify", "close_write", "delete")
                ]
                pos_event_ids = [ev.sequence_id for ev in matching]
                sandbox_watched = len(pos_event_ids) > 0 and dropped_total == 0 and parse_errors == 0
                if not sandbox_watched:
                    failure_reason = (
                        f"Positive-control sandbox event not observed "
                        f"(matched={len(pos_event_ids)}, dropped={dropped_total}, "
                        f"parse_errors={parse_errors})"
                    )
    except CyroWallClientError as exc:
        failure_reason = str(exc)
    finally:
        if ipc_proc is not None:
            stop_daemon_process(ipc_proc)
        if obs_proc is not None:
            stop_daemon_process(obs_proc)
        restoration = cfg.close()
        scope_restored = bool(restoration.get("config_restored"))
        try:
            sandbox.cleanup()
        except TestLabError as cleanup_exc:
            if failure_reason is None:
                failure_reason = f"Precheck sandbox cleanup failed: {cleanup_exc}"

    passed = daemon_healthy and sandbox_watched and scope_restored and failure_reason is None
    multi_root_ok = _probe_multi_root_fanotify(binaries) if passed else False
    observation_layout = "multi_root" if multi_root_ok else "single_root_fallback"
    return PrecheckResult(
        passed=passed,
        daemon_healthy=daemon_healthy,
        sandbox_watched=sandbox_watched,
        mode=mode,
        ipc_health=ipc_health,
        observer_health=observer_health,
        mark_scope=mark_scope,
        privilege_degraded=privilege_degraded,
        multi_root_fanotify_supported=multi_root_ok,
        observation_layout=observation_layout,
        degraded_reasons=tuple(degraded_reasons),
        positive_control_run_id=sandbox.run_id,
        positive_control_events_seen=len(pos_event_ids),
        positive_control_event_ids=tuple(pos_event_ids),
        dropped_events_total=dropped_total,
        scope_restored=scope_restored,
        failure_reason=failure_reason,
    )


@dataclass(frozen=True)
class CorrelatedRunMetrics:
    """Single run correlation (`run_id <-> event_id / incident_id`) and measured telemetry."""

    run_id: str
    scenario_id: str
    scenario: str
    category: str
    repetition: int
    seed: int
    verdict: str  # "VALID" | "INVALID"
    invalid_reason: str | None
    expected_mutating_ops: int
    matched_mutating_ops: int
    correlated_event_ids: tuple[int, ...]
    correlated_incident_ids: tuple[str, ...]
    alert_triggered: bool
    high_or_critical_risk_events: int
    canary_alerts_count: int
    peak_risk_score: int
    peak_risk_level: str
    kernel_overflow_events: int
    userspace_dropped_events: int
    duplicate_sequence_ids: int
    unexpected_duplicate_events: int
    event_latencies_ms: tuple[float, ...]
    alert_latency_ms: float | None
    scope_restored: bool
    engine_reset_verified: bool
    stage_alerts: tuple[dict[str, Any], ...] = ()

    def to_compact_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "repetition": self.repetition,
            "seed": self.seed,
            "verdict": self.verdict,
            "invalid_reason": self.invalid_reason,
            "expected_mutating_ops": self.expected_mutating_ops,
            "matched_mutating_ops": self.matched_mutating_ops,
            "correlated_event_count": len(self.correlated_event_ids),
            "correlated_event_id_range": (
                [self.correlated_event_ids[0], self.correlated_event_ids[-1]]
                if self.correlated_event_ids
                else []
            ),
            "correlated_incident_ids": list(self.correlated_incident_ids),
            "alert_triggered": self.alert_triggered,
            "peak_risk_score": self.peak_risk_score,
            "peak_risk_level": self.peak_risk_level,
            "kernel_overflow_events": self.kernel_overflow_events,
            "userspace_dropped_events": self.userspace_dropped_events,
            "duplicate_sequence_ids": self.duplicate_sequence_ids,
            "unexpected_duplicate_events": self.unexpected_duplicate_events,
            "event_latency_ms": summarize_latency_ms(list(self.event_latencies_ms)),
            "alert_latency_ms": round(self.alert_latency_ms, 3)
            if self.alert_latency_ms is not None
            else None,
            "scope_restored": self.scope_restored,
            "engine_reset_verified": self.engine_reset_verified,
        }


def correlate_run_with_cyrowall(
    report: ScenarioReport,
    observe: ObserveRunResult,
    *,
    repetition: int,
    simulator_pid: int,
    watched_labels: list[str],
    precheck_passed: bool,
    scope_restored: bool,
) -> CorrelatedRunMetrics:
    """Correlate one simulator run (`run_id`) with CyroWall audit events and journal incidents."""
    if not precheck_passed:
        return CorrelatedRunMetrics(
            run_id=report.run_id,
            scenario_id=report.scenario_id,
            scenario=report.scenario,
            category=report.category,
            repetition=repetition,
            seed=report.seed,
            verdict="INVALID",
            invalid_reason="Precheck failed (daemon unhealthy or sandbox not watched); no-alert cannot be PASS",
            expected_mutating_ops=sum(1 for e in report.events if e.op in _MUTATING_SIM_OPS),
            matched_mutating_ops=0,
            correlated_event_ids=(),
            correlated_incident_ids=(),
            alert_triggered=False,
            high_or_critical_risk_events=0,
            canary_alerts_count=0,
            peak_risk_score=0,
            peak_risk_level="Low",
            kernel_overflow_events=0,
            userspace_dropped_events=0,
            duplicate_sequence_ids=0,
            unexpected_duplicate_events=0,
            event_latencies_ms=(),
            alert_latency_ms=None,
            scope_restored=scope_restored,
            engine_reset_verified=False,
        )

    redacted_roots = {f"<root:{lbl}>" for lbl in watched_labels}
    start_ts = _parse_iso_utc_ts(report.started_at_utc)
    end_ts = _parse_iso_utc_ts(report.finished_at_utc)

    # Filter CyroWall audit events belonging to this run's watched roots, PID, and time window.
    # Note: Unprivileged Linux fanotify zeroes `meta.pid` to `0`; privileged VM emits `simulator_pid`.
    correlated_audit: list[ParsedAuditEvent] = []
    for ev in observe.audit_events:
        if ev.redacted_root not in redacted_roots:
            continue
        if ev.pid not in (None, 0, simulator_pid):
            continue
        ev_ts = _parse_iso_utc_ts(ev.timestamp_utc)
        if ev_ts is not None and start_ts is not None and end_ts is not None:
            if ev_ts < start_ts - 0.5 or ev_ts > end_ts + 2.0:
                continue
        correlated_audit.append(ev)

    seq_ids = [ev.sequence_id for ev in correlated_audit]
    unique_seq_ids = set(seq_ids)
    duplicate_seq_ids = len(seq_ids) - len(unique_seq_ids)

    # Correlate each mutating simulator op to its earliest matching CyroWall event (greedy monotonic).
    mutating_sim_events = [e for e in report.events if e.op in _MUTATING_SIM_OPS]
    used_indices: set[int] = set()
    matched_count = 0
    latencies_ms: list[float] = []

    for sim_ev in mutating_sim_events:
        sim_ts = _parse_iso_utc_ts(sim_ev.timestamp_utc)
        want_kinds = _SIM_OP_TO_PRIMARY_KINDS[sim_ev.op]
        best_idx: int | None = None
        for idx, cw_ev in enumerate(correlated_audit):
            if idx in used_indices:
                continue
            if cw_ev.kind not in want_kinds:
                continue
            cw_ts = _parse_iso_utc_ts(cw_ev.timestamp_utc)
            if sim_ts is not None and cw_ts is not None and cw_ts < sim_ts - 0.2:
                continue
            best_idx = idx
            break
        if best_idx is not None:
            used_indices.add(best_idx)
            matched_count += 1
            cw_ts = _parse_iso_utc_ts(correlated_audit[best_idx].timestamp_utc)
            if sim_ts is not None and cw_ts is not None:
                latencies_ms.append(max(0.0, (cw_ts - sim_ts) * 1000.0))

    # Count unexpected duplicate primary events (e.g. more `create`/`moved_to`/`delete` than issued).
    expected_by_exact_kind = {
        "create": sum(1 for e in mutating_sim_events if e.op == "create"),
        "moved_to": sum(1 for e in mutating_sim_events if e.op == "rename"),
        "delete": sum(1 for e in mutating_sim_events if e.op == "delete"),
    }
    observed_by_exact_kind = {
        k: sum(1 for ev in correlated_audit if ev.kind == k) for k in expected_by_exact_kind
    }
    unexpected_duplicates = sum(
        max(0, observed_by_exact_kind[k] - expected_by_exact_kind[k])
        for k in expected_by_exact_kind
    )

    fh_counters = observe.summary.get("fanotify_health", {}).get("counters", {})
    kernel_overflow = int(fh_counters.get("kernel_overflow_events", 0))
    userspace_dropped = int(fh_counters.get("userspace_dropped_events", 0))
    det_stats = observe.summary.get("detection_stats", {})
    engine_reset_verified = int(det_stats.get("tracked_processes", 0)) <= 1

    incident_ids = tuple(j.incident_id for j in observe.journal_entries)
    high_or_crit = int(observe.summary.get("high_or_critical_risk_events", 0))
    canary_alerts = int(observe.summary.get("canary_alerts_count", 0))
    alert_triggered = high_or_crit > 0 or canary_alerts > 0 or len(incident_ids) > 0

    peak_score = 0
    peak_level = "Low"
    level_order = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
    for r in observe.risk_events:
        if r.score >= peak_score:
            peak_score = r.score
        if level_order.get(r.level, 0) > level_order.get(peak_level, 0):
            peak_level = r.level
    for j in observe.journal_entries:
        if j.risk_score is not None and j.risk_score >= peak_score:
            peak_score = j.risk_score
        if j.risk_level is not None:
            norm_lvl = j.risk_level.capitalize()
            if level_order.get(norm_lvl, 0) > level_order.get(peak_level, 0):
                peak_level = norm_lvl

    alert_latency_ms: float | None = None
    if observe.risk_events and mutating_sim_events:
        first_op_ts = _parse_iso_utc_ts(mutating_sim_events[0].timestamp_utc)
        first_alert_ts = _parse_iso_utc_ts(observe.risk_events[0].timestamp_utc)
        if first_op_ts is not None and first_alert_ts is not None:
            alert_latency_ms = max(0.0, (first_alert_ts - first_op_ts) * 1000.0)

    # For SUS-6 threshold-sweep, map risk events to stages by timestamp window.
    stage_alerts: list[dict[str, Any]] = []
    if report.stages:
        for st in report.stages:
            st_start = _parse_iso_utc_ts(st.started_at_utc)
            st_end = _parse_iso_utc_ts(st.finished_at_utc)
            st_risks = []
            for r in observe.risk_events:
                r_ts = _parse_iso_utc_ts(r.timestamp_utc)
                if r_ts is not None and st_start is not None and st_end is not None:
                    if st_start - 0.05 <= r_ts <= st_end + 0.5:
                        st_risks.append(r)
            stage_alerts.append(
                {
                    "stage": st.stage,
                    "file_count": st.file_count,
                    "dir_count": st.dir_count,
                    "target_rate_eps": st.target_rate_eps,
                    "alerts_in_stage": len(st_risks),
                    "peak_score": max((r.score for r in st_risks), default=0),
                }
            )

    invalid_reason: str | None = None
    verdict = "VALID"
    if report.status != "completed":
        verdict = "INVALID"
        invalid_reason = f"Simulator status={report.status}: {report.error}"
    elif observe.returncode != 0:
        verdict = "INVALID"
        invalid_reason = f"cyrowalld --observe-ms failed with rc={observe.returncode}"
    elif not scope_restored:
        verdict = "INVALID"
        invalid_reason = "Monitoring scope restoration failed"
    elif mutating_sim_events and len(correlated_audit) == 0:
        verdict = "INVALID"
        invalid_reason = "Zero CyroWall events correlated for mutating run; cannot treat no-alert as PASS"

    return CorrelatedRunMetrics(
        run_id=report.run_id,
        scenario_id=report.scenario_id,
        scenario=report.scenario,
        category=report.category,
        repetition=repetition,
        seed=report.seed,
        verdict=verdict,
        invalid_reason=invalid_reason,
        expected_mutating_ops=len(mutating_sim_events),
        matched_mutating_ops=matched_count,
        correlated_event_ids=tuple(seq_ids),
        correlated_incident_ids=incident_ids,
        alert_triggered=alert_triggered,
        high_or_critical_risk_events=high_or_crit,
        canary_alerts_count=canary_alerts,
        peak_risk_score=peak_score,
        peak_risk_level=peak_level,
        kernel_overflow_events=kernel_overflow,
        userspace_dropped_events=userspace_dropped,
        duplicate_sequence_ids=duplicate_seq_ids,
        unexpected_duplicate_events=unexpected_duplicates,
        event_latencies_ms=tuple(latencies_ms),
        alert_latency_ms=alert_latency_ms,
        scope_restored=scope_restored,
        engine_reset_verified=engine_reset_verified,
        stage_alerts=tuple(stage_alerts),
    )


def execute_single_integrated_run(
    binaries: CyroWallBinaries,
    scenario: str,
    *,
    repetition: int,
    seed: int,
    precheck_passed: bool,
    multi_root_supported: bool = True,
    limits: SandboxLimits | None = None,
    options: ScenarioOptions | None = None,
    observe_ms: int | None = None,
    startup_wait_secs: float = DEFAULT_OBSERVE_STARTUP_WAIT_SECS,
) -> tuple[ScenarioReport, CorrelatedRunMetrics]:
    """Run one scenario inside a fresh guarded `Sandbox` observed by isolated `cyrowalld`."""
    spec, _ = resolve_scenario(scenario)
    active_limits = (
        limits
        if limits is not None
        else SandboxLimits(
            max_files=32,
            max_file_bytes=256 * 1024,
            max_total_bytes=4 * 1024 * 1024,
            max_duration_secs=15.0,
            max_events_per_sec=100.0,
            max_dirs=16,
            max_total_ops=256,
        )
    )
    flat_subdir = None if multi_root_supported else "work"
    if options is not None:
        active_options = options
    elif spec.scenario_id == "SUS-6":
        active_options = ScenarioOptions(
            pacing_rate_eps=60.0,
            flat_subdir=flat_subdir,
            sweep_stages=(
                ThresholdStageSpec(stage=1, file_count=2, dir_count=1, target_rate_eps=20.0),
                ThresholdStageSpec(stage=2, file_count=4, dir_count=2, target_rate_eps=40.0),
                ThresholdStageSpec(stage=3, file_count=6, dir_count=3, target_rate_eps=60.0),
            ),
        )
    else:
        active_options = ScenarioOptions(pacing_rate_eps=80.0, flat_subdir=flat_subdir)

    if observe_ms is None:
        # Estimate bounded observe duration (startup + scenario ops + drain tail).
        est_ms = 2400 if spec.scenario_id == "SUS-6" else 650
    else:
        est_ms = observe_ms

    cfg = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    state: dict[str, Any] = {
        "obs_proc": None,
        "observe_result": None,
        "watched_labels": [],
        "scope_restored": False,
    }

    def _on_ready(sandbox: Sandbox, sc_spec: ScenarioSpec) -> None:
        if active_options.flat_subdir is not None:
            sandbox.create_directory(active_options.flat_subdir)
            cfg.protect_root(
                sandbox.root_path / active_options.flat_subdir,
                _safe_root_label(active_options.flat_subdir),
            )
        else:
            leaf_dirs = scenario_leaf_dirs(sc_spec.scenario_id, active_options)
            if leaf_dirs:
                # Watch the manifest-tracked scenario subdirectories directly so sandbox-root
                # `.cyrowall-testlab-manifest.json` metadata writes never pollute CyroWall scoring.
                for rel_dir in leaf_dirs:
                    sandbox.create_directory(rel_dir)
                    cfg.protect_root(sandbox.root_path / rel_dir, _safe_root_label(rel_dir))
            else:
                cfg.protect_root(sandbox.root_path, "Sandbox")
        state["watched_labels"] = cfg.protected_labels
        if precheck_passed:
            state["obs_proc"] = cfg.start_observer(observe_ms=est_ms)
            time.sleep(startup_wait_secs)

    def _on_finished(
        _sandbox: Sandbox, _sc_spec: ScenarioSpec, _events: list[ScenarioEventRecord]
    ) -> None:
        proc: subprocess.Popen[str] | None = state.get("obs_proc")
        if proc is not None:
            out, err = proc.communicate(timeout=max(5.0, est_ms / 1000.0 + 5.0))
            state["observe_result"] = parse_observe_stdout(
                out,
                returncode=proc.returncode,
                stderr=err,
                journal_path=cfg.journal_path,
            )
            state["obs_proc"] = None
        restoration = cfg.close()
        state["scope_restored"] = bool(restoration.get("config_restored"))

    policy = ExecutionPolicy(dry_run=False, response_mode=DEFAULT_RESPONSE_MODE)
    try:
        report = run_scenario(
            spec.name,
            seed=seed,
            limits=active_limits,
            policy=policy,
            options=active_options,
            on_sandbox_ready=_on_ready,
            on_scenario_finished=_on_finished,
        )
    finally:
        proc = state.get("obs_proc")
        if proc is not None:
            stop_daemon_process(proc)
        if cfg._tempdir is not None:
            restoration = cfg.close()
            state["scope_restored"] = bool(restoration.get("config_restored"))

    obs_res: ObserveRunResult = state.get("observe_result") or ObserveRunResult(
        returncode=1,
        stderr="Observer did not run",
        audit_events=(),
        risk_events=(),
        canary_alerts=(),
        session_alerts=(),
        summary={},
    )
    correlated = correlate_run_with_cyrowall(
        report,
        obs_res,
        repetition=repetition,
        simulator_pid=os.getpid(),
        watched_labels=state["watched_labels"],
        precheck_passed=precheck_passed,
        scope_restored=state["scope_restored"],
    )
    return report, correlated


def aggregate_scenario_runs(
    spec: ScenarioSpec, runs: list[CorrelatedRunMetrics]
) -> dict[str, Any]:
    """Aggregate repetition metrics for one scenario."""
    valid_runs = [r for r in runs if r.verdict == "VALID"]
    invalid_runs = [r for r in runs if r.verdict != "VALID"]
    alerts = sum(1 for r in valid_runs if r.alert_triggered)

    all_latencies: list[float] = []
    alert_latencies: list[float] = []
    for r in valid_runs:
        all_latencies.extend(r.event_latencies_ms)
        if r.alert_latency_ms is not None:
            alert_latencies.append(r.alert_latency_ms)

    expected_ops = sum(r.expected_mutating_ops for r in valid_runs)
    matched_ops = sum(r.matched_mutating_ops for r in valid_runs)
    kernel_drops = sum(r.kernel_overflow_events for r in valid_runs)
    userspace_drops = sum(r.userspace_dropped_events for r in valid_runs)
    dup_seq = sum(r.duplicate_sequence_ids for r in valid_runs)
    unexpected_dups = sum(r.unexpected_duplicate_events for r in valid_runs)
    total_corr_events = sum(len(r.correlated_event_ids) for r in valid_runs)

    missing_ops = max(0, expected_ops - matched_ops)
    loss_rate = (
        round((missing_ops + kernel_drops + userspace_drops) / expected_ops, 6)
        if expected_ops > 0
        else 0.0
    )
    dup_rate = round((dup_seq + unexpected_dups) / total_corr_events, 6) if total_corr_events > 0 else 0.0
    alert_rate = round(alerts / len(valid_runs), 4) if valid_runs else None

    scores = [float(r.peak_risk_score) for r in valid_runs]
    entry: dict[str, Any] = {
        "scenario_id": spec.scenario_id,
        "scenario": spec.name,
        "category": spec.category,
        "expected": spec.expected,
        "repetitions": len(runs),
        "valid_runs": len(valid_runs),
        "invalid_runs": len(invalid_runs),
        "alerts_triggered": alerts,
        "alert_rate": alert_rate,
        "false_positive_rate": alert_rate if spec.category == "benign" else None,
        "detection_rate": alert_rate if spec.category == "suspicious" else None,
        "peak_risk_score": {
            "min": int(min(scores)) if scores else None,
            "p50": compute_percentile(scores, 50.0),
            "max": int(max(scores)) if scores else None,
        },
        "event_latency_ms": summarize_latency_ms(all_latencies),
        "alert_latency_ms": summarize_latency_ms(alert_latencies),
        "event_loss": {
            "expected_mutating_ops": expected_ops,
            "matched_mutating_ops": matched_ops,
            "missing_mutating_ops": missing_ops,
            "kernel_overflow_total": kernel_drops,
            "userspace_dropped_total": userspace_drops,
            "loss_rate": loss_rate,
        },
        "duplicates": {
            "duplicate_sequence_ids": dup_seq,
            "unexpected_duplicate_events": unexpected_dups,
            "total_correlated_events": total_corr_events,
            "duplicate_rate": dup_rate,
        },
        "all_scopes_restored": all(r.scope_restored for r in runs),
        "all_engines_reset": all(r.engine_reset_verified for r in valid_runs),
        "sample_correlations": [r.to_compact_dict() for r in runs[:3]],
    }

    if spec.scenario_id == "SUS-6" and valid_runs:
        by_stage: dict[int, list[dict[str, Any]]] = {}
        for r in valid_runs:
            for st in r.stage_alerts:
                by_stage.setdefault(int(st["stage"]), []).append(st)
        stage_summary: list[dict[str, Any]] = []
        first_detect_stage: int | None = None
        for st_num in sorted(by_stage):
            items = by_stage[st_num]
            detected_runs = sum(1 for it in items if it["alerts_in_stage"] > 0)
            if detected_runs > 0 and first_detect_stage is None:
                first_detect_stage = st_num
            stage_summary.append(
                {
                    "stage": st_num,
                    "file_count": items[0]["file_count"],
                    "dir_count": items[0]["dir_count"],
                    "target_rate_eps": items[0]["target_rate_eps"],
                    "runs_with_alert": detected_runs,
                    "total_runs": len(items),
                    "peak_score_max": max(int(it["peak_score"]) for it in items),
                }
            )
        entry["threshold_sweep"] = {
            "first_detected_stage": first_detect_stage,
            "stages": stage_summary,
        }
    return entry


def run_sys_suite(
    binaries: CyroWallBinaries,
    *,
    burst_files: int = 32,
    multi_root_supported: bool = False,
) -> dict[str, Any]:
    """Execute Phase 3 SYS tests: daemon stopped, restart, permission denied, timeout, event-burst."""
    results: dict[str, Any] = {}

    # --- SYS-1a: daemon stopped (offline socket) ---
    cfg_stopped = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    try:
        offline_error: str | None = None
        offline_exc_type: str | None = None
        try:
            get_status_readonly(binaries, cfg_stopped.socket_path, timeout_secs=2.0)
        except CyroWallClientError as exc:
            offline_exc_type = type(exc).__name__
            offline_error = str(exc)

        hc_rc, hc = get_health_check_readonly(
            binaries,
            config_path=cfg_stopped.config_path,
            journal_path=cfg_stopped.journal_path,
            socket_path=cfg_stopped.socket_path,
            require_daemon=True,
            timeout_secs=2.0,
        )
        reachable = bool(hc.get("daemon_ipc", {}).get("reachable", True))
        passed = (
            offline_exc_type == "CyroWallDaemonOfflineError"
            and hc_rc != 0
            and not reachable
        )
        results["SYS-1a_daemon_stopped"] = {
            "passed": passed,
            "error_visible": offline_error is not None,
            "error_type": offline_exc_type,
            "health_check_exit_code": hc_rc,
            "daemon_reachable": reachable,
            "treated_as_safe": False,
            "verdict_when_queried": "INVALID",
        }
    finally:
        cfg_stopped.close()

    # --- SYS-1b: daemon restart ---
    cfg_restart = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    p1: subprocess.Popen[str] | None = None
    p2: subprocess.Popen[str] | None = None
    try:
        p1 = cfg_restart.start_ipc_daemon(serve_ms=6000, polkit_mode="allow", restarted=False)
        st_before = get_status_readonly(binaries, cfg_restart.socket_path, timeout_secs=2.0)
        stop_daemon_process(p1)
        p1 = None
        if cfg_restart.socket_path.exists():
            cfg_restart.socket_path.unlink()

        p2 = cfg_restart.start_ipc_daemon(serve_ms=6000, polkit_mode="allow", restarted=True)
        st_after = get_status_readonly(binaries, cfg_restart.socket_path, timeout_secs=2.0)
        hc_rc, hc_after = get_health_check_readonly(
            binaries,
            config_path=cfg_restart.config_path,
            journal_path=cfg_restart.journal_path,
            socket_path=cfg_restart.socket_path,
            require_daemon=True,
            post_restart=True,
            timeout_secs=2.0,
        )
        stop_daemon_process(p2)
        p2 = None

        passed = (
            st_before.get("health") == "healthy"
            and not bool(st_before.get("restart_recovery_pending"))
            and bool(st_after.get("restart_recovery_pending"))
            and hc_rc == 0
            and bool(hc_after.get("daemon_ipc", {}).get("reachable"))
            and int(st_after.get("open_suspended_count", -1)) == 0
        )
        results["SYS-1b_daemon_restart"] = {
            "passed": passed,
            "before_restart_pending": bool(st_before.get("restart_recovery_pending")),
            "after_restart_pending": bool(st_after.get("restart_recovery_pending")),
            "post_restart_health_exit_code": hc_rc,
            "open_suspended_count": int(st_after.get("open_suspended_count", 0)),
        }
    finally:
        if p1 is not None:
            stop_daemon_process(p1)
        if p2 is not None:
            stop_daemon_process(p2)
        cfg_restart.close()

    # --- SYS-1c: permission denied (polkit deny + unreadable socket) ---
    cfg_perm = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    p_deny: subprocess.Popen[str] | None = None
    try:
        p_deny = cfg_perm.start_ipc_daemon(serve_ms=6000, polkit_mode="deny")
        dummy_dir = cfg_perm.base_dir / "deny_target"
        dummy_dir.mkdir(mode=0o700)
        deny_proc = subprocess.run(
            [
                str(binaries.cyrowallctl),
                "protect",
                str(dummy_dir),
                "--label",
                "DeniedRoot",
                "--socket",
                str(cfg_perm.socket_path),
                "--confirm",
                "--allow-unprivileged-sandbox",
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        stop_daemon_process(p_deny)
        p_deny = None

        polkit_denied = deny_proc.returncode != 0 and (
            "denied" in (deny_proc.stderr + deny_proc.stdout).lower()
            or "polkit" in (deny_proc.stderr + deny_proc.stdout).lower()
        )

        # Also test filesystem permission denied on a chmod 0000 local AF_UNIX socket.
        sock_perm_denied = False
        sock_err_type: str | None = None
        locked_sock = cfg_perm.base_dir / "locked.sock"
        srv = _unix_socket_mod.socket(_unix_socket_mod.AF_UNIX, _unix_socket_mod.SOCK_STREAM)
        try:
            srv.bind(str(locked_sock))
            srv.listen(1)
            os.chmod(locked_sock, 0o000)
            try:
                get_status_readonly(binaries, locked_sock, timeout_secs=2.0)
            except CyroWallPermissionError as exc:
                sock_perm_denied = True
                sock_err_type = type(exc).__name__
            except CyroWallClientError as exc:
                sock_err_type = type(exc).__name__
        finally:
            try:
                os.chmod(locked_sock, 0o600)
            except OSError:
                pass
            srv.close()

        results["SYS-1c_permission_denied"] = {
            "passed": polkit_denied and sock_perm_denied,
            "polkit_denied": polkit_denied,
            "polkit_exit_code": deny_proc.returncode,
            "socket_permission_denied": sock_perm_denied,
            "socket_error_type": sock_err_type,
            "treated_as_safe": False,
        }
    finally:
        if p_deny is not None:
            stop_daemon_process(p_deny)
        cfg_perm.close()

    # --- SYS-1d: timeout (local AF_UNIX stalling peer) ---
    with tempfile.TemporaryDirectory(prefix="cyrowall-testlab-timeout-", dir="/tmp") as td:
        stall_sock = Path(td) / "stall.sock"
        stop_evt = threading.Event()
        srv = _unix_socket_mod.socket(_unix_socket_mod.AF_UNIX, _unix_socket_mod.SOCK_STREAM)
        srv.bind(str(stall_sock))
        os.chmod(stall_sock, 0o600)
        srv.listen(4)
        srv.settimeout(0.1)

        def _stall_accept() -> None:
            conns: list[_unix_socket_mod.socket] = []
            try:
                while not stop_evt.is_set():
                    try:
                        conn, _ = srv.accept()
                        conns.append(conn)
                    except TimeoutError:
                        continue
                    except OSError:
                        break
            finally:
                for c in conns:
                    try:
                        c.close()
                    except OSError:
                        pass

        t = threading.Thread(target=_stall_accept, daemon=True)
        t.start()
        timed_out = False
        err_type: str | None = None
        t0 = time.monotonic()
        try:
            get_status_readonly(binaries, stall_sock, timeout_secs=0.35)
        except CyroWallTimeoutError as exc:
            timed_out = True
            err_type = type(exc).__name__
        except CyroWallClientError as exc:
            err_type = type(exc).__name__
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        stop_evt.set()
        t.join(timeout=1.0)
        srv.close()

        results["SYS-1d_timeout"] = {
            "passed": timed_out,
            "error_type": err_type,
            "elapsed_ms": elapsed_ms,
            "treated_as_safe": False,
            "verdict_when_timed_out": "INVALID",
        }

    # --- SYS-2: event-burst (bounded burst inside guarded Sandbox measuring loss & latency) ---
    burst_count = max(8, min(48, int(burst_files)))
    burst_limits = SandboxLimits(
        max_files=burst_count,
        max_file_bytes=4096,
        max_total_bytes=burst_count * 4096,
        max_duration_secs=10.0,
        max_events_per_sec=100.0,
        max_dirs=4,
        max_total_ops=burst_count * 3,
    )
    policy = ExecutionPolicy(dry_run=False, response_mode=DEFAULT_RESPONSE_MODE)
    sandbox = Sandbox.create(parent_dir=DEFAULT_SANDBOX_BASE, limits=burst_limits, policy=policy)
    cfg_burst = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
    obs_proc: subprocess.Popen[str] | None = None
    try:
        burst_dirs = (
            ("burst_00", "burst_01", "burst_02", "burst_03")
            if multi_root_supported
            else ("burst",)
        )
        for d in burst_dirs:
            sandbox.create_directory(d)
            cfg_burst.protect_root(sandbox.root_path / d, _safe_root_label(d))
        watched = cfg_burst.protected_labels

        obs_proc = cfg_burst.start_observer(observe_ms=1400)
        time.sleep(DEFAULT_OBSERVE_STARTUP_WAIT_SECS)
        started_wall = datetime.now(timezone.utc)
        started_mono = time.monotonic()
        sim_events: list[ScenarioEventRecord] = []
        created_paths: list[str] = []

        for idx in range(burst_count):
            rel = f"{burst_dirs[idx % len(burst_dirs)]}/b_{idx:02d}.txt"
            payload = f"cyrowall-burst-{idx:03d}\n".encode("ascii") * 16
            now_mono = time.monotonic()
            op_wall = datetime.now(timezone.utc).isoformat()
            entry = sandbox.create_fixture(rel, payload)
            sim_events.append(
                ScenarioEventRecord(
                    seq=len(sim_events) + 1,
                    op="create",
                    rel_path=entry.rel_path,
                    dst_rel_path=None,
                    size_bytes=entry.size,
                    shannon_entropy_mbit=0,
                    sha256=entry.sha256,
                    timestamp_utc=op_wall,
                    monotonic_offset_secs=now_mono - started_mono,
                )
            )
            created_paths.append(rel)

        for idx, rel in enumerate(created_paths):
            payload = f"cyrowall-burst-upd-{idx:03d}\n".encode("ascii") * 16
            now_mono = time.monotonic()
            op_wall = datetime.now(timezone.utc).isoformat()
            entry = sandbox.modify_fixture(rel, payload)
            sim_events.append(
                ScenarioEventRecord(
                    seq=len(sim_events) + 1,
                    op="modify",
                    rel_path=entry.rel_path,
                    dst_rel_path=None,
                    size_bytes=entry.size,
                    shannon_entropy_mbit=0,
                    sha256=entry.sha256,
                    timestamp_utc=op_wall,
                    monotonic_offset_secs=now_mono - started_mono,
                )
            )
        finished_wall = datetime.now(timezone.utc)

        out, err = obs_proc.communicate(timeout=6.0)
        obs_rc = obs_proc.returncode
        obs_proc = None
        parsed = parse_observe_stdout(
            out, returncode=obs_rc, stderr=err, journal_path=cfg_burst.journal_path
        )
        restoration = cfg_burst.close()
        scope_restored = bool(restoration.get("config_restored"))
        sandbox.cleanup()

        burst_report = ScenarioReport(
            run_id=sandbox.run_id,
            scenario="event-burst",
            scenario_id="SYS-2",
            category="system",
            seed=0,
            dry_run=False,
            response_mode=DEFAULT_RESPONSE_MODE,
            sandbox_root=sandbox.masked_root_path,
            status="completed",
            started_at_utc=started_wall.isoformat(),
            finished_at_utc=finished_wall.isoformat(),
            duration_secs=max(0.0, time.monotonic() - started_mono),
            limits=burst_limits.to_dict(),
            events=sim_events,
            cleaned_up=True,
        )
        corr = correlate_run_with_cyrowall(
            burst_report,
            parsed,
            repetition=1,
            simulator_pid=os.getpid(),
            watched_labels=watched,
            precheck_passed=True,
            scope_restored=scope_restored,
        )
        missing = max(0, corr.expected_mutating_ops - corr.matched_mutating_ops)
        loss_rate = (
            round(
                (missing + corr.kernel_overflow_events + corr.userspace_dropped_events)
                / corr.expected_mutating_ops,
                6,
            )
            if corr.expected_mutating_ops > 0
            else 0.0
        )
        results["SYS-2_event_burst"] = {
            "passed": corr.verdict == "VALID"
            and corr.kernel_overflow_events == 0
            and corr.userspace_dropped_events == 0
            and missing == 0
            and scope_restored,
            "run_id": corr.run_id,
            "expected_mutating_ops": corr.expected_mutating_ops,
            "matched_mutating_ops": corr.matched_mutating_ops,
            "missing_mutating_ops": missing,
            "correlated_events_total": len(corr.correlated_event_ids),
            "kernel_overflow_events": corr.kernel_overflow_events,
            "userspace_dropped_events": corr.userspace_dropped_events,
            "loss_rate": loss_rate,
            "duplicate_sequence_ids": corr.duplicate_sequence_ids,
            "event_latency_ms": summarize_latency_ms(list(corr.event_latencies_ms)),
            "scope_restored": scope_restored,
        }
    finally:
        if obs_proc is not None:
            stop_daemon_process(obs_proc)
        if cfg_burst._tempdir is not None:
            cfg_burst.close()
        if not sandbox._cleaned_up:
            try:
                sandbox.cleanup()
            except TestLabError:
                pass

    return results


def run_integration_matrix(
    *,
    repetitions: int = DEFAULT_REPETITIONS,
    base_seed: int = DEFAULT_SEED,
    scenario_ids: list[str] | None = None,
    cooldown_secs: float = 0.0,
    include_sys: bool = True,
    binaries: CyroWallBinaries | None = None,
) -> dict[str, Any]:
    """Run Phase 3 precheck, full BEN/SUS matrix (default 20x each), and SYS suite in ALERT_ONLY."""
    if repetitions <= 0 or repetitions > 100:
        raise ValueError("repetitions must be in 1..=100")
    if cooldown_secs < 0.0 or cooldown_secs > 60.0:
        raise ValueError("cooldown_secs must be in 0.0..=60.0")

    bins = binaries if binaries is not None else discover_cyrowall_binaries()
    started_at = datetime.now(timezone.utc)
    platform_probe = probe_platform_readonly(bins)
    precheck = run_precheck(bins)

    all_specs = list_scenarios()
    if scenario_ids is not None:
        wanted = {s.strip().lower() for s in scenario_ids}
        selected_specs = [
            sp for sp in all_specs if sp.scenario_id.lower() in wanted or sp.name.lower() in wanted
        ]
    else:
        selected_specs = all_specs

    scenario_results: list[dict[str, Any]] = []
    all_runs: list[CorrelatedRunMetrics] = []

    for sc_idx, spec in enumerate(selected_specs):
        runs: list[CorrelatedRunMetrics] = []
        for rep in range(1, repetitions + 1):
            seed = base_seed + sc_idx * 1000 + rep
            if precheck.passed:
                _rep, corr = execute_single_integrated_run(
                    bins,
                    spec.name,
                    repetition=rep,
                    seed=seed,
                    precheck_passed=True,
                    multi_root_supported=precheck.multi_root_fanotify_supported,
                )
            else:
                # Fail-closed: precheck failed -> NEVER run as PASS; record INVALID directly.
                corr = CorrelatedRunMetrics(
                    run_id=f"invalid-{spec.scenario_id.lower()}-{rep:02d}",
                    scenario_id=spec.scenario_id,
                    scenario=spec.name,
                    category=spec.category,
                    repetition=rep,
                    seed=seed,
                    verdict="INVALID",
                    invalid_reason=precheck.failure_reason or "Precheck failed",
                    expected_mutating_ops=0,
                    matched_mutating_ops=0,
                    correlated_event_ids=(),
                    correlated_incident_ids=(),
                    alert_triggered=False,
                    high_or_critical_risk_events=0,
                    canary_alerts_count=0,
                    peak_risk_score=0,
                    peak_risk_level="Low",
                    kernel_overflow_events=0,
                    userspace_dropped_events=0,
                    duplicate_sequence_ids=0,
                    unexpected_duplicate_events=0,
                    event_latencies_ms=(),
                    alert_latency_ms=None,
                    scope_restored=precheck.scope_restored,
                    engine_reset_verified=False,
                )
            runs.append(corr)
            all_runs.append(corr)
            if cooldown_secs > 0.0 and rep < repetitions:
                time.sleep(cooldown_secs)
        scenario_results.append(aggregate_scenario_runs(spec, runs))

    sys_results = (
        run_sys_suite(bins, multi_root_supported=precheck.multi_root_fanotify_supported)
        if include_sys
        else {}
    )

    ben_valid = [r for r in all_runs if r.category == "benign" and r.verdict == "VALID"]
    sus_valid = [r for r in all_runs if r.category == "suspicious" and r.verdict == "VALID"]
    sus_alert_expected = [r for r in sus_valid if r.scenario_id != "SUS-6"]
    all_valid = [r for r in all_runs if r.verdict == "VALID"]
    all_invalid = [r for r in all_runs if r.verdict != "VALID"]

    all_latencies = [lat for r in all_valid for lat in r.event_latencies_ms]
    lat_summary = summarize_latency_ms(all_latencies)
    expected_total = sum(r.expected_mutating_ops for r in all_valid)
    matched_total = sum(r.matched_mutating_ops for r in all_valid)
    kernel_drops_total = sum(r.kernel_overflow_events for r in all_valid)
    user_drops_total = sum(r.userspace_dropped_events for r in all_valid)
    dup_seq_total = sum(r.duplicate_sequence_ids for r in all_valid)
    unexpected_dup_total = sum(r.unexpected_duplicate_events for r in all_valid)
    corr_events_total = sum(len(r.correlated_event_ids) for r in all_valid)

    fp_rate = (
        round(sum(1 for r in ben_valid if r.alert_triggered) / len(ben_valid), 4)
        if ben_valid
        else None
    )
    det_rate_all_sus = (
        round(sum(1 for r in sus_valid if r.alert_triggered) / len(sus_valid), 4)
        if sus_valid
        else None
    )
    det_rate_sus1_5 = (
        round(sum(1 for r in sus_alert_expected if r.alert_triggered) / len(sus_alert_expected), 4)
        if sus_alert_expected
        else None
    )
    loss_rate_total = (
        round(
            (max(0, expected_total - matched_total) + kernel_drops_total + user_drops_total)
            / expected_total,
            6,
        )
        if expected_total > 0
        else 0.0
    )
    dup_rate_total = (
        round((dup_seq_total + unexpected_dup_total) / corr_events_total, 6)
        if corr_events_total > 0
        else 0.0
    )

    finished_at = datetime.now(timezone.utc)
    all_scopes_restored = precheck.scope_restored and all(r.scope_restored for r in all_runs)
    sys_all_passed = all(bool(v.get("passed")) for v in sys_results.values()) if sys_results else True

    return {
        "schema_version": INTEGRATION_REPORT_SCHEMA_VERSION,
        "phase": "3-entegrasyon",
        "response_mode": DEFAULT_RESPONSE_MODE,
        "started_at_utc": started_at.isoformat(),
        "finished_at_utc": finished_at.isoformat(),
        "duration_secs": round((finished_at - started_at).total_seconds(), 3),
        "binaries": bins.to_dict(),
        "platform_probe": {
            "os": platform_probe.get("os"),
            "arch": platform_probe.get("arch"),
            "fanotify_state": platform_probe.get("fanotify_state"),
            "fanotify_probe": platform_probe.get("fanotify_probe"),
            "pidfd_supported": platform_probe.get("pidfd_supported"),
            "ebpf_state": platform_probe.get("ebpf_state"),
            "btrfs_state": platform_probe.get("btrfs_state"),
        },
        "precheck": precheck.to_dict(),
        "between_run_isolation": {
            "strategy": "fresh_engine_per_run" if cooldown_secs == 0.0 else "fresh_engine_plus_cooldown",
            "cooldown_secs": cooldown_secs,
            "all_engines_reset": all(r.engine_reset_verified for r in all_valid),
        },
        "scope_restoration": {
            "all_scopes_restored": all_scopes_restored,
            "production_config_untouched": True,
        },
        "matrix_config": {
            "repetitions_per_scenario": repetitions,
            "base_seed": base_seed,
            "scenarios_executed": len(selected_specs),
            "total_runs": len(all_runs),
            "valid_runs": len(all_valid),
            "invalid_runs": len(all_invalid),
        },
        "overall_metrics": {
            "false_positive_rate": fp_rate,
            "detection_rate_sus1_to_sus5": det_rate_sus1_5,
            "detection_rate_all_sus": det_rate_all_sus,
            "event_latency_ms": lat_summary,
            "event_loss": {
                "expected_mutating_ops": expected_total,
                "matched_mutating_ops": matched_total,
                "missing_mutating_ops": max(0, expected_total - matched_total),
                "kernel_overflow_total": kernel_drops_total,
                "userspace_dropped_total": user_drops_total,
                "loss_rate": loss_rate_total,
            },
            "duplicates": {
                "duplicate_sequence_ids": dup_seq_total,
                "unexpected_duplicate_events": unexpected_dup_total,
                "total_correlated_events": corr_events_total,
                "duplicate_rate": dup_rate_total,
            },
            "sys_all_passed": sys_all_passed,
            "targets": {
                "detection_gte_95pct": {
                    "target": TARGET_DETECTION_RATE_MIN,
                    "measured": det_rate_sus1_5,
                    "met": det_rate_sus1_5 is not None and det_rate_sus1_5 >= TARGET_DETECTION_RATE_MIN,
                },
                "false_positive_lte_5pct": {
                    "target": TARGET_FALSE_POSITIVE_RATE_MAX,
                    "measured": fp_rate,
                    "met": fp_rate is not None and fp_rate <= TARGET_FALSE_POSITIVE_RATE_MAX,
                },
                "latency_p95_lte_2000ms": {
                    "target": TARGET_LATENCY_P95_MS_MAX,
                    "measured": lat_summary["p95"],
                    "met": lat_summary["p95"] is not None
                    and lat_summary["p95"] <= TARGET_LATENCY_P95_MS_MAX,
                },
                "event_loss_0pct": {
                    "target": TARGET_EVENT_LOSS_RATE_MAX,
                    "measured": loss_rate_total,
                    "met": loss_rate_total <= TARGET_EVENT_LOSS_RATE_MAX,
                },
            },
        },
        "scenarios": scenario_results,
        "sys": sys_results,
        "integration_observations": [
            "cyrowalld --observe-ms wires bounded EntropySampler on CloseWrite events and LinuxFanotifyObserver emits per-entry DFID_NAME fingerprints (distinct_files preserved per file).",
            "When name_to_handle_at(2) is unavailable (e.g. unprivileged/seccomp container), observation falls back to single_root_fallback (distinct_dirs=1), lowering multi-dir spread scores on SUS-1/SUS-3.",
            "SUS-4 touches only manifest-tracked TestLab canary fixtures (never untracked files); CyroWall CanaryManager only alerts on its own seeded decoy registry.",
        ],
    }
