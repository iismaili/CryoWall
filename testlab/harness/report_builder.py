"""Phase 5 JSON + Markdown report builder and live CPU/RAM/IO (idle vs test) profiler.

Collects:
- Live CyroWall daemon resource telemetry (`cyrowalld`) during idle baseline vs active
  simulator test window from Linux `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/io`.
- CyroWall git commit, branch, binary versions, and platform probe metadata.
- VM / host environment details (`probe_vm_environment()`, kernel, OS release, CPU count).
- Aggregated Phase 3/4/5 metrics and an explicit, unredacted-of-failures `failures` section.
- Strict path masking (`mask_path`) across every JSON and Markdown output field.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Sequence

from ..errors import TestLabError, mask_path
from ..limits import DEFAULT_RESPONSE_MODE, ExecutionPolicy, SandboxLimits
from ..sandbox import DEFAULT_SANDBOX_BASE, Sandbox
from ..scenarios import ScenarioOptions, run_scenario
from .cyrowall_client import (
    CyroWallBinaries,
    SandboxCyroWallConfig,
    discover_cyrowall_binaries,
    stop_daemon_process,
)
from .process_identity import probe_vm_environment

PHASE5_REPORT_SCHEMA_VERSION: Final[int] = 1
_CLK_TCK: Final[int] = int(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100
_EMBEDDED_HOME_RE: Final[re.Pattern[str]] = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")


@dataclass(frozen=True)
class ProcSample:
    """Point-in-time Linux `/proc/<pid>` resource snapshot."""

    monotonic_secs: float
    cpu_total_secs: float
    rss_kib: int
    hwm_kib: int
    rchar_bytes: int | None
    wchar_bytes: int | None
    read_bytes: int | None
    write_bytes: int | None
    syscr: int | None
    syscw: int | None


@dataclass(frozen=True)
class ResourceWindowSummary:
    """Measured CPU, RAM, and I/O deltas over one observation window."""

    window_name: str
    duration_secs: float
    samples_collected: int
    cpu_percent: float
    cpu_time_delta_secs: float
    rss_avg_mib: float
    rss_peak_mib: float
    hwm_peak_mib: float
    io_rchar_kib_delta: float | None
    io_wchar_kib_delta: float | None
    io_read_bytes_kib_delta: float | None
    io_write_bytes_kib_delta: float | None
    io_syscr_delta: int | None
    io_syscw_delta: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_name": self.window_name,
            "duration_secs": round(self.duration_secs, 4),
            "samples_collected": self.samples_collected,
            "cpu_percent": round(self.cpu_percent, 3),
            "cpu_time_delta_secs": round(self.cpu_time_delta_secs, 6),
            "rss_avg_mib": round(self.rss_avg_mib, 3),
            "rss_peak_mib": round(self.rss_peak_mib, 3),
            "hwm_peak_mib": round(self.hwm_peak_mib, 3),
            "io_rchar_kib_delta": (
                round(self.io_rchar_kib_delta, 3) if self.io_rchar_kib_delta is not None else None
            ),
            "io_wchar_kib_delta": (
                round(self.io_wchar_kib_delta, 3) if self.io_wchar_kib_delta is not None else None
            ),
            "io_read_bytes_kib_delta": (
                round(self.io_read_bytes_kib_delta, 3)
                if self.io_read_bytes_kib_delta is not None
                else None
            ),
            "io_write_bytes_kib_delta": (
                round(self.io_write_bytes_kib_delta, 3)
                if self.io_write_bytes_kib_delta is not None
                else None
            ),
            "io_syscr_delta": self.io_syscr_delta,
            "io_syscw_delta": self.io_syscw_delta,
        }


def sample_proc_resources(pid: int) -> ProcSample | None:
    """Read Linux `/proc/<pid>/{stat,status,io}` for a live process without side effects."""
    proc_dir = Path(f"/proc/{int(pid)}")
    try:
        stat_text = (proc_dir / "stat").read_text(encoding="utf-8", errors="replace")
        status_text = (proc_dir / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    rparen = stat_text.rfind(")")
    if rparen < 0:
        return None
    fields = stat_text[rparen + 2 :].split()
    if len(fields) < 15:
        return None
    try:
        utime_ticks = int(fields[11])
        stime_ticks = int(fields[12])
    except ValueError:
        return None
    cpu_secs = (utime_ticks + stime_ticks) / float(_CLK_TCK)

    rss_kib = 0
    hwm_kib = 0
    for line in status_text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss_kib = int(parts[1])
        elif line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                hwm_kib = int(parts[1])

    rchar: int | None = None
    wchar: int | None = None
    read_bytes: int | None = None
    write_bytes: int | None = None
    syscr: int | None = None
    syscw: int | None = None
    try:
        io_text = (proc_dir / "io").read_text(encoding="utf-8", errors="replace")
        for line in io_text.splitlines():
            key, _, val = line.partition(":")
            v = val.strip()
            if not v.isdigit():
                continue
            iv = int(v)
            if key == "rchar":
                rchar = iv
            elif key == "wchar":
                wchar = iv
            elif key == "read_bytes":
                read_bytes = iv
            elif key == "write_bytes":
                write_bytes = iv
            elif key == "syscr":
                syscr = iv
            elif key == "syscw":
                syscw = iv
    except OSError:
        pass

    return ProcSample(
        monotonic_secs=time.monotonic(),
        cpu_total_secs=cpu_secs,
        rss_kib=rss_kib,
        hwm_kib=hwm_kib,
        rchar_bytes=rchar,
        wchar_bytes=wchar,
        read_bytes=read_bytes,
        write_bytes=write_bytes,
        syscr=syscr,
        syscw=syscw,
    )


def summarize_proc_samples(
    window_name: str, samples: Sequence[ProcSample]
) -> ResourceWindowSummary:
    """Aggregate a sequence of `/proc/<pid>` samples into CPU%, RAM MiB, and IO deltas."""
    if not samples:
        return ResourceWindowSummary(
            window_name=window_name,
            duration_secs=0.0,
            samples_collected=0,
            cpu_percent=0.0,
            cpu_time_delta_secs=0.0,
            rss_avg_mib=0.0,
            rss_peak_mib=0.0,
            hwm_peak_mib=0.0,
            io_rchar_kib_delta=None,
            io_wchar_kib_delta=None,
            io_read_bytes_kib_delta=None,
            io_write_bytes_kib_delta=None,
            io_syscr_delta=None,
            io_syscw_delta=None,
        )

    first = samples[0]
    last = samples[-1]
    elapsed = max(0.0, last.monotonic_secs - first.monotonic_secs)
    cpu_delta = max(0.0, last.cpu_total_secs - first.cpu_total_secs)
    cpu_pct = (cpu_delta / elapsed * 100.0) if elapsed > 0.0 else 0.0

    rss_vals = [s.rss_kib for s in samples]
    hwm_vals = [s.hwm_kib for s in samples]

    def _opt_kib_delta(a: int | None, b: int | None) -> float | None:
        if a is None or b is None:
            return None
        return max(0, b - a) / 1024.0

    def _opt_int_delta(a: int | None, b: int | None) -> int | None:
        if a is None or b is None:
            return None
        return max(0, b - a)

    return ResourceWindowSummary(
        window_name=window_name,
        duration_secs=elapsed,
        samples_collected=len(samples),
        cpu_percent=cpu_pct,
        cpu_time_delta_secs=cpu_delta,
        rss_avg_mib=(sum(rss_vals) / len(rss_vals)) / 1024.0,
        rss_peak_mib=max(rss_vals) / 1024.0,
        hwm_peak_mib=max(hwm_vals) / 1024.0,
        io_rchar_kib_delta=_opt_kib_delta(first.rchar_bytes, last.rchar_bytes),
        io_wchar_kib_delta=_opt_kib_delta(first.wchar_bytes, last.wchar_bytes),
        io_read_bytes_kib_delta=_opt_kib_delta(first.read_bytes, last.read_bytes),
        io_write_bytes_kib_delta=_opt_kib_delta(first.write_bytes, last.write_bytes),
        io_syscr_delta=_opt_int_delta(first.syscr, last.syscr),
        io_syscw_delta=_opt_int_delta(first.syscw, last.syscw),
    )


def measure_idle_vs_test_resources(
    binaries: CyroWallBinaries | None = None,
    *,
    idle_duration_secs: float = 0.6,
    sample_interval_secs: float = 0.05,
    scenario: str = "SUS-5",
    seed: int = 1337,
) -> dict[str, Any]:
    """Measure live `cyrowalld` CPU/RAM/IO during an idle baseline window vs active test window.

    Runs strictly in an isolated `/tmp` ALERT_ONLY sandbox and restores scope on exit.
    """
    bins = binaries if binaries is not None else discover_cyrowall_binaries()
    idle_ms = max(200, int(idle_duration_secs * 1000))
    observe_ms = idle_ms + 1600

    cfg = SandboxCyroWallConfig.create(bins, canary_enabled=False)
    policy = ExecutionPolicy(dry_run=False, response_mode=DEFAULT_RESPONSE_MODE)
    limits = SandboxLimits(
        max_files=32,
        max_file_bytes=256 * 1024,
        max_total_bytes=4 * 1024 * 1024,
        max_duration_secs=10.0,
        max_events_per_sec=100.0,
        max_dirs=16,
        max_total_ops=256,
    )
    sandbox = Sandbox.create(parent_dir=DEFAULT_SANDBOX_BASE, limits=limits, policy=policy)
    obs_proc: subprocess.Popen[str] | None = None
    idle_samples: list[ProcSample] = []
    test_samples: list[ProcSample] = []
    scope_restored = False
    scenario_events = 0

    try:
        sandbox.create_directory("work")
        cfg.protect_root(sandbox.root_path / "work", "Sandbox_work")
        obs_proc = cfg.start_observer(observe_ms=observe_ms)
        time.sleep(0.15)

        # 1. Idle baseline window: daemon running, zero simulator workload.
        idle_end = time.monotonic() + idle_duration_secs
        while time.monotonic() < idle_end:
            s = sample_proc_resources(obs_proc.pid)
            if s is not None:
                idle_samples.append(s)
            time.sleep(sample_interval_secs)

        # 2. Active test window: run harmless TestLab scenario inside watched directory.
        s_before = sample_proc_resources(obs_proc.pid)
        if s_before is not None:
            test_samples.append(s_before)

        def _sample_hook(*_args: Any) -> None:
            s_mid = sample_proc_resources(obs_proc.pid)
            if s_mid is not None:
                test_samples.append(s_mid)

        from ..prng import DeterministicPrng

        prng = DeterministicPrng(seed)
        created_rel: list[str] = []
        for idx in range(12):
            rel = f"work/sample_{idx:02d}.txt"
            sandbox.create_fixture(rel, prng.benign_text_bytes(8192, label=f"idle-vs-test-{idx}"))
            created_rel.append(rel)
            scenario_events += 1
            if idx % 3 == 0:
                _sample_hook()
        for idx, rel in enumerate(created_rel):
            sandbox.modify_fixture(rel, prng.high_entropy_bytes(8192))
            scenario_events += 1
            sandbox.rename_fixture(rel, rel + ".simulated")
            scenario_events += 1
            if idx % 3 == 0:
                _sample_hook()

        drain_end = time.monotonic() + 0.25
        while time.monotonic() < drain_end:
            s_after = sample_proc_resources(obs_proc.pid)
            if s_after is not None:
                test_samples.append(s_after)
            time.sleep(sample_interval_secs)

        obs_proc.communicate(timeout=max(5.0, observe_ms / 1000.0 + 3.0))
        obs_proc = None
    finally:
        if obs_proc is not None:
            stop_daemon_process(obs_proc)
        restoration = cfg.close()
        scope_restored = bool(restoration.get("config_restored"))
        try:
            sandbox.cleanup()
        except TestLabError:
            pass

    idle_summary = summarize_proc_samples("idle", idle_samples)
    test_summary = summarize_proc_samples("test", test_samples)

    return {
        "target_process": "cyrowalld",
        "workload": f"{scenario}_watched_sandbox",
        "workload_ops": scenario_events,
        "scope_restored": scope_restored,
        "idle": idle_summary.to_dict(),
        "test": test_summary.to_dict(),
        "delta": {
            "cpu_percent_delta": round(test_summary.cpu_percent - idle_summary.cpu_percent, 3),
            "rss_peak_mib_delta": round(test_summary.rss_peak_mib - idle_summary.rss_peak_mib, 3),
            "io_rchar_kib_delta": (
                round(test_summary.io_rchar_kib_delta - idle_summary.io_rchar_kib_delta, 3)
                if test_summary.io_rchar_kib_delta is not None
                and idle_summary.io_rchar_kib_delta is not None
                else None
            ),
            "io_wchar_kib_delta": (
                round(test_summary.io_wchar_kib_delta - idle_summary.io_wchar_kib_delta, 3)
                if test_summary.io_wchar_kib_delta is not None
                and idle_summary.io_wchar_kib_delta is not None
                else None
            ),
        },
    }


def collect_cyrowall_commit_info(repo_root: Path | None = None) -> dict[str, Any]:
    """Read CyroWall git commit hash, short hash, branch, and clean/dirty posture."""
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    git_bin = "/usr/bin/git" if os.path.isfile("/usr/bin/git") else "/bin/git"
    info: dict[str, Any] = {
        "commit": "unknown",
        "commit_short": "unknown",
        "branch": "unknown",
        "dirty": None,
        "repo_root_masked": mask_path(root),
    }
    if not (os.path.isfile(git_bin) and os.access(git_bin, os.X_OK)):
        return info

    def _git(*args: str) -> str | None:
        try:
            proc = subprocess.run(
                [git_bin, "-C", str(root), *args],
                shell=False,
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            return proc.stdout.strip() if proc.returncode == 0 else None
        except (OSError, subprocess.SubprocessError):
            return None

    commit = _git("rev-parse", "HEAD")
    short = _git("rev-parse", "--short", "HEAD")
    branch = _git("rev-parse", "--abbrev-ref", "HEAD")
    status_porcelain = _git("status", "--porcelain", "--untracked-files=no")
    if commit:
        info["commit"] = commit
    if short:
        info["commit_short"] = short
    if branch:
        info["branch"] = branch
    if status_porcelain is not None:
        info["dirty"] = bool(status_porcelain.strip())
    return info


def collect_vm_and_host_info(phase4_report: dict[str, Any] | None = None) -> dict[str, Any]:
    """Collect current host/VM virtualization metadata plus Phase 4 disposable VM details."""
    vm_env = probe_vm_environment()
    os_pretty = platform.platform()
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                os_pretty = line.split("=", 1)[1].strip().strip('"')
                break
    except OSError:
        pass

    info: dict[str, Any] = {
        "current_environment": {
            **vm_env.to_dict(),
            "os": os_pretty,
            "kernel": platform.release(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count() or 1,
            "python_version": platform.python_version(),
        },
        "phase4_disposable_vm": None,
    }
    if isinstance(phase4_report, dict):
        p4_vm = phase4_report.get("vm_environment")
        if isinstance(p4_vm, dict):
            info["phase4_disposable_vm"] = {
                **p4_vm,
                "vm_snapshot_ref": phase4_report.get("vm_snapshot_ref"),
                "isolation_mode": phase4_report.get("isolation_mode"),
                "verdict": phase4_report.get("verdict"),
            }
    return info


def _mask_text(text: str) -> str:
    """Mask both standalone and embedded user home paths in strings."""
    masked = mask_path(text)
    return _EMBEDDED_HOME_RE.sub(
        lambda m: "/home/<user>" if m.group(0).startswith("/home/") else "/Users/<user>",
        masked,
    )


def _mask_recursive(obj: Any) -> Any:
    """Recursively mask any user-home paths in strings inside a JSON-serializable structure."""
    if isinstance(obj, str):
        return _mask_text(obj)
    if isinstance(obj, dict):
        return {str(k): _mask_recursive(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_recursive(item) for item in obj]
    if isinstance(obj, tuple):
        return [_mask_recursive(item) for item in obj]
    return obj


def extract_failures(
    *,
    phase3_report: dict[str, Any] | None = None,
    phase4_report: dict[str, Any] | None = None,
    recovery_report: dict[str, Any] | None = None,
    gui_report: dict[str, Any] | None = None,
    packaging_report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Collect every unmet target, failed/invalid run, or failing verification honestly."""
    failures: list[dict[str, Any]] = []

    if isinstance(phase3_report, dict):
        precheck = phase3_report.get("precheck", {})
        if not precheck.get("passed", False):
            failures.append(
                {
                    "source": "phase3.precheck",
                    "severity": "critical",
                    "item": "precheck",
                    "reason": precheck.get("failure_reason") or "Precheck did not pass",
                }
            )
        targets = phase3_report.get("overall_metrics", {}).get("targets", {})
        for t_name, t_data in targets.items():
            if isinstance(t_data, dict) and not t_data.get("met", False):
                failures.append(
                    {
                        "source": "phase3.targets",
                        "severity": "high",
                        "item": t_name,
                        "target": t_data.get("target"),
                        "measured": t_data.get("measured"),
                        "reason": f"Target {t_name} not met (measured={t_data.get('measured')}, target={t_data.get('target')})",
                    }
                )
        for sc in phase3_report.get("scenarios", []):
            if not isinstance(sc, dict):
                continue
            sid = sc.get("scenario_id", "unknown")
            inv = int(sc.get("invalid_runs", 0))
            if inv > 0:
                failures.append(
                    {
                        "source": "phase3.scenarios",
                        "severity": "high",
                        "item": sid,
                        "reason": f"{inv} invalid run(s) in {sid}",
                    }
                )
            cat = sc.get("category")
            alert_rate = sc.get("alert_rate")
            if cat == "suspicious" and sid != "SUS-6" and alert_rate is not None and alert_rate < 0.95:
                failures.append(
                    {
                        "source": "phase3.scenarios",
                        "severity": "high",
                        "item": sid,
                        "measured": alert_rate,
                        "target": 0.95,
                        "reason": f"{sid} detection alert_rate={alert_rate} below 0.95 target",
                    }
                )
            if cat == "benign" and alert_rate is not None and alert_rate > 0.05:
                failures.append(
                    {
                        "source": "phase3.scenarios",
                        "severity": "high",
                        "item": sid,
                        "measured": alert_rate,
                        "target": 0.05,
                        "reason": f"{sid} false positive alert_rate={alert_rate} above 0.05 target",
                    }
                )
        for sys_name, sys_item in (phase3_report.get("sys") or {}).items():
            if isinstance(sys_item, dict) and not sys_item.get("passed", False):
                failures.append(
                    {
                        "source": "phase3.sys",
                        "severity": "high",
                        "item": sys_name,
                        "reason": f"SYS case {sys_name} failed",
                    }
                )

    if isinstance(phase4_report, dict):
        if phase4_report.get("verdict") != "PASS":
            failures.append(
                {
                    "source": "phase4.process_intervention",
                    "severity": "high",
                    "item": "child_process_intervention",
                    "reason": phase4_report.get("abort_or_fail_reason")
                    or f"Phase 4 verdict={phase4_report.get('verdict')}",
                }
            )

    for src, rep in (
        ("phase5.recovery", recovery_report),
        ("phase5.gui", gui_report),
        ("phase5.packaging", packaging_report),
    ):
        if isinstance(rep, dict) and not rep.get("passed", False):
            failures.append(
                {
                    "source": src,
                    "severity": "high",
                    "item": rep.get("name", src),
                    "reason": rep.get("error") or "; ".join(rep.get("errors", [])) or "Check failed",
                }
            )

    return failures


def build_phase5_report(
    *,
    phase3_report: dict[str, Any] | None = None,
    phase4_report: dict[str, Any] | None = None,
    resource_profile: dict[str, Any] | None = None,
    recovery_report: dict[str, Any] | None = None,
    gui_report: dict[str, Any] | None = None,
    packaging_report: dict[str, Any] | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Assemble the unified Phase 5 JSON report with strict path masking."""
    commit_info = collect_cyrowall_commit_info(repo_root=repo_root)
    vm_info = collect_vm_and_host_info(phase4_report=phase4_report)
    failures = extract_failures(
        phase3_report=phase3_report,
        phase4_report=phase4_report,
        recovery_report=recovery_report,
        gui_report=gui_report,
        packaging_report=packaging_report,
    )

    metrics_summary: dict[str, Any] = {}
    if isinstance(phase3_report, dict):
        metrics_summary["phase3"] = {
            "response_mode": phase3_report.get("response_mode"),
            "duration_secs": phase3_report.get("duration_secs"),
            "matrix_config": phase3_report.get("matrix_config"),
            "precheck_passed": phase3_report.get("precheck", {}).get("passed"),
            "observation_layout": phase3_report.get("precheck", {}).get("observation_layout"),
            "overall_metrics": phase3_report.get("overall_metrics"),
            "scope_restoration": phase3_report.get("scope_restoration"),
            "integration_observations": phase3_report.get("integration_observations", []),
        }
    if isinstance(phase4_report, dict):
        metrics_summary["phase4"] = {
            "verdict": phase4_report.get("verdict"),
            "attempts": phase4_report.get("attempts"),
            "auto_retry_enabled": phase4_report.get("auto_retry_enabled"),
            "isolation_mode": phase4_report.get("isolation_mode"),
            "pidfd_used": phase4_report.get("pidfd_used"),
            "suspended_observed": phase4_report.get("suspended_observed"),
            "service_api_verified": phase4_report.get("service_api_verified"),
            "collateral_parent_stopped": (
                phase4_report.get("watchdog_report", {}).get("collateral_parent_stopped")
            ),
        }

    report = {
        "schema_version": PHASE5_REPORT_SCHEMA_VERSION,
        "phase": "5-rapor-ci",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "cyrowall_commit": commit_info,
        "vm_info": vm_info,
        "metrics": metrics_summary,
        "resource_profile": resource_profile,
        "recovery": recovery_report,
        "gui": gui_report,
        "packaging": packaging_report,
        "failures_count": len(failures),
        "failures": failures,
    }
    return _mask_recursive(report)


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise, human-readable Markdown report from the Phase 5 JSON structure."""
    commit = report.get("cyrowall_commit") or {}
    vm_info = report.get("vm_info") or {}
    cur_env = vm_info.get("current_environment") or {}
    p4_vm = vm_info.get("phase4_disposable_vm")
    metrics = report.get("metrics") or {}
    p3 = metrics.get("phase3") or {}
    p4 = metrics.get("phase4") or {}
    res = report.get("resource_profile") or {}
    recovery = report.get("recovery")
    gui = report.get("gui")
    packaging = report.get("packaging")
    failures = report.get("failures") or []

    lines: list[str] = [
        "# CyroWall TestLab — Rapor (Faz 5)",
        "",
        f"- **Üretim zamanı (UTC):** `{report.get('generated_at_utc', 'unknown')}`",
        f"- **CyroWall Commit:** `{commit.get('commit_short', 'unknown')}` (`{commit.get('commit', 'unknown')}`, branch=`{commit.get('branch', 'unknown')}`, dirty=`{commit.get('dirty')}`)",
        "",
        "## 1. Ortam / VM Bilgisi",
        "",
        f"- **Rapor ortamı:** OS=`{cur_env.get('os')}`, Kernel=`{cur_env.get('kernel')}`, Arch=`{cur_env.get('arch')}`, CPU=`{cur_env.get('cpu_count')}`",
        f"- **Sanallaştırma:** is_vm=`{cur_env.get('is_vm')}`, is_container=`{cur_env.get('is_container')}`, virt_type=`{cur_env.get('virt_type')}` (`{cur_env.get('detection_source')}`)",
    ]
    if isinstance(p4_vm, dict):
        lines.append(
            f"- **Faz 4 Disposable VM:** virt_type=`{p4_vm.get('virt_type')}`, dmi=`{p4_vm.get('dmi_hint')}`, snapshot=`{p4_vm.get('vm_snapshot_ref')}`, isolation=`{p4_vm.get('isolation_mode')}`, verdict=`{p4_vm.get('verdict')}`"
        )

    lines.extend(["", "## 2. Metrikler", ""])
    if p3:
        ov = p3.get("overall_metrics") or {}
        mc = p3.get("matrix_config") or {}
        lat = ov.get("event_latency_ms") or {}
        loss = ov.get("event_loss") or {}
        dup = ov.get("duplicates") or {}
        lines.extend(
            [
                "| Metrik | Ölçülen | Hedef | Durum |",
                "|---|---:|---:|---|",
                f"| Geçerli koşu | `{mc.get('valid_runs')}/{mc.get('total_runs')}` (`invalid={mc.get('invalid_runs')}`) | `%100` | `{'PASS' if mc.get('invalid_runs') == 0 else 'FAIL'}` |",
                f"| Tespit oranı (SUS-1..5) | `{ov.get('detection_rate_sus1_to_sus5')}` | `>= 0.95` | `{'PASS' if (ov.get('targets', {}).get('detection_gte_95pct', {}).get('met')) else 'FAIL'}` |",
                f"| Yanlış pozitif (BEN-1..5) | `{ov.get('false_positive_rate')}` | `<= 0.05` | `{'PASS' if (ov.get('targets', {}).get('false_positive_lte_5pct', {}).get('met')) else 'FAIL'}` |",
                f"| Olay gecikmesi p50 / p95 / max (ms) | `{lat.get('p50')} / {lat.get('p95')} / {lat.get('max')}` | `p95 <= 2000` | `{'PASS' if (ov.get('targets', {}).get('latency_p95_lte_2000ms', {}).get('met')) else 'FAIL'}` |",
                f"| Olay kayıp oranı | `{loss.get('loss_rate')}` (`{loss.get('matched_mutating_ops')}/{loss.get('expected_mutating_ops')}`) | `0.0` | `{'PASS' if (ov.get('targets', {}).get('event_loss_0pct', {}).get('met')) else 'FAIL'}` |",
                f"| Tekrar (duplicate) oranı | `{dup.get('duplicate_rate')}` | `0.0` | `{'PASS' if dup.get('duplicate_rate') == 0.0 else 'WARN'}` |",
                f"| SYS dayanıklılık paketi | `{ov.get('sys_all_passed')}` | `True` | `{'PASS' if ov.get('sys_all_passed') else 'FAIL'}` |",
            ]
        )
    if p4:
        lines.extend(
            [
                "",
                f"- **Faz 4 Süreç Müdahalesi (opt-in VM):** verdict=`{p4.get('verdict')}`, attempts=`{p4.get('attempts')}`, pidfd=`{p4.get('pidfd_used')}`, suspended_observed=`{p4.get('suspended_observed')}`, service_api_verified=`{p4.get('service_api_verified')}`, collateral_parent_stopped=`{p4.get('collateral_parent_stopped')}`",
            ]
        )

    lines.extend(["", "## 3. CPU / RAM / IO (Boşta vs Test)", ""])
    if res and res.get("idle") and res.get("test"):
        idle = res["idle"]
        test = res["test"]
        delta = res.get("delta") or {}
        lines.extend(
            [
                f"Hedef süreç: `{res.get('target_process')}` | Yük: `{res.get('workload')}` (`{res.get('workload_ops')}` işlem) | Kapsam geri yüklendi: `{res.get('scope_restored')}`",
                "",
                "| Pencere | Süre (s) | CPU (%) | RSS Ort / Tepe (MiB) | IO rchar / wchar (KiB) | IO syscr / syscw |",
                "|---|---:|---:|---:|---:|---:|",
                f"| Boşta (`idle`) | `{idle.get('duration_secs')}` | `{idle.get('cpu_percent')}` | `{idle.get('rss_avg_mib')} / {idle.get('rss_peak_mib')}` | `{idle.get('io_rchar_kib_delta')} / {idle.get('io_wchar_kib_delta')}` | `{idle.get('io_syscr_delta')} / {idle.get('io_syscw_delta')}` |",
                f"| Test (`test`) | `{test.get('duration_secs')}` | `{test.get('cpu_percent')}` | `{test.get('rss_avg_mib')} / {test.get('rss_peak_mib')}` | `{test.get('io_rchar_kib_delta')} / {test.get('io_wchar_kib_delta')}` | `{test.get('io_syscr_delta')} / {test.get('io_syscw_delta')}` |",
                f"| Fark (`test - idle`) | — | `{delta.get('cpu_percent_delta')}` | `peak {delta.get('rss_peak_mib_delta')}` | `{delta.get('io_rchar_kib_delta')} / {delta.get('io_wchar_kib_delta')}` | — |",
            ]
        )
    else:
        lines.append("- Kaynak profili verisi eklenmedi.")

    lines.extend(["", "## 4. Kurtarma, GUI ve Paketleme Doğrulaması", ""])
    if isinstance(recovery, dict):
        lines.append(
            f"- **Kurtarma (Manifest SHA-256):** passed=`{recovery.get('passed')}`, verified_fixtures=`{recovery.get('verified_fixture_count')}`, tamper_rejected=`{recovery.get('tamper_rejected')}`, btrfs_cli_state=`{recovery.get('btrfs_cli_state')}`"
        )
    if isinstance(gui, dict):
        lines.append(
            f"- **GUI (PySide6 offscreen):** passed=`{gui.get('passed')}`, checks=`{gui.get('checks_passed')}/{gui.get('checks_total')}`"
        )
    if isinstance(packaging, dict):
        lines.append(
            f"- **Üretim Paketi İzolasyonu:** passed=`{packaging.get('passed')}`, simulator_absent=`{packaging.get('simulator_absent')}`"
        )

    lines.extend(["", "## 5. Başarısızlar ve Açık Bulgular", ""])
    if not failures:
        lines.append("- Başarısız kontrol yok.")
    else:
        for item in failures:
            lines.append(
                f"- **[{str(item.get('severity', 'high')).upper()}] `{item.get('source')}` / `{item.get('item')}`:** {item.get('reason')}"
            )

    obs = p3.get("integration_observations") if isinstance(p3, dict) else None
    if obs:
        lines.extend(["", "### Entegrasyon Gözlemleri (Kök Nedenler)", ""])
        for note in obs:
            lines.append(f"- {note}")

    return _mask_text("\n".join(lines).rstrip() + "\n")


def write_phase5_reports(
    report: dict[str, Any],
    *,
    output_json: Path,
    output_md: Path,
) -> tuple[Path, Path]:
    """Write masked Phase 5 JSON and Markdown report files."""
    masked = _mask_recursive(report)
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(masked, indent=2) + "\n", encoding="utf-8")
    output_md.write_text(render_markdown_report(masked), encoding="utf-8")
    return output_json, output_md


def _load_optional_json(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cyrowall-testlab-report",
        description="Build masked Phase 5 JSON + Markdown report with live idle-vs-test CPU/RAM/IO profile.",
    )
    parser.add_argument("--phase3-json", type=Path, default=None)
    parser.add_argument("--phase4-json", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    parser.add_argument("--skip-live-resource", action="store_true", default=False)
    parser.add_argument("--idle-secs", type=float, default=0.5)
    args = parser.parse_args(argv)

    p3 = _load_optional_json(args.phase3_json)
    p4 = _load_optional_json(args.phase4_json)
    res_profile = None if args.skip_live_resource else measure_idle_vs_test_resources(
        idle_duration_secs=args.idle_secs
    )

    from .recovery_verify import run_manifest_recovery_verification

    rec_res = run_manifest_recovery_verification().to_dict()
    report = build_phase5_report(
        phase3_report=p3,
        phase4_report=p4,
        resource_profile=res_profile,
        recovery_report=rec_res,
    )
    write_phase5_reports(report, output_json=args.output_json, output_md=args.output_md)
    print(
        json.dumps(
            {
                "status": "written",
                "output_json": mask_path(args.output_json),
                "output_md": mask_path(args.output_md),
                "failures_count": report["failures_count"],
                "commit": report["cyrowall_commit"]["commit_short"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
