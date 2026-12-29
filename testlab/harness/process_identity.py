"""Disposable VM precondition, race-safe pidfd/start-time identity, and cgroup/pgroup isolation.

Fail-closed invariants for Phase 4 (`TODO/4-surec.md`):
- Refuses execution on bare-metal hosts, containers, or without a validated VM snapshot ref.
- Identifies child processes strictly by `pidfd` + `(pid, start_time_ticks, uid)`.
- Never sends any signal if identity verification fails (PID reuse / execve / exit -> abort).
- Supports dedicated child cgroup v2 isolation when writable and official cgroup v2 thaw API
  (`cgroup.freeze = 0`) strictly scoped to `cyrowall-testlab-child-*` cgroups.
- Collects read-only ancestor chain (parent / terminal / IDE) to detect any collateral stop.
"""

from __future__ import annotations

import errno
import os
import re
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Final

from ..errors import (
    HostExecutionRefusedError,
    IdentityMismatchError,
    ProcessInterventionError,
    mask_path,
)

# Known VM hypervisors reported by `systemd-detect-virt --vm`.
KNOWN_VM_HYPERVISORS: Final[frozenset[str]] = frozenset(
    {
        "kvm",
        "qemu",
        "vmware",
        "oracle",
        "microsoft",
        "xen",
        "bochs",
        "bhyve",
        "uml",
        "zvm",
        "amazon",
        "google",
        "apple",
        "parallels",
        "powervm",
        "acrn",
        "qnx",
        "sre",
    }
)

# DMI vendor/product substrings indicating a disposable VM hypervisor.
KNOWN_VM_DMI_TOKENS: Final[tuple[str, ...]] = (
    "qemu",
    "kvm",
    "virtualbox",
    "vmware",
    "bochs",
    "xen",
    "hyper-v",
    "virtual machine",
    "bhyve",
    "parallels",
)

# Dedicated prefix for testlab-owned cgroup v2 child directories.
TESTLAB_CGROUP_PREFIX: Final[str] = "cyrowall-testlab-child-"
CGROUP_V2_ROOT: Final[Path] = Path("/sys/fs/cgroup")

_SNAPSHOT_REF_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,127}$")


@dataclass(frozen=True)
class VmEnvironment:
    """Observed virtualization posture of the current machine."""

    is_vm: bool
    is_container: bool
    virt_type: str
    detection_source: str
    dmi_hint: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "is_vm": self.is_vm,
            "is_container": self.is_container,
            "virt_type": self.virt_type,
            "detection_source": self.detection_source,
            "dmi_hint": self.dmi_hint,
        }


def _read_text_optional(path: Path, max_bytes: int = 4096) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(max_bytes).strip()
    except OSError:
        return None


def probe_vm_environment() -> VmEnvironment:
    """Detect whether the current environment is a real VM (never bare-metal host or container)."""
    dmi_parts = [
        _read_text_optional(Path("/sys/class/dmi/id/sys_vendor")) or "",
        _read_text_optional(Path("/sys/class/dmi/id/product_name")) or "",
    ]
    dmi_combined = " ".join(p for p in dmi_parts if p).strip() or None

    # 1. Prefer `systemd-detect-virt --vm` and `systemd-detect-virt --container`.
    detect_virt_bin = "/usr/bin/systemd-detect-virt"
    if not (os.path.isfile(detect_virt_bin) and os.access(detect_virt_bin, os.X_OK)):
        detect_virt_bin = "/bin/systemd-detect-virt"

    if os.path.isfile(detect_virt_bin) and os.access(detect_virt_bin, os.X_OK):
        try:
            container_proc = subprocess.run(
                [detect_virt_bin, "--container"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            container_val = container_proc.stdout.strip().lower()
            if container_proc.returncode == 0 and container_val and container_val != "none":
                return VmEnvironment(
                    is_vm=False,
                    is_container=True,
                    virt_type=container_val,
                    detection_source="systemd-detect-virt --container",
                    dmi_hint=dmi_combined,
                )

            vm_proc = subprocess.run(
                [detect_virt_bin, "--vm"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            vm_val = vm_proc.stdout.strip().lower()
            if vm_proc.returncode == 0 and vm_val in KNOWN_VM_HYPERVISORS:
                return VmEnvironment(
                    is_vm=True,
                    is_container=False,
                    virt_type=vm_val,
                    detection_source="systemd-detect-virt --vm",
                    dmi_hint=dmi_combined,
                )
            return VmEnvironment(
                is_vm=False,
                is_container=False,
                virt_type=vm_val or "none",
                detection_source="systemd-detect-virt --vm",
                dmi_hint=dmi_combined,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    # 2. Fallback: container markers fail closed first.
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return VmEnvironment(
            is_vm=False,
            is_container=True,
            virt_type="container",
            detection_source="container-marker",
            dmi_hint=dmi_combined,
        )

    # 3. Fallback: require BOTH DMI hypervisor token AND CPU hypervisor flag.
    cpuinfo = _read_text_optional(Path("/proc/cpuinfo"), max_bytes=32768) or ""
    has_hypervisor_flag = "hypervisor" in cpuinfo.lower()
    dmi_lower = (dmi_combined or "").lower()
    matched_dmi = next((tok for tok in KNOWN_VM_DMI_TOKENS if tok in dmi_lower), None)
    if has_hypervisor_flag and matched_dmi is not None:
        return VmEnvironment(
            is_vm=True,
            is_container=False,
            virt_type=matched_dmi,
            detection_source="dmi+cpuinfo",
            dmi_hint=dmi_combined,
        )

    return VmEnvironment(
        is_vm=False,
        is_container=False,
        virt_type="none",
        detection_source="fallback-host",
        dmi_hint=dmi_combined,
    )


def validate_vm_snapshot_ref(vm_snapshot_ref: str | None) -> str:
    """Validate that the operator provided a clean non-empty VM snapshot identifier."""
    if not isinstance(vm_snapshot_ref, str) or not vm_snapshot_ref.strip():
        raise HostExecutionRefusedError(
            "VM snapshot precondition required: pass a non-empty --vm-snapshot-ref "
            "(e.g. 'vm-snap-2026-12-26-pre-phase4') taken before running child process tests."
        )
    ref = vm_snapshot_ref.strip()
    if ".." in ref or not _SNAPSHOT_REF_RE.fullmatch(ref):
        raise HostExecutionRefusedError(
            "Invalid --vm-snapshot-ref format; expected 3..128 safe identifier characters."
        )
    return ref


def assert_disposable_vm_with_snapshot(
    vm_snapshot_ref: str | None,
    *,
    vm_probe: Callable[[], VmEnvironment] = probe_vm_environment,
) -> tuple[VmEnvironment, str]:
    """Fail closed unless running inside a real disposable VM with a declared VM snapshot."""
    env = vm_probe()
    if env.is_container or not env.is_vm:
        kind = f"container ({env.virt_type})" if env.is_container else f"host ({env.virt_type})"
        raise HostExecutionRefusedError(
            f"Refusing to run child process intervention test on {kind} "
            f"[source={env.detection_source}]. Phase 4 requires a disposable VM with snapshot."
        )
    valid_ref = validate_vm_snapshot_ref(vm_snapshot_ref)
    return env, valid_ref


@dataclass(frozen=True)
class ProcessSnapshot:
    """Live point-in-time snapshot parsed from `/proc/<pid>/{stat,status,cgroup}`."""

    pid: int
    comm: str
    state: str
    ppid: int
    pgid: int
    sid: int
    start_time_ticks: int
    uid: int
    tracer_pid: int
    cgroup_path: str

    @property
    def is_stopped(self) -> bool:
        return self.state in ("T", "t")

    @property
    def is_dead_or_zombie(self) -> bool:
        return self.state in ("Z", "X", "x")

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "comm": self.comm,
            "state": self.state,
            "ppid": self.ppid,
            "pgid": self.pgid,
            "sid": self.sid,
            "start_time_ticks": self.start_time_ticks,
            "uid": self.uid,
            "tracer_pid": self.tracer_pid,
            "cgroup_path": self.cgroup_path,
        }


def parse_proc_stat(stat_text: str) -> tuple[int, str, str, int, int, int, int]:
    """Safely parse `/proc/<pid>/stat` handling spaces/parentheses in `comm`.

    Returns `(pid, comm, state, ppid, pgid, sid, start_time_ticks)`.
    """
    lparen = stat_text.find("(")
    rparen = stat_text.rfind(")")
    if lparen <= 0 or rparen <= lparen:
        raise ProcessInterventionError("Malformed /proc/<pid>/stat line")
    pid = int(stat_text[:lparen].strip())
    comm = stat_text[lparen + 1 : rparen]
    after = stat_text[rparen + 1 :].strip().split()
    # Field 3 is `state` (index 0), 4 `ppid` (1), 5 `pgrp` (2), 6 `session` (3),
    # 22 `starttime` (19).
    if len(after) < 20:
        raise ProcessInterventionError("Truncated /proc/<pid>/stat fields")
    state = after[0]
    ppid = int(after[1])
    pgid = int(after[2])
    sid = int(after[3])
    start_time_ticks = int(after[19])
    return pid, comm, state, ppid, pgid, sid, start_time_ticks


def inspect_process(pid: int) -> ProcessSnapshot | None:
    """Read live `/proc/<pid>/{stat,status,cgroup}`. Returns `None` if process does not exist."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return None
    proc_dir = Path(f"/proc/{pid}")
    stat_text = _read_text_optional(proc_dir / "stat")
    if not stat_text:
        return None
    try:
        parsed_pid, comm, state, ppid, pgid, sid, start_ticks = parse_proc_stat(stat_text)
    except (ValueError, ProcessInterventionError):
        return None

    uid = -1
    tracer_pid = 0
    status_text = _read_text_optional(proc_dir / "status", max_bytes=8192)
    if not status_text:
        return None
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                uid = int(parts[1])
        elif line.startswith("TracerPid:"):
            parts = line.split()
            if len(parts) >= 2:
                tracer_pid = int(parts[1])
    if uid < 0:
        return None

    cgroup_raw = _read_text_optional(proc_dir / "cgroup") or ""
    cgroup_path = ""
    for line in cgroup_raw.splitlines():
        if line.startswith("0::"):
            cgroup_path = line[3:].strip()
            break
    if not cgroup_path and cgroup_raw:
        cgroup_path = cgroup_raw.splitlines()[0].strip()

    return ProcessSnapshot(
        pid=parsed_pid,
        comm=comm,
        state=state,
        ppid=ppid,
        pgid=pgid,
        sid=sid,
        start_time_ticks=start_ticks,
        uid=uid,
        tracer_pid=tracer_pid,
        cgroup_path=cgroup_path,
    )


@dataclass(frozen=True)
class VerifiedChildIdentity:
    """Immutable identity record binding the harness exclusively to its own child process."""

    pid: int
    start_time_ticks: int
    pgid: int
    sid: int
    uid: int
    cgroup_path: str
    run_id: str

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "start_time_ticks": self.start_time_ticks,
            "pgid": self.pgid,
            "sid": self.sid,
            "uid": self.uid,
            "cgroup_path": self.cgroup_path,
            "run_id": self.run_id,
        }

    @classmethod
    def from_snapshot(cls, snap: ProcessSnapshot, *, run_id: str) -> VerifiedChildIdentity:
        return cls(
            pid=snap.pid,
            start_time_ticks=snap.start_time_ticks,
            pgid=snap.pgid,
            sid=snap.sid,
            uid=snap.uid,
            cgroup_path=snap.cgroup_path,
            run_id=run_id,
        )


def read_pidfd_target_pid(pidfd: int) -> int | None:
    """Read `Pid:` from `/proc/self/fdinfo/<pidfd>`. Returns `-1` if exited, `None` if invalid."""
    text = _read_text_optional(Path(f"/proc/self/fdinfo/{pidfd}"))
    if not text:
        return None
    for line in text.splitlines():
        if line.startswith("Pid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


def open_verified_pidfd(identity: VerifiedChildIdentity) -> int | None:
    """Open a race-safe `pidfd` for `identity` and immediately verify `(pid, start_time, uid)`.

    Returns an open file descriptor, or `None` ONLY if the kernel lacks `pidfd_open` (`ENOSYS`).
    Raises `IdentityMismatchError` on any mismatch or vanished process.
    """
    if not hasattr(os, "pidfd_open"):
        verify_process_identity(identity, pidfd=None)
        return None
    try:
        pidfd = os.pidfd_open(identity.pid, 0)
    except OSError as exc:
        if exc.errno == errno.ENOSYS:
            verify_process_identity(identity, pidfd=None)
            return None
        raise IdentityMismatchError(
            f"pidfd_open({identity.pid}) failed ({exc.errno}): process vanished or inaccessible"
        ) from exc

    try:
        verify_process_identity(identity, pidfd=pidfd)
    except Exception:
        try:
            os.close(pidfd)
        except OSError:
            pass
        raise
    return pidfd


def verify_process_identity(
    identity: VerifiedChildIdentity,
    *,
    pidfd: int | None = None,
) -> ProcessSnapshot:
    """Strictly verify that live target matches `pidfd` AND `(pid, start_time_ticks, uid)`."""
    if pidfd is not None:
        fd_pid = read_pidfd_target_pid(pidfd)
        if fd_pid is None or fd_pid <= 0 or fd_pid != identity.pid:
            raise IdentityMismatchError(
                f"pidfd target mismatch: expected pid={identity.pid}, fdinfo pid={fd_pid}"
            )

    snap = inspect_process(identity.pid)
    if snap is None:
        raise IdentityMismatchError(f"Target process pid={identity.pid} no longer exists")
    if snap.start_time_ticks != identity.start_time_ticks:
        raise IdentityMismatchError(
            f"PID reuse / start_time_ticks mismatch for pid={identity.pid}: "
            f"expected={identity.start_time_ticks}, observed={snap.start_time_ticks}"
        )
    if snap.uid != identity.uid:
        raise IdentityMismatchError(
            f"UID mismatch for pid={identity.pid}: expected={identity.uid}, observed={snap.uid}"
        )
    if snap.is_dead_or_zombie:
        raise IdentityMismatchError(
            f"Target process pid={identity.pid} is already dead/zombie (state={snap.state})"
        )
    return snap


def send_signal_verified(
    identity: VerifiedChildIdentity,
    sig: signal.Signals,
    *,
    pidfd: int | None = None,
) -> str:
    """Deliver `sig` ONLY after strict `(pidfd, pid, start_time_ticks, uid)` verification.

    Returns the signaling mechanism used (`"pidfd_send_signal"` or `"verified_kill_fallback"`).
    Raises `IdentityMismatchError` without sending any signal if identity check fails.
    """
    if sig not in (signal.SIGCONT, signal.SIGTERM, signal.SIGSTOP):
        raise ProcessInterventionError(f"Disallowed signal for Phase 4 harness: {sig!r}")

    verify_process_identity(identity, pidfd=pidfd)

    if pidfd is not None and hasattr(signal, "pidfd_send_signal"):
        try:
            signal.pidfd_send_signal(pidfd, sig)
            return "pidfd_send_signal"
        except ProcessLookupError as exc:
            raise IdentityMismatchError(
                f"pidfd_send_signal({identity.pid}, {sig.name}) returned ESRCH"
            ) from exc
        except OSError as exc:
            if exc.errno != errno.ENOSYS:
                raise ProcessInterventionError(
                    f"pidfd_send_signal({identity.pid}, {sig.name}) failed: {exc}"
                ) from exc

    # Fallback ONLY when kernel lacks pidfd_send_signal (`ENOSYS`): double-verify right before kill.
    verify_process_identity(identity, pidfd=pidfd)
    try:
        os.kill(identity.pid, sig)
    except ProcessLookupError as exc:
        raise IdentityMismatchError(f"kill({identity.pid}, {sig.name}) returned ESRCH") from exc
    return "verified_kill_fallback"


def collect_ancestor_guard_chain(
    start_pid: int | None = None,
    *,
    max_depth: int = 16,
) -> list[ProcessSnapshot]:
    """Read-only walk of parent -> terminal / IDE -> init ancestors for collateral-stop detection."""
    pid = start_pid if start_pid is not None else os.getpid()
    chain: list[ProcessSnapshot] = []
    seen: set[int] = set()
    for _ in range(max_depth):
        if pid <= 1 or pid in seen:
            break
        seen.add(pid)
        snap = inspect_process(pid)
        if snap is None:
            break
        chain.append(snap)
        pid = snap.ppid
    return chain


def detect_collateral_stops(
    baseline_ancestors: list[ProcessSnapshot],
    *,
    child_pid: int,
    journal_open_incidents: list[dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    """Detect if CyroWall affected any non-child process (parent, terminal, IDE, or other PID)."""
    findings: list[dict[str, object]] = []

    # 1. Check whether any ancestor transitioned into stopped (`T`/`t`) state.
    for base in baseline_ancestors:
        if base.pid == child_pid:
            continue
        cur = inspect_process(base.pid)
        if cur is None:
            continue
        if cur.start_time_ticks != base.start_time_ticks:
            continue
        if not base.is_stopped and cur.is_stopped:
            findings.append(
                {
                    "kind": "ancestor_stopped",
                    "pid": cur.pid,
                    "comm": cur.comm,
                    "state": cur.state,
                }
            )

    # 2. Check whether CyroWall's own incident records targeted any PID other than `child_pid`.
    for inc in journal_open_incidents or []:
        expected_pid = inc.get("expected_pid")
        if isinstance(expected_pid, int) and expected_pid != child_pid:
            findings.append(
                {
                    "kind": "non_child_incident_pid",
                    "incident_id": str(inc.get("incident_id", "")),
                    "expected_pid": expected_pid,
                    "child_pid": child_pid,
                }
            )
    return findings


@dataclass(frozen=True)
class DedicatedChildCgroup:
    """Optional testlab-owned cgroup v2 directory isolating a single harness child."""

    cgroup_dir: Path
    relative_path: str

    def to_dict(self) -> dict[str, str]:
        return {
            "cgroup_dir": mask_path(self.cgroup_dir),
            "relative_path": self.relative_path,
        }


def _assert_dedicated_testlab_cgroup(cgroup_dir: Path) -> Path:
    """Fail closed if a cgroup path is not a direct testlab-owned cgroup v2 leaf."""
    resolved = Path(os.path.realpath(cgroup_dir))
    name = resolved.name
    if not name.startswith(TESTLAB_CGROUP_PREFIX):
        raise ProcessInterventionError(
            f"Refusing cgroup operation outside testlab child cgroup: {mask_path(resolved)}"
        )
    if resolved == CGROUP_V2_ROOT or not str(resolved).startswith(str(CGROUP_V2_ROOT) + "/"):
        raise ProcessInterventionError(
            f"Refusing cgroup path outside /sys/fs/cgroup: {mask_path(resolved)}"
        )
    return resolved


def try_create_dedicated_child_cgroup(run_id: str) -> DedicatedChildCgroup | None:
    """Create a dedicated cgroup v2 child dir under the current cgroup if writable; else None."""
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", run_id)[:32]
    if not safe_id:
        return None
    self_snap = inspect_process(os.getpid())
    if self_snap is None or not self_snap.cgroup_path.startswith("/"):
        return None
    rel_parent = self_snap.cgroup_path.lstrip("/")
    parent_dir = CGROUP_V2_ROOT / rel_parent if rel_parent else CGROUP_V2_ROOT
    if not parent_dir.is_dir():
        return None
    target_dir = parent_dir / f"{TESTLAB_CGROUP_PREFIX}{safe_id}"
    try:
        target_dir.mkdir(mode=0o755, exist_ok=False)
    except OSError:
        return None
    rel_child = "/" + str(target_dir.relative_to(CGROUP_V2_ROOT))
    return DedicatedChildCgroup(cgroup_dir=target_dir, relative_path=rel_child)


def assign_pid_to_dedicated_cgroup(cgroup: DedicatedChildCgroup, pid: int) -> bool:
    """Move the harness child PID into its dedicated testlab cgroup v2 leaf."""
    resolved = _assert_dedicated_testlab_cgroup(cgroup.cgroup_dir)
    procs_file = resolved / "cgroup.procs"
    try:
        procs_file.write_text(f"{int(pid)}\n", encoding="utf-8")
        return True
    except OSError:
        return False


def read_cgroup_frozen(cgroup_dir: Path) -> bool:
    """Read official cgroup v2 `cgroup.freeze` / `cgroup.events` frozen state."""
    resolved = _assert_dedicated_testlab_cgroup(cgroup_dir)
    freeze_val = _read_text_optional(resolved / "cgroup.freeze")
    if freeze_val == "1":
        return True
    events = _read_text_optional(resolved / "cgroup.events") or ""
    for line in events.splitlines():
        if line.strip() == "frozen 1":
            return True
    return False


def thaw_dedicated_cgroup_official_api(cgroup_dir: Path) -> bool:
    """Thaw ONLY a dedicated testlab child cgroup via official Linux cgroup v2 `cgroup.freeze=0`."""
    resolved = _assert_dedicated_testlab_cgroup(cgroup_dir)
    freeze_file = resolved / "cgroup.freeze"
    if not freeze_file.exists():
        return False
    freeze_file.write_text("0\n", encoding="utf-8")
    return True


def remove_dedicated_cgroup(cgroup: DedicatedChildCgroup | None) -> bool:
    """Remove an empty dedicated testlab child cgroup directory after the child exits."""
    if cgroup is None:
        return True
    try:
        resolved = _assert_dedicated_testlab_cgroup(cgroup.cgroup_dir)
        resolved.rmdir()
        return True
    except OSError:
        return False
