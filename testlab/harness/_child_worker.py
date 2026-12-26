"""Isolated Phase 4 harness child worker.

Spawned strictly as a child of the Phase 4 harness in its own session/process group
(`start_new_session=True`). Never accepts external paths, PIDs, process names, or globs
from CLI flags; reads a minimal JSON configuration from stdin, creates its own fresh
marker+manifest guarded `Sandbox` under `/tmp`, waits for parent `GO` (after watchdog and
CyroWall observer are armed), and produces harmless suspicious fixture operations ITSELF.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from typing import Any

from ..errors import TestLabError, mask_path
from ..limits import ExecutionPolicy, SandboxLimits
from ..prng import DeterministicPrng
from ..sandbox import DEFAULT_SANDBOX_BASE, Sandbox


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> int:
    raw_cfg = sys.stdin.readline()
    if not raw_cfg:
        _emit({"event": "error", "error": "Missing JSON config on stdin"})
        return 2
    try:
        cfg = json.loads(raw_cfg)
    except json.JSONDecodeError as exc:
        _emit({"event": "error", "error": f"Invalid JSON config: {exc}"})
        return 2

    seed = int(cfg.get("seed", 4401))
    mode = str(cfg.get("workload", "suspicious_burst_loop"))
    file_size = int(cfg.get("file_size", 4096))
    max_rounds = int(cfg.get("max_rounds", 32))
    step_delay_secs = float(cfg.get("step_delay_secs", 0.05))
    leaf_dirs: list[str] = list(cfg.get("leaf_dirs") or ["work_00", "work_01", "work_02", "work_03"])
    limits_raw: dict[str, Any] = dict(cfg.get("limits") or {})

    stop_requested = False

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _on_sigterm)

    sandbox: Sandbox | None = None
    writes_completed = 0
    cleanup_ok = False
    error_msg: str | None = None

    try:
        limits = SandboxLimits(
            max_files=int(limits_raw.get("max_files", 32)),
            max_file_bytes=int(limits_raw.get("max_file_bytes", 64 * 1024)),
            max_total_bytes=int(limits_raw.get("max_total_bytes", 4 * 1024 * 1024)),
            max_duration_secs=float(limits_raw.get("max_duration_secs", 25.0)),
            max_events_per_sec=float(limits_raw.get("max_events_per_sec", 80.0)),
            max_dirs=int(limits_raw.get("max_dirs", 16)),
            max_total_ops=int(limits_raw.get("max_total_ops", 256)),
        )
        policy = ExecutionPolicy(dry_run=False, response_mode="SUSPEND")
        sandbox = Sandbox.create(
            parent_dir=DEFAULT_SANDBOX_BASE,
            limits=limits,
            policy=policy,
        )
        for rel_dir in leaf_dirs:
            sandbox.create_directory(rel_dir)

        _emit(
            {
                "event": "ready",
                "pid": os.getpid(),
                "pgid": os.getpgid(0),
                "sid": os.getsid(0),
                "run_id": sandbox.run_id,
                "sandbox_root": str(sandbox.root_path),
                "masked_sandbox_root": mask_path(sandbox.root_path),
                "leaf_dirs": leaf_dirs,
            }
        )

        # Wait for parent to arm independent watchdog + CyroWall observer before starting writes.
        go_line = sys.stdin.readline().strip()
        if go_line != "GO":
            _emit({"event": "aborted_before_go", "received": go_line})
            return 0

        rng = DeterministicPrng(seed)
        tracked_files: list[str] = []

        # Harmless suspicious burst: create/modify/rename manifest-tracked fixtures with
        # deterministic high-entropy PRNG data strictly inside the guarded sandbox.
        if mode == "suspicious_burst_loop":
            bounded_rounds = max(1, min(64, max_rounds))
            for idx in range(bounded_rounds):
                if stop_requested:
                    break
                target_dir = leaf_dirs[idx % len(leaf_dirs)]
                rel_name = f"{target_dir}/doc_{idx:03d}.txt"
                if idx < min(limits.max_files, 16):
                    payload = rng.high_entropy_bytes(min(file_size, limits.max_file_bytes))
                    sandbox.create_fixture(rel_name, payload)
                    tracked_files.append(rel_name)
                    writes_completed += 1
                    _emit(
                        {
                            "event": "write",
                            "op": "create",
                            "writes_completed": writes_completed,
                            "rel_path": rel_name,
                            "monotonic_ts": round(time.monotonic(), 6),
                        }
                    )
                    if stop_requested:
                        break
                    # Rapid high-entropy rewrite + extension rename (harmless simulator pattern).
                    new_payload = rng.high_entropy_bytes(min(file_size, limits.max_file_bytes))
                    sandbox.modify_fixture(rel_name, new_payload)
                    writes_completed += 1
                    _emit(
                        {
                            "event": "write",
                            "op": "modify",
                            "writes_completed": writes_completed,
                            "rel_path": rel_name,
                            "monotonic_ts": round(time.monotonic(), 6),
                        }
                    )
                    if stop_requested:
                        break
                    renamed = f"{target_dir}/doc_{idx:03d}.simenc"
                    sandbox.rename_fixture(rel_name, renamed)
                    tracked_files[-1] = renamed
                    writes_completed += 1
                    _emit(
                        {
                            "event": "write",
                            "op": "rename",
                            "writes_completed": writes_completed,
                            "rel_path": renamed,
                            "monotonic_ts": round(time.monotonic(), 6),
                        }
                    )
                else:
                    existing = tracked_files[idx % len(tracked_files)]
                    new_payload = rng.high_entropy_bytes(min(file_size, limits.max_file_bytes))
                    sandbox.modify_fixture(existing, new_payload)
                    writes_completed += 1
                    _emit(
                        {
                            "event": "write",
                            "op": "modify",
                            "writes_completed": writes_completed,
                            "rel_path": existing,
                            "monotonic_ts": round(time.monotonic(), 6),
                        }
                    )

                if step_delay_secs > 0.0 and not stop_requested:
                    time.sleep(min(step_delay_secs, 0.5))
        else:
            raise TestLabError(f"Unsupported child workload mode: {mode!r}")

    except TestLabError as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
    finally:
        if sandbox is not None:
            try:
                sandbox.cleanup()
                cleanup_ok = True
            except TestLabError as exc:
                if error_msg is None:
                    error_msg = f"CleanupError: {exc}"
        _emit(
            {
                "event": "exited",
                "writes_completed": writes_completed,
                "stopped_by_sigterm": stop_requested,
                "cleanup_ok": cleanup_ok,
                "error": error_msg,
            }
        )

    return 0 if error_msg is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
