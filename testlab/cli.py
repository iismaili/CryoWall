"""CLI entrypoint for `safe-simulator` (default: --dry-run + ALERT_ONLY).

Strictly refuses external PIDs, process names, target paths, or globs. All operations
run inside a freshly created manifest-tracked sandbox under `/tmp`.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .errors import TestLabError
from .limits import DEFAULT_LIMITS, DEFAULT_RESPONSE_MODE, ExecutionPolicy, SandboxLimits
from .scenarios import (
    DEFAULT_SEED,
    ScenarioOptions,
    list_scenarios,
    resolve_scenario,
    run_scenario,
)


def _valid_scenario_choices() -> list[str]:
    choices: list[str] = []
    for spec in list_scenarios():
        choices.append(spec.name)
        choices.append(spec.scenario_id)
        choices.append(spec.scenario_id.lower())
    return choices


def build_parser() -> argparse.ArgumentParser:
    """Build the fail-closed `safe-simulator` argument parser."""
    parser = argparse.ArgumentParser(
        prog="safe-simulator",
        description=(
            "CyroWall TestLab harmless scenario simulator. "
            "Defaults to --dry-run and ALERT_ONLY; never accepts external paths, globs, PIDs, or process names."
        ),
    )

    parser.add_argument(
        "--list-scenarios",
        action="store_true",
        help="List all registered BEN/SUS scenarios as JSON and exit.",
    )
    parser.add_argument(
        "--scenario",
        type=str,
        choices=_valid_scenario_choices(),
        metavar="SCENARIO",
        help="Scenario name (e.g. create, entropy-rewrite, threshold-sweep) or matrix ID (BEN-1..SUS-6).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Deterministic integer seed for PRNG (default: {DEFAULT_SEED}).",
    )

    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        default=True,
        help="Validate and simulate scenario without filesystem writes (default).",
    )
    mode_group.add_argument(
        "--execute",
        dest="dry_run",
        action="store_false",
        help="Execute real guarded file operations inside a fresh /tmp testlab sandbox.",
    )

    parser.add_argument(
        "--file-count",
        type=int,
        default=None,
        help="Optional fixture file count override (bounded by SandboxLimits).",
    )
    parser.add_argument(
        "--file-size",
        type=int,
        default=None,
        help="Optional fixture payload size override in bytes (bounded by SandboxLimits).",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_LIMITS.max_files,
        help=f"Max fixture files (default: {DEFAULT_LIMITS.max_files}).",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_LIMITS.max_file_bytes,
        help=f"Max bytes per fixture file (default: {DEFAULT_LIMITS.max_file_bytes}).",
    )
    parser.add_argument(
        "--max-total-bytes",
        type=int,
        default=DEFAULT_LIMITS.max_total_bytes,
        help=f"Max total sandbox bytes (default: {DEFAULT_LIMITS.max_total_bytes}).",
    )
    parser.add_argument(
        "--max-duration-secs",
        type=float,
        default=DEFAULT_LIMITS.max_duration_secs,
        help=f"Max run duration in seconds (default: {DEFAULT_LIMITS.max_duration_secs}).",
    )
    parser.add_argument(
        "--max-events-per-sec",
        type=float,
        default=DEFAULT_LIMITS.max_events_per_sec,
        help=f"Max events per second (default: {DEFAULT_LIMITS.max_events_per_sec}).",
    )
    parser.add_argument(
        "--max-dirs",
        type=int,
        default=DEFAULT_LIMITS.max_dirs,
        help=f"Max sandbox subdirectories (default: {DEFAULT_LIMITS.max_dirs}).",
    )
    parser.add_argument(
        "--max-total-ops",
        type=int,
        default=DEFAULT_LIMITS.max_total_ops,
        help=f"Max total sandbox operations (default: {DEFAULT_LIMITS.max_total_ops}).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON output instead of pretty-printed JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the `safe-simulator` CLI and emit structured JSON to stdout."""
    parser = build_parser()
    args = parser.parse_args(argv)
    pretty = not args.compact

    if args.list_scenarios:
        payload = {"scenarios": [spec.to_dict() for spec in list_scenarios()]}
        if pretty:
            print(json.dumps(payload, indent=2))
        else:
            print(json.dumps(payload, separators=(",", ":")))
        return 0

    if not args.scenario:
        parser.error("one of the arguments --scenario --list-scenarios is required")

    try:
        # Validate scenario, limits, policy, and options fail-closed before touching anything.
        resolve_scenario(args.scenario)
        limits = SandboxLimits(
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
            max_duration_secs=args.max_duration_secs,
            max_events_per_sec=args.max_events_per_sec,
            max_dirs=args.max_dirs,
            max_total_ops=args.max_total_ops,
        )
        policy = ExecutionPolicy(
            dry_run=args.dry_run,
            response_mode=DEFAULT_RESPONSE_MODE,
        )
        options = ScenarioOptions(
            file_count=args.file_count,
            file_size=args.file_size,
        )
    except (TestLabError, ValueError, TypeError) as exc:
        err_payload = {
            "status": "error",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
        print(json.dumps(err_payload), file=sys.stderr)
        return 2

    report = run_scenario(
        args.scenario,
        seed=args.seed,
        limits=limits,
        policy=policy,
        options=options,
    )
    print(report.to_json(pretty=pretty))
    return 0 if report.status == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
