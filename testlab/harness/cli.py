"""CLI runner for Phase 3 CyroWall integration matrix (strictly ALERT_ONLY)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from ..errors import HostExecutionRefusedError, OptInRequiredError, ProcessInterventionError, mask_path
from .integration import DEFAULT_REPETITIONS, run_integration_matrix
from .process_intervention import (
    AUTO_RETRY_ENABLED,
    DEFAULT_TIMEOUT_SECS,
    PHASE4_REPORT_SCHEMA_VERSION,
    ChildProcessTestConfig,
    run_child_process_intervention_test,
)


def build_integration_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyrowall-testlab-integration",
        description=(
            "Phase 3 CyroWall ALERT_ONLY integration harness and optional Phase 4 opt-in child process test. "
            "Defaults strictly to ALERT_ONLY with --enable-child-process-test disabled."
        ),
    )
    parser.add_argument(
        "--enable-child-process-test",
        action="store_true",
        default=False,
        help="Explicit opt-in for Phase 4 child process intervention test (default: disabled; disposable VM + snapshot only).",
    )
    parser.add_argument(
        "--vm-snapshot-ref",
        type=str,
        default=None,
        help="Required VM snapshot identifier when --enable-child-process-test is set.",
    )
    parser.add_argument(
        "--child-timeout-secs",
        type=float,
        default=DEFAULT_TIMEOUT_SECS,
        help=f"Watchdog timeout in seconds for Phase 4 child process test (default: {DEFAULT_TIMEOUT_SECS}).",
    )
    parser.add_argument(
        "--repetitions",
        type=int,
        default=DEFAULT_REPETITIONS,
        help=f"Repetitions per BEN/SUS scenario (default: {DEFAULT_REPETITIONS}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1337,
        help="Deterministic base seed (default: 1337).",
    )
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=None,
        help="Optional subset of scenario names or IDs (e.g. BEN-1 SUS-5).",
    )
    parser.add_argument(
        "--cooldown-secs",
        type=float,
        default=0.0,
        help="Optional extra cooldown wait between runs in seconds (default: 0.0; fresh engine per run).",
    )
    parser.add_argument(
        "--skip-sys",
        action="store_true",
        help="Skip SYS-1/SYS-2 system resilience tests.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional path to write the redacted JSON report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_integration_parser()
    args = parser.parse_args(argv)
    if args.enable_child_process_test:
        try:
            p4_cfg = ChildProcessTestConfig(
                enable_child_process_test=True,
                vm_snapshot_ref=args.vm_snapshot_ref,
                seed=args.seed,
                timeout_secs=args.child_timeout_secs,
            )
            p4_res = run_child_process_intervention_test(p4_cfg)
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
        rendered_p4 = json.dumps(p4_res.to_dict(), indent=2)
        if args.output_json is not None:
            args.output_json.parent.mkdir(parents=True, exist_ok=True)
            args.output_json.write_text(rendered_p4 + "\n", encoding="utf-8")
        else:
            print(rendered_p4)
        return 0 if p4_res.verdict == "PASS" else 1

    result = run_integration_matrix(
        repetitions=args.repetitions,
        base_seed=args.seed,
        scenario_ids=args.scenarios,
        cooldown_secs=args.cooldown_secs,
        include_sys=not args.skip_sys,
    )
    rendered = json.dumps(result, indent=2)
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(rendered + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "status": "written",
                    "output_json": mask_path(args.output_json),
                    "precheck_passed": result["precheck"]["passed"],
                    "valid_runs": result["matrix_config"]["valid_runs"],
                    "invalid_runs": result["matrix_config"]["invalid_runs"],
                    "all_scopes_restored": result["scope_restoration"]["all_scopes_restored"],
                    "sys_all_passed": result["overall_metrics"]["sys_all_passed"],
                },
                indent=2,
            )
        )
    else:
        print(rendered)
    return 0 if result["precheck"]["passed"] and result["scope_restoration"]["all_scopes_restored"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
