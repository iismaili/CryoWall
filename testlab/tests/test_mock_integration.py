"""CI-safe mock integration test suite (zero Rust binaries, zero root/fanotify, zero live SUSPEND).

Verifies end-to-end integration harness logic deterministically in CI:
- Fail-closed precheck enforcement (`precheck_passed=False` -> `INVALID`, never `PASS`).
- `parse_observe_stdout` JSON tracing + summary parsing.
- `run_id <-> event_id` correlation, latency, loss, duplicates, and SUS-6 stage mapping.
- `aggregate_scenario_runs` + Phase 5 JSON/Markdown report synthesis.
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone

from testlab import ExecutionPolicy, SandboxLimits, resolve_scenario, run_scenario
from testlab.harness.cyrowall_client import (
    ObserveRunResult,
    ParsedAuditEvent,
    ParsedJournalEntry,
    ParsedRiskEvent,
    parse_observe_stdout,
)
from testlab.harness.integration import (
    aggregate_scenario_runs,
    correlate_run_with_cyrowall,
)
from testlab.harness.report_builder import build_phase5_report, render_markdown_report


class TestMockIntegrationHarness(unittest.TestCase):
    def _build_matching_observe_for_report(
        self,
        report,
        *,
        watched_label: str = "Sandbox_work",
        trigger_alert: bool = False,
        drop_last_op: bool = False,
        kernel_overflow: int = 0,
    ) -> ObserveRunResult:
        audit_events: list[ParsedAuditEvent] = []
        risk_events: list[ParsedRiskEvent] = []
        journal_entries: list[ParsedJournalEntry] = []

        mutating = [e for e in report.events if e.op in ("create", "modify", "rename", "delete")]
        if drop_last_op and mutating:
            mutating = mutating[:-1]

        op_to_kind = {
            "create": "create",
            "modify": "close_write",
            "rename": "moved_to",
            "delete": "delete",
        }
        seq = 1
        for ev in mutating:
            ts = datetime.fromisoformat(ev.timestamp_utc.replace("Z", "+00:00")) + timedelta(
                milliseconds=3
            )
            audit_events.append(
                ParsedAuditEvent(
                    timestamp_utc=ts.isoformat(),
                    sequence_id=seq,
                    source="fanotify_notify",
                    kind=op_to_kind[ev.op],
                    redacted_root=f"<root:{watched_label}>",
                    pid=0,
                    uid=1000,
                    sanitized_comm="python3",
                    confidence="High",
                    is_canary="canary" in ev.tags,
                    canary_id="can-01" if "canary" in ev.tags else None,
                    dropped_before=0,
                )
            )
            seq += 1

        if trigger_alert and audit_events:
            risk_events.append(
                ParsedRiskEvent(
                    timestamp_utc=audit_events[-1].timestamp_utc,
                    score=88,
                    level="High",
                    confidence="High",
                    telemetry_degraded=False,
                    action_eligible=True,
                    decision="AlertOnly",
                )
            )
            journal_entries.append(
                ParsedJournalEntry(
                    seq=1,
                    incident_id=f"inc-mock-{report.run_id[-6:]}",
                    wall_time_ms=1760000300000,
                    event_type="risk_alert",
                    risk_score=88,
                    risk_level="High",
                    protected_root_label=watched_label,
                    affected_file_count=len(mutating),
                    reason="MockHighRisk",
                    evidence_signals=("HighRenameBurst",),
                )
            )

        return ObserveRunResult(
            returncode=0,
            stderr="",
            audit_events=tuple(audit_events),
            risk_events=tuple(risk_events),
            canary_alerts=(),
            session_alerts=(),
            summary={
                "fanotify_health": {
                    "counters": {
                        "kernel_overflow_events": kernel_overflow,
                        "userspace_dropped_events": 0,
                        "parse_errors": 0,
                    }
                },
                "detection_stats": {"tracked_processes": 1},
                "high_or_critical_risk_events": len(risk_events),
                "canary_alerts_count": 0,
            },
            journal_entries=tuple(journal_entries),
        )

    def test_parse_observe_stdout_parses_audit_risk_and_summary(self) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        line_audit = json.dumps(
            {
                "timestamp": ts,
                "target": "cyrowall::audit",
                "fields": {
                    "message": "normalized_event",
                    "sequence_id": 7,
                    "source": "fanotify_notify",
                    "kind": "moved_to",
                    "redacted_root": "<root:Sandbox>",
                    "pid": "Some(1234)",
                    "uid": "Some(1000)",
                    "sanitized_comm": 'Some("python3")',
                    "confidence": 'Some("High")',
                    "is_canary": False,
                    "canary_id": "None",
                    "dropped_before": 0,
                },
            }
        )
        line_risk = json.dumps(
            {
                "timestamp": ts,
                "target": "cyrowall::response",
                "fields": {
                    "message": "behavioral_risk_handled",
                    "score": 82,
                    "level": "High",
                    "confidence": "High",
                    "telemetry_degraded": False,
                    "action_eligible": True,
                    "decision": "AlertOnly",
                },
            }
        )
        summary_block = json.dumps(
            {"high_or_critical_risk_events": 1, "canary_alerts_count": 0}, indent=2
        )
        parsed = parse_observe_stdout(f"{line_audit}\n{line_risk}\n{summary_block}\n")
        self.assertEqual(len(parsed.audit_events), 1)
        self.assertEqual(parsed.audit_events[0].sequence_id, 7)
        self.assertEqual(parsed.audit_events[0].pid, 1234)
        self.assertEqual(len(parsed.risk_events), 1)
        self.assertEqual(parsed.risk_events[0].score, 82)
        self.assertEqual(parsed.summary["high_or_critical_risk_events"], 1)

    def test_precheck_failed_and_zero_events_are_strictly_invalid_never_pass(self) -> None:
        report = run_scenario("BEN-1", seed=101, policy=ExecutionPolicy(dry_run=True))
        empty_obs = ObserveRunResult(
            returncode=0,
            stderr="",
            audit_events=(),
            risk_events=(),
            canary_alerts=(),
            session_alerts=(),
            summary={},
        )
        c_pre = correlate_run_with_cyrowall(
            report,
            empty_obs,
            repetition=1,
            simulator_pid=9999,
            watched_labels=["Sandbox_work"],
            precheck_passed=False,
            scope_restored=True,
        )
        self.assertEqual(c_pre.verdict, "INVALID")
        self.assertIn("Precheck failed", c_pre.invalid_reason or "")

        c_zero = correlate_run_with_cyrowall(
            report,
            empty_obs,
            repetition=1,
            simulator_pid=9999,
            watched_labels=["Sandbox_work"],
            precheck_passed=True,
            scope_restored=True,
        )
        self.assertEqual(c_zero.verdict, "INVALID")
        self.assertIn("Zero CyroWall events correlated", c_zero.invalid_reason or "")

    def test_mock_benign_and_suspicious_correlation_and_aggregation(self) -> None:
        ben_spec, _ = resolve_scenario("BEN-1")
        sus_spec, _ = resolve_scenario("SUS-3")
        limits = SandboxLimits(max_events_per_sec=100.0, max_total_ops=256)

        ben_rep = run_scenario("BEN-1", seed=201, limits=limits, policy=ExecutionPolicy(dry_run=True))
        ben_obs = self._build_matching_observe_for_report(ben_rep, trigger_alert=False)
        ben_corr = correlate_run_with_cyrowall(
            ben_rep,
            ben_obs,
            repetition=1,
            simulator_pid=0,
            watched_labels=["Sandbox_work"],
            precheck_passed=True,
            scope_restored=True,
        )
        self.assertEqual(ben_corr.verdict, "VALID")
        self.assertFalse(ben_corr.alert_triggered)
        self.assertEqual(ben_corr.matched_mutating_ops, ben_corr.expected_mutating_ops)

        sus_rep = run_scenario("SUS-3", seed=301, limits=limits, policy=ExecutionPolicy(dry_run=True))
        sus_obs = self._build_matching_observe_for_report(sus_rep, trigger_alert=True)
        sus_corr = correlate_run_with_cyrowall(
            sus_rep,
            sus_obs,
            repetition=1,
            simulator_pid=0,
            watched_labels=["Sandbox_work"],
            precheck_passed=True,
            scope_restored=True,
        )
        self.assertEqual(sus_corr.verdict, "VALID")
        self.assertTrue(sus_corr.alert_triggered)
        self.assertEqual(sus_corr.peak_risk_score, 88)
        self.assertEqual(len(sus_corr.correlated_incident_ids), 1)

        ben_agg = aggregate_scenario_runs(ben_spec, [ben_corr])
        sus_agg = aggregate_scenario_runs(sus_spec, [sus_corr])
        self.assertEqual(ben_agg["alert_rate"], 0.0)
        self.assertEqual(sus_agg["alert_rate"], 1.0)

        # Verify Phase 5 report builds cleanly from mocked integration output.
        p5 = build_phase5_report(
            phase3_report={
                "response_mode": "ALERT_ONLY",
                "duration_secs": 1.2,
                "precheck": {"passed": True, "observation_layout": "mock"},
                "matrix_config": {
                    "repetitions_per_scenario": 1,
                    "total_runs": 2,
                    "valid_runs": 2,
                    "invalid_runs": 0,
                },
                "scope_restoration": {"all_scopes_restored": True},
                "overall_metrics": {
                    "false_positive_rate": 0.0,
                    "detection_rate_sus1_to_sus5": 1.0,
                    "event_latency_ms": {"p50": 3.0, "p95": 3.0, "max": 3.0},
                    "event_loss": {
                        "expected_mutating_ops": ben_corr.expected_mutating_ops
                        + sus_corr.expected_mutating_ops,
                        "matched_mutating_ops": ben_corr.matched_mutating_ops
                        + sus_corr.matched_mutating_ops,
                        "loss_rate": 0.0,
                    },
                    "duplicates": {"duplicate_rate": 0.0},
                    "sys_all_passed": True,
                    "targets": {
                        "detection_gte_95pct": {"target": 0.95, "measured": 1.0, "met": True},
                        "false_positive_lte_5pct": {"target": 0.05, "measured": 0.0, "met": True},
                        "latency_p95_lte_2000ms": {"target": 2000.0, "measured": 3.0, "met": True},
                        "event_loss_0pct": {"target": 0.0, "measured": 0.0, "met": True},
                    },
                },
                "scenarios": [ben_agg, sus_agg],
                "sys": {},
            }
        )
        self.assertEqual(p5["failures_count"], 0)
        md = render_markdown_report(p5)
        self.assertIn("Başarısız kontrol yok", md)


if __name__ == "__main__":
    unittest.main()
