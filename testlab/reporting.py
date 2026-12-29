"""Structured JSON run-log schema for CyroWall TestLab scenario executions."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Final

from .errors import mask_path

LOG_SCHEMA_VERSION: Final[int] = 1


@dataclass(frozen=True)
class ScenarioEventRecord:
    """Single deterministic filesystem operation emitted by a scenario."""

    seq: int
    op: str
    rel_path: str
    dst_rel_path: str | None
    size_bytes: int
    shannon_entropy_mbit: int
    sha256: str | None
    timestamp_utc: str
    monotonic_offset_secs: float
    stage: int | None = None
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "op": self.op,
            "rel_path": self.rel_path,
            "dst_rel_path": self.dst_rel_path,
            "size_bytes": self.size_bytes,
            "shannon_entropy_mbit": self.shannon_entropy_mbit,
            "sha256": self.sha256,
            "timestamp_utc": self.timestamp_utc,
            "monotonic_offset_secs": round(self.monotonic_offset_secs, 6),
            "stage": self.stage,
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class ThresholdStageRecord:
    """Summary metrics for one stage of the `threshold-sweep` scenario."""

    stage: int
    file_count: int
    dir_count: int
    target_rate_eps: float
    event_count: int
    started_at_utc: str
    finished_at_utc: str
    duration_secs: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "file_count": self.file_count,
            "dir_count": self.dir_count,
            "target_rate_eps": self.target_rate_eps,
            "event_count": self.event_count,
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": self.finished_at_utc,
            "duration_secs": round(self.duration_secs, 6),
        }


@dataclass
class ScenarioReport:
    """Complete JSON-serializable execution log for a TestLab simulator run."""

    run_id: str
    scenario: str
    scenario_id: str
    category: str
    seed: int
    dry_run: bool
    response_mode: str
    sandbox_root: str
    status: str
    started_at_utc: str
    finished_at_utc: str
    duration_secs: float
    limits: dict[str, int | float]
    events: list[ScenarioEventRecord] = field(default_factory=list)
    stages: list[ThresholdStageRecord] = field(default_factory=list)
    canary_mode: str | None = None
    cleaned_up: bool = False
    error: str | None = None
    error_type: str | None = None

    def op_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ev in self.events:
            counts[ev.op] = counts.get(ev.op, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        counts = self.op_counts()
        bytes_written = sum(
            ev.size_bytes for ev in self.events if ev.op in ("create", "modify")
        )
        max_entropy = max(
            (ev.shannon_entropy_mbit for ev in self.events if ev.op in ("create", "modify")),
            default=0,
        )
        return {
            "schema_version": LOG_SCHEMA_VERSION,
            "run_id": self.run_id,
            "scenario": self.scenario,
            "scenario_id": self.scenario_id,
            "category": self.category,
            "seed": self.seed,
            "dry_run": self.dry_run,
            "response_mode": self.response_mode,
            "sandbox_root": mask_path(self.sandbox_root),
            "status": self.status,
            "cleaned_up": self.cleaned_up,
            "error_type": self.error_type,
            "error": self.error,
            "started_at_utc": self.started_at_utc,
            "finished_at_utc": self.finished_at_utc,
            "duration_secs": round(self.duration_secs, 6),
            "event_count": len(self.events),
            "op_counts": counts,
            "limits": dict(self.limits),
            "summary": {
                "files_created": counts.get("create", 0),
                "files_read": counts.get("read", 0),
                "files_modified": counts.get("modify", 0),
                "files_renamed": counts.get("rename", 0),
                "files_deleted": counts.get("delete", 0),
                "bytes_written": bytes_written,
                "max_shannon_entropy_mbit": max_entropy,
                "canary_mode": self.canary_mode,
                "stages": [stage.to_dict() for stage in self.stages],
            },
            "events": [ev.to_dict() for ev in self.events],
        }

    def to_json(self, *, pretty: bool = True) -> str:
        if pretty:
            return json.dumps(self.to_dict(), indent=2, sort_keys=False)
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=False)
