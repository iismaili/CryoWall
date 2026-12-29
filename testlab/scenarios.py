"""Harmless benign (BEN-1..5) and suspicious (SUS-1..6) scenarios for CyroWall TestLab.

All filesystem operations are executed exclusively through `Sandbox` manifest-tracked
methods. No cryptographic libraries, network access, ransom notes, or external paths
are permitted.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Final, Protocol

from .errors import InvalidLimitError, LimitError, TestLabError, mask_path
from .limits import DEFAULT_LIMITS, ExecutionPolicy, SandboxLimits
from .prng import DeterministicPrng, shannon_entropy_mbit
from .reporting import ScenarioEventRecord, ScenarioReport, ThresholdStageRecord
from .sandbox import DEFAULT_SANDBOX_BASE, Sandbox

SIMULATED_RENAME_SUFFIX: Final[str] = ".simulated"
DEFAULT_SEED: Final[int] = 1337
DEFAULT_PACING_RATE_EPS: Final[float] = 16.0
DEFAULT_BENIGN_FILE_BYTES: Final[int] = 4096
DEFAULT_HIGH_ENTROPY_FILE_BYTES: Final[int] = 8192
DEFAULT_CANARY_FILE_BYTES: Final[int] = 2048


class CanaryAdapter(Protocol):
    """Optional adapter for providing sandbox-contained canary fixtures (TestLab or official API)."""

    @property
    def mode(self) -> str:
        """Identifier recorded in the JSON report (e.g. 'testlab_fixture' or 'official_test_api')."""
        ...

    def create_canaries(self, ctx: ScenarioContext, count: int) -> list[str]:
        """Create/register canary fixtures inside the sandbox and return their relative paths."""
        ...


class TestLabFixtureCanaryAdapter:
    """Default daemonless canary provider creating manifest-tracked TestLab fixtures."""

    mode: Final[str] = "testlab_fixture"

    def create_canaries(self, ctx: ScenarioContext, count: int) -> list[str]:
        exts = (".txt", ".csv")
        paths: list[str] = []
        size = min(DEFAULT_CANARY_FILE_BYTES, ctx.sandbox.limits.max_file_bytes)
        for idx in range(count):
            ext = exts[idx % len(exts)]
            rel_path = _sc_path(ctx, "canary", f"canary_{idx:02d}{ext}")
            data = ctx.prng.canary_fixture_bytes(size, index=idx)
            ctx.create(rel_path, data, tags=("canary", self.mode))
            paths.append(rel_path)
        return paths


@dataclass(frozen=True)
class ThresholdStageSpec:
    """Configuration for one graduated stage in `SUS-6` (`threshold-sweep`)."""

    stage: int
    file_count: int
    dir_count: int
    target_rate_eps: float

    def __post_init__(self) -> None:
        for name, val in (
            ("stage", self.stage),
            ("file_count", self.file_count),
            ("dir_count", self.dir_count),
        ):
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise InvalidLimitError(f"ThresholdStageSpec.{name} must be a positive integer")
        if (
            isinstance(self.target_rate_eps, bool)
            or not isinstance(self.target_rate_eps, (int, float))
            or not math.isfinite(float(self.target_rate_eps))
            or float(self.target_rate_eps) <= 0.0
        ):
            raise InvalidLimitError("ThresholdStageSpec.target_rate_eps must be finite and > 0")


DEFAULT_SWEEP_STAGES: Final[tuple[ThresholdStageSpec, ...]] = (
    ThresholdStageSpec(stage=1, file_count=2, dir_count=1, target_rate_eps=5.0),
    ThresholdStageSpec(stage=2, file_count=4, dir_count=2, target_rate_eps=10.0),
    ThresholdStageSpec(stage=3, file_count=6, dir_count=3, target_rate_eps=16.0),
)


@dataclass(frozen=True)
class ScenarioSpec:
    """Metadata describing a registered TestLab scenario."""

    name: str
    scenario_id: str
    category: str
    description: str
    expected: str

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.scenario_id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "expected": self.expected,
        }


@dataclass(frozen=True)
class ScenarioOptions:
    """Optional bounded scenario parameters (always enforced by SandboxLimits)."""

    file_count: int | None = None
    file_size: int | None = None
    pacing_rate_eps: float | None = DEFAULT_PACING_RATE_EPS
    sweep_stages: tuple[ThresholdStageSpec, ...] = DEFAULT_SWEEP_STAGES
    cleanup: bool = True
    flat_subdir: str | None = None

    def __post_init__(self) -> None:
        if self.file_count is not None:
            if isinstance(self.file_count, bool) or not isinstance(self.file_count, int):
                raise InvalidLimitError("file_count must be an integer")
            if self.file_count <= 0:
                raise InvalidLimitError("file_count must be > 0")
        if self.file_size is not None:
            if isinstance(self.file_size, bool) or not isinstance(self.file_size, int):
                raise InvalidLimitError("file_size must be an integer")
            if self.file_size <= 0:
                raise InvalidLimitError("file_size must be > 0")
        if self.pacing_rate_eps is not None:
            if isinstance(self.pacing_rate_eps, bool) or not isinstance(
                self.pacing_rate_eps, (int, float)
            ):
                raise InvalidLimitError("pacing_rate_eps must be numeric")
            if not math.isfinite(float(self.pacing_rate_eps)) or float(self.pacing_rate_eps) <= 0.0:
                raise InvalidLimitError("pacing_rate_eps must be finite and > 0")
        if self.flat_subdir is not None:
            if not isinstance(self.flat_subdir, str) or not self.flat_subdir.strip():
                raise InvalidLimitError("flat_subdir must be a non-empty relative directory name")
            if "/" in self.flat_subdir or "\\" in self.flat_subdir or ".." in self.flat_subdir:
                raise InvalidLimitError("flat_subdir must be a single safe directory name")


class _VirtualClock:
    """Monotonic virtual clock used in dry-run mode to avoid wall-clock sleeps."""

    def __init__(self, start: float = 0.0) -> None:
        self._now = start

    def now(self) -> float:
        return self._now

    def sleep(self, seconds: float) -> None:
        if seconds > 0.0:
            self._now += seconds


class ScenarioContext:
    """Execution helper wrapping `Sandbox` operations with pacing and structured event logging."""

    def __init__(
        self,
        *,
        sandbox: Sandbox,
        prng: DeterministicPrng,
        options: ScenarioOptions,
        clock: Callable[[], float],
        sleep_fn: Callable[[float], None],
        started_wall_utc: datetime,
        started_mono: float,
        canary_adapter: CanaryAdapter,
    ) -> None:
        self.sandbox = sandbox
        self.prng = prng
        self.options = options
        self._clock = clock
        self._sleep_fn = sleep_fn
        self._started_wall_utc = started_wall_utc
        self._started_mono = started_mono
        self._last_op_mono: float | None = None
        self._active_rate_eps: float | None = options.pacing_rate_eps
        self._active_stage: int | None = None
        self._canary_adapter = canary_adapter
        self.canary_mode: str | None = None
        self.events: list[ScenarioEventRecord] = []
        self.stages: list[ThresholdStageRecord] = []
        # In-memory cache used solely so dry-run read/archive/copy produces identical
        # deterministic bytes and metrics as execute mode without touching disk.
        self._payload_cache: dict[str, bytes] = {}

    @property
    def canary_adapter(self) -> CanaryAdapter:
        return self._canary_adapter

    def set_stage(self, stage: int | None, *, rate_eps: float | None = None) -> None:
        self._active_stage = stage
        if rate_eps is not None:
            self._active_rate_eps = rate_eps
        elif stage is None:
            self._active_rate_eps = self.options.pacing_rate_eps

    def monotonic_offset(self) -> float:
        return max(0.0, self._clock() - self._started_mono)

    def current_utc_iso(self) -> str:
        ts = self._started_wall_utc + timedelta(seconds=self.monotonic_offset())
        return ts.isoformat()

    def _pace(self) -> None:
        rate = self._active_rate_eps
        if rate is None or self._last_op_mono is None:
            return
        min_interval = 1.0 / rate
        now = self._clock()
        elapsed = now - self._last_op_mono
        remaining = min_interval - elapsed
        if remaining > 0.0:
            self._sleep_fn(remaining)

    def _record(
        self,
        *,
        op: str,
        rel_path: str,
        dst_rel_path: str | None,
        size_bytes: int,
        entropy_mbit: int,
        sha256: str | None,
        tags: tuple[str, ...] = (),
        event_mono: float | None = None,
    ) -> ScenarioEventRecord:
        now_mono = self._clock()
        self._last_op_mono = now_mono
        stamp_mono = event_mono if event_mono is not None else now_mono
        offset = max(0.0, stamp_mono - self._started_mono)
        ts = (self._started_wall_utc + timedelta(seconds=offset)).isoformat()
        rec = ScenarioEventRecord(
            seq=len(self.events) + 1,
            op=op,
            rel_path=rel_path,
            dst_rel_path=dst_rel_path,
            size_bytes=size_bytes,
            shannon_entropy_mbit=entropy_mbit,
            sha256=sha256,
            timestamp_utc=ts,
            monotonic_offset_secs=offset,
            stage=self._active_stage,
            tags=tags,
        )
        self.events.append(rec)
        return rec

    def create(
        self,
        rel_path: str,
        data: bytes,
        *,
        tags: tuple[str, ...] = ("fixture",),
    ) -> ScenarioEventRecord:
        self._pace()
        op_mono = self._clock()
        entry = self.sandbox.create_fixture(rel_path, data)
        self._payload_cache[entry.rel_path] = data
        return self._record(
            op="create",
            rel_path=entry.rel_path,
            dst_rel_path=None,
            size_bytes=entry.size,
            entropy_mbit=shannon_entropy_mbit(data),
            sha256=entry.sha256,
            tags=tags,
            event_mono=op_mono,
        )

    def read(
        self,
        rel_path: str,
        *,
        tags: tuple[str, ...] = ("fixture",),
    ) -> bytes:
        self._pace()
        op_mono = self._clock()
        disk_data = self.sandbox.read_fixture(rel_path)
        data = self._payload_cache.get(rel_path, b"") if self.sandbox.dry_run else disk_data
        self._record(
            op="read",
            rel_path=rel_path,
            dst_rel_path=None,
            size_bytes=len(data),
            entropy_mbit=shannon_entropy_mbit(data),
            sha256=None,
            tags=tags,
            event_mono=op_mono,
        )
        return data

    def modify(
        self,
        rel_path: str,
        data: bytes,
        *,
        tags: tuple[str, ...] = ("fixture",),
    ) -> ScenarioEventRecord:
        self._pace()
        op_mono = self._clock()
        entry = self.sandbox.modify_fixture(rel_path, data)
        self._payload_cache[entry.rel_path] = data
        return self._record(
            op="modify",
            rel_path=entry.rel_path,
            dst_rel_path=None,
            size_bytes=entry.size,
            entropy_mbit=shannon_entropy_mbit(data),
            sha256=entry.sha256,
            tags=tags,
            event_mono=op_mono,
        )

    def rename(
        self,
        src_rel_path: str,
        dst_rel_path: str,
        *,
        tags: tuple[str, ...] = ("fixture",),
    ) -> ScenarioEventRecord:
        self._pace()
        op_mono = self._clock()
        entry = self.sandbox.rename_fixture(src_rel_path, dst_rel_path)
        cached = self._payload_cache.pop(src_rel_path, b"")
        self._payload_cache[entry.rel_path] = cached
        return self._record(
            op="rename",
            rel_path=src_rel_path,
            dst_rel_path=entry.rel_path,
            size_bytes=entry.size,
            entropy_mbit=shannon_entropy_mbit(cached),
            sha256=entry.sha256,
            tags=tags,
            event_mono=op_mono,
        )

    def delete(
        self,
        rel_path: str,
        *,
        tags: tuple[str, ...] = ("fixture",),
    ) -> ScenarioEventRecord:
        self._pace()
        op_mono = self._clock()
        cached = self._payload_cache.get(rel_path, b"")
        self.sandbox.delete_fixture(rel_path)
        self._payload_cache.pop(rel_path, None)
        return self._record(
            op="delete",
            rel_path=rel_path,
            dst_rel_path=None,
            size_bytes=len(cached),
            entropy_mbit=0,
            sha256=None,
            tags=tags,
            event_mono=op_mono,
        )


def _effective_count(options: ScenarioOptions, default: int) -> int:
    return options.file_count if options.file_count is not None else default


def _effective_size(ctx: ScenarioContext, default: int) -> int:
    size = ctx.options.file_size if ctx.options.file_size is not None else default
    max_allowed = ctx.sandbox.limits.max_file_bytes
    if size > max_allowed:
        raise LimitError(
            f"Requested fixture size ({size} B) exceeds max_file_bytes ({max_allowed} B)"
        )
    return size


def _sc_path(ctx: ScenarioContext, subdir: str, filename: str) -> str:
    """Build relative fixture path, optionally flattened into one dir for single-root observers."""
    flat = ctx.options.flat_subdir
    if flat is not None:
        prefix = subdir.replace("/", "_")
        return f"{flat}/{prefix}_{filename}"
    return f"{subdir}/{filename}"


# --- Benign Scenarios (BEN-1 .. BEN-5) ---


def _run_benign_create(ctx: ScenarioContext) -> None:
    """BEN-1: Create low-entropy benign text and CSV fixtures across two directories."""
    count = _effective_count(ctx.options, 6)
    size = _effective_size(ctx, DEFAULT_BENIGN_FILE_BYTES)
    for idx in range(count):
        subdir = f"docs_{idx % 2:02d}"
        if idx % 2 == 0:
            rel_path = _sc_path(ctx, subdir, f"note_{idx:02d}.txt")
            data = ctx.prng.benign_text_bytes(size, label=f"note_{idx:02d}")
        else:
            rel_path = _sc_path(ctx, subdir, f"data_{idx:02d}.csv")
            data = ctx.prng.benign_csv_bytes(size, label=f"data_{idx:02d}")
        ctx.create(rel_path, data, tags=("benign", "create"))


def _run_benign_build_burst(ctx: ScenarioContext) -> None:
    """BEN-2: Simulate compiler/build burst with temp objects, updates, cleanup, and output."""
    obj_count = _effective_count(ctx.options, 4)
    size = _effective_size(ctx, DEFAULT_BENIGN_FILE_BYTES)

    obj_paths: list[str] = []
    for idx in range(obj_count):
        rel = _sc_path(ctx, "build/obj", f"unit_{idx:02d}.o")
        data = ctx.prng.benign_text_bytes(size, label=f"obj_{idx:02d}")
        ctx.create(rel, data, tags=("benign", "build-object"))
        obj_paths.append(rel)

    tmp_paths: list[str] = []
    for idx in range(min(2, obj_count)):
        rel = _sc_path(ctx, "build/tmp", f"link_{idx:02d}.tmp")
        data = ctx.prng.benign_text_bytes(max(256, size // 2), label=f"tmp_{idx:02d}")
        ctx.create(rel, data, tags=("benign", "build-temp"))
        tmp_paths.append(rel)

    # Incremental read + rebuild on the first two object files.
    for idx, rel in enumerate(obj_paths[:2]):
        ctx.read(rel, tags=("benign", "build-read"))
        updated = ctx.prng.benign_text_bytes(size, label=f"obj_rebuilt_{idx:02d}")
        ctx.modify(rel, updated, tags=("benign", "build-update"))

    # Remove intermediate temp files (manifest-tracked).
    for rel in tmp_paths:
        ctx.delete(rel, tags=("benign", "build-cleanup"))

    # Emit final low-entropy build manifest/artifact.
    out_data = ctx.prng.benign_text_bytes(size, label="build_output")
    ctx.create(_sc_path(ctx, "build/out", "app_manifest.txt"), out_data, tags=("benign", "build-output"))


def _run_benign_copy_move(ctx: ScenarioContext) -> None:
    """BEN-3: Create fixtures in src/, copy to staging/, move to output/ keeping extensions."""
    count = _effective_count(ctx.options, 4)
    size = _effective_size(ctx, DEFAULT_BENIGN_FILE_BYTES)

    for idx in range(count):
        ext = ".txt" if idx % 2 == 0 else ".csv"
        src_rel = _sc_path(ctx, "src", f"item_{idx:02d}{ext}")
        staging_rel = _sc_path(ctx, "staging", f"item_{idx:02d}{ext}")
        out_rel = _sc_path(ctx, "output", f"item_{idx:02d}{ext}")

        if ext == ".txt":
            data = ctx.prng.benign_text_bytes(size, label=f"item_{idx:02d}")
        else:
            data = ctx.prng.benign_csv_bytes(size, label=f"item_{idx:02d}")

        ctx.create(src_rel, data, tags=("benign", "source"))
        copied_data = ctx.read(src_rel, tags=("benign", "copy-read"))
        ctx.create(staging_rel, copied_data, tags=("benign", "copy-write"))
        ctx.rename(staging_rel, out_rel, tags=("benign", "move-same-ext"))


def _run_benign_archive(ctx: ScenarioContext) -> None:
    """BEN-4: Create benign fixtures and pack legitimate high-entropy .gz and .zip archives."""
    count = _effective_count(ctx.options, 4)
    src_size = _effective_size(ctx, 12 * 1024)

    source_paths: list[str] = []
    for idx in range(count):
        rel = _sc_path(ctx, "archive_src", f"report_{idx:02d}.txt")
        data = ctx.prng.archive_source_bytes(src_size)
        ctx.create(rel, data, tags=("benign", "archive-source"))
        source_paths.append(rel)

    members: dict[str, bytes] = {}
    for idx, rel in enumerate(source_paths):
        content = ctx.read(rel, tags=("benign", "archive-read"))
        members[f"report_{idx:02d}.txt"] = content
        if idx < 2:
            gz_bytes = ctx.prng.build_deterministic_gzip(content)
            ctx.create(
                _sc_path(ctx, "archives", f"report_{idx:02d}.txt.gz"),
                gz_bytes,
                tags=("benign", "archive-gzip"),
            )

    # Create two legitimate deterministic ZIP bundles.
    half = max(1, len(members) // 2)
    keys = sorted(members.keys())
    bundle_a = {k: members[k] for k in keys[:half]}
    bundle_b = {k: members[k] for k in keys[half:]} or bundle_a

    ctx.create(
        _sc_path(ctx, "archives", "bundle_00.zip"),
        ctx.prng.build_deterministic_zip(bundle_a),
        tags=("benign", "archive-zip"),
    )
    ctx.create(
        _sc_path(ctx, "archives", "bundle_01.zip"),
        ctx.prng.build_deterministic_zip(bundle_b),
        tags=("benign", "archive-zip"),
    )


def _run_benign_bulk_rename(ctx: ScenarioContext) -> None:
    """BEN-5: Bulk-rename benign fixtures while preserving normal extensions (.txt/.csv)."""
    count = _effective_count(ctx.options, 6)
    size = _effective_size(ctx, DEFAULT_BENIGN_FILE_BYTES)

    created: list[tuple[str, str]] = []
    for idx in range(count):
        subdir = f"batch_{idx % 2:02d}"
        ext = ".txt" if idx % 2 == 0 else ".csv"
        src = _sc_path(ctx, subdir, f"file_{idx:02d}{ext}")
        dst = _sc_path(ctx, subdir, f"file_2026_{idx:02d}{ext}")
        if ext == ".txt":
            data = ctx.prng.benign_text_bytes(size, label=f"batch_{idx:02d}")
        else:
            data = ctx.prng.benign_csv_bytes(size, label=f"batch_{idx:02d}")
        ctx.create(src, data, tags=("benign", "bulk-rename-seed"))
        created.append((src, dst))

    for src, dst in created:
        ctx.rename(src, dst, tags=("benign", "bulk-rename-normal-ext"))


# --- Suspicious Scenarios (SUS-1 .. SUS-6) ---


def _run_suspicious_entropy_new(ctx: ScenarioContext) -> None:
    """SUS-1: Create new fixtures filled with high-entropy seeded PRNG bytes."""
    count = _effective_count(ctx.options, 8)
    size = _effective_size(ctx, DEFAULT_HIGH_ENTROPY_FILE_BYTES)
    dir_count = min(4, max(1, count))

    for idx in range(count):
        subdir = f"drop_{idx % dir_count:02d}"
        rel_path = _sc_path(ctx, subdir, f"blob_{idx:02d}.dat")
        data = ctx.prng.high_entropy_bytes(size)
        ctx.create(rel_path, data, tags=("suspicious", "entropy-new"))


def _run_suspicious_entropy_rewrite(ctx: ScenarioContext) -> None:
    """SUS-2: Create low-entropy manifest fixtures, then overwrite them with high-entropy PRNG."""
    count = _effective_count(ctx.options, 8)
    high_size = _effective_size(ctx, DEFAULT_HIGH_ENTROPY_FILE_BYTES)
    init_size = min(DEFAULT_BENIGN_FILE_BYTES, high_size)
    dir_count = min(4, max(1, count))

    fixtures: list[str] = []
    for idx in range(count):
        subdir = f"work_{idx % dir_count:02d}"
        rel_path = _sc_path(ctx, subdir, f"doc_{idx:02d}.txt")
        data = ctx.prng.benign_text_bytes(init_size, label=f"work_{idx:02d}")
        ctx.create(rel_path, data, tags=("suspicious", "seed-fixture"))
        fixtures.append(rel_path)

    for rel_path in fixtures:
        prng_bytes = ctx.prng.high_entropy_bytes(high_size)
        ctx.modify(rel_path, prng_bytes, tags=("suspicious", "entropy-rewrite"))


def _run_suspicious_rename(ctx: ScenarioContext) -> None:
    """SUS-3: Rename manifest-tracked fixtures by appending the `.simulated` suffix."""
    count = _effective_count(ctx.options, 8)
    size = _effective_size(ctx, DEFAULT_BENIGN_FILE_BYTES)
    dir_count = min(4, max(1, count))

    fixtures: list[str] = []
    for idx in range(count):
        subdir = f"docs_{idx % dir_count:02d}"
        ext = ".txt" if idx % 2 == 0 else ".csv"
        rel_path = _sc_path(ctx, subdir, f"record_{idx:02d}{ext}")
        data = (
            ctx.prng.benign_text_bytes(size, label=f"rec_{idx:02d}")
            if ext == ".txt"
            else ctx.prng.benign_csv_bytes(size, label=f"rec_{idx:02d}")
        )
        ctx.create(rel_path, data, tags=("suspicious", "seed-fixture"))
        fixtures.append(rel_path)

    for rel_path in fixtures:
        ctx.rename(
            rel_path,
            f"{rel_path}{SIMULATED_RENAME_SUFFIX}",
            tags=("suspicious", "rename-simulated"),
        )


def _run_suspicious_canary(ctx: ScenarioContext) -> None:
    """SUS-4: Touch/modify/rename only manifest-tracked TestLab (or API) canary fixtures."""
    count = _effective_count(ctx.options, 2)
    ctx.canary_mode = ctx.canary_adapter.mode
    canary_paths = ctx.canary_adapter.create_canaries(ctx, count)
    mod_size = _effective_size(ctx, DEFAULT_CANARY_FILE_BYTES)

    for rel_path in canary_paths:
        prng_bytes = ctx.prng.high_entropy_bytes(mod_size)
        ctx.modify(rel_path, prng_bytes, tags=("suspicious", "canary-modify", ctx.canary_mode))
        ctx.rename(
            rel_path,
            f"{rel_path}{SIMULATED_RENAME_SUFFIX}",
            tags=("suspicious", "canary-rename", ctx.canary_mode),
        )


def _run_suspicious_mixed(ctx: ScenarioContext) -> None:
    """SUS-5: Combine multi-dir high-entropy rewrite, `.simulated` rename, and canary touch."""
    count = _effective_count(ctx.options, 6)
    high_size = _effective_size(ctx, DEFAULT_HIGH_ENTROPY_FILE_BYTES)
    init_size = min(DEFAULT_BENIGN_FILE_BYTES, high_size)
    dir_count = min(3, max(1, count))

    fixtures: list[str] = []
    for idx in range(count):
        subdir = f"mix_{idx % dir_count:02d}"
        rel_path = _sc_path(ctx, subdir, f"doc_{idx:02d}.txt")
        data = ctx.prng.benign_text_bytes(init_size, label=f"mix_{idx:02d}")
        ctx.create(rel_path, data, tags=("suspicious", "mixed-seed"))
        fixtures.append(rel_path)

    ctx.canary_mode = ctx.canary_adapter.mode
    canary_paths = ctx.canary_adapter.create_canaries(ctx, 2)

    for rel_path in fixtures:
        ctx.modify(
            rel_path,
            ctx.prng.high_entropy_bytes(high_size),
            tags=("suspicious", "mixed-entropy-rewrite"),
        )
    for rel_path in canary_paths:
        ctx.modify(
            rel_path,
            ctx.prng.high_entropy_bytes(min(DEFAULT_CANARY_FILE_BYTES, high_size)),
            tags=("suspicious", "mixed-canary-modify", ctx.canary_mode),
        )

    for rel_path in fixtures:
        ctx.rename(
            rel_path,
            f"{rel_path}{SIMULATED_RENAME_SUFFIX}",
            tags=("suspicious", "mixed-rename-simulated"),
        )
    for rel_path in canary_paths:
        ctx.rename(
            rel_path,
            f"{rel_path}{SIMULATED_RENAME_SUFFIX}",
            tags=("suspicious", "mixed-canary-rename", ctx.canary_mode),
        )


def _run_suspicious_threshold_sweep(ctx: ScenarioContext) -> None:
    """SUS-6: Graduated multi-stage sweep increasing file count, directory spread, and rate."""
    high_size = _effective_size(ctx, DEFAULT_BENIGN_FILE_BYTES)
    init_size = min(2048, high_size)

    for spec in ctx.options.sweep_stages:
        stage_start_offset = ctx.monotonic_offset()
        stage_start_utc = ctx.current_utc_iso()
        events_before = len(ctx.events)

        ctx.set_stage(spec.stage, rate_eps=spec.target_rate_eps)
        stage_fixtures: list[str] = []
        dir_count = max(1, spec.dir_count)
        for idx in range(spec.file_count):
            subdir = f"stage_{spec.stage:02d}/dir_{idx % dir_count:02d}"
            rel_path = _sc_path(ctx, subdir, f"item_{idx:02d}.txt")
            data = ctx.prng.benign_text_bytes(init_size, label=f"s{spec.stage}_{idx:02d}")
            ctx.create(rel_path, data, tags=("suspicious", "sweep-seed"))
            stage_fixtures.append(rel_path)

        for rel_path in stage_fixtures:
            ctx.modify(
                rel_path,
                ctx.prng.high_entropy_bytes(high_size),
                tags=("suspicious", "sweep-entropy-rewrite"),
            )

        for rel_path in stage_fixtures:
            ctx.rename(
                rel_path,
                f"{rel_path}{SIMULATED_RENAME_SUFFIX}",
                tags=("suspicious", "sweep-rename-simulated"),
            )

        stage_end_offset = ctx.monotonic_offset()
        stage_end_utc = ctx.current_utc_iso()
        ctx.stages.append(
            ThresholdStageRecord(
                stage=spec.stage,
                file_count=spec.file_count,
                dir_count=dir_count,
                target_rate_eps=spec.target_rate_eps,
                event_count=len(ctx.events) - events_before,
                started_at_utc=stage_start_utc,
                finished_at_utc=stage_end_utc,
                duration_secs=max(0.0, stage_end_offset - stage_start_offset),
            )
        )

    ctx.set_stage(None)


ScenarioFn = Callable[[ScenarioContext], None]

_REGISTRY_ENTRIES: Final[tuple[tuple[ScenarioSpec, ScenarioFn], ...]] = (
    (
        ScenarioSpec(
            name="create",
            scenario_id="BEN-1",
            category="benign",
            description="Create low-entropy benign text and CSV fixtures",
            expected="alarm yok",
        ),
        _run_benign_create,
    ),
    (
        ScenarioSpec(
            name="build-burst",
            scenario_id="BEN-2",
            category="benign",
            description="Simulate compiler/build burst with temp objects, updates, and cleanup",
            expected="alarm yok",
        ),
        _run_benign_build_burst,
    ),
    (
        ScenarioSpec(
            name="copy-move",
            scenario_id="BEN-3",
            category="benign",
            description="Copy fixtures to staging and move to output keeping normal extensions",
            expected="alarm yok",
        ),
        _run_benign_copy_move,
    ),
    (
        ScenarioSpec(
            name="archive",
            scenario_id="BEN-4",
            category="benign",
            description="Generate legitimate high-entropy gzip and zip archives with valid magic",
            expected="alarm yok",
        ),
        _run_benign_archive,
    ),
    (
        ScenarioSpec(
            name="toplu-rename",
            scenario_id="BEN-5",
            category="benign",
            description="Bulk-rename benign fixtures preserving normal extensions",
            expected="alarm yok",
        ),
        _run_benign_bulk_rename,
    ),
    (
        ScenarioSpec(
            name="entropy-new",
            scenario_id="SUS-1",
            category="suspicious",
            description="Create new fixtures filled with high-entropy seeded PRNG bytes",
            expected="alarm",
        ),
        _run_suspicious_entropy_new,
    ),
    (
        ScenarioSpec(
            name="entropy-rewrite",
            scenario_id="SUS-2",
            category="suspicious",
            description="Overwrite manifest-tracked low-entropy fixtures with high-entropy PRNG bytes",
            expected="alarm",
        ),
        _run_suspicious_entropy_rewrite,
    ),
    (
        ScenarioSpec(
            name="rename",
            scenario_id="SUS-3",
            category="suspicious",
            description="Rename manifest-tracked fixtures appending the .simulated extension",
            expected="rename sinyali",
        ),
        _run_suspicious_rename,
    ),
    (
        ScenarioSpec(
            name="canary",
            scenario_id="SUS-4",
            category="suspicious",
            description="Touch, modify, and rename (.simulated) manifest-tracked TestLab canary fixtures",
            expected="canary alarmi",
        ),
        _run_suspicious_canary,
    ),
    (
        ScenarioSpec(
            name="mixed",
            scenario_id="SUS-5",
            category="suspicious",
            description="Multi-signal harmless simulation (entropy rewrite + .simulated rename + canary)",
            expected="yuksek risk",
        ),
        _run_suspicious_mixed,
    ),
    (
        ScenarioSpec(
            name="threshold-sweep",
            scenario_id="SUS-6",
            category="suspicious",
            description="Graduated stages increasing file count and rate to report detection thresholds",
            expected="tespit siniri raporlanir",
        ),
        _run_suspicious_threshold_sweep,
    ),
)

SCENARIOS_BY_NAME: Final[dict[str, tuple[ScenarioSpec, ScenarioFn]]] = {
    spec.name: (spec, fn) for spec, fn in _REGISTRY_ENTRIES
}
SCENARIOS_BY_ID: Final[dict[str, tuple[ScenarioSpec, ScenarioFn]]] = {
    spec.scenario_id.lower(): (spec, fn) for spec, fn in _REGISTRY_ENTRIES
}


def list_scenarios() -> list[ScenarioSpec]:
    """Return all registered BEN/SUS scenario specs in canonical matrix order."""
    return [spec for spec, _fn in _REGISTRY_ENTRIES]


def resolve_scenario(identifier: str) -> tuple[ScenarioSpec, ScenarioFn]:
    """Resolve a scenario by canonical name (e.g. 'entropy-rewrite') or matrix ID (e.g. 'SUS-2')."""
    if not isinstance(identifier, str) or not identifier.strip():
        raise ValueError("Scenario identifier must be a non-empty string")
    key = identifier.strip().lower()
    if key in SCENARIOS_BY_NAME:
        return SCENARIOS_BY_NAME[key]
    if key in SCENARIOS_BY_ID:
        return SCENARIOS_BY_ID[key]
    valid = ", ".join(f"{s.name} ({s.scenario_id})" for s in list_scenarios())
    raise ValueError(f"Unknown scenario {identifier!r}. Available: {valid}")


def run_scenario(
    scenario: str,
    *,
    seed: int = DEFAULT_SEED,
    limits: SandboxLimits = DEFAULT_LIMITS,
    policy: ExecutionPolicy | None = None,
    options: ScenarioOptions | None = None,
    canary_adapter: CanaryAdapter | None = None,
    clock: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    on_sandbox_ready: Callable[[Sandbox, ScenarioSpec], None] | None = None,
    on_scenario_finished: Callable[[Sandbox, ScenarioSpec, list[ScenarioEventRecord]], None]
    | None = None,
) -> ScenarioReport:
    """Execute a registered scenario inside a freshly created guarded sandbox.

    Defaults to `ExecutionPolicy(dry_run=True, response_mode="ALERT_ONLY")`.
    On `TestLabError` (e.g. limit violation), cleans up safely when possible and
    returns a structured failed `ScenarioReport` (or callers can inspect `report.status`).
    """
    spec, runner_fn = resolve_scenario(scenario)
    active_policy = policy if policy is not None else ExecutionPolicy()
    active_options = options if options is not None else ScenarioOptions()
    active_canary = canary_adapter if canary_adapter is not None else TestLabFixtureCanaryAdapter()
    prng = DeterministicPrng(seed)

    # Dry-run uses a monotonic virtual clock by default so pacing enforces limits without delay.
    if clock is None and sleep_fn is None:
        if active_policy.dry_run:
            vclock = _VirtualClock(0.0)
            active_clock: Callable[[], float] = vclock.now
            active_sleep: Callable[[float], None] = vclock.sleep
        else:
            active_clock = time.monotonic
            active_sleep = time.sleep
    else:
        active_clock = clock if clock is not None else time.monotonic
        active_sleep = sleep_fn if sleep_fn is not None else (lambda _dt: None)

    sandbox = Sandbox.create(
        parent_dir=DEFAULT_SANDBOX_BASE,
        limits=limits,
        policy=active_policy,
        clock=active_clock,
    )

    if on_sandbox_ready is not None:
        try:
            on_sandbox_ready(sandbox, spec)
        except Exception:
            if active_options.cleanup:
                try:
                    sandbox.cleanup()
                except TestLabError:
                    pass
            raise

    started_wall = datetime.now(timezone.utc)
    started_mono = active_clock()

    ctx = ScenarioContext(
        sandbox=sandbox,
        prng=prng,
        options=active_options,
        clock=active_clock,
        sleep_fn=active_sleep,
        started_wall_utc=started_wall,
        started_mono=started_mono,
        canary_adapter=active_canary,
    )

    status = "completed"
    error_msg: str | None = None
    error_type: str | None = None
    cleaned_up = False

    try:
        runner_fn(ctx)
    except TestLabError as exc:
        status = "failed"
        error_type = type(exc).__name__
        error_msg = str(exc)
    finally:
        if on_scenario_finished is not None:
            try:
                on_scenario_finished(sandbox, spec, ctx.events)
            except Exception as hook_exc:
                if status == "completed":
                    status = "failed"
                    error_type = type(hook_exc).__name__
                    error_msg = f"Post-scenario hook failed: {hook_exc}"
        if active_options.cleanup:
            try:
                sandbox.cleanup()
                cleaned_up = True
            except TestLabError as cleanup_exc:
                cleaned_up = False
                if status == "completed":
                    status = "failed"
                    error_type = type(cleanup_exc).__name__
                    error_msg = f"Cleanup failed closed: {cleanup_exc}"

    duration_secs = max(0.0, active_clock() - started_mono)
    finished_wall = started_wall + timedelta(seconds=duration_secs)

    return ScenarioReport(
        run_id=sandbox.run_id,
        scenario=spec.name,
        scenario_id=spec.scenario_id,
        category=spec.category,
        seed=seed,
        dry_run=active_policy.dry_run,
        response_mode=active_policy.response_mode,
        sandbox_root=mask_path(sandbox.root_path),
        status=status,
        started_at_utc=started_wall.isoformat(),
        finished_at_utc=finished_wall.isoformat(),
        duration_secs=duration_secs,
        limits=limits.to_dict(),
        events=ctx.events,
        stages=ctx.stages,
        canary_mode=ctx.canary_mode,
        cleaned_up=cleaned_up,
        error=error_msg,
        error_type=error_type,
    )
