"""Hardcoded safety ceilings, default limits, and monotonic limit enforcement.

Hard ceilings are deliberately sized to exceed CyroWall's Phase 0 detection thresholds
(from docs/testlab/DISCOVERY.md):
  - distinct_files top tier: >= 25 (window cap: 64) -> HARD_MAX_FILES = 64
  - write_burst top tier:    >= 40 ops              -> HARD_MAX_EVENTS_PER_SEC = 100.0
  - distinct_dirs top tier:  >= 8  (window cap: 32) -> HARD_MAX_DIRS = 32
  - entropy sample budget:   64 samples / 256 KiB   -> HARD_MAX_FILE_BYTES = 512 KiB
  - default detection window: 30 s                  -> HARD_MAX_DURATION_SECS = 35.0
"""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Final

from .errors import (
    DurationLimitExceededError,
    InvalidLimitError,
    LimitError,
    RateLimitExceededError,
)

# Default operational safety posture (AGENTS.md: "Varsayılan: dry-run + ALERT_ONLY").
DEFAULT_DRY_RUN: Final[bool] = True
DEFAULT_RESPONSE_MODE: Final[str] = "ALERT_ONLY"
ALLOWED_RESPONSE_MODES: Final[frozenset[str]] = frozenset({"ALERT_ONLY", "SUSPEND"})

# Hardcoded upper ceilings — immutable in code and cannot be exceeded by runtime config.
HARD_MAX_FILES: Final[int] = 64
HARD_MAX_FILE_BYTES: Final[int] = 512 * 1024  # 512 KiB
HARD_MAX_TOTAL_BYTES: Final[int] = 16 * 1024 * 1024  # 16 MiB
HARD_MAX_DURATION_SECS: Final[float] = 35.0
HARD_MAX_EVENTS_PER_SEC: Final[float] = 100.0
HARD_MAX_DIRS: Final[int] = 32
HARD_MAX_TOTAL_OPS: Final[int] = 512


def _validate_positive_int(name: str, value: object, hard_max: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidLimitError(f"Limit '{name}' must be an integer, got {type(value).__name__}")
    if value <= 0:
        raise InvalidLimitError(f"Limit '{name}' must be > 0, got {value}")
    if value > hard_max:
        raise InvalidLimitError(
            f"Limit '{name}' ({value}) exceeds hardcoded ceiling ({hard_max})"
        )
    return value


def _validate_positive_float(name: str, value: object, hard_max: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidLimitError(f"Limit '{name}' must be numeric, got {type(value).__name__}")
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        raise InvalidLimitError(f"Limit '{name}' must be finite and > 0, got {value}")
    if fval > hard_max:
        raise InvalidLimitError(
            f"Limit '{name}' ({fval}) exceeds hardcoded ceiling ({hard_max})"
        )
    return fval


@dataclass(frozen=True)
class ExecutionPolicy:
    """Default execution policy enforcing dry-run + ALERT_ONLY by default."""

    dry_run: bool = DEFAULT_DRY_RUN
    response_mode: str = DEFAULT_RESPONSE_MODE

    def __post_init__(self) -> None:
        if not isinstance(self.dry_run, bool):
            raise InvalidLimitError("dry_run must be a boolean")
        if self.response_mode not in ALLOWED_RESPONSE_MODES:
            raise InvalidLimitError(f"Unsupported response_mode: {self.response_mode!r}")


@dataclass(frozen=True)
class SandboxLimits:
    """Validated runtime limits bounded by hardcoded safety ceilings."""

    max_files: int = 24
    max_file_bytes: int = 256 * 1024  # 256 KiB
    max_total_bytes: int = 4 * 1024 * 1024  # 4 MiB
    max_duration_secs: float = 10.0
    max_events_per_sec: float = 20.0
    max_dirs: int = 16
    max_total_ops: int = 128

    def __post_init__(self) -> None:
        _validate_positive_int("max_files", self.max_files, HARD_MAX_FILES)
        _validate_positive_int("max_file_bytes", self.max_file_bytes, HARD_MAX_FILE_BYTES)
        _validate_positive_int("max_total_bytes", self.max_total_bytes, HARD_MAX_TOTAL_BYTES)
        _validate_positive_float("max_duration_secs", self.max_duration_secs, HARD_MAX_DURATION_SECS)
        _validate_positive_float(
            "max_events_per_sec", self.max_events_per_sec, HARD_MAX_EVENTS_PER_SEC
        )
        _validate_positive_int("max_dirs", self.max_dirs, HARD_MAX_DIRS)
        _validate_positive_int("max_total_ops", self.max_total_ops, HARD_MAX_TOTAL_OPS)
        if self.max_file_bytes > self.max_total_bytes:
            raise InvalidLimitError(
                f"max_file_bytes ({self.max_file_bytes}) cannot exceed "
                f"max_total_bytes ({self.max_total_bytes})"
            )

    def to_dict(self) -> dict[str, int | float]:
        return {
            "max_files": self.max_files,
            "max_file_bytes": self.max_file_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_duration_secs": self.max_duration_secs,
            "max_events_per_sec": self.max_events_per_sec,
            "max_dirs": self.max_dirs,
            "max_total_ops": self.max_total_ops,
        }


DEFAULT_LIMITS: Final[SandboxLimits] = SandboxLimits()


class LimitEnforcer:
    """Tracks and enforces file count, byte size, duration, total ops, and event rate."""

    def __init__(
        self,
        limits: SandboxLimits = DEFAULT_LIMITS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(limits, SandboxLimits):
            raise InvalidLimitError("limits must be a SandboxLimits instance")
        self._limits = limits
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._started_at: float = self._clock()
        self._last_ts: float = self._started_at
        self._event_timestamps: deque[float] = deque()
        self._total_ops: int = 0

    @property
    def limits(self) -> SandboxLimits:
        return self._limits

    @property
    def total_ops(self) -> int:
        return self._total_ops

    def elapsed_secs(self) -> float:
        now = self._clock()
        if not math.isfinite(now) or now < self._last_ts:
            raise DurationLimitExceededError("Non-monotonic clock detected; failing closed")
        self._last_ts = now
        return now - self._started_at

    def check_duration(self) -> float:
        elapsed = self.elapsed_secs()
        if elapsed > self._limits.max_duration_secs:
            raise DurationLimitExceededError(
                f"Elapsed time ({elapsed:.3f}s) exceeds limit ({self._limits.max_duration_secs:.3f}s)"
            )
        return elapsed

    def record_event(self) -> None:
        """Enforce duration, total op cap, and sliding 1-second event rate."""
        self.check_duration()
        now = self._last_ts

        if self._total_ops + 1 > self._limits.max_total_ops:
            raise LimitError(
                f"Operation count ({self._total_ops + 1}) exceeds max_total_ops "
                f"({self._limits.max_total_ops})"
            )

        # Sliding 1.0-second window (inclusive of events within the trailing 1 second).
        cutoff = now - 1.0
        while self._event_timestamps and self._event_timestamps[0] <= cutoff:
            self._event_timestamps.popleft()

        if len(self._event_timestamps) + 1 > self._limits.max_events_per_sec:
            raise RateLimitExceededError(
                f"Event rate ({len(self._event_timestamps) + 1}/s) exceeds "
                f"max_events_per_sec ({self._limits.max_events_per_sec}/s)"
            )

        self._event_timestamps.append(now)
        self._total_ops += 1

    def check_file_write(
        self,
        *,
        new_file_size: int,
        current_file_count: int,
        current_total_bytes: int,
        is_new_file: bool,
        previous_file_size: int = 0,
    ) -> None:
        if new_file_size < 0:
            raise LimitError("File size cannot be negative")
        if new_file_size > self._limits.max_file_bytes:
            raise LimitError(
                f"File size ({new_file_size} B) exceeds max_file_bytes "
                f"({self._limits.max_file_bytes} B)"
            )

        projected_files = current_file_count + (1 if is_new_file else 0)
        if projected_files > self._limits.max_files:
            raise LimitError(
                f"File count ({projected_files}) exceeds max_files ({self._limits.max_files})"
            )

        projected_total = current_total_bytes - previous_file_size + new_file_size
        if projected_total > self._limits.max_total_bytes:
            raise LimitError(
                f"Total sandbox size ({projected_total} B) exceeds max_total_bytes "
                f"({self._limits.max_total_bytes} B)"
            )

    def check_dir_count(self, projected_dirs: int) -> None:
        if projected_dirs > self._limits.max_dirs:
            raise LimitError(
                f"Directory count ({projected_dirs}) exceeds max_dirs ({self._limits.max_dirs})"
            )
