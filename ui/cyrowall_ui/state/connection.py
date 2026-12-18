"""Daemon connection state machine with stale-data tracking and bounded backoff.

Enforces UI_SPEC.md §3.1 invariants:
- Protection state is NEVER guessed when Connecting, Disconnected, or Unauthorized.
- StaleData is shown only briefly (<= 15s) after a single poll failure; >= 2 consecutive
  failures transition to Disconnected and clear active protection assumptions.
- Automatic retry/backoff is strictly limited to UserReadOnly queries; PrivilegedPolkit
  mutations are NEVER auto-retried.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum

from cyrowall_ui.ipc.protocol import (
    IpcPrivilegeScope,
    RedactedIncidentSummaryDto,
    ServiceHealth,
    StatusDto,
)

STALE_WINDOW_SECONDS = 15.0
BACKOFF_SCHEDULE_SECONDS: tuple[int, ...] = (1, 2, 4, 8, 15)


class ConnectionState(Enum):
    CONNECTING = "connecting"
    CONNECTED_HEALTHY = "connected_healthy"
    CONNECTED_DEGRADED = "connected_degraded"
    STALE_DATA = "stale_data"
    DISCONNECTED = "disconnected"
    UNAUTHORIZED = "unauthorized"


class ScreenLoadState(Enum):
    """Explicitly distinct UI states required by UI Quality Rules."""

    LOADING = "loading"
    READY = "ready"
    EMPTY = "empty"
    ERROR = "error"
    DISCONNECTED = "disconnected"
    STALE_DATA = "stale_data"


def can_auto_retry(scope: IpcPrivilegeScope) -> bool:
    """Returns True only for read-only IPC operations; mutations never auto-retry."""
    return scope is IpcPrivilegeScope.USER_READ_ONLY


@dataclass(frozen=True)
class ConnectionSnapshot:
    state: ConnectionState
    status: StatusDto | None
    last_sync_wall_epoch: float | None
    last_sync_monotonic: float | None
    consecutive_failures: int
    next_retry_seconds: int
    last_error_code: str | None
    last_error_message: str | None
    recent_incidents: tuple[RedactedIncidentSummaryDto, ...] = ()
    incidents_error_code: str | None = None
    incidents_error_message: str | None = None
    is_demo_mode: bool = False

    @property
    def has_trusted_status(self) -> bool:
        """True only when protection status may be shown from backend truth."""
        return self.state in (
            ConnectionState.CONNECTED_HEALTHY,
            ConnectionState.CONNECTED_DEGRADED,
            ConnectionState.STALE_DATA,
        ) and self.status is not None


class ConnectionStateMachine:
    """Deterministic state machine for cyrowalld read-only status connectivity."""

    def __init__(
        self,
        *,
        stale_window_seconds: float = STALE_WINDOW_SECONDS,
        is_demo_mode: bool = False,
    ) -> None:
        self._stale_window_seconds = stale_window_seconds
        self._is_demo_mode = is_demo_mode
        self._snapshot = ConnectionSnapshot(
            state=ConnectionState.CONNECTING,
            status=None,
            last_sync_wall_epoch=None,
            last_sync_monotonic=None,
            consecutive_failures=0,
            next_retry_seconds=BACKOFF_SCHEDULE_SECONDS[0],
            last_error_code=None,
            last_error_message=None,
            recent_incidents=(),
            incidents_error_code=None,
            incidents_error_message=None,
            is_demo_mode=is_demo_mode,
        )

    @property
    def snapshot(self) -> ConnectionSnapshot:
        return self._snapshot

    def mark_connecting(self) -> ConnectionSnapshot:
        """Resets backoff for a manual reconnect attempt without fabricating protection state."""
        prev = self._snapshot
        next_state = (
            prev.state
            if prev.state in (ConnectionState.CONNECTED_HEALTHY, ConnectionState.CONNECTED_DEGRADED)
            else ConnectionState.CONNECTING
        )
        keep_data = next_state != ConnectionState.CONNECTING
        self._snapshot = ConnectionSnapshot(
            state=next_state,
            status=prev.status if keep_data else None,
            last_sync_wall_epoch=prev.last_sync_wall_epoch,
            last_sync_monotonic=prev.last_sync_monotonic,
            consecutive_failures=0,
            next_retry_seconds=BACKOFF_SCHEDULE_SECONDS[0],
            last_error_code=None,
            last_error_message=None,
            recent_incidents=prev.recent_incidents if keep_data else (),
            incidents_error_code=prev.incidents_error_code if keep_data else None,
            incidents_error_message=prev.incidents_error_message if keep_data else None,
            is_demo_mode=self._is_demo_mode,
        )
        return self._snapshot

    def record_success(
        self,
        status: StatusDto,
        *,
        recent_incidents: tuple[RedactedIncidentSummaryDto, ...] = (),
        incidents_error_code: str | None = None,
        incidents_error_message: str | None = None,
        now_monotonic: float | None = None,
        now_wall: float | None = None,
    ) -> ConnectionSnapshot:
        mono = time.monotonic() if now_monotonic is None else now_monotonic
        wall = time.time() if now_wall is None else now_wall
        state = (
            ConnectionState.CONNECTED_HEALTHY
            if status.health is ServiceHealth.HEALTHY
            and not status.privilege_degraded
            and not status.restart_recovery_pending
            else ConnectionState.CONNECTED_DEGRADED
        )
        self._snapshot = ConnectionSnapshot(
            state=state,
            status=status,
            last_sync_wall_epoch=wall,
            last_sync_monotonic=mono,
            consecutive_failures=0,
            next_retry_seconds=BACKOFF_SCHEDULE_SECONDS[0],
            last_error_code=None,
            last_error_message=None,
            recent_incidents=tuple(recent_incidents),
            incidents_error_code=incidents_error_code,
            incidents_error_message=incidents_error_message,
            is_demo_mode=self._is_demo_mode,
        )
        return self._snapshot

    def record_failure(
        self,
        *,
        unauthorized: bool,
        error_code: str | None,
        error_message: str,
        now_monotonic: float | None = None,
    ) -> ConnectionSnapshot:
        mono = time.monotonic() if now_monotonic is None else now_monotonic
        prev = self._snapshot
        failures = prev.consecutive_failures + 1
        backoff_idx = min(failures - 1, len(BACKOFF_SCHEDULE_SECONDS) - 1)
        next_retry = BACKOFF_SCHEDULE_SECONDS[backoff_idx]

        if unauthorized:
            self._snapshot = ConnectionSnapshot(
                state=ConnectionState.UNAUTHORIZED,
                status=None,
                last_sync_wall_epoch=prev.last_sync_wall_epoch,
                last_sync_monotonic=prev.last_sync_monotonic,
                consecutive_failures=failures,
                next_retry_seconds=next_retry,
                last_error_code=error_code or "EACCES",
                last_error_message=error_message,
                recent_incidents=(),
                incidents_error_code=None,
                incidents_error_message=None,
                is_demo_mode=self._is_demo_mode,
            )
            return self._snapshot

        within_stale_window = (
            prev.status is not None
            and prev.last_sync_monotonic is not None
            and failures == 1
            and (mono - prev.last_sync_monotonic) <= self._stale_window_seconds
        )
        if within_stale_window:
            self._snapshot = ConnectionSnapshot(
                state=ConnectionState.STALE_DATA,
                status=prev.status,
                last_sync_wall_epoch=prev.last_sync_wall_epoch,
                last_sync_monotonic=prev.last_sync_monotonic,
                consecutive_failures=failures,
                next_retry_seconds=next_retry,
                last_error_code=error_code or "TIMEOUT",
                last_error_message=error_message,
                recent_incidents=prev.recent_incidents,
                incidents_error_code=prev.incidents_error_code,
                incidents_error_message=prev.incidents_error_message,
                is_demo_mode=self._is_demo_mode,
            )
            return self._snapshot

        # >= 2 failures or outside stale window: drop assumed status & incidents -> Disconnected
        self._snapshot = ConnectionSnapshot(
            state=ConnectionState.DISCONNECTED,
            status=None,
            last_sync_wall_epoch=prev.last_sync_wall_epoch,
            last_sync_monotonic=prev.last_sync_monotonic,
            consecutive_failures=failures,
            next_retry_seconds=next_retry,
            last_error_code=error_code or "DISCONNECTED",
            last_error_message=error_message,
            recent_incidents=(),
            incidents_error_code=None,
            incidents_error_message=None,
            is_demo_mode=self._is_demo_mode,
        )
        return self._snapshot
