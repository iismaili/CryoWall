"""Development-only demo IPC client returning clearly labeled sample DTOs.

Never enabled by default and strictly forbidden in production environments.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

from cyrowall_ui.ipc.client import IpcDaemonError, IpcProtocolError, LocalIpcClient
from cyrowall_ui.ipc.protocol import (
    MAX_IPC_NOTIFICATIONS_PER_POLL,
    AckDto,
    AttributionConfidence,
    NotificationKindWire,
    NotificationsDto,
    NotificationUrgencyWire,
    OperationModeWire,
    RedactedIncidentDetailDto,
    RedactedIncidentsDto,
    RedactedIncidentSummaryDto,
    RedactedNotificationDto,
    ServiceHealth,
    StatusDto,
)


class DemoIpcClient(LocalIpcClient):
    """In-memory dev-only client for local UI preview with explicit DEMO labeling."""

    def __init__(self) -> None:
        super().__init__(Path("demo://dev-only"), expected_owner_uid=None)
        self._demo_lock = threading.Lock()
        self._demo_resumed: set[str] = set()
        self._demo_fp: set[str] = set()
        self._demo_mode: OperationModeWire = OperationModeWire.ALERT_ONLY
        self._demo_roots: list[str] = ["Documents", "Projects"]
        self._base_wall_ms = int(time.time() * 1000)

    def _build_demo_details(self) -> dict[str, RedactedIncidentDetailDto]:
        inc1_open = "demo-inc-001" not in self._demo_resumed
        inc1_summary = RedactedIncidentSummaryDto(
            incident_id="demo-inc-001",
            wall_time_ms=self._base_wall_ms - 45_000,
            action="SUSPEND" if inc1_open else "RESUMED",
            process_comm_sanitized="demo-archiver",
            confidence=AttributionConfidence.HIGH,
            protected_root_label="Documents",
            affected_file_count=12,
            is_open_suspended=inc1_open,
        )
        inc1_detail = RedactedIncidentDetailDto(
            summary=inc1_summary,
            risk_score=84,
            risk_level="High",
            exe_basename="demo-archiver",
            reasons=(
                "HighRenameBurst: 12 dosya kısa sürede yeniden adlandırıldı",
                "CanaryTouched: korunan dizindeki canary dosyası tetiklendi",
            ),
            attribution_evidence=(
                "confidence=High pidfd_verified=true",
                "exe_basename=demo-archiver",
                "exe_sha256_prefix=9a1f4c8b2e10",
                "namespace=Host",
            ),
            stop_ownership="cyrowall_owned" if inc1_open else "not_stopped",
            evasion_count=0,
            safe_actions=("inspect", "false_positive", "resume")
            if inc1_open
            else ("inspect", "false_positive"),
            allowlist_suggestion_eligible=True,
        )

        inc2_summary = RedactedIncidentSummaryDto(
            incident_id="demo-inc-002",
            wall_time_ms=self._base_wall_ms - 180_000,
            action="ALERT",
            process_comm_sanitized="demo-sync",
            confidence=AttributionConfidence.MEDIUM,
            protected_root_label="Projects",
            affected_file_count=3,
            is_open_suspended=False,
        )
        inc2_detail = RedactedIncidentDetailDto(
            summary=inc2_summary,
            risk_score=52,
            risk_level="Medium",
            exe_basename="demo-sync",
            reasons=("MassWriteBurst: korunan klasörde hızlı yazma örüntüsü",),
            attribution_evidence=(
                "confidence=Medium pidfd_verified=true",
                "exe_basename=demo-sync",
                "namespace=Host",
            ),
            stop_ownership="not_stopped",
            evasion_count=0,
            safe_actions=("inspect", "false_positive"),
            allowlist_suggestion_eligible=False,
        )
        return {
            "demo-inc-001": inc1_detail,
            "demo-inc-002": inc2_detail,
        }

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        with self._demo_lock:
            details = self._build_demo_details()
            open_suspended = sum(1 for d in details.values() if d.summary.is_open_suspended)
            unresolved = sum(
                1
                for inc_id, d in details.items()
                if d.summary.is_open_suspended or inc_id not in self._demo_fp
            )
            mode = self._demo_mode
            roots = tuple(self._demo_roots)
        return StatusDto(
            mode=mode,
            health=ServiceHealth.HEALTHY,
            protected_roots_count=len(roots),
            open_suspended_count=open_suspended,
            dropped_events_total=0,
            ebpf_active=True,
            active_canaries_count=len(roots) * 2,
            protected_root_labels=roots,
            unresolved_incidents_count=unresolved,
            agent_connected=True,
        )

    def list_redacted_incidents(
        self,
        *,
        limit: int = 5,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        with self._demo_lock:
            details = self._build_demo_details()
            summaries = tuple(d.summary for d in details.values())
        items = tuple(item for item in summaries if not open_only or item.is_open_suspended)[:limit]
        return RedactedIncidentsDto(items=items)

    def get_redacted_incident(
        self,
        incident_id: str,
        *,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentDetailDto:
        with self._demo_lock:
            details = self._build_demo_details()
            detail = details.get(incident_id)
        if detail is None:
            raise IpcDaemonError(
                f"demo incident '{incident_id}' not found",
                error_code="CYROWALL-E5001",
            )
        return detail

    def poll_notifications(
        self,
        *,
        since_seq: int = 0,
        limit: int = MAX_IPC_NOTIFICATIONS_PER_POLL,
        cancel_event: threading.Event | None = None,
    ) -> NotificationsDto:
        bounded = max(1, min(int(limit), MAX_IPC_NOTIFICATIONS_PER_POLL))
        sample_notices = (
            RedactedNotificationDto(
                seq=1,
                wall_time_ms=self._base_wall_ms - 60_000,
                kind=NotificationKindWire.SNAPSHOT_NOTICE,
                urgency=NotificationUrgencyWire.NORMAL,
                suppressible=False,
                incident_id="demo-inc-001",
                process_comm_sanitized="cyrowalld",
                risk_level="Info",
                confidence=AttributionConfidence.HIGH,
                protected_root_label="Documents",
                affected_file_count=0,
                reasons=(
                    "[DEMO] Btrfs salt-okunur anlık görüntü kuyruğa alındı (yedek değildir)",
                ),
                safe_actions=("inspect",),
            ),
        )
        items = tuple(n for n in sample_notices if n.seq > since_seq)[:bounded]
        next_seq = max((n.seq for n in sample_notices), default=since_seq)
        return NotificationsDto(next_seq=next_seq, items=items)

    def request_resume(
        self,
        incident_id: str,
        *,
        user_confirmed: bool,
        confirm_ambiguous: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to resume a suspended process",
                error_code="CYROWALL-E1003",
            )
        with self._demo_lock:
            details = self._build_demo_details()
            detail = details.get(incident_id)
            if detail is None or not detail.summary.is_open_suspended:
                raise IpcDaemonError(
                    f"[DEMO] incident '{incident_id}' is not open suspended",
                    error_code="CYROWALL-E5001",
                )
            self._demo_resumed.add(incident_id)
        return AckDto(
            message=f"[DEMO] resume outcome for '{incident_id}': Delivered (ownership=CyroWallOwned)"
        )

    def report_false_positive(
        self,
        incident_id: str,
        *,
        note: str = "",
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        with self._demo_lock:
            details = self._build_demo_details()
            if incident_id not in details:
                raise IpcDaemonError(
                    f"[DEMO] incident '{incident_id}' not found",
                    error_code="CYROWALL-E5001",
                )
            self._demo_fp.add(incident_id)
        return AckDto(
            message=f"[DEMO] False positive recorded for '{incident_id}' (simulated dev audit)."
        )

    def request_mode_change(
        self,
        target_mode: str,
        *,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to change protection mode",
                error_code="CYROWALL-E1003",
            )
        try:
            mode_enum = OperationModeWire(target_mode)
        except ValueError as exc:
            raise IpcDaemonError(f"[DEMO] invalid mode: {target_mode}", error_code="CYROWALL-E1003") from exc
        with self._demo_lock:
            if mode_enum is OperationModeWire.SUSPEND:
                if not suspend_risk_acknowledged:
                    raise IpcDaemonError(
                        "[DEMO] SUSPEND requires explicit risk acknowledgment",
                        error_code="CYROWALL-E1003",
                    )
                if not self._demo_roots:
                    raise IpcDaemonError(
                        "[DEMO] SUSPEND mode requires at least one protected root",
                        error_code="CYROWALL-E1003",
                    )
            prev = self._demo_mode
            self._demo_mode = mode_enum
        return AckDto(message=f"[DEMO] mode changed {prev.value} -> {mode_enum.value}")

    def protect_root(
        self,
        label: str,
        path: str,
        *,
        user_confirmed: bool,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to add a protected root",
                error_code="CYROWALL-E1003",
            )
        forbidden = {"/", "/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/usr", "/var"}
        normalized = path.rstrip("/") or "/"
        if normalized in forbidden or not path.startswith("/") or ".." in path.split("/"):
            raise IpcDaemonError(
                "[DEMO] forbidden or invalid system path",
                error_code="CYROWALL-E1003",
            )
        with self._demo_lock:
            if label in self._demo_roots:
                raise IpcDaemonError(
                    f"[DEMO] protected root label '{label}' already exists",
                    error_code="CYROWALL-E1003",
                )
            self._demo_roots.append(label)
            total = len(self._demo_roots)
        return AckDto(message=f"[DEMO] Protected scope '{label}' added (total roots={total})")

    def unprotect_root(
        self,
        label: str,
        *,
        user_confirmed: bool,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to remove a protected root",
                error_code="CYROWALL-E1003",
            )
        with self._demo_lock:
            if label not in self._demo_roots:
                raise IpcDaemonError(
                    f"[DEMO] protected root label '{label}' not found",
                    error_code="CYROWALL-E1003",
                )
            self._demo_roots.remove(label)
            downgraded = False
            if not self._demo_roots and self._demo_mode is OperationModeWire.SUSPEND:
                self._demo_mode = OperationModeWire.ALERT_ONLY
                downgraded = True
        if downgraded:
            return AckDto(
                message=f"[DEMO] removed protected root label='{label}'; mode downgraded to ALERT_ONLY"
            )
        return AckDto(message=f"[DEMO] removed protected root label='{label}'")
