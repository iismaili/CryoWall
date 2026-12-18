"""Unit, security, performance, and headless QtTest suite for Phase 06 — Events & Recovery."""

from __future__ import annotations

import json
import logging
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton

from cyrowall_ui.ipc.client import (
    IpcDaemonError,
    IpcDisconnectedError,
    IpcUnauthorizedError,
    LocalIpcClient,
)
from cyrowall_ui.ipc.protocol import (
    IPC_SCHEMA_VERSION,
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
from cyrowall_ui.state.connection import (
    ConnectionSnapshot,
    ConnectionState,
    ScreenLoadState,
)
from cyrowall_ui.theme.tokens import ThemeMode, apply_theme
from cyrowall_ui.viewmodels.events import (
    DateRangeFilter,
    EventsFilterState,
    ExportFormat,
    SeverityFilter,
    build_events_page_view_model,
    build_redacted_export_payload,
)
from cyrowall_ui.viewmodels.recovery import (
    SNAPSHOT_NOT_A_BACKUP_DISCLAIMER_TR,
    build_recovery_impact_summary,
    build_recovery_page_view_model,
)
from cyrowall_ui.viewmodels.shell import NavDestination
from cyrowall_ui.views.events_page import EventsPage, ExportEventsDialog
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.views.recovery_page import RecoveryConfirmationDialog
from cyrowall_ui.workers.ipc_worker import IpcWorkerController

UI_PACKAGE_DIR = Path(__file__).resolve().parents[1] / "cyrowall_ui"


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-ui-events-recovery-test"])
    assert isinstance(app, QApplication)
    return app


def _make_status(
    *,
    health: ServiceHealth = ServiceHealth.HEALTHY,
    open_suspended: int = 1,
    dropped: int = 0,
    restart_recovery_pending: bool = False,
    degraded_reasons: tuple[str, ...] = (),
) -> StatusDto:
    return StatusDto(
        mode=OperationModeWire.SUSPEND,
        health=health,
        protected_roots_count=2,
        open_suspended_count=open_suspended,
        dropped_events_total=dropped,
        ebpf_active=True,
        active_canaries_count=4,
        protected_root_labels=("Documents", "Projects"),
        unresolved_incidents_count=max(open_suspended, 1),
        agent_connected=True,
        restart_recovery_pending=restart_recovery_pending,
        degraded_reasons=degraded_reasons,
    )


def _make_snapshot(
    *,
    state: ConnectionState = ConnectionState.CONNECTED_HEALTHY,
    status: StatusDto | None = None,
    error_code: str | None = None,
) -> ConnectionSnapshot:
    effective_status = status
    if effective_status is None and state in (
        ConnectionState.CONNECTED_HEALTHY,
        ConnectionState.CONNECTED_DEGRADED,
        ConnectionState.STALE_DATA,
    ):
        effective_status = _make_status(
            health=(
                ServiceHealth.DEGRADED
                if state is ConnectionState.CONNECTED_DEGRADED
                else ServiceHealth.HEALTHY
            )
        )
    return ConnectionSnapshot(
        state=state,
        status=effective_status,
        last_sync_wall_epoch=1_760_000_000.0 if effective_status is not None else None,
        last_sync_monotonic=100.0 if effective_status is not None else None,
        consecutive_failures=1 if error_code else 0,
        next_retry_seconds=2 if error_code else 0,
        last_error_code=error_code,
        last_error_message="sim-err" if error_code else "",
    )


def _make_summary(
    incident_id: str,
    *,
    wall_time_ms: int,
    action: str = "ALERT",
    comm: str = "proc-demo",
    confidence: AttributionConfidence = AttributionConfidence.MEDIUM,
    root_label: str = "Documents",
    files: int = 5,
    is_open_suspended: bool = False,
) -> RedactedIncidentSummaryDto:
    return RedactedIncidentSummaryDto(
        incident_id=incident_id,
        wall_time_ms=wall_time_ms,
        action=action,
        process_comm_sanitized=comm,
        confidence=confidence,
        protected_root_label=root_label,
        affected_file_count=files,
        is_open_suspended=is_open_suspended,
    )


def _make_detail(
    summary: RedactedIncidentSummaryDto,
    *,
    risk_level: str = "High",
    risk_score: int = 86,
    exe_basename: str | None = "encryptor-bin",
    stop_ownership: str = "cyrowall_owned",
    reasons: tuple[str, ...] = ("CanaryTouched: canary tetiklendi", "HighRenameBurst: hızlı yeniden adlandırma"),
    evidence: tuple[str, ...] = ("confidence=High pidfd_verified=true", "exe_sha256_prefix=deadbeef1234"),
    safe_actions: tuple[str, ...] = ("inspect", "resume", "false_positive"),
) -> RedactedIncidentDetailDto:
    return RedactedIncidentDetailDto(
        summary=summary,
        risk_score=risk_score,
        risk_level=risk_level,
        exe_basename=exe_basename,
        reasons=reasons,
        attribution_evidence=evidence,
        stop_ownership=stop_ownership,
        evasion_count=0,
        safe_actions=safe_actions,
        allowlist_suggestion_eligible=False,
    )


class _FakeEventsRecoveryIpcClient(LocalIpcClient):
    """Deterministic in-memory IPC client for Phase 06 UI & recovery verification."""

    def __init__(self) -> None:
        super().__init__(Path("/tmp/fake-events-recovery.sock"), expected_owner_uid=None)
        self.lock = threading.Lock()
        self.now_ms = int(time.time() * 1000)
        self.fail_disconnected = False
        self.fail_notifications_code: str | None = None
        self.fail_resume_code: str | None = None
        self.resume_attempts = 0
        self.status_degraded_reasons: tuple[str, ...] = ()
        self.restart_recovery_pending = True

        self.summaries: list[RedactedIncidentSummaryDto] = [
            _make_summary(
                "inc-rec-001",
                wall_time_ms=self.now_ms - 120_000,
                action="SUSPEND",
                comm="suspicious-enc",
                confidence=AttributionConfidence.HIGH,
                root_label="Documents",
                files=14,
                is_open_suspended=True,
            ),
            _make_summary(
                "inc-ev-002",
                wall_time_ms=self.now_ms - 5 * 3_600_000,
                action="ALERT",
                comm="archive-sync",
                confidence=AttributionConfidence.MEDIUM,
                root_label="Projects",
                files=4,
                is_open_suspended=False,
            ),
            _make_summary(
                "inc-ev-003",
                wall_time_ms=self.now_ms - 10 * 86_400_000,
                action="OBSERVE",
                comm="indexer-job",
                confidence=AttributionConfidence.LOW,
                root_label="Documents",
                files=1,
                is_open_suspended=False,
            ),
        ]
        self.details: dict[str, RedactedIncidentDetailDto] = {
            "inc-rec-001": _make_detail(
                self.summaries[0],
                risk_level="Critical",
                risk_score=94,
                exe_basename="suspicious-enc",
                stop_ownership="cyrowall_owned",
                safe_actions=("inspect", "resume", "false_positive"),
            ),
            "inc-ev-002": _make_detail(
                self.summaries[1],
                risk_level="Medium",
                risk_score=55,
                exe_basename="archive-sync",
                stop_ownership="not_stopped",
                reasons=("MassWriteBurst: hızlı yazma örüntüsü",),
                safe_actions=("inspect", "false_positive"),
            ),
            "inc-ev-003": _make_detail(
                self.summaries[2],
                risk_level="Low",
                risk_score=18,
                exe_basename="indexer-job",
                stop_ownership="not_stopped",
                reasons=("ObservedWrite: düşük riskli tarama",),
                safe_actions=("inspect",),
            ),
        }
        self.notifications: tuple[RedactedNotificationDto, ...] = (
            RedactedNotificationDto(
                seq=11,
                wall_time_ms=self.now_ms - 90_000,
                kind=NotificationKindWire.SNAPSHOT_NOTICE,
                urgency=NotificationUrgencyWire.NORMAL,
                suppressible=False,
                incident_id="inc-rec-001",
                process_comm_sanitized="cyrowalld",
                risk_level="Info",
                confidence=AttributionConfidence.HIGH,
                protected_root_label="Documents",
                affected_file_count=0,
                reasons=("Post-incident Btrfs snapshot alındı (yedek değildir)",),
                safe_actions=("inspect",),
            ),
        )
        self.call_thread_ids: list[int] = []

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        self.call_thread_ids.append(threading.get_ident())
        with self.lock:
            if self.fail_disconnected:
                raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
            open_cnt = sum(1 for s in self.summaries if s.is_open_suspended)
            health = (
                ServiceHealth.DEGRADED
                if self.status_degraded_reasons or self.restart_recovery_pending
                else ServiceHealth.HEALTHY
            )
            return _make_status(
                health=health,
                open_suspended=open_cnt,
                restart_recovery_pending=self.restart_recovery_pending,
                degraded_reasons=self.status_degraded_reasons,
            )

    def list_redacted_incidents(
        self,
        *,
        limit: int = 16,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        self.call_thread_ids.append(threading.get_ident())
        with self.lock:
            if self.fail_disconnected:
                raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
            items = tuple(s for s in self.summaries if not open_only or s.is_open_suspended)[:limit]
            return RedactedIncidentsDto(items=items)

    def get_redacted_incident(
        self,
        incident_id: str,
        *,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentDetailDto:
        self.call_thread_ids.append(threading.get_ident())
        with self.lock:
            if self.fail_disconnected:
                raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
            det = self.details.get(incident_id)
            if det is None:
                raise IpcDaemonError("not found", error_code="CYROWALL-E5001")
            return det

    def poll_notifications(
        self,
        *,
        since_seq: int = 0,
        limit: int = 8,
        cancel_event: threading.Event | None = None,
    ) -> NotificationsDto:
        self.call_thread_ids.append(threading.get_ident())
        with self.lock:
            if self.fail_disconnected:
                raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
            if self.fail_notifications_code is not None:
                raise IpcDaemonError("simulated notif error", error_code=self.fail_notifications_code)
            items = tuple(n for n in self.notifications if n.seq > since_seq)[:limit]
            next_seq = max((n.seq for n in self.notifications), default=since_seq)
            return NotificationsDto(next_seq=next_seq, items=items)

    def request_resume(
        self,
        incident_id: str,
        *,
        user_confirmed: bool,
        confirm_ambiguous: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        self.call_thread_ids.append(threading.get_ident())
        with self.lock:
            self.resume_attempts += 1
            if self.fail_resume_code == "CYROWALL-E3001":
                raise IpcUnauthorizedError("polkit denied", error_code="CYROWALL-E3001")
            if self.fail_resume_code is not None:
                raise IpcDaemonError("identity mismatch", error_code=self.fail_resume_code)
            for idx, item in enumerate(self.summaries):
                if item.incident_id == incident_id:
                    updated_sum = _make_summary(
                        item.incident_id,
                        wall_time_ms=item.wall_time_ms,
                        action="RESUMED",
                        comm=item.process_comm_sanitized,
                        confidence=item.confidence,
                        root_label=item.protected_root_label,
                        files=item.affected_file_count,
                        is_open_suspended=False,
                    )
                    self.summaries[idx] = updated_sum
                    old = self.details[incident_id]
                    self.details[incident_id] = _make_detail(
                        updated_sum,
                        risk_level=old.risk_level,
                        risk_score=old.risk_score,
                        exe_basename=old.exe_basename,
                        stop_ownership="not_stopped",
                        reasons=old.reasons,
                        evidence=old.attribution_evidence,
                        safe_actions=("inspect", "false_positive"),
                    )
                    self.restart_recovery_pending = False
                    return AckDto(message=f"Resumed {incident_id} (IncidentJournal audited)")
            raise IpcDaemonError("not found", error_code="CYROWALL-E5001")


class EventsViewModelTests(unittest.TestCase):
    def test_date_and_severity_filters_and_pagination(self) -> None:
        now_ms = 1_766_000_000_000
        items = (
            _make_summary(
                "inc-1",
                wall_time_ms=now_ms - 10 * 60_000,  # 10m ago
                action="SUSPEND",
                confidence=AttributionConfidence.HIGH,
                root_label="Documents",
                is_open_suspended=True,
            ),
            _make_summary(
                "inc-2",
                wall_time_ms=now_ms - 3 * 3_600_000,  # 3h ago
                action="ALERT",
                confidence=AttributionConfidence.MEDIUM,
                root_label="Projects",
                is_open_suspended=False,
            ),
            _make_summary(
                "inc-3",
                wall_time_ms=now_ms - 5 * 86_400_000,  # 5d ago
                action="OBSERVE",
                confidence=AttributionConfidence.LOW,
                root_label="Documents",
                is_open_suspended=False,
            ),
            _make_summary(
                "inc-4",
                wall_time_ms=now_ms - 30 * 86_400_000,  # 30d ago
                action="OBSERVE",
                confidence=AttributionConfidence.LOW,
                root_label="Archive",
                is_open_suspended=False,
            ),
        )
        snap = _make_snapshot()

        # Last 1h -> only inc-1
        vm_1h = build_events_page_view_model(
            snap,
            all_items=items,
            filter_state=EventsFilterState(date_range=DateRangeFilter.LAST_1H),
            hide_sensitive_paths=False,
            list_loading=False,
            now_wall_ms=now_ms,
        )
        self.assertEqual([r.incident_id for r in vm_1h.rows], ["inc-1"])

        # Last 24h -> inc-1, inc-2
        vm_24h = build_events_page_view_model(
            snap,
            all_items=items,
            filter_state=EventsFilterState(date_range=DateRangeFilter.LAST_24H),
            hide_sensitive_paths=False,
            list_loading=False,
            now_wall_ms=now_ms,
        )
        self.assertEqual([r.incident_id for r in vm_24h.rows], ["inc-1", "inc-2"])

        # Severity filter: CRITICAL_SUSPENDED -> inc-1 only
        vm_crit = build_events_page_view_model(
            snap,
            all_items=items,
            filter_state=EventsFilterState(severity=SeverityFilter.CRITICAL_SUSPENDED),
            hide_sensitive_paths=False,
            list_loading=False,
            now_wall_ms=now_ms,
        )
        self.assertEqual([r.incident_id for r in vm_crit.rows], ["inc-1"])

        # Invalid custom date reports validation error without crashing
        vm_bad_date = build_events_page_view_model(
            snap,
            all_items=items,
            filter_state=EventsFilterState(
                date_range=DateRangeFilter.CUSTOM,
                custom_start_date="not-a-date",
            ),
            hide_sensitive_paths=False,
            list_loading=False,
            now_wall_ms=now_ms,
        )
        self.assertIn("YYYY-AA-GG", vm_bad_date.filter_validation_error)

    def test_large_event_list_paginates_fast_without_ui_stall(self) -> None:
        """Acceptance criterion: Large event list (5,000 events) does not freeze UI."""
        app = _get_or_create_app()
        now_ms = 1_766_000_000_000
        large_items = tuple(
            _make_summary(
                f"inc-{idx:05d}",
                wall_time_ms=now_ms - idx * 1000,
                action="ALERT" if idx % 3 else "SUSPEND",
                comm=f"worker-{idx % 17}",
                confidence=(
                    AttributionConfidence.HIGH if idx % 3 == 0 else AttributionConfidence.MEDIUM
                ),
                root_label="Documents" if idx % 2 == 0 else "Projects",
                is_open_suspended=(idx % 50 == 0),
            )
            for idx in range(5000)
        )
        snap = _make_snapshot()

        t0 = time.monotonic()
        vm = build_events_page_view_model(
            snap,
            all_items=large_items,
            filter_state=EventsFilterState(page_size=25, page_index=40),
            hide_sensitive_paths=True,
            list_loading=False,
            now_wall_ms=now_ms,
        )
        page = EventsPage()
        page.apply_view_model(vm)
        app.processEvents()
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        self.assertEqual(vm.total_backend_count, 5000)
        self.assertEqual(vm.total_pages, 200)
        self.assertEqual(vm.page_index, 40)
        self.assertEqual(len(vm.rows), 25)
        self.assertEqual(page.table_model.rowCount(), 25)
        self.assertEqual(vm.rows[0].incident_id, "inc-01000")
        self.assertTrue(vm.can_prev_page)
        self.assertTrue(vm.can_next_page)
        # Generous CI budget (< 1000 ms for 5,000 items + Qt model reset)
        self.assertLess(elapsed_ms, 1000.0)
        page.deleteLater()

    def test_export_sensitive_path_masking_on_and_off(self) -> None:
        now_ms = 1_766_000_000_000
        s = _make_summary(
            "inc-exp-1",
            wall_time_ms=now_ms,
            action="SUSPEND",
            comm="backup-tool",
            root_label="Documents",
            is_open_suspended=True,
        )
        d = _make_detail(
            s,
            reasons=(
                "HighRenameBurst in /home/alice/secret/report.docx",
                "Touch /opt/custom/work/file.bin",
            ),
            evidence=("exe_path=/var/lib/cyrowall/private.db",),
        )

        # Masking ON (default): hides root label AND scrubs all path segments
        masked_json = build_redacted_export_payload(
            (s,),
            detail_cache={s.incident_id: d},
            mask_sensitive_paths=True,
            export_format=ExportFormat.JSON,
        )
        parsed_masked = json.loads(masked_json)
        self.assertTrue(parsed_masked["sensitive_paths_masked"])
        ev_masked = parsed_masked["events"][0]
        self.assertEqual(ev_masked["source_root_label"], "[maskeli-kök]")
        self.assertNotIn("/home/alice", masked_json)
        self.assertNotIn("/var/lib/cyrowall/", masked_json)
        self.assertNotIn("/opt/custom/work/file.bin", masked_json)
        self.assertNotIn("Documents", masked_json)

        # Masking OFF: reveals backend-redacted root label ("Documents") but STILL scrubs /home/ & /var/lib/cyrowall/
        unmasked_txt = build_redacted_export_payload(
            (s,),
            detail_cache={s.incident_id: d},
            mask_sensitive_paths=False,
            export_format=ExportFormat.PLAIN_TEXT,
        )
        self.assertIn("Documents", unmasked_txt)
        self.assertNotIn("/home/alice", unmasked_txt)
        self.assertNotIn("/var/lib/cyrowall/", unmasked_txt)

    def test_disk_space_partial_error_and_disconnected_warnings(self) -> None:
        disk_snap = _make_snapshot(
            state=ConnectionState.CONNECTED_DEGRADED,
            status=_make_status(
                health=ServiceHealth.DEGRADED,
                dropped=12,
                degraded_reasons=("CYROWALL-E5004: snapshot_disk_space_low",),
            ),
        )
        vm_disk = build_events_page_view_model(
            disk_snap,
            all_items=(),
            filter_state=EventsFilterState(),
            hide_sensitive_paths=True,
            list_loading=False,
        )
        self.assertTrue(vm_disk.telemetry_warning.visible)
        self.assertTrue(vm_disk.telemetry_warning.has_disk_space_warning)
        self.assertIn("Disk alanı yetersizliği", vm_disk.telemetry_warning.title)

        disc_snap = _make_snapshot(state=ConnectionState.DISCONNECTED, error_code="ENOENT")
        vm_disc = build_events_page_view_model(
            disc_snap,
            all_items=(
                _make_summary("old-inc", wall_time_ms=1_766_000_000_000),
            ),
            filter_state=EventsFilterState(),
            hide_sensitive_paths=True,
            list_loading=False,
        )
        self.assertEqual(vm_disc.list_load_state, ScreenLoadState.DISCONNECTED)
        self.assertEqual(vm_disc.rows, ())
        self.assertFalse(vm_disc.can_export)


class RecoveryViewModelTests(unittest.TestCase):
    def test_snapshot_disclaimer_no_fake_restore_and_backend_only_notices(self) -> None:
        snap = _make_snapshot()
        notices = (
            RedactedNotificationDto(
                seq=5,
                wall_time_ms=1_766_000_000_000,
                kind=NotificationKindWire.SNAPSHOT_NOTICE,
                urgency=NotificationUrgencyWire.NORMAL,
                suppressible=False,
                incident_id="inc-01",
                process_comm_sanitized="cyrowalld",
                risk_level="Info",
                confidence=AttributionConfidence.HIGH,
                protected_root_label="Documents",
                affected_file_count=0,
                reasons=("CYROWALL-E5004: insufficient_space — snapshot skipped",),
                safe_actions=("inspect",),
            ),
            # Non-snapshot notification must NOT appear in snapshot notices list
            RedactedNotificationDto(
                seq=6,
                wall_time_ms=1_766_000_001_000,
                kind=NotificationKindWire.ALERT_ONLY,
                urgency=NotificationUrgencyWire.CRITICAL,
                suppressible=False,
                incident_id="inc-02",
                process_comm_sanitized="other",
                risk_level="High",
                confidence=AttributionConfidence.HIGH,
                protected_root_label="Documents",
                affected_file_count=5,
                reasons=("MassWriteBurst",),
                safe_actions=("inspect",),
            ),
        )
        vm = build_recovery_page_view_model(
            snap,
            recovery_loading=False,
            open_suspended_items=(),
            notifications=notices,
            hide_sensitive_paths=False,
        )
        self.assertFalse(vm.show_snapshot_restore_button)
        self.assertEqual(vm.snapshot_not_a_backup_disclaimer, SNAPSHOT_NOT_A_BACKUP_DISCLAIMER_TR)
        self.assertIn("yedek", vm.snapshot_not_a_backup_disclaimer.lower())
        self.assertIn("varsaymaz", vm.snapshot_integrity_warning.lower())
        self.assertEqual(len(vm.snapshot_notices), 1)
        self.assertEqual(vm.snapshot_notices[0].seq, 5)
        self.assertTrue(vm.snapshot_notices[0].is_disk_space_warning)
        self.assertTrue(vm.has_disk_space_warning)
        self.assertTrue(any(a.kind == "disk_space" for a in vm.condition_alerts))

    def test_partial_error_and_disconnected_do_not_assume_snapshot_integrity(self) -> None:
        snap = _make_snapshot()
        vm_partial = build_recovery_page_view_model(
            snap,
            recovery_loading=False,
            open_suspended_items=(),
            notifications=(),
            hide_sensitive_paths=True,
            notifications_error_code="TIMEOUT",
            notifications_error_message="poll_notifications timed out",
        )
        self.assertTrue(vm_partial.has_partial_error)
        self.assertEqual(vm_partial.snapshot_load_state, ScreenLoadState.ERROR)
        self.assertIn("varsayılmaz", vm_partial.snapshot_detail.lower())

        disc = _make_snapshot(state=ConnectionState.DISCONNECTED, error_code="ENOENT")
        vm_disc = build_recovery_page_view_model(
            disc,
            recovery_loading=False,
            open_suspended_items=(
                _make_summary("inc-stale", wall_time_ms=1_766_000_000_000, is_open_suspended=True),
            ),
            notifications=(),
            hide_sensitive_paths=True,
        )
        self.assertEqual(vm_disc.load_state, ScreenLoadState.DISCONNECTED)
        self.assertEqual(vm_disc.recovery_targets, ())
        self.assertFalse(vm_disc.selected_detail.can_execute_resume)
        self.assertFalse(vm_disc.show_snapshot_restore_button)
        self.assertTrue(
            any("emergency-status" in c.command for c in vm_disc.cli_commands)
        )

    def test_pre_recovery_impact_discloses_targets_irreversible_effects_and_audit(self) -> None:
        s = _make_summary(
            "inc-imp-1",
            wall_time_ms=1_766_000_000_000,
            action="SUSPEND",
            comm="suspicious-enc",
            confidence=AttributionConfidence.HIGH,
            root_label="Documents",
            files=9,
            is_open_suspended=True,
        )
        d = _make_detail(s, stop_ownership="ambiguous")
        vm = build_recovery_page_view_model(
            _make_snapshot(),
            recovery_loading=False,
            open_suspended_items=(s,),
            notifications=(),
            hide_sensitive_paths=False,
            selected_target_id="inc-imp-1",
            selected_detail=d,
        )
        impact = build_recovery_impact_summary(vm.selected_detail)
        self.assertIsNotNone(impact)
        assert impact is not None
        self.assertEqual(impact.incident_id, "inc-imp-1")
        self.assertTrue(impact.requires_ambiguous_confirmation)
        self.assertIn("suspicious-enc", impact.affected_targets_summary)
        self.assertGreaterEqual(len(impact.irreversible_effects), 3)
        self.assertIn("IncidentJournal", impact.backend_audit_assurance)


class EventsRecoveryWidgetUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def _wait_until(self, predicate, timeout_ms: int = 2500) -> bool:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return True
            QTest.qWait(25)
        self.app.processEvents()
        return bool(predicate())

    def test_events_page_filtering_detail_export_and_plaintext_enforcement(self) -> None:
        client = _FakeEventsRecoveryIpcClient()
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker, initial_theme=ThemeMode.LIGHT)
        apply_theme(self.app, ThemeMode.LIGHT)
        window.show()
        worker.start()
        try:
            self.assertTrue(self._wait_until(lambda: "Bağlı" in window.connection_badge.text() or "Bozulmuş" in window.connection_badge.text()))
            window.select_destination(NavDestination.EVENTS)
            self.assertTrue(self._wait_until(lambda: window.events_page.table_model.rowCount() == 3))
            self.assertTrue(self._wait_until(lambda: window.events_page.detail_visible))

            # Verify detail shows time, process identity, source, and detection rationale
            ep = window.events_page
            self.assertNotEqual(ep.detail_time_text, "—")
            self.assertIn("suspicious-enc", ep.detail_process_text)
            self.assertIn("pidfd_verified=true", ep.detail_evidence_text)
            self.assertIn("CanaryTouched", ep.detail_reasons_text)

            # Filter by severity = CRITICAL_SUSPENDED -> narrows to 1 row
            idx = ep.severity_combo.findData(SeverityFilter.CRITICAL_SUSPENDED)
            self.assertGreaterEqual(idx, 0)
            ep.severity_combo.setCurrentIndex(idx)
            self.app.processEvents()
            self.assertEqual(ep.table_model.rowCount(), 1)
            self.assertEqual(ep.table_model.row_at(0).incident_id, "inc-rec-001")

            # Verify ExportEventsDialog defaults to masking ON and writes masked JSON atomically
            dlg = ExportEventsDialog(
                client.summaries,
                detail_cache=client.details,
                initial_mask_sensitive_paths=True,
                parent=window,
            )
            self.assertTrue(dlg.mask_checkbox.isChecked())
            self.assertIn("[maskeli-kök]", dlg.preview_text)
            self.assertNotIn("Documents", dlg.preview_text)

            with tempfile.TemporaryDirectory() as tmp:
                out_file = Path(tmp) / "export-test.json"
                self.assertTrue(dlg.save_to_path(str(out_file)))
                saved_text = out_file.read_text(encoding="utf-8")
                self.assertIn("[maskeli-kök]", saved_text)
                self.assertNotIn("Documents", saved_text)

            # Toggle masking OFF -> shows backend redacted label
            dlg.mask_checkbox.setChecked(False)
            self.app.processEvents()
            self.assertIn("Documents", dlg.preview_text)
            dlg.close()

            # Verify every QLabel on EventsPage & RecoveryPage uses PlainText
            for page in (window.events_page, window.recovery_page):
                for lbl in page.findChildren(QLabel):
                    self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)
        finally:
            window.close()
            self.app.processEvents()

    def test_recovery_page_verified_resume_no_fake_snapshot_restore_and_zero_retry(self) -> None:
        client = _FakeEventsRecoveryIpcClient()
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker, initial_theme=ThemeMode.LIGHT)
        window.show()
        worker.start()
        try:
            self.assertTrue(self._wait_until(lambda: "Bozulmuş" in window.connection_badge.text() or "Sağlıklı" in window.connection_badge.text()))
            window.select_destination(NavDestination.RECOVERY)

            rp = window.recovery_page
            self.assertTrue(self._wait_until(lambda: rp.targets_model.rowCount() == 1))
            self.assertTrue(self._wait_until(lambda: rp.snapshot_notices_model.rowCount() == 1))
            self.assertTrue(self._wait_until(lambda: rp.impact_box_visible and rp.resume_button.isEnabled()))

            # Not-a-backup disclaimer is prominently rendered
            self.assertIn("yedek", rp.disclaimer_text.lower())

            # ZERO fake snapshot restore buttons exist anywhere on RecoveryPage
            for btn in rp.findChildren(QPushButton):
                txt = btn.text().lower()
                self.assertNotIn("snapshot geri yükle", txt)
                self.assertNotIn("snapshot restore", txt)
                self.assertNotIn("geri yükle", txt)

            # RecoveryConfirmationDialog requires explicit checkboxes
            impact = build_recovery_impact_summary(
                build_recovery_page_view_model(
                    worker.snapshot,
                    recovery_loading=False,
                    open_suspended_items=(client.summaries[0],),
                    notifications=client.notifications,
                    hide_sensitive_paths=False,
                    selected_target_id="inc-rec-001",
                    selected_detail=client.details["inc-rec-001"],
                ).selected_detail
            )
            assert impact is not None
            dlg = RecoveryConfirmationDialog(impact, window)
            self.assertIn("Geri döndürülemez etki", dlg.effects_text)
            self.assertFalse(dlg.confirm_button.isEnabled())
            dlg.primary_checkbox.setChecked(True)
            self.app.processEvents()
            self.assertTrue(dlg.confirm_button.isEnabled())
            dlg.close()

            # First simulate polkit denial -> 0 auto-retry, error banner, process remains suspended
            client.fail_resume_code = "CYROWALL-E3001"
            rp.recovery_resume_requested.emit("inc-rec-001", True, False)
            self.assertTrue(self._wait_until(lambda: rp.feedback_visible and "Yetkilendirme reddedildi" in rp.feedback_title_text))
            self.assertEqual(client.resume_attempts, 1)
            self.assertEqual(rp.targets_model.rowCount(), 1)

            # Now permit verified backend resume -> succeeds, audited, target removed from open list
            client.fail_resume_code = None
            rp.recovery_resume_requested.emit("inc-rec-001", True, False)
            self.assertTrue(self._wait_until(lambda: "doğrulandı" in rp.feedback_title_text))
            self.assertEqual(client.resume_attempts, 2)
            self.assertTrue(self._wait_until(lambda: rp.targets_model.rowCount() == 0))

            # Verify all IPC work ran off the UI thread
            ui_tid = threading.get_ident()
            self.assertTrue(all(tid != ui_tid for tid in client.call_thread_ids))
        finally:
            window.close()
            self.app.processEvents()

    def test_real_local_ipc_poll_notifications_wire_format_and_pii_free_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sock_dir = Path(tmp) / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"
            received_payloads: list[dict[str, object]] = []

            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            os.chmod(sock_path, 0o660)
            server.listen(4)

            def _serve_one() -> None:
                conn, _ = server.accept()
                with conn:
                    hdr = conn.recv(4)
                    (length,) = struct.unpack(">I", hdr)
                    raw = conn.recv(length)
                    frame = json.loads(raw.decode("utf-8"))
                    received_payloads.append(frame["body"]["payload"])
                    resp = {
                        "schema_version": IPC_SCHEMA_VERSION,
                        "request_id": frame["request_id"],
                        "body": {
                            "direction": "response",
                            "payload": {
                                "type": "notifications",
                                "next_seq": 7,
                                "items": [
                                    {
                                        "seq": 7,
                                        "wall_time_ms": 1_766_000_000_000,
                                        "kind": "snapshot_notice",
                                        "urgency": "normal",
                                        "suppressible": False,
                                        "incident_id": "inc-wire-7",
                                        "process_comm_sanitized": "cyrowalld",
                                        "risk_level": "Info",
                                        "confidence": "high",
                                        "protected_root_label": "Documents",
                                        "affected_file_count": 0,
                                        "reasons": ["Snapshot skipped due to low disk space"],
                                        "safe_actions": ["inspect"],
                                    }
                                ],
                            },
                        },
                    }
                    wire = json.dumps(resp).encode("utf-8")
                    conn.sendall(struct.pack(">I", len(wire)) + wire)

            t = threading.Thread(target=_serve_one, daemon=True)
            t.start()
            try:
                client = LocalIpcClient(sock_path, expected_owner_uid=os.geteuid())
                with self.assertLogs("cyrowall_ui", level=logging.INFO) as logs:
                    dto = client.poll_notifications(since_seq=0, limit=8)
                self.assertEqual(dto.next_seq, 7)
                self.assertEqual(len(dto.items), 1)
                self.assertEqual(dto.items[0].kind, NotificationKindWire.SNAPSHOT_NOTICE)
                self.assertEqual(
                    received_payloads[0],
                    {"type": "poll_notifications", "since_seq": 0, "limit": 8},
                )
                joined_logs = "\n".join(logs.output)
                self.assertIn("op=poll_notifications", joined_logs)
                self.assertNotIn("Documents", joined_logs)
            finally:
                t.join(timeout=2)
                server.close()

    def test_static_security_gui_never_reads_local_snapshot_dirs_or_catalog(self) -> None:
        """Proves GUI never touches `/.cyrowall-snapshots` or `snapshot-catalog` on disk."""
        forbidden_tokens = ("/.cyrowall-snapshots", "snapshot-catalog.json", "btrfs subvolume")
        py_files = sorted(UI_PACKAGE_DIR.rglob("*.py"))
        self.assertGreater(len(py_files), 10)
        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                self.assertNotIn(
                    tok,
                    source,
                    f"GUI must obtain snapshot state only from backend IPC (found '{tok}' in {py_file})",
                )


if __name__ == "__main__":
    unittest.main()
