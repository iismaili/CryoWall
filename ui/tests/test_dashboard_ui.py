"""Unit and headless QtTest suite for the Overview Dashboard (Phase 03)."""

from __future__ import annotations

import os
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

from cyrowall_ui.app import main as app_main
from cyrowall_ui.ipc.client import (
    IpcDaemonError,
    IpcDisconnectedError,
    LocalIpcClient,
)
from cyrowall_ui.ipc.demo import DemoIpcClient
from cyrowall_ui.ipc.protocol import (
    AttributionConfidence,
    OperationModeWire,
    RedactedIncidentsDto,
    RedactedIncidentSummaryDto,
    ServiceHealth,
    StatusDto,
)
from cyrowall_ui.state.connection import ConnectionStateMachine, ScreenLoadState
from cyrowall_ui.viewmodels.dashboard import build_dashboard_view_model
from cyrowall_ui.viewmodels.shell import NavDestination
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.workers.ipc_worker import IpcWorkerController


class _ControllableIpcClient(LocalIpcClient):
    """Deterministic in-memory IPC client for testing Dashboard states and threading."""

    def __init__(
        self,
        *,
        status: StatusDto | None = None,
        incidents: tuple[RedactedIncidentSummaryDto, ...] = (),
        fail_disconnected: bool = False,
        incidents_error: Exception | None = None,
        delay_seconds: float = 0.0,
    ) -> None:
        super().__init__(Path("/tmp/fake-dashboard.sock"), expected_owner_uid=None)
        self.status = status
        self.incidents = incidents
        self.fail_disconnected = fail_disconnected
        self.incidents_error = incidents_error
        self.delay_seconds = delay_seconds
        self.status_thread_ids: list[int] = []
        self.incidents_thread_ids: list[int] = []

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        self.status_thread_ids.append(threading.get_ident())
        if self.delay_seconds > 0:
            deadline = time.monotonic() + self.delay_seconds
            while time.monotonic() < deadline:
                if cancel_event is not None and cancel_event.is_set():
                    raise IpcDisconnectedError("cancelled", error_code="CANCELLED")
                time.sleep(0.01)
        if self.fail_disconnected or self.status is None:
            raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
        return self.status

    def list_redacted_incidents(
        self,
        *,
        limit: int = 5,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        self.incidents_thread_ids.append(threading.get_ident())
        if self.incidents_error is not None:
            raise self.incidents_error
        filtered = tuple(
            item for item in self.incidents if not open_only or item.is_open_suspended
        )[:limit]
        return RedactedIncidentsDto(items=filtered)


def _sample_status(
    *,
    mode: OperationModeWire = OperationModeWire.SUSPEND,
    health: ServiceHealth = ServiceHealth.HEALTHY,
    roots_count: int = 2,
    root_labels: tuple[str, ...] = ("Documents", "Work"),
    canaries: int = 4,
    suspended: int = 1,
    unresolved: int = 2,
    degraded_reasons: tuple[str, ...] = (),
) -> StatusDto:
    return StatusDto(
        mode=mode,
        health=health,
        protected_roots_count=roots_count,
        open_suspended_count=suspended,
        dropped_events_total=3,
        ebpf_active=True,
        ebpf_dropped_total=1,
        kernel_overflow_total=1,
        userspace_dropped_total=1,
        permission_timeouts_total=0,
        active_canaries_count=canaries,
        degraded_reasons=degraded_reasons,
        protected_root_labels=root_labels,
        unresolved_incidents_count=unresolved,
        agent_connected=True,
    )


def _sample_incidents() -> tuple[RedactedIncidentSummaryDto, ...]:
    return (
        RedactedIncidentSummaryDto(
            incident_id="inc-002",
            wall_time_ms=1760000200000,
            action="SUSPEND",
            process_comm_sanitized="\x1b[31m<b>evil-zip</b>\x1b[0m",
            confidence=AttributionConfidence.HIGH,
            protected_root_label="Documents",
            affected_file_count=14,
            is_open_suspended=True,
        ),
        RedactedIncidentSummaryDto(
            incident_id="inc-001",
            wall_time_ms=1760000100000,
            action="ALERT",
            process_comm_sanitized="backup-tar",
            confidence=AttributionConfidence.MEDIUM,
            protected_root_label="Work",
            affected_file_count=3,
            is_open_suspended=False,
        ),
    )


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-ui-dashboard-test"])
    assert isinstance(app, QApplication)
    return app


class DashboardViewModelTests(unittest.TestCase):
    def test_all_six_states_are_explicitly_separated_and_disconnect_clears_stale_data(self) -> None:
        sm = ConnectionStateMachine(stale_window_seconds=15.0)

        # 1. LOADING (Connecting): never fabricates mode or roots
        vm_loading = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm_loading.load_state, ScreenLoadState.LOADING)
        self.assertEqual(vm_loading.protection_mode_card.primary_value, "Bilinmiyor")
        self.assertEqual(vm_loading.protected_roots_card.primary_value, "Bilinmiyor")
        self.assertEqual(vm_loading.recent_events.rows, ())
        self.assertFalse(vm_loading.is_demo_mode)

        # 2. EMPTY (connected, 0 incidents)
        sm.record_success(_sample_status(suspended=0, unresolved=0), recent_incidents=(), now_monotonic=100.0, now_wall=1760000000.0)
        vm_empty = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm_empty.load_state, ScreenLoadState.EMPTY)
        self.assertEqual(vm_empty.recent_events.load_state, ScreenLoadState.EMPTY)
        self.assertEqual(vm_empty.protection_mode_card.primary_value, "SUSPEND")
        self.assertIn("2 klasör", vm_empty.protected_roots_card.primary_value)
        self.assertIn("Canary: 4 aktif", vm_empty.protected_roots_card.secondary_text)
        self.assertIn("Documents, Work", vm_empty.quick_summary.protected_roots_summary)

        # 3. READY (connected, with recent incidents & sanitized untrusted text)
        sm.record_success(
            _sample_status(mode=OperationModeWire.ALERT_ONLY),
            recent_incidents=_sample_incidents(),
            now_monotonic=105.0,
            now_wall=1760000005.0,
        )
        vm_ready = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm_ready.load_state, ScreenLoadState.READY)
        self.assertEqual(vm_ready.recent_events.load_state, ScreenLoadState.READY)
        self.assertEqual(vm_ready.protection_mode_card.primary_value, "ALERT_ONLY")
        self.assertEqual(len(vm_ready.recent_events.rows), 2)
        # ANSI escapes stripped; literal text preserved safely for PlainText rendering
        self.assertNotIn("\x1b", vm_ready.recent_events.rows[0].process_text)
        self.assertEqual(vm_ready.recent_events.rows[0].process_text, "<b>evil-zip</b>")
        self.assertIn("Askıda", vm_ready.recent_events.rows[0].status_text)

        # 4. STALE_DATA (single transient poll failure within 15s)
        sm.record_failure(
            unauthorized=False,
            error_code="TIMEOUT",
            error_message="read timeout",
            now_monotonic=110.0,
        )
        vm_stale = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm_stale.load_state, ScreenLoadState.STALE_DATA)
        self.assertIn("bayat", vm_stale.last_updated_text)
        self.assertIn("bayat", vm_stale.protection_mode_card.primary_value)
        self.assertEqual(vm_stale.recent_events.load_state, ScreenLoadState.STALE_DATA)

        # 5. DISCONNECTED (2nd failure): MUST wipe old protection data & recent rows!
        sm.record_failure(
            unauthorized=False,
            error_code="ENOENT",
            error_message="socket gone",
            now_monotonic=112.0,
        )
        vm_disc = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm_disc.load_state, ScreenLoadState.DISCONNECTED)
        self.assertEqual(vm_disc.protection_mode_card.primary_value, "Bilinmiyor")
        self.assertNotIn("ALERT_ONLY", vm_disc.protection_mode_card.primary_value)
        self.assertEqual(vm_disc.protected_roots_card.primary_value, "Bilinmiyor")
        self.assertEqual(vm_disc.recent_events.rows, ())
        self.assertFalse(vm_disc.quick_summary.has_data)

        # 6. ERROR (Unauthorized socket access)
        sm.record_failure(
            unauthorized=True,
            error_code="EACCES",
            error_message="denied",
            now_monotonic=115.0,
        )
        vm_unauth = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm_unauth.load_state, ScreenLoadState.ERROR)
        self.assertEqual(vm_unauth.protection_mode_card.primary_value, "Bilinmiyor")
        self.assertEqual(vm_unauth.recent_events.rows, ())

    def test_partial_incidents_error_keeps_status_and_marks_events_error(self) -> None:
        sm = ConnectionStateMachine()
        sm.record_success(
            _sample_status(mode=OperationModeWire.OBSERVE),
            recent_incidents=(),
            incidents_error_code="CYROWALL-E2002",
            incidents_error_message="rate limited",
            now_monotonic=10.0,
            now_wall=1760000010.0,
        )
        vm = build_dashboard_view_model(sm.snapshot)
        self.assertEqual(vm.protection_mode_card.primary_value, "OBSERVE")
        self.assertEqual(vm.recent_events.load_state, ScreenLoadState.ERROR)
        self.assertIn("CYROWALL-E2002", vm.recent_events.state_heading)
        self.assertTrue(vm.recent_events.show_retry_action)
        self.assertEqual(vm.recent_events.rows, ())

    def test_all_backend_operation_modes_render_exact_enum_names(self) -> None:
        for mode in OperationModeWire:
            sm = ConnectionStateMachine()
            sm.record_success(_sample_status(mode=mode), now_monotonic=1.0, now_wall=1760000001.0)
            vm = build_dashboard_view_model(sm.snapshot)
            self.assertEqual(vm.protection_mode_card.primary_value, mode.value)


class DashboardWidgetUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def test_dashboard_renders_live_kpis_recent_table_and_navigates_to_events(self) -> None:
        client = _ControllableIpcClient(
            status=_sample_status(
                mode=OperationModeWire.ALERT_ONLY,
                degraded_reasons=("queue_pressure_warning",),
            ),
            incidents=_sample_incidents(),
        )
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            for _ in range(40):
                QTest.qWait(25)
                self.app.processEvents()
                if window.dashboard_page.current_load_state is ScreenLoadState.READY:
                    break

            dash = window.dashboard_page
            self.assertEqual(dash.current_load_state, ScreenLoadState.READY)
            self.assertFalse(dash.demo_banner_visible)
            self.assertIn("ALERT_ONLY", dash.mode_card.value_text)
            self.assertIn("Sağlıklı", dash.health_card.value_text)
            self.assertIn("eBPF: Aktif", dash.health_card.secondary_text)
            self.assertIn("2 klasör", dash.roots_card.value_text)
            self.assertIn("Canary: 4 aktif", dash.roots_card.secondary_text)
            self.assertIn("Documents, Work", dash.summary_roots_text)
            self.assertIn("queue_pressure_warning", dash.summary_degraded_text)
            self.assertIn("Son güncelleme:", dash.last_updated_text)
            self.assertNotIn("Henüz", dash.last_updated_text)

            # Virtualized QTableView populated with 2 rows
            self.assertTrue(dash.events_table_visible)
            self.assertEqual(dash.events_table_model.rowCount(), 2)
            self.assertEqual(dash.events_table_model.columnCount(), 6)
            first_proc = dash.events_table_model.data(
                dash.events_table_model.index(0, 1), Qt.ItemDataRole.DisplayRole
            )
            self.assertEqual(first_proc, "<b>evil-zip</b>")
            first_status = dash.events_table_model.data(
                dash.events_table_model.index(0, 5), Qt.ItemDataRole.DisplayRole
            )
            self.assertIn("Askıda", first_status)

            # Both status and incidents queries ran off the UI thread
            ui_tid = threading.get_ident()
            self.assertTrue(client.status_thread_ids)
            self.assertTrue(client.incidents_thread_ids)
            self.assertNotEqual(client.status_thread_ids[0], ui_tid)
            self.assertNotEqual(client.incidents_thread_ids[0], ui_tid)

            # All QLabel widgets on Dashboard enforce PlainText (no HTML injection)
            for label in dash.findChildren(QLabel):
                self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)

            # Clicking "Tümünü Gör →" switches to Olaylar destination
            dash.view_all_button.click()
            self.app.processEvents()
            self.assertEqual(window.current_destination, NavDestination.EVENTS)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_refresh_does_not_block_ui_thread_and_disconnect_wipes_old_data(self) -> None:
        client = _ControllableIpcClient(
            status=_sample_status(mode=OperationModeWire.SUSPEND),
            incidents=_sample_incidents(),
            delay_seconds=0.12,
        )
        worker = IpcWorkerController(client, auto_poll=False)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            # Clicking manual refresh must return immediately (< 50 ms) even though IPC takes 120 ms
            t0 = time.monotonic()
            window.dashboard_page.refresh_button.click()
            click_elapsed = time.monotonic() - t0
            self.assertLess(click_elapsed, 0.08, "Refresh button must not block the UI thread")

            for _ in range(40):
                QTest.qWait(25)
                self.app.processEvents()
                if window.dashboard_page.current_load_state is ScreenLoadState.READY:
                    break
            self.assertEqual(window.dashboard_page.current_load_state, ScreenLoadState.READY)
            self.assertEqual(window.dashboard_page.events_table_model.rowCount(), 2)

            # Simulate daemon going away: 1st refresh -> STALE_DATA, 2nd refresh -> DISCONNECTED
            client.delay_seconds = 0.0
            client.fail_disconnected = True
            worker.request_refresh()
            for _ in range(40):
                QTest.qWait(20)
                self.app.processEvents()
                if window.dashboard_page.current_load_state is ScreenLoadState.STALE_DATA:
                    break
            self.assertEqual(window.dashboard_page.current_load_state, ScreenLoadState.STALE_DATA)
            self.assertIn("bayat", window.dashboard_page.mode_card.value_text)

            worker.request_refresh()
            for _ in range(40):
                QTest.qWait(20)
                self.app.processEvents()
                if window.dashboard_page.current_load_state is ScreenLoadState.DISCONNECTED:
                    break
            self.assertEqual(window.dashboard_page.current_load_state, ScreenLoadState.DISCONNECTED)
            self.assertIn("Bilinmiyor", window.dashboard_page.mode_card.value_text)
            self.assertNotIn("SUSPEND", window.dashboard_page.mode_card.value_text)
            self.assertEqual(window.dashboard_page.events_table_model.rowCount(), 0)
            self.assertFalse(window.dashboard_page.events_table_visible)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_partial_incident_error_shows_explicit_error_panel(self) -> None:
        client = _ControllableIpcClient(
            status=_sample_status(mode=OperationModeWire.ALERT_ONLY),
            incidents_error=IpcDaemonError("simulated error", error_code="CYROWALL-E5002"),
        )
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            for _ in range(40):
                QTest.qWait(25)
                self.app.processEvents()
                if "CYROWALL-E5002" in window.dashboard_page.events_state_heading_text:
                    break

            self.assertIn("ALERT_ONLY", window.dashboard_page.mode_card.value_text)
            self.assertIn("CYROWALL-E5002", window.dashboard_page.events_state_heading_text)
            self.assertFalse(window.dashboard_page.events_table_visible)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_dev_demo_mode_displays_explicit_demo_labels_and_is_blocked_in_production(self) -> None:
        demo_client = DemoIpcClient()
        worker = IpcWorkerController(demo_client, auto_poll=True, is_demo_mode=True)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            for _ in range(40):
                QTest.qWait(25)
                self.app.processEvents()
                if window.dashboard_page.current_load_state is ScreenLoadState.READY:
                    break

            self.assertTrue(window.dashboard_page.demo_banner_visible)
            self.assertIn("DEMO MODU", window.dashboard_page.demo_banner_text)
            self.assertIn("DEMO MODU", window.connection_badge.text())
            self.assertIn("DEMO MODU", window.notification_banner.title_text)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

        # Production guard rejects --dev-demo
        with mock.patch.dict(os.environ, {"CYROWALL_PRODUCTION": "1"}):
            rc = app_main(["--dev-demo"])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
