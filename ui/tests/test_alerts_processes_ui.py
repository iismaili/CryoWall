"""Unit, security, and headless QtTest suite for Phase 04 — Alerts & Suspended Processes."""

from __future__ import annotations

import ast
import json
import logging
import os
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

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
    OperationModeWire,
    RedactedIncidentDetailDto,
    RedactedIncidentsDto,
    RedactedIncidentSummaryDto,
    ServiceHealth,
    StatusDto,
)
from cyrowall_ui.state.connection import ConnectionStateMachine, ScreenLoadState
from cyrowall_ui.viewmodels.alerts import (
    build_action_feedback_vm,
    build_alerts_page_view_model,
    evaluate_stop_ownership_vm,
    scrub_sensitive_text,
)
from cyrowall_ui.viewmodels.shell import NavDestination, StatusSeverity
from cyrowall_ui.views.alerts_page import FalsePositiveDialog, ResumeConfirmationDialog
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.workers.ipc_worker import ActionOutcome, IpcWorkerController

UI_PACKAGE_DIR = Path(__file__).resolve().parents[1] / "cyrowall_ui"


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-ui-alerts-test"])
    assert isinstance(app, QApplication)
    return app


def _make_status(*, suspended: int = 2, unresolved: int = 3) -> StatusDto:
    return StatusDto(
        mode=OperationModeWire.SUSPEND,
        health=ServiceHealth.HEALTHY,
        protected_roots_count=2,
        open_suspended_count=suspended,
        dropped_events_total=0,
        ebpf_active=True,
        active_canaries_count=4,
        protected_root_labels=("Documents", "Work"),
        unresolved_incidents_count=unresolved,
        agent_connected=True,
    )


def _make_detail(
    incident_id: str,
    *,
    comm: str = "archive-tool",
    exe_basename: str | None = "tar",
    root_label: str = "Documents",
    is_open_suspended: bool = True,
    stop_ownership: str = "cyrowall_owned",
    safe_actions: tuple[str, ...] | None = None,
    reasons: tuple[str, ...] = (
        "HighRenameBurst: 18 files renamed in 1.2s",
        "CanaryTouched: canary probe modified",
    ),
    evidence: tuple[str, ...] = (
        "confidence=High pidfd_verified=true",
        "exe_basename=tar",
        "exe_sha256_prefix=deadbeef1234",
        "namespace=Host",
    ),
    allowlist_eligible: bool = True,
) -> RedactedIncidentDetailDto:
    if safe_actions is None:
        safe_actions = (
            ("inspect", "false_positive", "resume")
            if is_open_suspended
            else ("inspect", "false_positive")
        )
    summary = RedactedIncidentSummaryDto(
        incident_id=incident_id,
        wall_time_ms=1760000300000,
        action="SUSPEND" if is_open_suspended else "ALERT",
        process_comm_sanitized=comm,
        confidence=AttributionConfidence.HIGH,
        protected_root_label=root_label,
        affected_file_count=14,
        is_open_suspended=is_open_suspended,
    )
    return RedactedIncidentDetailDto(
        summary=summary,
        risk_score=86,
        risk_level="High",
        exe_basename=exe_basename,
        reasons=reasons,
        attribution_evidence=evidence,
        stop_ownership=stop_ownership,
        evasion_count=1 if is_open_suspended else 0,
        safe_actions=safe_actions,
        allowlist_suggestion_eligible=allowlist_eligible,
    )


class _ControllableAlertsIpcClient(LocalIpcClient):
    """Deterministic in-memory IPC client for Phase 04 alerts & verified action testing."""

    def __init__(self, details: dict[str, RedactedIncidentDetailDto]) -> None:
        super().__init__(Path("/tmp/fake-alerts.sock"), expected_owner_uid=None)
        self.details: dict[str, RedactedIncidentDetailDto] = dict(details)
        self.resume_calls: list[tuple[str, bool, bool]] = []
        self.fp_calls: list[tuple[str, str]] = []
        self.list_calls: list[bool] = []
        self.detail_calls: list[str] = []
        self.worker_threads: list[int] = []
        self.resume_error: Exception | None = None
        self.fp_error: Exception | None = None
        self.fail_post_action_status: bool = False
        self._post_action_fail_armed = False

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        self.worker_threads.append(threading.get_ident())
        if self._post_action_fail_armed:
            self._post_action_fail_armed = False
            raise IpcDisconnectedError("post-action verify failed", error_code="TIMEOUT")
        open_count = sum(1 for d in self.details.values() if d.summary.is_open_suspended)
        return _make_status(suspended=open_count, unresolved=len(self.details))

    def list_redacted_incidents(
        self,
        *,
        limit: int = 16,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        self.worker_threads.append(threading.get_ident())
        self.list_calls.append(open_only)
        items = tuple(
            d.summary
            for d in self.details.values()
            if not open_only or d.summary.is_open_suspended
        )[:limit]
        return RedactedIncidentsDto(items=items)

    def get_redacted_incident(
        self,
        incident_id: str,
        *,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentDetailDto:
        self.worker_threads.append(threading.get_ident())
        self.detail_calls.append(incident_id)
        if incident_id not in self.details:
            raise IpcDaemonError(f"incident '{incident_id}' not found", error_code="CYROWALL-E5001")
        return self.details[incident_id]

    def request_resume(
        self,
        incident_id: str,
        *,
        user_confirmed: bool,
        confirm_ambiguous: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        self.worker_threads.append(threading.get_ident())
        self.resume_calls.append((incident_id, user_confirmed, confirm_ambiguous))
        if self.resume_error is not None:
            raise self.resume_error
        if self.fail_post_action_status:
            self._post_action_fail_armed = True
        cur = self.details[incident_id]
        updated_summary = RedactedIncidentSummaryDto(
            incident_id=cur.summary.incident_id,
            wall_time_ms=cur.summary.wall_time_ms,
            action="RESUMED",
            process_comm_sanitized=cur.summary.process_comm_sanitized,
            confidence=cur.summary.confidence,
            protected_root_label=cur.summary.protected_root_label,
            affected_file_count=cur.summary.affected_file_count,
            is_open_suspended=False,
        )
        self.details[incident_id] = RedactedIncidentDetailDto(
            summary=updated_summary,
            risk_score=cur.risk_score,
            risk_level=cur.risk_level,
            exe_basename=cur.exe_basename,
            reasons=cur.reasons,
            attribution_evidence=cur.attribution_evidence,
            stop_ownership="not_stopped",
            evasion_count=cur.evasion_count,
            safe_actions=("inspect", "false_positive"),
            allowlist_suggestion_eligible=cur.allowlist_suggestion_eligible,
        )
        return AckDto(
            message=f"resume outcome for '{incident_id}': Delivered (ownership=CyroWallOwned)"
        )

    def report_false_positive(
        self,
        incident_id: str,
        *,
        note: str = "",
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        self.worker_threads.append(threading.get_ident())
        self.fp_calls.append((incident_id, note))
        if self.fp_error is not None:
            raise self.fp_error
        return AckDto(
            message=f"False positive recorded for '{incident_id}'. Allowlist candidate eligible."
        )


class AlertsViewModelTests(unittest.TestCase):
    def test_stop_ownership_fail_closed_and_pid_reuse_blocked(self) -> None:
        owned = evaluate_stop_ownership_vm("cyrowall_owned")
        self.assertTrue(owned.resumable)
        self.assertFalse(owned.requires_ambiguous_confirmation)

        ambiguous = evaluate_stop_ownership_vm("ambiguous")
        self.assertTrue(ambiguous.resumable)
        self.assertTrue(ambiguous.requires_ambiguous_confirmation)

        for blocked_token in (
            "identity_mismatch",
            "not_cyrowall_owned",
            "process_exited",
            "not_stopped",
            "unexpected_token",
            "",
        ):
            vm = evaluate_stop_ownership_vm(blocked_token)
            self.assertFalse(vm.resumable, f"{blocked_token!r} must NOT be resumable")
            self.assertTrue(vm.block_reason)

    def test_privacy_setting_masks_roots_and_scrubs_sensitive_paths(self) -> None:
        self.assertEqual(
            scrub_sensitive_text("touched /home/alice/secret.txt and \x1b[31m/root/key\x1b[0m"),
            "touched [redakte-yol] and [redakte-yol]",
        )

        sm = ConnectionStateMachine()
        sm.record_success(_make_status(), now_monotonic=10.0, now_wall=1760000010.0)
        detail = _make_detail("inc-priv", root_label="ConfidentialDocs")

        vm_hidden = build_alerts_page_view_model(
            sm.snapshot,
            open_only_filter=False,
            hide_sensitive_paths=True,
            list_loading=False,
            list_items=(detail.summary,),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id="inc-priv",
            detail_loading=False,
            selected_detail=detail,
            detail_error_code=None,
            detail_error_message=None,
        )
        self.assertNotIn("ConfidentialDocs", vm_hidden.rows[0].root_text)
        self.assertNotIn("ConfidentialDocs", vm_hidden.detail.root_text)
        self.assertIn("Gizli", vm_hidden.detail.root_text)

        vm_visible = build_alerts_page_view_model(
            sm.snapshot,
            open_only_filter=False,
            hide_sensitive_paths=False,
            list_loading=False,
            list_items=(detail.summary,),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id="inc-priv",
            detail_loading=False,
            selected_detail=detail,
            detail_error_code=None,
            detail_error_message=None,
        )
        self.assertEqual(vm_visible.rows[0].root_text, "ConfidentialDocs")
        self.assertEqual(vm_visible.detail.root_text, "ConfidentialDocs")

    def test_only_backend_supported_actions_are_offered_and_stale_locks_mutations(self) -> None:
        sm = ConnectionStateMachine(stale_window_seconds=15.0)
        sm.record_success(_make_status(), now_monotonic=100.0, now_wall=1760000100.0)

        # Incident where backend does NOT offer 'resume'
        alert_only = _make_detail(
            "inc-alert",
            is_open_suspended=False,
            stop_ownership="not_stopped",
            safe_actions=("inspect", "false_positive"),
        )
        vm_alert = build_alerts_page_view_model(
            sm.snapshot,
            open_only_filter=False,
            hide_sensitive_paths=True,
            list_loading=False,
            list_items=(alert_only.summary,),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id="inc-alert",
            detail_loading=False,
            selected_detail=alert_only,
            detail_error_code=None,
            detail_error_message=None,
        )
        self.assertFalse(vm_alert.detail.show_resume_action)
        self.assertFalse(vm_alert.detail.can_execute_resume)
        self.assertTrue(vm_alert.detail.show_false_positive_action)
        self.assertTrue(vm_alert.detail.can_execute_false_positive)

        # Incident with identity_mismatch: resume shown as blocked, NEVER executable
        mismatch = _make_detail(
            "inc-mismatch",
            is_open_suspended=True,
            stop_ownership="identity_mismatch",
            safe_actions=("inspect", "false_positive", "resume"),
        )
        vm_mis = build_alerts_page_view_model(
            sm.snapshot,
            open_only_filter=False,
            hide_sensitive_paths=True,
            list_loading=False,
            list_items=(mismatch.summary,),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id="inc-mismatch",
            detail_loading=False,
            selected_detail=mismatch,
            detail_error_code=None,
            detail_error_message=None,
        )
        self.assertFalse(vm_mis.detail.can_execute_resume)
        self.assertIn("PID reuse", vm_mis.detail.resume_blocked_reason)

        # STALE_DATA locks out even a valid cyrowall_owned resume
        valid_susp = _make_detail("inc-ok", is_open_suspended=True, stop_ownership="cyrowall_owned")
        sm.record_failure(unauthorized=False, error_code="TIMEOUT", error_message="timeout", now_monotonic=105.0)
        vm_stale = build_alerts_page_view_model(
            sm.snapshot,
            open_only_filter=False,
            hide_sensitive_paths=True,
            list_loading=False,
            list_items=(valid_susp.summary,),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id="inc-ok",
            detail_loading=False,
            selected_detail=valid_susp,
            detail_error_code=None,
            detail_error_message=None,
        )
        self.assertEqual(vm_stale.list_load_state, ScreenLoadState.STALE_DATA)
        self.assertFalse(vm_stale.detail.can_execute_resume)
        self.assertFalse(vm_stale.detail.can_execute_false_positive)

    def test_feedback_never_shows_success_without_backend_verification(self) -> None:
        unverified = ActionOutcome(
            action_kind="resume",
            incident_id="inc-1",
            ok=False,
            ack_received=True,
            verified=False,
            ack_message="resume accepted",
            unauthorized=False,
            error_code="TIMEOUT",
            error_message="verify timeout",
            verified_status=None,
            verified_incidents=None,
            verified_detail=None,
            open_only_filter=False,
            worker_thread_id=1,
        )
        fb = build_action_feedback_vm(
            action_in_flight_kind=None,
            action_in_flight_incident_id=None,
            last_action_outcome=unverified,
        )
        self.assertEqual(fb.severity, StatusSeverity.WARNING)
        self.assertNotIn("doğrulandı (", fb.title)

        e5001 = ActionOutcome(
            action_kind="resume",
            incident_id="inc-1",
            ok=False,
            ack_received=False,
            verified=True,
            ack_message="",
            unauthorized=False,
            error_code="CYROWALL-E5001",
            error_message="process identity mismatch",
            verified_status=_make_status(),
            verified_incidents=(),
            verified_detail=None,
            open_only_filter=False,
            worker_thread_id=1,
        )
        fb_err = build_action_feedback_vm(
            action_in_flight_kind=None,
            action_in_flight_incident_id=None,
            last_action_outcome=e5001,
        )
        self.assertEqual(fb_err.severity, StatusSeverity.DANGER)
        self.assertIn("CYROWALL-E5001", fb_err.title)


class ConfirmationDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def _detail_vm(self, ownership: str) -> object:
        sm = ConnectionStateMachine()
        sm.record_success(_make_status(), now_monotonic=1.0, now_wall=1760000001.0)
        d = _make_detail("inc-dlg", stop_ownership=ownership)
        vm = build_alerts_page_view_model(
            sm.snapshot,
            open_only_filter=False,
            hide_sensitive_paths=True,
            list_loading=False,
            list_items=(d.summary,),
            list_error_code=None,
            list_error_message=None,
            selected_incident_id="inc-dlg",
            detail_loading=False,
            selected_detail=d,
            detail_error_code=None,
            detail_error_message=None,
        )
        return vm.detail

    def test_resume_dialog_requires_primary_and_double_confirmation_for_ambiguous(self) -> None:
        owned_dlg = ResumeConfirmationDialog(self._detail_vm("cyrowall_owned"))
        self.assertFalse(owned_dlg.confirm_button.isEnabled())
        owned_dlg.primary_checkbox.setChecked(True)
        self.assertTrue(owned_dlg.confirm_button.isEnabled())
        self.assertTrue(owned_dlg.user_confirmed)
        self.assertFalse(owned_dlg.confirm_ambiguous)
        for lbl in owned_dlg.findChildren(QLabel):
            self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)

        amb_dlg = ResumeConfirmationDialog(self._detail_vm("ambiguous"))
        self.assertFalse(amb_dlg.confirm_button.isEnabled())
        amb_dlg.primary_checkbox.setChecked(True)
        self.assertFalse(amb_dlg.confirm_button.isEnabled(), "Ambiguous MUST require 2nd checkbox")
        amb_dlg.ambiguous_checkbox.setChecked(True)
        self.assertTrue(amb_dlg.confirm_button.isEnabled())
        self.assertTrue(amb_dlg.confirm_ambiguous)

    def test_false_positive_dialog_enforces_byte_limit_and_confirmation(self) -> None:
        dlg = FalsePositiveDialog(self._detail_vm("cyrowall_owned"))
        self.assertFalse(dlg.submit_button.isEnabled())
        dlg.confirm_checkbox.setChecked(True)
        self.assertTrue(dlg.submit_button.isEnabled())

        # Control characters stripped cleanly
        dlg.note_edit.setPlainText("backup\x1b[31m\njob")
        self.assertNotIn("\x1b", dlg.sanitized_note())
        self.assertNotIn("\n", dlg.sanitized_note())

        # Multi-byte UTF-8 > 256 bytes disables submit
        dlg.note_edit.setPlainText("ş" * 200)  # 400 UTF-8 bytes
        self.assertFalse(dlg.submit_button.isEnabled())
        for lbl in dlg.findChildren(QLabel):
            self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)


class AlertsWidgetUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def _wait_until(self, predicate, timeout_steps: int = 60) -> None:
        for _ in range(timeout_steps):
            QTest.qWait(20)
            self.app.processEvents()
            if predicate():
                return

    def test_alerts_page_loads_list_detail_privacy_filter_and_verified_resume(self) -> None:
        inc_owned = _make_detail(
            "inc-owned",
            comm="\x1b[31m<b>ransom-sim</b>\x1b[0m",
            exe_basename="ransom-sim",
            root_label="SecretWork",
            is_open_suspended=True,
            stop_ownership="cyrowall_owned",
        )
        inc_mismatch = _make_detail(
            "inc-mismatch",
            comm="reused-pid",
            exe_basename="other-bin",
            root_label="Documents",
            is_open_suspended=True,
            stop_ownership="identity_mismatch",
        )
        inc_alert = _make_detail(
            "inc-alert",
            comm="backup-tar",
            exe_basename="tar",
            root_label="Documents",
            is_open_suspended=False,
            stop_ownership="not_stopped",
            safe_actions=("inspect", "false_positive"),
        )
        client = _ControllableAlertsIpcClient(
            {
                "inc-owned": inc_owned,
                "inc-mismatch": inc_mismatch,
                "inc-alert": inc_alert,
            }
        )
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            self._wait_until(lambda: "Sağlıklı" in window.connection_badge.text())
            window.select_destination(NavDestination.ALERTS)
            self._wait_until(
                lambda: window.alerts_page.detail_incident_id_text == "inc-owned"
            )

            alerts = window.alerts_page
            # List shows all 3 items with PlainText sanitized process name & privacy-hidden root
            self.assertEqual(alerts.table_model.rowCount(), 3)
            self.assertEqual(
                alerts.table_model.data(alerts.table_model.index(0, 2), Qt.ItemDataRole.DisplayRole),
                "<b>ransom-sim</b>",
            )
            self.assertIn("Gizli", alerts.detail_root_text)
            self.assertIn("HighRenameBurst", alerts.detail_signals_text)
            self.assertIn("pidfd_verified=true", alerts.detail_identity_evidence_text)
            self.assertIn("exe_sha256_prefix=deadbeef1234", alerts.detail_identity_evidence_text)
            self.assertIn("cyrowall_owned", alerts.detail_ownership_text)
            self.assertTrue(alerts.resume_button.isEnabled())
            self.assertTrue(alerts.false_positive_button.isEnabled())

            # Privacy setting synced between SettingsPage and AlertsPage
            window.settings_page.privacy_hide_paths_checkbox.setChecked(False)
            self.app.processEvents()
            self.assertEqual(alerts.detail_root_text, "SecretWork")
            self.assertFalse(alerts.privacy_checkbox.isChecked())

            # Toggle back via AlertsPage checkbox -> SettingsPage updates too
            alerts.privacy_checkbox.setChecked(True)
            self.app.processEvents()
            self.assertIn("Gizli", alerts.detail_root_text)
            self.assertTrue(window.settings_page.privacy_hide_paths_checkbox.isChecked())

            # Select identity_mismatch row -> Resume button MUST be disabled & guarded
            alerts.select_row(1)
            self._wait_until(lambda: alerts.detail_incident_id_text == "inc-mismatch")
            self.assertFalse(alerts.resume_button.isEnabled())
            self.assertIn("PID reuse", alerts.detail_resume_block_text)
            # Even direct slot invocation must refuse to dispatch resume!
            window._on_resume_requested("inc-mismatch", True, True)
            self.assertEqual(len(client.resume_calls), 0)

            # Select alert-only row -> Resume button MUST be hidden (not in safe_actions)
            alerts.select_row(2)
            self._wait_until(lambda: alerts.detail_incident_id_text == "inc-alert")
            self.assertTrue(alerts.resume_button.isHidden())
            self.assertFalse(alerts.false_positive_button.isHidden())

            # Filter to open_only=True -> only 2 open suspended items shown
            alerts.filter_combo.setCurrentIndex(1)
            self._wait_until(lambda: alerts.table_model.rowCount() == 2)
            self.assertEqual(alerts.table_model.rowCount(), 2)

            # Switch back to Tümü and execute verified resume on inc-owned
            alerts.filter_combo.setCurrentIndex(0)
            self._wait_until(lambda: alerts.table_model.rowCount() == 3)
            alerts.select_row(0)
            self._wait_until(lambda: alerts.detail_incident_id_text == "inc-owned")
            self.assertTrue(alerts.resume_button.isEnabled())

            window._on_resume_requested("inc-owned", True, False)
            self._wait_until(
                lambda: alerts.feedback_visible and "doğrulandı" in alerts.feedback_title_text
            )
            self.assertEqual(client.resume_calls, [("inc-owned", True, False)])
            self.assertIn("IncidentJournal", alerts.feedback_audit_text)
            # Post-action re-query updated detail so resume is now hidden & ownership is not_stopped
            self.assertTrue(alerts.resume_button.isHidden())
            self.assertIn("not_stopped", alerts.detail_ownership_text)

            # All IPC calls executed off UI thread
            ui_tid = threading.get_ident()
            self.assertTrue(client.worker_threads)
            self.assertTrue(all(tid != ui_tid for tid in client.worker_threads))

            # Every QLabel on AlertsPage enforces PlainText
            for lbl in alerts.findChildren(QLabel):
                self.assertEqual(lbl.textFormat(), Qt.TextFormat.PlainText)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_resume_e5001_and_unverified_ack_and_false_positive_pii_free_log(self) -> None:
        inc = _make_detail("inc-race", is_open_suspended=True, stop_ownership="cyrowall_owned")
        client = _ControllableAlertsIpcClient({"inc-race": inc})
        client.resume_error = IpcDaemonError(
            "process identity mismatch (PID reuse)", error_code="CYROWALL-E5001"
        )
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            self._wait_until(lambda: "Sağlıklı" in window.connection_badge.text())
            window.select_destination(NavDestination.ALERTS)
            self._wait_until(lambda: window.alerts_page.detail_incident_id_text == "inc-race")

            # 1. Backend returns CYROWALL-E5001 -> rejected with 0 auto-retry
            window._on_resume_requested("inc-race", True, False)
            self._wait_until(
                lambda: window.alerts_page.feedback_visible
                and "CYROWALL-E5001" in window.alerts_page.feedback_title_text
            )
            self.assertEqual(len(client.resume_calls), 1, "Privileged mutation MUST NOT auto-retry")

            # 2. Backend returns Ack, but post-action verification fails -> NO success banner!
            client.resume_error = None
            client.fail_post_action_status = True
            window._on_resume_requested("inc-race", True, False)
            self._wait_until(
                lambda: window.alerts_page.feedback_visible
                and "tamamlanamadı" in window.alerts_page.feedback_title_text
            )
            self.assertNotIn("doğrulandı (", window.alerts_page.feedback_title_text)

            # 3. False positive succeeds and is verified
            secret_note = "trusted-tool-note-secret-token-9911"
            window._on_false_positive_requested("inc-race", secret_note)
            self._wait_until(
                lambda: window.alerts_page.feedback_visible
                and "Yanlış pozitif bildirimi backend tarafından doğrulandı"
                in window.alerts_page.feedback_title_text
            )
            self.assertEqual(client.fp_calls, [("inc-race", secret_note)])
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_real_local_ipc_client_mutations_wire_format_and_pii_free_logs(self) -> None:
        secret_note = "user-private-note-/home/alice/secret.doc"
        received_requests: list[dict[str, object]] = []

        with tempfile.TemporaryDirectory() as tmp:
            sock_dir = Path(tmp) / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(4)
            srv.settimeout(3.0)

            def _serve_three() -> None:
                try:
                    for _ in range(3):
                        conn, _ = srv.accept()
                        with conn:
                            hdr = conn.recv(4)
                            (length,) = struct.unpack(">I", hdr)
                            raw = conn.recv(length)
                            frame = json.loads(raw.decode("utf-8"))
                            received_requests.append(frame)
                            req_id = frame["request_id"]
                            req_type = frame["body"]["payload"]["type"]
                            if req_type == "get_redacted_incident":
                                resp_payload = {
                                    "type": "redacted_incident_detail",
                                    "detail": {
                                        "summary": {
                                            "incident_id": "inc-wire-1",
                                            "wall_time_ms": 1760000300000,
                                            "action": "SUSPEND",
                                            "process_comm_sanitized": "tar",
                                            "confidence": "high",
                                            "protected_root_label": "Documents",
                                            "affected_file_count": 5,
                                            "is_open_suspended": True,
                                        },
                                        "risk_score": 88,
                                        "risk_level": "High",
                                        "exe_basename": "tar",
                                        "reasons": ["HighRenameBurst: rapid renames"],
                                        "attribution_evidence": [
                                            "confidence=High pidfd_verified=true"
                                        ],
                                        "stop_ownership": "cyrowall_owned",
                                        "evasion_count": 0,
                                        "safe_actions": ["inspect", "false_positive", "resume"],
                                        "allowlist_suggestion_eligible": True,
                                    },
                                }
                            else:
                                resp_payload = {
                                    "type": "ack",
                                    "message": f"ok for {req_type}",
                                }
                            resp = json.dumps(
                                {
                                    "schema_version": IPC_SCHEMA_VERSION,
                                    "request_id": req_id,
                                    "body": {"direction": "response", "payload": resp_payload},
                                }
                            ).encode("utf-8")
                            conn.sendall(struct.pack(">I", len(resp)) + resp)
                finally:
                    srv.close()

            t = threading.Thread(target=_serve_three, daemon=True)
            t.start()

            client = LocalIpcClient(sock_path, expected_owner_uid=os.geteuid())
            with self.assertLogs("cyrowall_ui", level=logging.INFO) as captured:
                detail = client.get_redacted_incident("inc-wire-1")
                self.assertEqual(detail.summary.incident_id, "inc-wire-1")
                self.assertEqual(detail.stop_ownership, "cyrowall_owned")

                ack_resume = client.request_resume(
                    "inc-wire-1", user_confirmed=True, confirm_ambiguous=True
                )
                self.assertIn("request_resume", ack_resume.message)

                ack_fp = client.report_false_positive("inc-wire-1", note=secret_note)
                self.assertIn("report_false_positive", ack_fp.message)

            t.join(timeout=2.0)
            self.assertEqual(len(received_requests), 3)
            self.assertEqual(
                received_requests[1]["body"]["payload"],
                {
                    "type": "request_resume",
                    "incident_id": "inc-wire-1",
                    "user_confirmed": True,
                    "confirm_ambiguous": True,
                },
            )
            self.assertEqual(
                received_requests[2]["body"]["payload"],
                {
                    "type": "report_false_positive",
                    "incident_id": "inc-wire-1",
                    "note": secret_note,
                },
            )

            # PII-free logging guarantee: note text and sensitive paths MUST NOT appear in logs
            logs_joined = "\n".join(captured.output)
            self.assertIn("op=report_false_positive", logs_joined)
            self.assertIn("op=request_resume", logs_joined)
            self.assertNotIn(secret_note, logs_joined)
            self.assertNotIn("/home/alice", logs_joined)

    def test_static_security_no_direct_shell_kill_or_signals_in_gui_package(self) -> None:
        forbidden_imports = {"subprocess", "pty", "signal"}
        forbidden_os_calls = {"kill", "killpg", "system", "popen", "execl", "execv", "execve", "execvp"}
        forbidden_literals = ("pkexec", "systemctl", "SIGSTOP", "SIGCONT")

        py_files = sorted(UI_PACKAGE_DIR.rglob("*.py"))
        self.assertGreater(len(py_files), 5)

        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".")[0]
                        self.assertNotIn(
                            root_mod,
                            forbidden_imports,
                            f"Forbidden import '{root_mod}' in {py_file}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root_mod = node.module.split(".")[0]
                    self.assertNotIn(
                        root_mod,
                        forbidden_imports,
                        f"Forbidden import-from '{root_mod}' in {py_file}",
                    )
                elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    if node.value.id == "os":
                        self.assertNotIn(
                            node.attr,
                            forbidden_os_calls,
                            f"Forbidden os.{node.attr} call in {py_file}",
                        )
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(
                        node.func.id,
                        {"eval", "exec"},
                        f"Forbidden builtin {node.func.id} in {py_file}",
                    )

            # Ensure no subprocess/command string execution via pkexec/systemctl anywhere
            for lit in ("pkexec", "systemctl"):
                self.assertNotIn(lit, source, f"Unexpected '{lit}' reference in {py_file}")


if __name__ == "__main__":
    unittest.main()
