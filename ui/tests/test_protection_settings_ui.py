"""Unit, security, and headless QtTest suite for Phase 05 — Protection & Settings."""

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
    IpcProtocolError,
    IpcUnauthorizedError,
    LocalIpcClient,
)
from cyrowall_ui.ipc.protocol import (
    IPC_SCHEMA_VERSION,
    AckDto,
    OperationModeWire,
    RedactedIncidentsDto,
    ServiceHealth,
    StatusDto,
)
from cyrowall_ui.state.connection import ConnectionStateMachine, ScreenLoadState
from cyrowall_ui.viewmodels.protection import (
    MODE_OPTIONS,
    POLKIT_ACTION_CHANGE_MODE,
    POLKIT_ACTION_MANAGE_SCOPE,
    build_config_mutation_feedback_vm,
    build_mode_change_summary,
    build_notification_privacy_view_model,
    build_protect_root_summary,
    build_protection_page_view_model,
    build_unprotect_root_summary,
    validate_protect_root_input,
)
from cyrowall_ui.viewmodels.shell import NavDestination, StatusSeverity
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.views.protection_page import (
    ModeChangeConfirmationDialog,
    ProtectRootDialog,
    UnprotectRootConfirmationDialog,
)
from cyrowall_ui.workers.ipc_worker import ConfigMutationOutcome, IpcWorkerController

UI_PACKAGE_DIR = Path(__file__).resolve().parents[1] / "cyrowall_ui"


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-ui-protection-test"])
    assert isinstance(app, QApplication)
    return app


def _make_status(
    *,
    mode: OperationModeWire = OperationModeWire.ALERT_ONLY,
    roots: tuple[str, ...] = ("Documents", "Work"),
    canaries: int = 4,
    open_suspended: int = 0,
    agent_connected: bool = True,
    health: ServiceHealth = ServiceHealth.HEALTHY,
) -> StatusDto:
    return StatusDto(
        mode=mode,
        health=health,
        protected_roots_count=len(roots),
        open_suspended_count=open_suspended,
        dropped_events_total=0,
        ebpf_active=True,
        active_canaries_count=canaries,
        protected_root_labels=roots,
        unresolved_incidents_count=open_suspended,
        agent_connected=agent_connected,
    )


class _ControllableProtectionIpcClient(LocalIpcClient):
    """Deterministic in-memory IPC client for Phase 05 protection & settings tests."""

    def __init__(
        self,
        *,
        mode: OperationModeWire = OperationModeWire.ALERT_ONLY,
        roots: tuple[str, ...] = ("Documents",),
        canaries: int = 2,
        agent_connected: bool = True,
    ) -> None:
        super().__init__(Path("/tmp/fake-protection.sock"), expected_owner_uid=None)
        self.mode = mode
        self.roots: list[str] = list(roots)
        self.canaries = canaries
        self.agent_connected = agent_connected
        self.worker_threads: list[int] = []
        self.mode_calls: list[tuple[str, bool, bool]] = []
        self.protect_calls: list[tuple[str, str, bool]] = []
        self.unprotect_calls: list[tuple[str, bool]] = []
        self.mode_error: Exception | None = None
        self.protect_error: Exception | None = None
        self.unprotect_error: Exception | None = None
        self.fail_next_status: bool = False
        self.disconnected: bool = False

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        self.worker_threads.append(threading.get_ident())
        if self.disconnected:
            raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
        if self.fail_next_status:
            self.fail_next_status = False
            raise IpcDisconnectedError("post-mutation verify failed", error_code="TIMEOUT")
        return _make_status(
            mode=self.mode,
            roots=tuple(self.roots),
            canaries=self.canaries,
            agent_connected=self.agent_connected,
        )

    def list_redacted_incidents(
        self,
        *,
        limit: int = 5,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        if self.disconnected:
            raise IpcDisconnectedError("simulated disconnect", error_code="ENOENT")
        return RedactedIncidentsDto(items=())

    def request_mode_change(
        self,
        target_mode: str,
        *,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        self.worker_threads.append(threading.get_ident())
        self.mode_calls.append((target_mode, user_confirmed, suspend_risk_acknowledged))
        if self.mode_error is not None:
            raise self.mode_error
        prev = self.mode
        self.mode = OperationModeWire(target_mode)
        return AckDto(message=f"mode changed {prev.value} -> {self.mode.value}")

    def protect_root(
        self,
        label: str,
        path: str,
        *,
        user_confirmed: bool,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        self.worker_threads.append(threading.get_ident())
        self.protect_calls.append((label, path, user_confirmed))
        if self.protect_error is not None:
            raise self.protect_error
        self.roots.append(label)
        self.canaries = len(self.roots) * 2
        return AckDto(message=f"Protected scope '{label}' added (total roots={len(self.roots)})")

    def unprotect_root(
        self,
        label: str,
        *,
        user_confirmed: bool,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        self.worker_threads.append(threading.get_ident())
        self.unprotect_calls.append((label, user_confirmed))
        if self.unprotect_error is not None:
            raise self.unprotect_error
        self.roots.remove(label)
        self.canaries = len(self.roots) * 2
        if not self.roots and self.mode is OperationModeWire.SUSPEND:
            self.mode = OperationModeWire.ALERT_ONLY
            return AckDto(
                message=f"removed protected root label='{label}'; mode downgraded to ALERT_ONLY (no roots left)"
            )
        return AckDto(message=f"removed protected root label='{label}'")


class ProtectionViewModelTests(unittest.TestCase):
    def test_real_backend_modes_only_and_no_invented_enforce_mode(self) -> None:
        codes = [opt.code for opt in MODE_OPTIONS]
        self.assertEqual(codes, ["OFF", "OBSERVE", "ALERT_ONLY", "SUSPEND"])
        self.assertNotIn("ENFORCE", codes)

    def test_disconnected_and_stale_lock_mutations_and_never_guess_settings(self) -> None:
        sm = ConnectionStateMachine()
        loading_vm = build_protection_page_view_model(sm.snapshot)
        self.assertEqual(loading_vm.load_state, ScreenLoadState.LOADING)
        self.assertIsNone(loading_vm.current_mode)
        self.assertIn("Bilinmiyor", loading_vm.current_mode_text)
        self.assertIn("Bilinmiyor", loading_vm.canary.count_text)
        self.assertFalse(loading_vm.mutations_enabled)

        # Connected healthy -> live & mutations enabled
        sm.record_success(_make_status(mode=OperationModeWire.ALERT_ONLY, roots=("Docs",), canaries=2))
        live_vm = build_protection_page_view_model(sm.snapshot)
        self.assertEqual(live_vm.load_state, ScreenLoadState.READY)
        self.assertEqual(live_vm.current_mode, OperationModeWire.ALERT_ONLY)
        self.assertTrue(live_vm.mutations_enabled)
        self.assertEqual(len(live_vm.roots), 1)
        self.assertEqual(live_vm.roots[0].label, "Docs")
        self.assertIn("2 aktif canary", live_vm.canary.count_text)
        self.assertIn("oluşturmaz veya silmez", live_vm.canary.policy_note)

        # First poll failure -> STALE_DATA locks mutations
        sm.record_failure(unauthorized=False, error_code="TIMEOUT", error_message="timeout")
        stale_vm = build_protection_page_view_model(sm.snapshot)
        self.assertEqual(stale_vm.load_state, ScreenLoadState.STALE_DATA)
        self.assertFalse(stale_vm.mutations_enabled)
        self.assertTrue(stale_vm.state_banner_visible)

        # Second poll failure -> DISCONNECTED wipes mode, roots, canary to unknown
        sm.record_failure(unauthorized=False, error_code="ENOENT", error_message="gone")
        disc_vm = build_protection_page_view_model(sm.snapshot)
        self.assertEqual(disc_vm.load_state, ScreenLoadState.DISCONNECTED)
        self.assertIsNone(disc_vm.current_mode)
        self.assertEqual(disc_vm.roots, ())
        self.assertIn("Bilinmiyor", disc_vm.current_mode_text)
        self.assertIn("Bilinmiyor", disc_vm.canary.count_text)
        self.assertFalse(disc_vm.mutations_enabled)

        # Unauthorized -> ERROR locks mutations
        sm.record_failure(unauthorized=True, error_code="EACCES", error_message="denied")
        unauth_vm = build_protection_page_view_model(sm.snapshot)
        self.assertEqual(unauth_vm.load_state, ScreenLoadState.ERROR)
        self.assertFalse(unauth_vm.mutations_enabled)

    def test_validate_protect_root_input_enforces_backend_safety_rules(self) -> None:
        invalid_cases = [
            ("", "/home/alice/Docs", ()),
            ("bad/label", "/home/alice/Docs", ()),
            ("bad\\label", "/home/alice/Docs", ()),
            ("bad\x1blabel", "/home/alice/Docs", ()),
            ("A" * 65, "/home/alice/Docs", ()),
            ("Documents", "/home/alice/Docs", ("Documents",)),
            ("Docs", "", ()),
            ("Docs", "relative/path", ()),
            ("Docs", "/", ()),
            ("Docs", "/etc", ()),
            ("Docs", "/etc/", ()),
            ("Docs", "/proc", ()),
            ("Docs", "/sys", ()),
            ("Docs", "/var", ()),
            ("Docs", "/home/alice/../etc", ()),
            ("Docs", "/home/alice/\x00bad", ()),
            ("Docs", "/" + ("a" * 513), ()),
        ]
        for label, path, existing in invalid_cases:
            ok, msg = validate_protect_root_input(label, path, existing_labels=existing)
            self.assertFalse(ok, f"Expected rejection for ({label!r}, {path!r}), got ok: {msg}")

        ok, _ = validate_protect_root_input(
            "Projects",
            "/home/alice/Projects",
            existing_labels=("Documents",),
        )
        self.assertTrue(ok)

    def test_change_summaries_disclose_risks_polkit_and_audit_log(self) -> None:
        # SUSPEND with 0 roots is blocked with CYROWALL-E1003 explanation
        blocked = build_mode_change_summary(
            current_mode=OperationModeWire.ALERT_ONLY,
            target_mode=OperationModeWire.SUSPEND,
            protected_roots_count=0,
            open_suspended_count=0,
        )
        self.assertTrue(blocked.requires_suspend_risk_ack)
        self.assertIsNotNone(blocked.blocked_reason)
        self.assertIn("CYROWALL-E1003", blocked.blocked_reason or "")
        self.assertEqual(blocked.polkit_action_id, POLKIT_ACTION_CHANGE_MODE)
        self.assertIn("PolicyChangeAudit", blocked.audit_note)

        # OFF with open suspended processes warns about no auto-resume
        off_summary = build_mode_change_summary(
            current_mode=OperationModeWire.SUSPEND,
            target_mode=OperationModeWire.OFF,
            protected_roots_count=1,
            open_suspended_count=2,
        )
        self.assertIsNone(off_summary.blocked_reason)
        joined_risk = " ".join(off_summary.risk_lines)
        self.assertIn("otomatik olarak devam ettirmez", joined_risk)
        self.assertIn("permission_gating", joined_risk)

        # Removing last root while in SUSPEND warns about auto-downgrade to ALERT_ONLY
        unprotect_last = build_unprotect_root_summary(
            label="Documents",
            current_mode=OperationModeWire.SUSPEND,
            protected_roots_count=1,
        )
        self.assertEqual(unprotect_last.polkit_action_id, POLKIT_ACTION_MANAGE_SCOPE)
        self.assertIn("ALERT_ONLY", " ".join(unprotect_last.summary_lines))
        self.assertIn("ALERT_ONLY", " ".join(unprotect_last.risk_lines))

        # Adding a root includes polkit action & audit log & no-canary-from-GUI note
        protect_sum = build_protect_root_summary(label="Work", path="/home/alice/Work")
        self.assertEqual(protect_sum.polkit_action_id, POLKIT_ACTION_MANAGE_SCOPE)
        self.assertIn("GUI dosya oluşturmaz", " ".join(protect_sum.summary_lines))
        self.assertIn("PolicyChangeAudit", protect_sum.audit_note)

    def test_feedback_vm_preserves_previous_settings_on_error_and_requires_verification(self) -> None:
        # Unverified Ack is NEVER shown as healthy success
        unverified = ConfigMutationOutcome(
            action_kind="mode_change",
            target_summary="SUSPEND",
            ok=False,
            ack_received=True,
            verified=False,
            ack_message="ok",
            unauthorized=False,
            error_code="TIMEOUT",
            error_message="verify failed",
            verified_status=None,
            worker_thread_id=123,
        )
        fb_unv = build_config_mutation_feedback_vm(unverified)
        self.assertTrue(fb_unv.visible)
        self.assertEqual(fb_unv.severity, StatusSeverity.WARNING)
        self.assertIn("doğrulanamadı", fb_unv.title)

        # Invalid setting (CYROWALL-E1003) -> preserves previous settings + explains reason
        invalid = ConfigMutationOutcome(
            action_kind="mode_change",
            target_summary="SUSPEND",
            ok=False,
            ack_received=False,
            verified=True,
            ack_message="",
            unauthorized=False,
            error_code="CYROWALL-E1003",
            error_message="SUSPEND mode requires at least one protected root",
            verified_status=_make_status(mode=OperationModeWire.ALERT_ONLY, roots=()),
            worker_thread_id=123,
        )
        fb_inv = build_config_mutation_feedback_vm(invalid)
        self.assertEqual(fb_inv.severity, StatusSeverity.DANGER)
        self.assertIn("Önceki ayarlar korundu", fb_inv.title)
        self.assertIn("CYROWALL-E1003", fb_inv.title)

        # Polkit denial (CYROWALL-E3001) -> preserves previous settings + 0 auto-retry notice
        denied = ConfigMutationOutcome(
            action_kind="protect_root",
            target_summary="Work",
            ok=False,
            ack_received=False,
            verified=True,
            ack_message="",
            unauthorized=True,
            error_code="CYROWALL-E3001",
            error_message="polkit authorization denied",
            verified_status=_make_status(),
            worker_thread_id=123,
        )
        fb_den = build_config_mutation_feedback_vm(denied)
        self.assertEqual(fb_den.severity, StatusSeverity.DANGER)
        self.assertIn("Yetkilendirme reddedildi", fb_den.title)
        self.assertIn("Önceki ayarlar korundu", fb_den.title)

    def test_notification_privacy_vm_binds_agent_status_and_redaction(self) -> None:
        sm = ConnectionStateMachine()
        vm_unknown = build_notification_privacy_view_model(sm.snapshot, hide_sensitive_paths=True)
        self.assertIn("Bilinmiyor", vm_unknown.agent_status_text)

        sm.record_success(_make_status(agent_connected=True))
        vm_conn = build_notification_privacy_view_model(sm.snapshot, hide_sensitive_paths=True)
        self.assertIn("bağlı", vm_conn.agent_status_text)
        self.assertIn("DH-01..DH-05", vm_conn.redaction_summary)
        self.assertIn("Açık", vm_conn.privacy_mask_summary)

        sm.record_success(_make_status(agent_connected=False))
        vm_off = build_notification_privacy_view_model(sm.snapshot, hide_sensitive_paths=False)
        self.assertIn("bağlı değil", vm_off.agent_status_text)
        self.assertIn("Kapalı", vm_off.privacy_mask_summary)


class ProtectionConfirmationDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def test_mode_dialog_requires_primary_and_suspend_risk_confirmations(self) -> None:
        # SUSPEND with 1 root requires BOTH primary + risk ack checkboxes
        summary = build_mode_change_summary(
            current_mode=OperationModeWire.ALERT_ONLY,
            target_mode=OperationModeWire.SUSPEND,
            protected_roots_count=1,
            open_suspended_count=0,
        )
        dlg = ModeChangeConfirmationDialog(summary)
        self.assertIn("ALERT_ONLY", dlg.summary_text)
        self.assertIn("SUSPEND", dlg.summary_text)
        self.assertFalse(dlg.confirm_button.isEnabled())
        self.assertFalse(dlg.suspend_risk_checkbox.isHidden())

        dlg.primary_checkbox.setChecked(True)
        self.assertFalse(dlg.confirm_button.isEnabled())

        dlg.suspend_risk_checkbox.setChecked(True)
        self.assertTrue(dlg.confirm_button.isEnabled())
        self.assertTrue(dlg.user_confirmed)
        self.assertTrue(dlg.suspend_risk_acknowledged)
        dlg.close()

        # SUSPEND with 0 roots stays blocked
        blocked_summary = build_mode_change_summary(
            current_mode=OperationModeWire.ALERT_ONLY,
            target_mode=OperationModeWire.SUSPEND,
            protected_roots_count=0,
            open_suspended_count=0,
        )
        dlg_blocked = ModeChangeConfirmationDialog(blocked_summary)
        self.assertFalse(dlg_blocked.primary_checkbox.isEnabled())
        self.assertFalse(dlg_blocked.confirm_button.isEnabled())
        dlg_blocked.close()

    def test_protect_root_dialog_validates_shows_summary_and_requires_confirmation(self) -> None:
        dlg = ProtectRootDialog(existing_labels=("Documents",))
        self.assertFalse(dlg.confirm_button.isEnabled())

        # Forbidden system path rejected
        dlg.label_edit.setText("SysEtc")
        dlg.path_edit.setText("/etc")
        self.assertFalse(dlg.confirm_checkbox.isEnabled())
        self.assertFalse(dlg.confirm_button.isEnabled())
        self.assertIn("CYROWALL-E1003", dlg.validation_text)

        # Duplicate label rejected
        dlg.label_edit.setText("Documents")
        dlg.path_edit.setText("/home/alice/Other")
        self.assertFalse(dlg.confirm_checkbox.isEnabled())

        # Valid label + path enables summary & confirm checkbox
        dlg.label_edit.setText("Projects")
        dlg.path_edit.setText("/home/alice/Projects")
        self.assertTrue(dlg.confirm_checkbox.isEnabled())
        self.assertIn("Projects", dlg.summary_text)
        self.assertIn(POLKIT_ACTION_MANAGE_SCOPE, dlg.summary_text)
        self.assertFalse(dlg.confirm_button.isEnabled())

        dlg.confirm_checkbox.setChecked(True)
        self.assertTrue(dlg.confirm_button.isEnabled())
        self.assertTrue(dlg.user_confirmed)
        dlg.close()

    def test_unprotect_root_dialog_discloses_last_root_downgrade(self) -> None:
        summary = build_unprotect_root_summary(
            label="Documents",
            current_mode=OperationModeWire.SUSPEND,
            protected_roots_count=1,
        )
        dlg = UnprotectRootConfirmationDialog(summary)
        self.assertIn("Documents", dlg.summary_text)
        self.assertIn("ALERT_ONLY", dlg.risk_text)
        self.assertFalse(dlg.confirm_button.isEnabled())

        dlg.confirm_checkbox.setChecked(True)
        self.assertTrue(dlg.confirm_button.isEnabled())
        self.assertTrue(dlg.user_confirmed)
        dlg.close()


class ProtectionAndSettingsWidgetUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def _wait_until(self, predicate, *, timeout_ms: int = 2000) -> None:
        steps = max(1, timeout_ms // 25)
        for _ in range(steps):
            if predicate():
                return
            QTest.qWait(25)
            self.app.processEvents()
        self.fail("Condition not met within timeout")

    def test_protection_page_verified_mutations_error_rollback_and_zero_retry(self) -> None:
        client = _ControllableProtectionIpcClient(
            mode=OperationModeWire.ALERT_ONLY,
            roots=("Documents",),
            canaries=2,
            agent_connected=True,
        )
        worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            self._wait_until(lambda: "Sağlıklı" in window.connection_badge.text())
            window.select_destination(NavDestination.PROTECTION)
            self.app.processEvents()

            page = window.protection_page
            self.assertEqual(page.current_load_state, ScreenLoadState.READY)
            self.assertIn("ALERT_ONLY", page.current_mode_text)
            self.assertEqual(page.roots_table_model.rowCount(), 1)
            self.assertIn("2 aktif canary", page.canary_status_text)

            # Every QLabel on Protection & Settings pages enforces PlainText
            for label in window.findChildren(QLabel):
                self.assertEqual(label.textFormat(), Qt.TextFormat.PlainText)

            # 1. Verified mode change ALERT_ONLY -> SUSPEND off UI thread
            ui_tid = threading.get_ident()
            window._on_mode_change_requested("SUSPEND", True, True)
            self._wait_until(lambda: "SUSPEND" in page.current_mode_text and page.feedback_visible)
            self.assertEqual(client.mode_calls, [("SUSPEND", True, True)])
            self.assertIn("doğrulandı", page.feedback_title_text)
            self.assertIn("SUSPEND", window.mode_badge.text())
            self.assertNotEqual(client.worker_threads[-1], ui_tid)

            # 2. Failed mode change (polkit denied CYROWALL-E3001) preserves SUSPEND and does 0 retry!
            page.mode_radio_buttons[OperationModeWire.OFF].setChecked(True)
            self.app.processEvents()
            client.mode_error = IpcUnauthorizedError("polkit denied", error_code="CYROWALL-E3001")
            window._on_mode_change_requested("OFF", True, False)
            self._wait_until(lambda: "Yetkilendirme reddedildi" in page.feedback_title_text)
            self.assertEqual(len(client.mode_calls), 2)  # Strictly 1 attempt, 0 auto-retry!
            self.assertIn("Önceki ayarlar korundu", page.feedback_title_text)
            self.assertIn("SUSPEND", page.current_mode_text)
            # Draft radio synced back to preserved backend mode SUSPEND
            self.assertTrue(page.mode_radio_buttons[OperationModeWire.SUSPEND].isChecked())
            client.mode_error = None

            # 3. Verified protect_root adds Projects
            window._on_protect_root_requested("Projects", "/home/alice/Projects", True)
            self._wait_until(lambda: page.roots_table_model.rowCount() == 2)
            self.assertIn("4 aktif canary", page.canary_status_text)

            # 4. Verified unprotect_root removes both -> last root auto-downgrades SUSPEND -> ALERT_ONLY
            window._on_unprotect_root_requested("Documents", True)
            self._wait_until(lambda: page.roots_table_model.rowCount() == 1)
            window._on_unprotect_root_requested("Projects", True)
            self._wait_until(
                lambda: page.roots_table_model.rowCount() == 0
                and "ALERT_ONLY" in page.current_mode_text
            )
            self.assertEqual(page.current_load_state, ScreenLoadState.EMPTY)

            # 5. Settings page reflects live backend notification agent + privacy toggle sync
            window.select_destination(NavDestination.SETTINGS)
            self.app.processEvents()
            settings = window.settings_page
            self.assertIn("cyrowall-agent bağlı", settings.notification_agent_status_text)
            self.assertIn("DH-01..DH-05", settings.redaction_summary_text)
            self.assertIn("Açık", settings.privacy_summary_text)
            settings.privacy_hide_paths_checkbox.setChecked(False)
            self.app.processEvents()
            self.assertIn("Kapalı", settings.privacy_summary_text)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_real_local_ipc_client_config_mutations_wire_format_symlink_guard_and_pii_free_logs(
        self,
    ) -> None:
        received_requests: list[dict[str, object]] = []
        secret_path = "/home/alice/PrivateTaxDocs2026"

        with tempfile.TemporaryDirectory() as tmp:
            sock_dir = Path(tmp) / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            real_dir = Path(tmp) / "real_dir"
            real_dir.mkdir(mode=0o700)
            symlink_dir = Path(tmp) / "link_dir"
            symlink_dir.symlink_to(real_dir)

            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))
            server.listen(4)
            server.settimeout(3.0)

            def _serve() -> None:
                try:
                    for _ in range(3):
                        conn, _ = server.accept()
                        with conn:
                            hdr = conn.recv(4)
                            (length,) = struct.unpack(">I", hdr)
                            body = conn.recv(length)
                            req = json.loads(body.decode("utf-8"))
                            received_requests.append(req)
                            req_id = req["request_id"]
                            req_type = req["body"]["payload"]["type"]
                            resp_obj = {
                                "schema_version": IPC_SCHEMA_VERSION,
                                "request_id": req_id,
                                "body": {
                                    "direction": "response",
                                    "payload": {"type": "ack", "message": f"ok:{req_type}"},
                                },
                            }
                            raw = json.dumps(resp_obj).encode("utf-8")
                            conn.sendall(struct.pack(">I", len(raw)) + raw)
                finally:
                    server.close()

            t = threading.Thread(target=_serve, daemon=True)
            t.start()

            client = LocalIpcClient(sock_path, expected_owner_uid=os.geteuid())

            # Symlink path is rejected BEFORE sending over IPC
            with self.assertRaises(IpcProtocolError) as ctx:
                client.protect_root("LinkLabel", str(symlink_dir), user_confirmed=True)
            self.assertEqual(ctx.exception.error_code, "CYROWALL-E1003")

            # Unconfirmed mutations are rejected locally
            with self.assertRaises(IpcProtocolError):
                client.request_mode_change("SUSPEND", user_confirmed=True, suspend_risk_acknowledged=False)

            with self.assertLogs("cyrowall_ui", level=logging.INFO) as captured:
                ack_mode = client.request_mode_change(
                    "SUSPEND",
                    user_confirmed=True,
                    suspend_risk_acknowledged=True,
                )
                self.assertEqual(ack_mode.message, "ok:request_mode_change")

                ack_protect = client.protect_root("TaxDocs", secret_path, user_confirmed=True)
                self.assertEqual(ack_protect.message, "ok:protect_root")

                ack_unprotect = client.unprotect_root("TaxDocs", user_confirmed=True)
                self.assertEqual(ack_unprotect.message, "ok:unprotect_root")

            t.join(timeout=2.0)
            self.assertEqual(len(received_requests), 3)
            self.assertEqual(
                received_requests[0]["body"]["payload"],
                {
                    "type": "request_mode_change",
                    "target_mode": "SUSPEND",
                    "user_confirmed": True,
                    "suspend_risk_acknowledged": True,
                },
            )
            self.assertEqual(
                received_requests[1]["body"]["payload"],
                {
                    "type": "protect_root",
                    "label": "TaxDocs",
                    "path": secret_path,
                    "user_confirmed": True,
                },
            )
            self.assertEqual(
                received_requests[2]["body"]["payload"],
                {
                    "type": "unprotect_root",
                    "label": "TaxDocs",
                    "user_confirmed": True,
                },
            )

            # PII-free logging guarantee: selected path and label MUST NOT appear in GUI logs
            logs_joined = "\n".join(captured.output)
            self.assertIn("op=request_mode_change", logs_joined)
            self.assertIn("op=protect_root", logs_joined)
            self.assertIn("op=unprotect_root", logs_joined)
            self.assertNotIn(secret_path, logs_joined)
            self.assertNotIn("/home/alice", logs_joined)
            self.assertNotIn("PrivateTaxDocs2026", logs_joined)

    def test_static_security_gui_never_creates_config_or_canary_files(self) -> None:
        """Proves GUI package never writes second config files or creates/deletes canary files."""
        forbidden_path_methods = {"write_text", "write_bytes", "unlink", "rmdir", "mkdir", "touch"}
        forbidden_os_fs_calls = {"remove", "unlink", "rmdir", "mkdir", "makedirs", "rename", "replace"}

        py_files = sorted(UI_PACKAGE_DIR.rglob("*.py"))
        self.assertGreater(len(py_files), 8)

        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id == "open":
                        self.fail(f"GUI must not open local files directly (found open() in {py_file})")
                    if isinstance(node.func, ast.Attribute):
                        if node.func.attr in forbidden_path_methods:
                            self.fail(
                                f"GUI must not mutate filesystem via .{node.func.attr}() in {py_file}"
                            )
                        if (
                            isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "os"
                            and node.func.attr in forbidden_os_fs_calls
                        ):
                            self.fail(
                                f"GUI must not mutate filesystem via os.{node.func.attr}() in {py_file}"
                            )


if __name__ == "__main__":
    unittest.main()
