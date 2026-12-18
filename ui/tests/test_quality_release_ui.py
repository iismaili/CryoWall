"""Phase 07 — Comprehensive Quality, Resilience, Accessibility, HiDPI & Performance Tests.

Covers:
1. Daemon/IPC contract & resilience (timeout, connection drop, daemon restart, stale response
   request_id/request_seq rejection) using isolated mock AF_UNIX servers (NEVER stops real processes).
2. Critical action approval/rejection and backend error handling (polkit denial, identity mismatch,
   post-action verify failure, zero mutation auto-retry).
3. Keyboard navigation, screen-reader accessible labels, PlainText enforcement, focus styles,
   and mathematical WCAG 2.1 AA (>= 4.5:1) contrast verification on Light & Dark palettes.
4. HiDPI scaling (`QT_SCALE_FACTOR=1.5/2.0`), window resizing (`900x600`..`2560x1440`),
   and Fedora KDE Plasma / GNOME desktop metadata & compatibility checks.
5. Large-list virtualization & deterministic pagination (2,000 synthetic redacted rows).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableView,
)

from cyrowall_ui.ipc.client import (
    IpcDaemonError,
    IpcDisconnectedError,
    IpcProtocolError,
    IpcTimeoutError,
    IpcUnauthorizedError,
    LocalIpcClient,
)
from cyrowall_ui.ipc.protocol import (
    IPC_SCHEMA_VERSION,
    AckDto,
    AttributionConfidence,
    OperationModeWire,
    RedactedIncidentDetailDto,
    RedactedIncidentSummaryDto,
    RedactedIncidentsDto,
    ServiceHealth,
    StatusDto,
    encode_length_prefixed_frame,
)
from cyrowall_ui.state.connection import ConnectionState
from cyrowall_ui.theme.tokens import (
    DARK_PALETTE,
    LIGHT_PALETTE,
    ThemeMode,
    apply_theme,
    build_stylesheet,
)
from cyrowall_ui.viewmodels.alerts import build_alerts_page_view_model
from cyrowall_ui.viewmodels.events import (
    EventsFilterState,
    SeverityFilter,
    build_events_page_view_model,
)
from cyrowall_ui.viewmodels.protection import (
    build_mode_change_summary,
    build_unprotect_root_summary,
)
from cyrowall_ui.viewmodels.shell import NAV_ITEMS, NavDestination
from cyrowall_ui.views.alerts_page import (
    AlertsTableModel,
    FalsePositiveDialog,
    ResumeConfirmationDialog,
)
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.views.protection_page import (
    ModeChangeConfirmationDialog,
    ProtectRootDialog,
    UnprotectRootConfirmationDialog,
)
from cyrowall_ui.workers.ipc_worker import (
    AlertsListOutcome,
    IncidentDetailOutcome,
    IpcWorkerController,
    RecoveryDataOutcome,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_ROOT = Path(__file__).resolve().parents[1]
DESKTOP_FILE = REPO_ROOT / "packaging" / "desktop" / "org.cyrowall.CyroWall.desktop"
ICON_SVG_FILE = REPO_ROOT / "packaging" / "desktop" / "org.cyrowall.CyroWall.svg"


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QApplication(["cyrowall-ui-phase07-tests"])
    assert isinstance(app, QApplication)
    return app


def _spin_until(predicate: Any, timeout_ms: int = 3000) -> bool:
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    while time.monotonic() < deadline:
        QApplication.processEvents()
        if predicate():
            return True
        QTest.qWait(15)
    QApplication.processEvents()
    return bool(predicate())


def _relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1, l2 = sorted(
        (_relative_luminance(fg_hex), _relative_luminance(bg_hex)), reverse=True
    )
    return (l1 + 0.05) / (l2 + 0.05)


def _encode_wire_response(request_id: int, payload: dict[str, Any]) -> bytes:
    wire_obj = {
        "schema_version": IPC_SCHEMA_VERSION,
        "request_id": request_id,
        "body": {
            "direction": "response",
            "payload": payload,
        },
    }
    raw = json.dumps(wire_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def _sample_status_payload(
    *,
    mode: str = "ALERT_ONLY",
    open_suspended: int = 0,
    degraded: list[str] | None = None,
    restart_recovery_pending: bool = False,
) -> dict[str, Any]:
    return {
        "type": "status",
        "mode": mode,
        "health": "degraded" if degraded else "healthy",
        "protected_roots_count": 1,
        "open_suspended_count": open_suspended,
        "dropped_events_total": 0,
        "ebpf_active": False,
        "protected_root_labels": ["Documents"],
        "agent_connected": True,
        "degraded_reasons": degraded or [],
        "restart_recovery_pending": restart_recovery_pending,
    }


class _ScriptedUnixIpcServer:
    """Isolated local AF_UNIX IPC v1 test server (never touches real processes)."""

    def __init__(self, socket_path: Path, handler: Any) -> None:
        self.socket_path = socket_path
        self._handler = handler
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.received_requests: list[dict[str, Any]] = []

    def start(self) -> None:
        if self.socket_path.exists():
            self.socket_path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                try:
                    hdr = conn.recv(4)
                    if len(hdr) < 4:
                        continue
                    (n,) = struct.unpack(">I", hdr)
                    raw = b""
                    while len(raw) < n:
                        chunk = conn.recv(n - len(raw))
                        if not chunk:
                            break
                        raw += chunk
                    req_frame = json.loads(raw.decode("utf-8"))
                    self.received_requests.append(req_frame)
                    self._handler(conn, req_frame)
                except OSError:
                    continue

    def stop(self, *, unlink: bool = True) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.5)
        if unlink and self.socket_path.exists():
            try:
                self.socket_path.unlink()
            except OSError:
                pass


class _StubResilienceClient(LocalIpcClient):
    """In-memory LocalIpcClient double for deterministic UI error & sequence testing."""

    def __init__(self) -> None:
        super().__init__("/tmp/unused-phase07-stub.sock", expected_owner_uid=None)
        self.status = StatusDto(
            mode=OperationModeWire.SUSPEND,
            health=ServiceHealth.HEALTHY,
            protected_roots_count=1,
            open_suspended_count=1,
            dropped_events_total=0,
            ebpf_active=False,
            protected_root_labels=("Documents",),
            agent_connected=True,
            degraded_reasons=(),
        )
        self.summary = RedactedIncidentSummaryDto(
            incident_id="inc-p07-1",
            wall_time_ms=1_797_600_000_000,
            action="Suspended",
            process_comm_sanitized="synthetic-worker",
            confidence=AttributionConfidence.HIGH,
            protected_root_label="Documents",
            affected_file_count=12,
            is_open_suspended=True,
        )
        self.detail = RedactedIncidentDetailDto(
            summary=self.summary,
            risk_score=92,
            risk_level="High",
            stop_ownership="cyrowall_owned",
            exe_basename="synthetic-worker",
            reasons=("rapid_write_burst", "canary_touched"),
            attribution_evidence=("pidfd_verified", "start_time_matched"),
            safe_actions=("resume", "false_positive"),
        )
        self.resume_calls = 0
        self.fp_calls = 0
        self.mode_calls = 0
        self.protect_calls = 0
        self.unprotect_calls = 0
        self.next_resume_error: Exception | None = None
        self.next_mode_error: Exception | None = None
        self.fail_post_verify = False

    def get_status(self, *, cancel_event: Any = None) -> StatusDto:
        if self.fail_post_verify:
            raise IpcDisconnectedError("daemon restarted during verify", error_code="ENOENT")
        return self.status

    def list_redacted_incidents(
        self, *, limit: int = 5, open_only: bool = False, cancel_event: Any = None
    ) -> RedactedIncidentsDto:
        return RedactedIncidentsDto(items=(self.summary,))

    def get_redacted_incident(
        self, incident_id: str, *, cancel_event: Any = None
    ) -> RedactedIncidentDetailDto:
        return self.detail

    def request_resume(
        self,
        incident_id: str,
        *,
        user_confirmed: bool,
        confirm_ambiguous: bool = False,
        cancel_event: Any = None,
    ) -> AckDto:
        self.resume_calls += 1
        if self.next_resume_error is not None:
            raise self.next_resume_error
        return AckDto(message="Resumed by mock backend")

    def report_false_positive(
        self, incident_id: str, *, note: str = "", cancel_event: Any = None
    ) -> AckDto:
        self.fp_calls += 1
        return AckDto(message="Recorded false positive")

    def request_mode_change(
        self,
        target_mode: str,
        *,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool = False,
        cancel_event: Any = None,
    ) -> AckDto:
        self.mode_calls += 1
        if self.next_mode_error is not None:
            raise self.next_mode_error
        return AckDto(message=f"Mode changed to {target_mode}")

    def protect_root(
        self, label: str, path: str, *, user_confirmed: bool, cancel_event: Any = None
    ) -> AckDto:
        self.protect_calls += 1
        return AckDto(message=f"Protected {label}")

    def unprotect_root(
        self, label: str, *, user_confirmed: bool, cancel_event: Any = None
    ) -> AckDto:
        self.unprotect_calls += 1
        return AckDto(message=f"Unprotected {label}")


class IpcResilienceContractTests(unittest.TestCase):
    """Tests timeout, connection drop, daemon restart, and stale-response defenses."""

    def setUp(self) -> None:
        self._app = _ensure_qapp()
        self._tmp = tempfile.TemporaryDirectory(prefix="cw-p07-ipc-")
        os.chmod(self._tmp.name, 0o700)
        self._sock_path = Path(self._tmp.name) / "cyrowalld.sock"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_timeout_and_truncated_drop_and_mismatched_request_id(self) -> None:
        # 1) Timeout server (accepts and stalls beyond read_only_timeout_ms)
        release = threading.Event()

        def stall_handler(_conn: socket.socket, _req: dict[str, Any]) -> None:
            release.wait(timeout=1.0)

        srv = _ScriptedUnixIpcServer(self._sock_path, stall_handler)
        srv.start()
        try:
            client = LocalIpcClient(
                self._sock_path,
                expected_owner_uid=os.getuid(),
                read_only_timeout_ms=150,
            )
            with self.assertRaises(IpcTimeoutError) as ctx:
                client.get_status()
            self.assertEqual(ctx.exception.error_code, "TIMEOUT")
        finally:
            release.set()
            srv.stop()

        # 2) Connection drop mid-frame (declares 200 bytes then closes after 10 bytes)
        def drop_handler(conn: socket.socket, _req: dict[str, Any]) -> None:
            conn.sendall(struct.pack(">I", 200) + b'{"schema":')

        srv2 = _ScriptedUnixIpcServer(self._sock_path, drop_handler)
        srv2.start()
        try:
            client = LocalIpcClient(
                self._sock_path,
                expected_owner_uid=os.getuid(),
                read_only_timeout_ms=500,
            )
            with self.assertRaises(IpcProtocolError) as ctx:
                client.get_status()
            self.assertEqual(ctx.exception.error_code, "TRUNCATED")
        finally:
            srv2.stop()

        # 3) Stale/mismatched wire request_id must be rejected fail-closed
        def mismatch_handler(conn: socket.socket, req: dict[str, Any]) -> None:
            conn.sendall(
                _encode_wire_response(int(req["request_id"]) + 99, _sample_status_payload())
            )

        srv3 = _ScriptedUnixIpcServer(self._sock_path, mismatch_handler)
        srv3.start()
        try:
            client = LocalIpcClient(
                self._sock_path,
                expected_owner_uid=os.getuid(),
                read_only_timeout_ms=500,
            )
            with self.assertRaises(IpcProtocolError) as ctx:
                client.get_status()
            self.assertEqual(ctx.exception.error_code, "CYROWALL-E2002")
        finally:
            srv3.stop()

    def test_daemon_disconnect_and_restart_recovery_in_main_window(self) -> None:
        def ok_handler(conn: socket.socket, req: dict[str, Any]) -> None:
            req_type = req["body"]["payload"]["type"]
            if req_type == "get_status":
                payload: dict[str, Any] = _sample_status_payload(mode="ALERT_ONLY")
            else:
                payload = {"type": "redacted_incidents", "items": []}
            conn.sendall(_encode_wire_response(int(req["request_id"]), payload))

        srv1 = _ScriptedUnixIpcServer(self._sock_path, ok_handler)
        srv1.start()
        client = LocalIpcClient(
            self._sock_path,
            expected_owner_uid=os.getuid(),
            read_only_timeout_ms=400,
        )
        worker = IpcWorkerController(client, auto_poll=False)
        window = CyroWallMainWindow(worker)
        try:
            worker.start()
            worker.request_refresh()
            self.assertTrue(
                _spin_until(lambda: worker.snapshot.state is ConnectionState.CONNECTED_HEALTHY)
            )
            self.assertIn("ALERT_ONLY", window.mode_badge.text())

            # Simulate daemon crash / stop: unlink socket
            # 1st poll failure -> STALE_DATA; 2nd consecutive failure -> DISCONNECTED
            srv1.stop(unlink=True)
            worker._poll_once()
            self.assertTrue(
                _spin_until(lambda: worker.snapshot.state is ConnectionState.STALE_DATA)
            )
            worker._poll_once()
            self.assertTrue(
                _spin_until(lambda: worker.snapshot.state is ConnectionState.DISCONNECTED)
            )
            self.assertIn("Bilinmiyor", window.mode_badge.text())
            self.assertIn("bağlantı yok", window.connection_badge.text().lower())

            # Simulate daemon restart on same socket path (with restart_recovery_pending)
            def restarted_handler(conn: socket.socket, req: dict[str, Any]) -> None:
                req_type = req["body"]["payload"]["type"]
                if req_type == "get_status":
                    payload: dict[str, Any] = _sample_status_payload(
                        mode="ALERT_ONLY",
                        open_suspended=1,
                        restart_recovery_pending=True,
                    )
                else:
                    payload = {"type": "redacted_incidents", "items": []}
                conn.sendall(_encode_wire_response(int(req["request_id"]), payload))

            srv2 = _ScriptedUnixIpcServer(self._sock_path, restarted_handler)
            srv2.start()
            try:
                worker.request_refresh()
                self.assertTrue(
                    _spin_until(
                        lambda: worker.snapshot.state is ConnectionState.CONNECTED_DEGRADED
                    )
                )
                assert worker.snapshot.status is not None
                self.assertTrue(worker.snapshot.status.restart_recovery_pending)
                self.assertFalse(window.notification_banner.isHidden())
                self.assertIn("ALERT_ONLY", window.mode_badge.text())
            finally:
                srv2.stop(unlink=True)
        finally:
            window.close()
            worker.shutdown()

    def test_stale_out_of_order_worker_responses_are_discarded(self) -> None:
        client = _StubResilienceClient()
        worker = IpcWorkerController(client, auto_poll=False)
        received_lists: list[int] = []
        received_details: list[int] = []
        received_recovery: list[int] = []
        worker.alerts_list_loaded.connect(lambda o: received_lists.append(o.request_seq))
        worker.incident_detail_loaded.connect(lambda o: received_details.append(o.request_seq))
        worker.recovery_data_loaded.connect(lambda o: received_recovery.append(o.request_seq))
        try:
            # Advance sequence counters as if newer requests were issued
            worker._list_seq = 5
            worker._detail_seq = 7
            worker._recovery_seq = 3

            # Deliver stale outcomes with older sequence numbers -> MUST be ignored
            worker._on_alerts_list_finished(
                AlertsListOutcome(
                    request_seq=4,
                    open_only=False,
                    ok=True,
                    items=(),
                    unauthorized=False,
                    error_code=None,
                    error_message="",
                    worker_thread_id=1,
                )
            )
            worker._on_incident_detail_finished(
                IncidentDetailOutcome(
                    request_seq=6,
                    incident_id="old",
                    ok=True,
                    detail=None,
                    unauthorized=False,
                    error_code=None,
                    error_message="",
                    worker_thread_id=1,
                )
            )
            worker._on_recovery_data_finished(
                RecoveryDataOutcome(
                    request_seq=2,
                    ok=True,
                    open_suspended_items=(),
                    notifications=(),
                    next_seq=0,
                    unauthorized=False,
                    incidents_error_code=None,
                    incidents_error_message="",
                    notifications_error_code=None,
                    notifications_error_message="",
                    worker_thread_id=1,
                )
            )
            self.assertEqual(received_lists, [])
            self.assertEqual(received_details, [])
            self.assertEqual(received_recovery, [])

            # Current sequence numbers -> MUST be accepted
            worker._on_alerts_list_finished(
                AlertsListOutcome(
                    request_seq=5,
                    open_only=False,
                    ok=True,
                    items=(),
                    unauthorized=False,
                    error_code=None,
                    error_message="",
                    worker_thread_id=1,
                )
            )
            worker._on_incident_detail_finished(
                IncidentDetailOutcome(
                    request_seq=7,
                    incident_id="inc-p07-1",
                    ok=True,
                    detail=client.detail,
                    unauthorized=False,
                    error_code=None,
                    error_message="",
                    worker_thread_id=1,
                )
            )
            worker._on_recovery_data_finished(
                RecoveryDataOutcome(
                    request_seq=3,
                    ok=True,
                    open_suspended_items=(),
                    notifications=(),
                    next_seq=1,
                    unauthorized=False,
                    incidents_error_code=None,
                    incidents_error_message="",
                    notifications_error_code=None,
                    notifications_error_message="",
                    worker_thread_id=1,
                )
            )
            self.assertEqual(received_lists, [5])
            self.assertEqual(received_details, [7])
            self.assertEqual(received_recovery, [3])
        finally:
            worker.shutdown()


class CriticalActionAndErrorHandlingTests(unittest.TestCase):
    """Tests critical action approval/rejection dialogs and backend error handling."""

    def setUp(self) -> None:
        self._app = _ensure_qapp()

    def test_dialog_rejection_and_unconfirmed_guards_dispatch_zero_mutations(self) -> None:
        client = _StubResilienceClient()
        worker = IpcWorkerController(client, auto_poll=False)
        try:
            # Controller rejects unconfirmed mutations directly
            self.assertFalse(worker.request_resume_process("inc-p07-1", user_confirmed=False))
            self.assertFalse(worker.request_mode_change("SUSPEND", user_confirmed=False))
            self.assertFalse(
                worker.request_mode_change(
                    "SUSPEND", user_confirmed=True, suspend_risk_acknowledged=False
                )
            )
            self.assertFalse(
                worker.request_protect_root("Docs", "/home/u/Documents", user_confirmed=False)
            )
            self.assertFalse(worker.request_unprotect_root("Docs", user_confirmed=False))

            # Dialogs default to disabled confirm buttons and reject cleanly
            vm = build_alerts_page_view_model(
                worker.snapshot,
                open_only_filter=False,
                hide_sensitive_paths=True,
                list_loading=False,
                list_items=(client.summary,),
                list_error_code=None,
                list_error_message=None,
                selected_incident_id=client.summary.incident_id,
                detail_loading=False,
                selected_detail=client.detail,
                detail_error_code=None,
                detail_error_message=None,
            )
            assert vm.detail is not None

            dlg_resume = ResumeConfirmationDialog(vm.detail)
            self.assertFalse(dlg_resume.confirm_button.isEnabled())
            dlg_resume.reject()
            self.assertEqual(dlg_resume.result(), ResumeConfirmationDialog.DialogCode.Rejected)

            dlg_fp = FalsePositiveDialog(vm.detail)
            self.assertFalse(dlg_fp.submit_button.isEnabled())
            dlg_fp.reject()

            mode_summary = build_mode_change_summary(
                current_mode=OperationModeWire.ALERT_ONLY,
                target_mode=OperationModeWire.SUSPEND,
                protected_roots_count=1,
                open_suspended_count=0,
            )
            dlg_mode = ModeChangeConfirmationDialog(mode_summary)
            self.assertFalse(dlg_mode.confirm_button.isEnabled())
            dlg_mode.primary_checkbox.setChecked(True)
            # Still disabled until suspend-risk acknowledgment is also checked
            self.assertFalse(dlg_mode.confirm_button.isEnabled())
            dlg_mode.reject()

            dlg_add = ProtectRootDialog(existing_labels=("Documents",))
            self.assertFalse(dlg_add.confirm_button.isEnabled())
            dlg_add.reject()

            unprotect_summary = build_unprotect_root_summary(
                label="Documents",
                current_mode=OperationModeWire.SUSPEND,
                protected_roots_count=1,
            )
            dlg_rm = UnprotectRootConfirmationDialog(unprotect_summary)
            self.assertFalse(dlg_rm.confirm_button.isEnabled())
            dlg_rm.reject()

            self.assertEqual(client.resume_calls, 0)
            self.assertEqual(client.fp_calls, 0)
            self.assertEqual(client.mode_calls, 0)
            self.assertEqual(client.protect_calls, 0)
            self.assertEqual(client.unprotect_calls, 0)
        finally:
            worker.shutdown()

    def test_backend_errors_preserve_state_and_never_auto_retry(self) -> None:
        client = _StubResilienceClient()
        worker = IpcWorkerController(client, auto_poll=False)
        action_outcomes: list[Any] = []
        config_outcomes: list[Any] = []
        worker.action_finished.connect(action_outcomes.append)
        worker.config_mutation_finished.connect(config_outcomes.append)
        try:
            worker.start()
            worker.request_refresh()
            self.assertTrue(
                _spin_until(lambda: worker.snapshot.state is ConnectionState.CONNECTED_HEALTHY)
            )

            # 1) Polkit denial on mode change -> strictly 1 call, unauthorized=True
            client.next_mode_error = IpcUnauthorizedError(
                "Polkit authorization denied", error_code="CYROWALL-E3001"
            )
            self.assertTrue(
                worker.request_mode_change(
                    "ALERT_ONLY", user_confirmed=True, suspend_risk_acknowledged=False
                )
            )
            self.assertTrue(_spin_until(lambda: len(config_outcomes) == 1))
            self.assertEqual(client.mode_calls, 1)
            self.assertFalse(config_outcomes[0].ok)
            self.assertTrue(config_outcomes[0].unauthorized)
            self.assertEqual(config_outcomes[0].error_code, "CYROWALL-E3001")

            # 2) Identity mismatch on resume -> strictly 1 call, ok=False
            client.next_resume_error = IpcDaemonError(
                "Process identity mismatch", error_code="CYROWALL-E5001"
            )
            self.assertTrue(worker.request_resume_process("inc-p07-1", user_confirmed=True))
            self.assertTrue(_spin_until(lambda: len(action_outcomes) == 1))
            self.assertEqual(client.resume_calls, 1)
            self.assertFalse(action_outcomes[0].ok)
            self.assertEqual(action_outcomes[0].error_code, "CYROWALL-E5001")

            # 3) Ack succeeds but post-action backend verification fails -> ok=False (never optimistic)
            client.next_resume_error = None
            client.fail_post_verify = True
            self.assertTrue(worker.request_resume_process("inc-p07-1", user_confirmed=True))
            self.assertTrue(_spin_until(lambda: len(action_outcomes) == 2))
            self.assertEqual(client.resume_calls, 2)
            self.assertTrue(action_outcomes[1].ack_received)
            self.assertFalse(action_outcomes[1].verified)
            self.assertFalse(action_outcomes[1].ok)
        finally:
            worker.shutdown()


class AccessibilityContrastAndLayoutTests(unittest.TestCase):
    """Tests WCAG AA contrast, keyboard navigation, screen-reader labels, HiDPI, and resizing."""

    def setUp(self) -> None:
        self._app = _ensure_qapp()

    def test_wcag_aa_contrast_and_focus_rings_for_light_and_dark_themes(self) -> None:
        for theme_name, palette in (("LIGHT", LIGHT_PALETTE), ("DARK", DARK_PALETTE)):
            pairs = (
                ("primary/window", palette.text_primary, palette.window_bg),
                ("primary/surface", palette.text_primary, palette.surface_bg),
                ("secondary/window", palette.text_secondary, palette.window_bg),
                ("secondary/surface", palette.text_secondary, palette.surface_bg),
                ("secondary/rail", palette.text_secondary, palette.rail_bg),
                ("accent/accent_bg", palette.accent, palette.accent_bg),
                ("healthy", palette.healthy_fg, palette.healthy_bg),
                ("degraded", palette.degraded_fg, palette.degraded_bg),
                ("warning", palette.warning_fg, palette.warning_bg),
                ("danger", palette.danger_fg, palette.danger_bg),
                ("neutral", palette.neutral_fg, palette.neutral_bg),
            )
            for label, fg, bg in pairs:
                ratio = _wcag_contrast_ratio(fg, bg)
                self.assertGreaterEqual(
                    ratio,
                    4.5,
                    f"{theme_name} {label} contrast {ratio:.2f}:1 is below WCAG AA 4.5:1",
                )

            qss = build_stylesheet(palette)
            for focus_selector in (
                "QListWidget#NavList:focus",
                "QPushButton:focus",
                "QComboBox:focus",
                "QLineEdit:focus",
                "QPlainTextEdit:focus",
                "QCheckBox:focus",
                "QTableView:focus",
            ):
                self.assertIn(focus_selector, qss)

    def test_keyboard_navigation_screen_reader_labels_plaintext_and_resize(self) -> None:
        client = _StubResilienceClient()
        worker = IpcWorkerController(client, auto_poll=False)
        apply_theme(self._app, ThemeMode.LIGHT)
        window = CyroWallMainWindow(worker)
        try:
            window.show()
            worker.start()
            worker.request_refresh()
            self.assertTrue(
                _spin_until(lambda: worker.snapshot.state is ConnectionState.CONNECTED_HEALTHY)
            )

            # 1) Keyboard navigation via nav list arrow keys visits every section
            window.nav_list.setFocus()
            window.nav_list.setCurrentRow(0)
            for idx, spec in enumerate(NAV_ITEMS):
                self.assertEqual(window.current_destination, spec.destination)
                if idx + 1 < len(NAV_ITEMS):
                    QTest.keyClick(window.nav_list, Qt.Key.Key_Down)
                    QApplication.processEvents()

            # 2) Screen-reader accessible names present on primary interactive controls
            self.assertTrue(window.nav_list.accessibleName())
            self.assertTrue(window.connection_badge.accessibleName())
            self.assertTrue(window.mode_badge.accessibleName())
            self.assertTrue(window.notification_button.accessibleName())
            self.assertTrue(window.alerts_page.table_view.accessibleName())
            self.assertTrue(window.events_page.table_view.accessibleName())
            self.assertTrue(window.recovery_page.targets_table.accessibleName())
            self.assertTrue(window.settings_page.theme_combo.accessibleName())

            # 3) Defense against HTML/Markdown injection: EVERY QLabel uses PlainText
            for lbl in window.findChildren(QLabel):
                self.assertEqual(
                    lbl.textFormat(),
                    Qt.TextFormat.PlainText,
                    f"QLabel {lbl.objectName()!r} text={lbl.text()!r} must use Qt.PlainText",
                )

            # 4) Every QPushButton is focusable via keyboard Tab/Click
            for btn in window.findChildren(QPushButton):
                self.assertNotEqual(btn.focusPolicy(), Qt.FocusPolicy.NoFocus)

            # 5) Window resizing across compact, standard, and HiDPI logical resolutions
            for w, h in ((900, 600), (1120, 720), (1440, 900), (1920, 1080), (2560, 1440)):
                window.resize(w, h)
                for dest in NavDestination:
                    window.select_destination(dest)
                    QApplication.processEvents()
                    self.assertGreaterEqual(window.width(), 900)
                    self.assertGreaterEqual(window.height(), 600)
                    page = window.page_widget(dest)
                    self.assertGreater(page.width(), 200)
                    self.assertGreater(page.height(), 200)

            # 6) Every QAbstractTableModel returns visible headers for plain int role=0
            for model in (
                window.dashboard_page.events_table_model,
                window.alerts_page.table_model,
                window.events_page.table_model,
                window.protection_page.roots_table_model,
                window.recovery_page.targets_model,
                window.recovery_page.snapshot_notices_model,
            ):
                self.assertGreater(model.columnCount(), 0)
                for col in range(model.columnCount()):
                    header = model.headerData(col, Qt.Orientation.Horizontal, 0)
                    self.assertIsInstance(header, str)
                    self.assertTrue(header.strip(), f"Empty header at col {col} for {type(model).__name__}")

            # 7) Wrapped KeyValueGrid labels on Dashboard never clip vertically
            window.resize(1120, 720)
            window.select_destination(NavDestination.OVERVIEW)
            QApplication.processEvents()
            for lbl in window.dashboard_page.findChildren(QLabel):
                if lbl.isVisible() and lbl.wordWrap() and lbl.width() > 0:
                    needed_h = lbl.heightForWidth(lbl.width())
                    if needed_h > 0:
                        self.assertGreaterEqual(
                            lbl.height(),
                            needed_h,
                            f"Wrapped label clipped vertically: {lbl.text()!r}",
                        )

            # 8) Interactive KPI cards navigate directly to their target sections
            window.dashboard_page.mode_card.clicked.emit()
            QApplication.processEvents()
            self.assertEqual(window.current_destination, NavDestination.PROTECTION)
            window.dashboard_page.health_card.clicked.emit()
            QApplication.processEvents()
            self.assertEqual(window.current_destination, NavDestination.SETTINGS)
            window.dashboard_page.incidents_card.clicked.emit()
            QApplication.processEvents()
            self.assertEqual(window.current_destination, NavDestination.ALERTS)
        finally:
            window.close()
            worker.shutdown()

    def test_hidpi_scale_factors_and_kde_gnome_desktop_compatibility(self) -> None:
        # 1) Validate FreeDesktop launcher and SVG icon (KDE Plasma & GNOME)
        self.assertTrue(DESKTOP_FILE.is_file(), "Missing FreeDesktop .desktop launcher")
        self.assertTrue(ICON_SVG_FILE.is_file(), "Missing scalable SVG icon")
        desktop_text = DESKTOP_FILE.read_text(encoding="utf-8")
        self.assertIn("Exec=/usr/bin/cyrowall-ui", desktop_text)
        self.assertIn("Terminal=false", desktop_text)
        self.assertIn("StartupWMClass=org.cyrowall.CyroWall", desktop_text)
        self.assertIn("Icon=org.cyrowall.CyroWall", desktop_text)

        svg_text = ICON_SVG_FILE.read_text(encoding="utf-8")
        self.assertIn("<svg", svg_text)
        self.assertNotIn("http://", svg_text.replace("http://www.w3.org/2000/svg", ""))
        self.assertNotIn("https://", svg_text)

        if shutil.which("desktop-file-validate"):
            res = subprocess.run(
                ["desktop-file-validate", str(DESKTOP_FILE)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"desktop-file-validate failed: {res.stdout}{res.stderr}")

        # 2) Subprocess HiDPI (1.5x, 2.0x) and desktop environment (KDE, GNOME) startup checks
        probe_code = (
            "import os, sys\n"
            "from PySide6.QtCore import Qt\n"
            "from PySide6.QtGui import QGuiApplication\n"
            "from PySide6.QtWidgets import QApplication\n"
            "from cyrowall_ui.ipc.demo import DemoIpcClient\n"
            "from cyrowall_ui.theme.tokens import ThemeMode, apply_theme\n"
            "from cyrowall_ui.views.main_window import CyroWallMainWindow\n"
            "from cyrowall_ui.workers.ipc_worker import IpcWorkerController\n"
            "QGuiApplication.setHighDpiScaleFactorRoundingPolicy("
            "Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)\n"
            "app = QApplication(['cyrowall-ui'])\n"
            "app.setDesktopFileName('org.cyrowall.CyroWall')\n"
            "apply_theme(app, ThemeMode.SYSTEM)\n"
            "worker = IpcWorkerController(DemoIpcClient(), auto_poll=False, is_demo_mode=True)\n"
            "win = CyroWallMainWindow(worker)\n"
            "win.show()\n"
            "app.processEvents()\n"
            "assert app.desktopFileName() == 'org.cyrowall.CyroWall'\n"
            "assert win.devicePixelRatioF() >= float(os.environ['EXPECT_MIN_DPR'])\n"
            "win.close()\n"
            "worker.shutdown()\n"
            "print('OK', os.environ.get('XDG_CURRENT_DESKTOP'), win.devicePixelRatioF())\n"
        )
        for desktop_env, scale, min_dpr in (
            ("KDE", "1.5", "1.4"),
            ("GNOME", "2.0", "1.9"),
        ):
            env = os.environ.copy()
            env["QT_QPA_PLATFORM"] = "offscreen"
            env["QT_SCALE_FACTOR"] = scale
            env["XDG_CURRENT_DESKTOP"] = desktop_env
            env["EXPECT_MIN_DPR"] = min_dpr
            env["PYTHONPATH"] = str(UI_ROOT)
            proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"HiDPI/desktop probe failed for {desktop_env}@{scale}x: {proc.stderr}",
            )


class LargeListVirtualizationAndPaginationTests(unittest.TestCase):
    """Tests large-list virtualization and deterministic pagination performance."""

    def setUp(self) -> None:
        self._app = _ensure_qapp()

    def test_2000_events_paginate_and_virtualize_cleanly_within_budget(self) -> None:
        base_ts = 1_797_600_000_000
        synthetic_items = tuple(
            RedactedIncidentSummaryDto(
                incident_id=f"inc-bulk-{idx:04d}",
                wall_time_ms=base_ts - idx * 1000,
                action="Suspended" if idx % 5 == 0 else "AlertOnly",
                process_comm_sanitized=f"worker-{idx % 20}",
                confidence=AttributionConfidence.HIGH,
                protected_root_label="Documents" if idx % 2 == 0 else "Photos",
                affected_file_count=(idx % 40) + 1,
                is_open_suspended=(idx % 5 == 0),
            )
            for idx in range(2000)
        )

        client = _StubResilienceClient()
        worker = IpcWorkerController(client, auto_poll=False)
        window = CyroWallMainWindow(worker)
        try:
            worker.start()
            worker.request_refresh()
            self.assertTrue(
                _spin_until(lambda: worker.snapshot.state is ConnectionState.CONNECTED_HEALTHY)
            )

            t0 = time.monotonic()
            vm_page1 = build_events_page_view_model(
                worker.snapshot,
                all_items=synthetic_items,
                filter_state=EventsFilterState(page_index=0, page_size=25),
                hide_sensitive_paths=True,
                list_loading=False,
            )
            window.events_page.apply_view_model(vm_page1)
            QApplication.processEvents()
            elapsed_ms = (time.monotonic() - t0) * 1000.0

            # Virtualized slice: table renders only 25 rows out of 2000 (80 pages total)
            self.assertEqual(vm_page1.filtered_count, 2000)
            self.assertEqual(vm_page1.total_pages, 80)
            self.assertEqual(window.events_page.table_model.rowCount(), 25)
            self.assertFalse(window.events_page.prev_page_button.isEnabled())
            self.assertTrue(window.events_page.next_page_button.isEnabled())
            self.assertLess(elapsed_ms, 1500.0, f"Paginating 2000 rows took {elapsed_ms:.1f}ms")

            # Verify fixed vertical header mode avoids O(N) row-height probing
            for table in (window.events_page.table_view, window.alerts_page.table_view):
                self.assertIsInstance(table, QTableView)
                self.assertEqual(
                    table.verticalHeader().sectionResizeMode(0),
                    QHeaderView.ResizeMode.Fixed,
                )

            # Filter down to critical/suspended subset & jump to page 2 (index 1)
            vm_filtered = build_events_page_view_model(
                worker.snapshot,
                all_items=synthetic_items,
                filter_state=EventsFilterState(
                    severity=SeverityFilter.CRITICAL_SUSPENDED,
                    page_index=1,
                    page_size=50,
                ),
                hide_sensitive_paths=True,
                list_loading=False,
            )
            self.assertEqual(vm_filtered.filtered_count, 400)
            self.assertEqual(vm_filtered.total_pages, 8)
            self.assertEqual(len(vm_filtered.rows), 50)
            self.assertTrue(vm_filtered.can_prev_page)
            self.assertTrue(vm_filtered.can_next_page)

            # Virtualized AlertsTableModel handles 500 synthetic rows instantaneously
            alerts_vm = build_alerts_page_view_model(
                worker.snapshot,
                open_only_filter=False,
                hide_sensitive_paths=True,
                list_loading=False,
                list_items=synthetic_items[:500],
                list_error_code=None,
                list_error_message=None,
                selected_incident_id=None,
                detail_loading=False,
                selected_detail=None,
                detail_error_code=None,
                detail_error_message=None,
            )
            alerts_model = AlertsTableModel()
            alerts_model.set_rows(alerts_vm.rows)
            self.assertEqual(alerts_model.rowCount(), 500)
        finally:
            window.close()
            worker.shutdown()


if __name__ == "__main__":
    unittest.main()
