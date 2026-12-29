"""Phase 5 GUI integration tests (PySide6 offscreen + real cyrowalld & AF_UNIX IPC v1).

Verifies:
1. GUI connection to live `cyrowalld` (ALERT_ONLY, isolated `/tmp` sandbox) + clean offline state.
2. Alert list & detail view rendering over CyroWall IPC v1 (redacted, PlainText, privacy-masked).
3. Action error handling (CYROWALL-E5001, polkit denial, offline/unverified error -> error banner,
   zero false success, zero auto-retry).
4. Closing the GUI window keeps `cyrowalld` running and serving `cyrowallctl` CLI cleanly.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

REPO_ROOT = Path(__file__).resolve().parents[2]
UI_ROOT = REPO_ROOT / "ui"
if str(UI_ROOT) not in sys.path:
    sys.path.insert(0, str(UI_ROOT))

try:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication
    from cyrowall_ui.ipc.client import LocalIpcClient
    from cyrowall_ui.ipc.protocol import IPC_SCHEMA_VERSION
    from cyrowall_ui.state.connection import ScreenLoadState
    from cyrowall_ui.viewmodels.shell import NavDestination
    from cyrowall_ui.views.main_window import CyroWallMainWindow
    from cyrowall_ui.workers.ipc_worker import IpcWorkerController

    _GUI_AVAILABLE = True
except ImportError:  # pragma: no cover - headless CI without PySide6
    _GUI_AVAILABLE = False

from testlab import ExecutionPolicy, Sandbox
from testlab.harness.cyrowall_client import (
    CyroWallClientError,
    SandboxCyroWallConfig,
    discover_cyrowall_binaries,
    get_status_readonly,
    stop_daemon_process,
)


def _get_or_create_qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-testlab-gui-tests"])
    assert isinstance(app, QApplication)
    return app


def _wait_until(app: QApplication, predicate, *, timeout_secs: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if predicate():
            return True
        QTest.qWait(30)
        app.processEvents()
    return bool(predicate())


class _MockAfUnixIpcServer:
    """Minimal local AF_UNIX IPC v1 server speaking CyroWall's exact wire schema."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.requests: list[dict[str, object]] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(sock_path))
        self._srv.listen(8)
        self._srv.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        try:
            self._srv.close()
        except OSError:
            pass

    def _build_response(self, req_type: str, payload: dict[str, object]) -> dict[str, object]:
        summary_1 = {
            "incident_id": "inc-testlab-01",
            "wall_time_ms": 1760000300000,
            "action": "SUSPEND",
            "process_comm_sanitized": "sim-worker",
            "confidence": "high",
            "protected_root_label": "SandboxWork",
            "affected_file_count": 12,
            "is_open_suspended": True,
        }
        summary_2 = {
            "incident_id": "inc-testlab-02",
            "wall_time_ms": 1760000305000,
            "action": "ALERT",
            "process_comm_sanitized": "archive-sim",
            "confidence": "medium",
            "protected_root_label": "SandboxDocs",
            "affected_file_count": 6,
            "is_open_suspended": False,
        }
        if req_type == "get_status":
            return {
                "type": "status",
                "mode": "ALERT_ONLY",
                "health": "healthy",
                "protected_roots_count": 2,
                "open_suspended_count": 1,
                "dropped_events_total": 0,
                "ebpf_active": False,
                "active_canaries_count": 2,
                "protected_root_labels": ["SandboxWork", "SandboxDocs"],
                "unresolved_incidents_count": 2,
                "agent_connected": False,
            }
        if req_type == "list_redacted_incidents":
            open_only = bool(payload.get("open_only", False))
            items = [summary_1] if open_only else [summary_1, summary_2]
            return {"type": "redacted_incidents", "items": items}
        if req_type == "get_redacted_incident":
            inc_id = str(payload.get("incident_id", ""))
            if inc_id == "inc-testlab-01":
                return {
                    "type": "redacted_incident_detail",
                    "detail": {
                        "summary": summary_1,
                        "risk_score": 88,
                        "risk_level": "High",
                        "exe_basename": "python3",
                        "reasons": [
                            "HighRenameBurst: 12 fixtures renamed in 0.8s",
                            "CanaryTouched: testlab canary fixture modified",
                        ],
                        "attribution_evidence": [
                            "confidence=High pidfd_verified=true",
                            "exe_basename=python3",
                        ],
                        "stop_ownership": "cyrowall_owned",
                        "evasion_count": 0,
                        "safe_actions": ["inspect", "false_positive", "resume"],
                        "allowlist_suggestion_eligible": True,
                    },
                }
            if inc_id == "inc-testlab-02":
                return {
                    "type": "redacted_incident_detail",
                    "detail": {
                        "summary": summary_2,
                        "risk_score": 65,
                        "risk_level": "Medium",
                        "exe_basename": "python3",
                        "reasons": ["EntropySpike: simulated archive rewrite"],
                        "attribution_evidence": ["confidence=Medium"],
                        "stop_ownership": "not_stopped",
                        "evasion_count": 0,
                        "safe_actions": ["inspect", "false_positive"],
                        "allowlist_suggestion_eligible": True,
                    },
                }
            return {
                "type": "error",
                "code": "CYROWALL-E5001",
                "message": f"incident '{inc_id}' not found",
            }
        if req_type == "request_resume":
            return {
                "type": "error",
                "code": "CYROWALL-E5001",
                "message": "process identity mismatch (PID reuse guard)",
            }
        if req_type == "report_false_positive":
            return {
                "type": "error",
                "code": "CYROWALL-E2001",
                "message": "polkit authorization denied for false positive report",
            }
        if req_type == "poll_notifications":
            return {"type": "notifications", "items": []}
        return {"type": "ack", "message": f"ok:{req_type}"}

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                try:
                    hdr = conn.recv(4)
                    if len(hdr) < 4:
                        continue
                    (length,) = struct.unpack(">I", hdr)
                    buf = bytearray()
                    while len(buf) < length:
                        chunk = conn.recv(length - len(buf))
                        if not chunk:
                            break
                        buf.extend(chunk)
                    frame = json.loads(buf.decode("utf-8"))
                    self.requests.append(frame)
                    req_id = frame["request_id"]
                    payload = frame["body"]["payload"]
                    resp_payload = self._build_response(str(payload.get("type", "")), payload)
                    resp = json.dumps(
                        {
                            "schema_version": IPC_SCHEMA_VERSION,
                            "request_id": req_id,
                            "body": {"direction": "response", "payload": resp_payload},
                        }
                    ).encode("utf-8")
                    conn.sendall(struct.pack(">I", len(resp)) + resp)
                except OSError:
                    continue


@unittest.skipUnless(_GUI_AVAILABLE, "PySide6 or cyrowall_ui not available")
class TestPhase5GuiIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_qapp()

    def test_gui_live_daemon_connection_and_daemon_survives_gui_close(self) -> None:
        try:
            binaries = discover_cyrowall_binaries()
        except CyroWallClientError:
            self.skipTest("CyroWall binaries not available")

        sandbox = Sandbox.create(policy=ExecutionPolicy(dry_run=False))
        cfg = SandboxCyroWallConfig.create(binaries, canary_enabled=False)
        ipc_proc = None
        worker: IpcWorkerController | None = None
        window: CyroWallMainWindow | None = None
        try:
            cfg.protect_root(sandbox.root_path, "SandboxGui")
            ipc_proc = cfg.start_ipc_daemon(serve_ms=10_000, polkit_mode="allow")

            client = LocalIpcClient(cfg.socket_path, expected_owner_uid=os.geteuid())
            worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
            window = CyroWallMainWindow(worker)
            window.show()
            worker.start()

            self.assertTrue(
                _wait_until(self.app, lambda: "Sağlıklı" in window.connection_badge.text()),
                "GUI did not connect to live cyrowalld",
            )
            self.assertIn("ALERT_ONLY", window.mode_badge.text())
            self.assertIn("SandboxGui", window.dashboard_page.summary_roots_text)
            self.assertNotEqual(worker.last_worker_thread_id, threading.get_ident())

            # Close GUI window and shut down UI IPC worker.
            window.close()
            window = None
            worker.shutdown()
            worker = None
            self.app.processEvents()
            time.sleep(0.15)

            # Daemon MUST remain running and responsive to `cyrowallctl status`!
            self.assertIsNone(ipc_proc.poll(), "Closing GUI must NOT stop cyrowalld")
            status = get_status_readonly(binaries, cfg.socket_path, timeout_secs=2.0)
            self.assertEqual(status["mode"], "ALERT_ONLY")
            self.assertEqual(status["health"], "healthy")
            self.assertIn("SandboxGui", status["protected_root_labels"])
        finally:
            if window is not None:
                window.close()
            if worker is not None:
                worker.shutdown()
            if ipc_proc is not None:
                stop_daemon_process(ipc_proc)
            if cfg._tempdir is not None:
                cfg.close()
            sandbox.cleanup()

    def test_gui_offline_daemon_connection_shows_disconnected_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cyrowall-gui-off-") as td:
            sock_path = Path(td) / "missing.sock"
            client = LocalIpcClient(sock_path, expected_owner_uid=os.geteuid())
            worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
            window = CyroWallMainWindow(worker)
            window.show()
            worker.start()
            try:
                self.assertTrue(
                    _wait_until(
                        self.app,
                        lambda: "Sağlıklı" not in window.connection_badge.text()
                        and window.dashboard_page.current_load_state
                        in (ScreenLoadState.DISCONNECTED, ScreenLoadState.ERROR),
                    ),
                    f"Expected disconnected state, badge={window.connection_badge.text()!r}",
                )
            finally:
                window.close()
                worker.shutdown()
                self.app.processEvents()

    def test_gui_alert_list_detail_and_action_errors_over_af_unix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cyrowall-gui-ipc-") as td:
            sock_dir = Path(td) / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            srv = _MockAfUnixIpcServer(sock_path)
            srv.start()
            worker: IpcWorkerController | None = None
            window: CyroWallMainWindow | None = None
            try:
                client = LocalIpcClient(sock_path, expected_owner_uid=os.geteuid())
                worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
                window = CyroWallMainWindow(worker)
                window.show()
                worker.start()

                self.assertTrue(
                    _wait_until(self.app, lambda: "Sağlıklı" in window.connection_badge.text())
                )

                # 1. Alert list & detail hydration over real AF_UNIX IPC v1.
                window.select_destination(NavDestination.ALERTS)
                self.assertTrue(
                    _wait_until(
                        self.app,
                        lambda: window.alerts_page.table_model.rowCount() == 2
                        and window.alerts_page.detail_incident_id_text == "inc-testlab-01",
                    ),
                    "Alerts page did not load incident list and detail",
                )
                alerts = window.alerts_page
                self.assertEqual(alerts.table_model.rowCount(), 2)
                self.assertEqual(alerts.detail_incident_id_text, "inc-testlab-01")
                first_proc = alerts.table_model.data(
                    alerts.table_model.index(0, 2), Qt.ItemDataRole.DisplayRole
                )
                self.assertEqual(first_proc, "sim-worker")

                # 2. Action error handling: resume rejected with CYROWALL-E5001 (0 auto-retry).
                window._on_resume_requested("inc-testlab-01", True, False)
                self.assertTrue(
                    _wait_until(
                        self.app,
                        lambda: alerts.feedback_visible
                        and "CYROWALL-E5001" in alerts.feedback_title_text,
                    ),
                    f"Expected CYROWALL-E5001 error banner, got {alerts.feedback_title_text!r}",
                )
                self.assertNotIn("doğrulandı (", alerts.feedback_title_text)
                resume_reqs = [
                    r
                    for r in srv.requests
                    if r["body"]["payload"]["type"] == "request_resume"  # type: ignore[index]
                ]
                self.assertEqual(len(resume_reqs), 1, "Failed action must not auto-retry")

                # 3. Action error handling: false positive rejected with CYROWALL-E2001 (polkit denied).
                window._on_false_positive_requested("inc-testlab-01", "harmless test")
                self.assertTrue(
                    _wait_until(
                        self.app,
                        lambda: alerts.feedback_visible
                        and (
                            "CYROWALL-E2001" in alerts.feedback_title_text
                            or "yetki" in alerts.feedback_title_text.lower()
                            or "reddedildi" in alerts.feedback_title_text.lower()
                        ),
                    ),
                    f"Expected polkit denial error banner, got {alerts.feedback_title_text!r}",
                )
            finally:
                if window is not None:
                    window.close()
                if worker is not None:
                    worker.shutdown()
                srv.stop()
                self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
