"""Live integration tests against real Rust `cyrowalld` and `cyrowallctl` binaries.

Proves:
1. `cyrowall-ui` speaks real IPC v1 to live `cyrowalld` over AF_UNIX off the UI thread.
2. Closing `cyrowall-ui` does NOT stop `cyrowalld` (daemon remains alive and serves `cyrowallctl`).
3. `cyrowallctl` CLI works completely independently without GUI installed or running.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from cyrowall_ui.ipc.client import LocalIpcClient
from cyrowall_ui.state.connection import ScreenLoadState
from cyrowall_ui.viewmodels.shell import NavDestination
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.workers.ipc_worker import IpcWorkerController

REPO_ROOT = Path(__file__).resolve().parents[2]
CYROWALLD_BIN = REPO_ROOT / "target" / "debug" / "cyrowalld"
CYROWALLCTL_BIN = REPO_ROOT / "target" / "debug" / "cyrowallctl"


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-ui-integration"])
    assert isinstance(app, QApplication)
    return app


class LiveDaemonAndCliIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def test_cli_works_independently_without_gui(self) -> None:
        if not CYROWALLCTL_BIN.exists():
            self.skipTest("cyrowallctl debug binary not built")
        res = subprocess.run(
            [str(CYROWALLCTL_BIN), "error-codes"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("CYROWALL-E3001", res.stdout)

    def test_gui_connects_to_live_cyrowalld_and_closing_gui_keeps_daemon_running(self) -> None:
        if not CYROWALLD_BIN.exists() or not CYROWALLCTL_BIN.exists():
            self.skipTest("cyrowalld / cyrowallctl debug binaries not built")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sock_dir = base / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            docs_dir = base / "docs"
            docs_dir.mkdir(mode=0o700)
            inc_dir = base / "incidents"
            inc_dir.mkdir(mode=0o700)

            uid = os.geteuid()
            cfg_path = base / "cyrowall.toml"
            cfg_path.write_text(
                f"""schema_version = 1
mode = "ALERT_ONLY"

[[protected_roots]]
label = "Documents"
path = "{docs_dir}"
owner_uid = {uid}

[canary]
enabled = false

[response]
incident_dir = "{inc_dir}"
""",
                encoding="utf-8",
            )
            os.chmod(cfg_path, 0o600)

            daemon = subprocess.Popen(
                [
                    str(CYROWALLD_BIN),
                    "--config",
                    str(cfg_path),
                    "--socket",
                    str(sock_path),
                    "--allow-unprivileged-sandbox",
                    "--serve-ms",
                    "8000",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            worker: IpcWorkerController | None = None
            window: CyroWallMainWindow | None = None
            try:
                # Wait up to 3s for daemon socket to appear
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists(), "cyrowalld did not create sandbox socket")

                client = LocalIpcClient(sock_path, expected_owner_uid=uid)
                worker = IpcWorkerController(client, auto_poll=True)
                window = CyroWallMainWindow(worker)
                window.show()
                worker.start()

                # Wait for real IPC roundtrip off UI thread
                wait_deadline = time.monotonic() + 2.5
                while (
                    "Sağlıklı" not in window.connection_badge.text()
                    and time.monotonic() < wait_deadline
                ):
                    QTest.qWait(50)
                    self.app.processEvents()

                self.assertIn("Sağlıklı", window.connection_badge.text())
                self.assertIn("ALERT_ONLY", window.mode_badge.text())
                self.assertIsNotNone(worker.last_worker_thread_id)
                self.assertNotEqual(worker.last_worker_thread_id, threading.get_ident())

                # Phase 03: Verify live Dashboard widgets reflect real cyrowalld status & empty events
                dash = window.dashboard_page
                self.assertFalse(dash.demo_banner_visible)
                self.assertIn("ALERT_ONLY", dash.mode_card.value_text)
                self.assertIn("Sağlıklı", dash.health_card.value_text)
                self.assertIn("1 klasör", dash.roots_card.value_text)
                self.assertIn("Documents", dash.summary_roots_text)
                self.assertIn("Son güncelleme:", dash.last_updated_text)
                self.assertNotIn("Henüz", dash.last_updated_text)
                self.assertEqual(dash.current_load_state, ScreenLoadState.EMPTY)
                self.assertEqual(dash.events_table_model.rowCount(), 0)
                self.assertFalse(dash.events_table_visible)

                # Phase 04: Verify Alerts page queries live cyrowalld off UI thread
                window.select_destination(NavDestination.ALERTS)
                alerts_deadline = time.monotonic() + 2.0
                while (
                    window.alerts_page.current_list_load_state is not ScreenLoadState.EMPTY
                    and time.monotonic() < alerts_deadline
                ):
                    QTest.qWait(40)
                    self.app.processEvents()
                self.assertEqual(window.alerts_page.current_list_load_state, ScreenLoadState.EMPTY)
                self.assertEqual(window.alerts_page.table_model.rowCount(), 0)
                self.assertTrue(window.alerts_page.resume_button.isHidden())
                self.assertTrue(window.alerts_page.false_positive_button.isHidden())

                # Close the GUI window and verify daemon is STILL alive!
                window.close()
                worker.shutdown()
                self.app.processEvents()
                time.sleep(0.15)
                self.assertIsNone(
                    daemon.poll(),
                    "Closing GUI window must NOT stop cyrowalld!",
                )

                # Verify cyrowallctl CLI still communicates with the running daemon
                cli_res = subprocess.run(
                    [
                        str(CYROWALLCTL_BIN),
                        "status",
                        "--socket",
                        str(sock_path),
                        "--allow-unprivileged-sandbox",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(cli_res.returncode, 0, cli_res.stderr)
                self.assertIn("ALERT_ONLY", cli_res.stdout)
            finally:
                if window is not None:
                    window.close()
                if worker is not None:
                    worker.shutdown()
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2)

    def test_gui_protection_settings_changes_match_cli_and_write_backend_audit_log(self) -> None:
        """Phase 05 E2E: GUI mode/root changes match `cyrowallctl status` and write `PolicyChangeAudit`."""
        if not CYROWALLD_BIN.exists() or not CYROWALLCTL_BIN.exists():
            self.skipTest("cyrowalld / cyrowallctl debug binaries not built")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sock_dir = base / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            docs_dir = base / "docs"
            docs_dir.mkdir(mode=0o700)
            projects_dir = base / "projects"
            projects_dir.mkdir(mode=0o700)
            inc_dir = base / "incidents"
            inc_dir.mkdir(mode=0o700)

            uid = os.geteuid()
            cfg_path = base / "cyrowall.toml"
            cfg_path.write_text(
                f"""schema_version = 1
mode = "ALERT_ONLY"

[[protected_roots]]
label = "Documents"
path = "{docs_dir}"
owner_uid = {uid}

[canary]
enabled = false

[response]
incident_dir = "{inc_dir}"
""",
                encoding="utf-8",
            )
            os.chmod(cfg_path, 0o600)

            daemon = subprocess.Popen(
                [
                    str(CYROWALLD_BIN),
                    "--config",
                    str(cfg_path),
                    "--socket",
                    str(sock_path),
                    "--allow-unprivileged-sandbox",
                    "--polkit-mode",
                    "allow",
                    "--serve-ms",
                    "10000",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            worker: IpcWorkerController | None = None
            window: CyroWallMainWindow | None = None

            def _wait_until(predicate, timeout_s: float = 3.0) -> None:
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    QTest.qWait(40)
                    self.app.processEvents()
                self.fail("Live cyrowalld condition not met within timeout")

            def _cli_status() -> str:
                res = subprocess.run(
                    [
                        str(CYROWALLCTL_BIN),
                        "status",
                        "--socket",
                        str(sock_path),
                        "--allow-unprivileged-sandbox",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                return res.stdout

            try:
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists(), "cyrowalld did not create sandbox socket")

                client = LocalIpcClient(sock_path, expected_owner_uid=uid)
                worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
                window = CyroWallMainWindow(worker)
                window.show()
                worker.start()

                _wait_until(lambda: "Sağlıklı" in window.connection_badge.text())
                window.select_destination(NavDestination.PROTECTION)
                self.app.processEvents()

                page = window.protection_page
                self.assertIn("ALERT_ONLY", page.current_mode_text)
                self.assertEqual(page.roots_table_model.rowCount(), 1)

                # 1. Add Projects root via GUI -> verified in GUI + CLI
                window._on_protect_root_requested("Projects", str(projects_dir), True)
                _wait_until(lambda: page.roots_table_model.rowCount() == 2)
                self.assertIn("doğrulandı", page.feedback_title_text)
                cli_out_1 = _cli_status()
                self.assertIn("Projects", cli_out_1)
                self.assertIn("Documents", cli_out_1)

                # 2. Switch mode ALERT_ONLY -> SUSPEND via GUI -> verified in GUI + CLI
                window._on_mode_change_requested("SUSPEND", True, True)
                _wait_until(lambda: "SUSPEND" in page.current_mode_text)
                self.assertIn("SUSPEND", _cli_status())

                # 3. Remove both roots -> last root removal auto-downgrades SUSPEND -> ALERT_ONLY
                window._on_unprotect_root_requested("Documents", True)
                _wait_until(lambda: page.roots_table_model.rowCount() == 1)
                window._on_unprotect_root_requested("Projects", True)
                _wait_until(
                    lambda: page.roots_table_model.rowCount() == 0
                    and "ALERT_ONLY" in page.current_mode_text
                )
                self.assertIn("ALERT_ONLY", _cli_status())

                # 4. Attempt invalid SUSPEND with 0 roots -> backend rejects CYROWALL-E1003 & preserves ALERT_ONLY
                window._on_mode_change_requested("SUSPEND", True, True)
                _wait_until(lambda: "CYROWALL-E1003" in page.feedback_title_text)
                self.assertIn("Önceki ayarlar korundu", page.feedback_title_text)
                self.assertIn("ALERT_ONLY", page.current_mode_text)
                self.assertIn("ALERT_ONLY", _cli_status())

                # 5. Verify backend hash-chained audit journal recorded all policy changes
                journal_files = list(inc_dir.glob("*.jsonl"))
                self.assertTrue(journal_files, "Expected backend incident/audit journal file")
                journal_text = journal_files[0].read_text(encoding="utf-8")
                self.assertIn('"event_type":"policy_change_audit"', journal_text)
                self.assertIn('"action":"protect_root"', journal_text)
                self.assertIn('"action":"change_mode"', journal_text)
                self.assertIn('"action":"unprotect_root"', journal_text)
                self.assertIn('"record_hash"', journal_text)
            finally:
                if window is not None:
                    window.close()
                if worker is not None:
                    worker.shutdown()
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2)

    def test_gui_protection_settings_polkit_denial_preserves_config_and_audits(self) -> None:
        """Phase 05 E2E: Polkit denial (`CYROWALL-E3001`) preserves previous mode and writes denial audit."""
        if not CYROWALLD_BIN.exists() or not CYROWALLCTL_BIN.exists():
            self.skipTest("cyrowalld / cyrowallctl debug binaries not built")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sock_dir = base / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            docs_dir = base / "docs"
            docs_dir.mkdir(mode=0o700)
            inc_dir = base / "incidents"
            inc_dir.mkdir(mode=0o700)

            uid = os.geteuid()
            cfg_path = base / "cyrowall.toml"
            cfg_path.write_text(
                f"""schema_version = 1
mode = "ALERT_ONLY"

[[protected_roots]]
label = "Documents"
path = "{docs_dir}"
owner_uid = {uid}

[canary]
enabled = false

[response]
incident_dir = "{inc_dir}"
""",
                encoding="utf-8",
            )
            os.chmod(cfg_path, 0o600)

            daemon = subprocess.Popen(
                [
                    str(CYROWALLD_BIN),
                    "--config",
                    str(cfg_path),
                    "--socket",
                    str(sock_path),
                    "--allow-unprivileged-sandbox",
                    "--polkit-mode",
                    "deny",
                    "--serve-ms",
                    "8000",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            worker: IpcWorkerController | None = None
            window: CyroWallMainWindow | None = None

            def _wait_until(predicate, timeout_s: float = 3.0) -> None:
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    QTest.qWait(40)
                    self.app.processEvents()
                self.fail("Live cyrowalld polkit-deny condition not met within timeout")

            try:
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists())

                client = LocalIpcClient(sock_path, expected_owner_uid=uid)
                worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
                window = CyroWallMainWindow(worker)
                window.show()
                worker.start()

                _wait_until(lambda: "Sağlıklı" in window.connection_badge.text())
                window.select_destination(NavDestination.PROTECTION)
                self.app.processEvents()

                page = window.protection_page
                window._on_mode_change_requested("OBSERVE", True, False)
                _wait_until(lambda: "Yetkilendirme reddedildi" in page.feedback_title_text)
                self.assertIn("CYROWALL-E3001", page.feedback_title_text)
                self.assertIn("Önceki ayarlar korundu", page.feedback_title_text)
                self.assertIn("ALERT_ONLY", page.current_mode_text)

                cli_res = subprocess.run(
                    [
                        str(CYROWALLCTL_BIN),
                        "status",
                        "--socket",
                        str(sock_path),
                        "--allow-unprivileged-sandbox",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(cli_res.returncode, 0, cli_res.stderr)
                self.assertIn("ALERT_ONLY", cli_res.stdout)

                journal_files = list(inc_dir.glob("*.jsonl"))
                self.assertTrue(journal_files, "Expected backend audit journal on polkit denial")
                journal_text = journal_files[0].read_text(encoding="utf-8")
                self.assertIn("ipc_polkit_denied", journal_text)
            finally:
                if window is not None:
                    window.close()
                if worker is not None:
                    worker.shutdown()
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2)

    def test_gui_events_and_recovery_live_daemon_and_cli_consistency(self) -> None:
        """Phase 06 E2E: Events & Recovery pages query live cyrowalld off-UI-thread and keep CLI intact."""
        if not CYROWALLD_BIN.exists() or not CYROWALLCTL_BIN.exists():
            self.skipTest("cyrowalld / cyrowallctl debug binaries not built")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            sock_dir = base / "run"
            sock_dir.mkdir(mode=0o750)
            sock_path = sock_dir / "cyrowalld.sock"

            docs_dir = base / "docs"
            docs_dir.mkdir(mode=0o700)
            inc_dir = base / "incidents"
            inc_dir.mkdir(mode=0o700)

            uid = os.geteuid()
            cfg_path = base / "cyrowall.toml"
            cfg_path.write_text(
                f"""schema_version = 1
mode = "ALERT_ONLY"

[[protected_roots]]
label = "Documents"
path = "{docs_dir}"
owner_uid = {uid}

[canary]
enabled = false

[response]
incident_dir = "{inc_dir}"
""",
                encoding="utf-8",
            )
            os.chmod(cfg_path, 0o600)

            daemon = subprocess.Popen(
                [
                    str(CYROWALLD_BIN),
                    "--config",
                    str(cfg_path),
                    "--socket",
                    str(sock_path),
                    "--allow-unprivileged-sandbox",
                    "--serve-ms",
                    "10000",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            worker: IpcWorkerController | None = None
            window: CyroWallMainWindow | None = None

            def _wait_until(predicate, timeout_s: float = 4.0) -> None:
                deadline = time.monotonic() + timeout_s
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    QTest.qWait(40)
                    self.app.processEvents()
                self.fail("Live cyrowalld Phase 06 condition not met within timeout")

            try:
                deadline = time.monotonic() + 3.0
                while not sock_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists())

                client = LocalIpcClient(sock_path, expected_owner_uid=uid)
                worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=60_000)
                window = CyroWallMainWindow(worker)
                window.show()
                worker.start()

                _wait_until(lambda: "Sağlıklı" in window.connection_badge.text())

                # Navigate to Events page -> hydrates live IPC v1 list_redacted_incidents
                window.select_destination(NavDestination.EVENTS)
                _wait_until(
                    lambda: "Kayıtlı güvenlik olayı yok" in window.events_page.list_state_heading_text
                )
                self.assertEqual(window.events_page.table_model.rowCount(), 0)

                # Navigate to Recovery page -> hydrates live IPC v1 open-suspended + poll_notifications
                window.select_destination(NavDestination.RECOVERY)
                _wait_until(
                    lambda: "Bekleyen askıda süreç kurtarması yok"
                    in window.recovery_page.state_heading_text
                )
                self.assertIn("yedek", window.recovery_page.disclaimer_text.lower())
                self.assertIn(
                    "bildirilmedi",
                    window.recovery_page.snapshot_heading_text.lower(),
                )
                self.assertEqual(window.recovery_page.snapshot_notices_model.rowCount(), 0)

                # Close GUI -> daemon stays alive and CLI `events` & `snapshot --help` work independently
                window.close()
                window = None
                worker.shutdown()
                worker = None
                self.assertIsNone(daemon.poll())

                cli_ev = subprocess.run(
                    [
                        str(CYROWALLCTL_BIN),
                        "events",
                        "--socket",
                        str(sock_path),
                        "--allow-unprivileged-sandbox",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(cli_ev.returncode, 0, cli_ev.stderr)

                cli_snap = subprocess.run(
                    [str(CYROWALLCTL_BIN), "snapshot", "--help"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(cli_snap.returncode, 0, cli_snap.stderr)
                self.assertIn("restore-plan", cli_snap.stdout)
            finally:
                if window is not None:
                    window.close()
                if worker is not None:
                    worker.shutdown()
                daemon.terminate()
                try:
                    daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
