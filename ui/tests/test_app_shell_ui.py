"""Headless QtTest suite for CyroWall App Shell (Phase 02)."""

from __future__ import annotations

import os
import threading
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

from cyrowall_ui.ipc.client import IpcDisconnectedError, LocalIpcClient
from cyrowall_ui.ipc.protocol import (
    OperationModeWire,
    RedactedIncidentsDto,
    ServiceHealth,
    StatusDto,
)
from cyrowall_ui.theme.tokens import ThemeMode, apply_theme
from cyrowall_ui.viewmodels.shell import NAV_ITEMS, NavDestination
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.workers.ipc_worker import IpcWorkerController


class _FakeIpcClient(LocalIpcClient):
    """In-memory IPC client for deterministic UI shell testing without blocking sockets."""

    def __init__(self, *, status: StatusDto | None = None, fail_disconnected: bool = False) -> None:
        super().__init__(Path("/tmp/fake-cyrowalld.sock"), expected_owner_uid=None)
        self.status = status
        self.fail_disconnected = fail_disconnected
        self.call_thread_ids: list[int] = []

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        self.call_thread_ids.append(threading.get_ident())
        if self.fail_disconnected or self.status is None:
            raise IpcDisconnectedError("simulated disconnected", error_code="ENOENT")
        return self.status

    def list_redacted_incidents(
        self,
        *,
        limit: int = 5,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        if self.fail_disconnected or self.status is None:
            raise IpcDisconnectedError("simulated disconnected", error_code="ENOENT")
        return RedactedIncidentsDto(items=())


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(["cyrowall-ui-test"])
    assert isinstance(app, QApplication)
    return app


class AppShellUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = _get_or_create_app()

    def test_shell_opens_navigates_all_six_sections_and_closes_cleanly(self) -> None:
        client = _FakeIpcClient(
            status=StatusDto(
                mode=OperationModeWire.ALERT_ONLY,
                health=ServiceHealth.HEALTHY,
                protected_roots_count=1,
                open_suspended_count=0,
                dropped_events_total=0,
                ebpf_active=False,
            )
        )
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker, initial_theme=ThemeMode.LIGHT)
        apply_theme(self.app, ThemeMode.LIGHT)

        window.show()
        worker.start()
        try:
            for _ in range(40):
                QTest.qWait(25)
                self.app.processEvents()
                if "Sağlıklı" in window.connection_badge.text():
                    break

            # Verify IPC ran off the UI thread
            ui_thread_id = threading.get_ident()
            self.assertGreaterEqual(len(client.call_thread_ids), 1)
            self.assertNotEqual(client.call_thread_ids[0], ui_thread_id)
            self.assertNotEqual(worker.last_worker_thread_id, ui_thread_id)

            # Verify top bar badges display live status (symbol + text)
            self.assertIn("Sağlıklı", window.connection_badge.text())
            self.assertIn("ALERT_ONLY", window.mode_badge.text())

            # Verify all 6 required navigation destinations exist and switch cleanly
            expected_titles = [
                "Genel Bakış",
                "Uyarılar",
                "Olaylar",
                "Koruma",
                "Kurtarma",
                "Ayarlar",
            ]
            self.assertEqual(window.nav_list.count(), 6)
            for idx, (spec, expected_title) in enumerate(zip(NAV_ITEMS, expected_titles, strict=True)):
                self.assertIn(expected_title, window.nav_list.item(idx).text())
                window.select_destination(spec.destination)
                self.app.processEvents()
                self.assertEqual(window.current_destination, spec.destination)
                self.assertIn(expected_title, window.page_widget(spec.destination).heading_text)

            # Clicking top notification button navigates to Uyarılar
            window.notification_button.click()
            self.app.processEvents()
            self.assertEqual(window.current_destination, NavDestination.ALERTS)

            # Keyboard focus and Arrow-key navigation on nav list
            window.nav_list.setFocus()
            window.nav_list.setCurrentRow(0)
            QTest.keyClick(window.nav_list, Qt.Key.Key_Down)
            self.app.processEvents()
            self.assertEqual(window.current_destination, NavDestination.ALERTS)
            QTest.keyClick(window.nav_list, Qt.Key.Key_Down)
            self.app.processEvents()
            self.assertEqual(window.current_destination, NavDestination.EVENTS)

            # Verify Ctrl+1..Ctrl+6 shortcuts are registered
            registered_keys = {sc.key().toString() for sc in window._shortcuts}
            for i in range(1, 7):
                self.assertIn(f"Ctrl+{i}", registered_keys)

            # Theme switch works without error
            window.select_destination(NavDestination.SETTINGS)
            window.settings_page.theme_combo.setCurrentIndex(2)  # DARK
            apply_theme(self.app, ThemeMode.DARK)
            self.app.processEvents()

            # Resizing window preserves valid geometry across sizes
            for w, h in ((900, 600), (1280, 800), (960, 640)):
                window.resize(w, h)
                self.app.processEvents()
                self.assertGreaterEqual(window.width(), 900)
                self.assertGreaterEqual(window.height(), 600)
                self.assertTrue(window.centralWidget().geometry().isValid())

            # Every QLabel in the shell enforces Qt.TextFormat.PlainText (no HTML injection)
            for label in window.findChildren(QLabel):
                self.assertEqual(
                    label.textFormat(),
                    Qt.TextFormat.PlainText,
                    f"Label {label.objectName()!r} must use Qt.TextFormat.PlainText",
                )
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()

    def test_disconnected_state_never_guesses_protection_mode(self) -> None:
        client = _FakeIpcClient(fail_disconnected=True)
        worker = IpcWorkerController(client, auto_poll=True)
        window = CyroWallMainWindow(worker)
        window.show()
        worker.start()
        try:
            for _ in range(40):
                QTest.qWait(25)
                self.app.processEvents()
                if "Bağlantı Yok" in window.connection_badge.text():
                    break

            self.assertIn("Bağlantı Yok", window.connection_badge.text())
            self.assertIn("Bilinmiyor", window.mode_badge.text())
            self.assertFalse(window.notification_banner.isHidden())
            self.assertIn("Bağlantı yok", window.notification_banner.title_text)
        finally:
            window.close()
            worker.shutdown()
            self.app.processEvents()


if __name__ == "__main__":
    unittest.main()
