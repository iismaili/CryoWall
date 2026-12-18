"""Tests for connection state machine, security boundaries, sanitization, and view-models."""

from __future__ import annotations

import logging
import unittest

from cyrowall_ui.ipc.protocol import (
    IpcPrivilegeScope,
    OperationModeWire,
    ServiceHealth,
    StatusDto,
)
from cyrowall_ui.security import (
    RootExecutionForbiddenError,
    ensure_unprivileged_user,
    log_ipc_event,
    sanitize_plain_text,
)
from cyrowall_ui.state.connection import (
    BACKOFF_SCHEDULE_SECONDS,
    ConnectionState,
    ConnectionStateMachine,
    ScreenLoadState,
    can_auto_retry,
)
from cyrowall_ui.viewmodels.shell import NavDestination, build_shell_view_model


def _sample_status(
    *,
    health: ServiceHealth = ServiceHealth.HEALTHY,
    mode: OperationModeWire = OperationModeWire.ALERT_ONLY,
    restart_recovery_pending: bool = False,
    degraded_reasons: tuple[str, ...] = (),
) -> StatusDto:
    return StatusDto(
        mode=mode,
        health=health,
        protected_roots_count=2,
        open_suspended_count=0,
        dropped_events_total=0,
        ebpf_active=False,
        restart_recovery_pending=restart_recovery_pending,
        degraded_reasons=degraded_reasons,
    )


class StateAndSecurityTests(unittest.TestCase):
    def test_root_execution_is_forbidden(self) -> None:
        with self.assertRaises(RootExecutionForbiddenError):
            ensure_unprivileged_user(geteuid_fn=lambda: 0)
        ensure_unprivileged_user(geteuid_fn=lambda: 1000)

    def test_mutation_auto_retry_is_forbidden(self) -> None:
        self.assertTrue(can_auto_retry(IpcPrivilegeScope.USER_READ_ONLY))
        self.assertFalse(can_auto_retry(IpcPrivilegeScope.PRIVILEGED_POLKIT))

    def test_sanitize_plain_text_strips_ansi_and_control_chars(self) -> None:
        dirty = "\x1b[31m<b>evil</b>\x00\n\tproc\x7f"
        cleaned = sanitize_plain_text(dirty)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x7f", cleaned)
        self.assertEqual(cleaned, "<b>evil</b> proc")

    def test_pii_free_ipc_logging_does_not_leak_paths(self) -> None:
        records: list[str] = []

        class _ListHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(self.format(record))

        ui_logger = logging.getLogger("cyrowall_ui")
        handler = _ListHandler()
        ui_logger.addHandler(handler)
        prev_level = ui_logger.level
        ui_logger.setLevel(logging.INFO)
        try:
            log_ipc_event(
                request_id=42,
                operation="get_status",
                duration_ms=12,
                outcome="ok",
                error_code=None,
            )
        finally:
            ui_logger.removeHandler(handler)
            ui_logger.setLevel(prev_level)

        self.assertEqual(len(records), 1)
        self.assertIn("request_id=42", records[0])
        self.assertIn("op=get_status", records[0])
        self.assertNotIn("/home/", records[0])

    def test_connection_state_machine_transitions_and_unknown_status_rule(self) -> None:
        sm = ConnectionStateMachine(stale_window_seconds=15.0)
        # Initial state: Connecting, no guessed protection status
        self.assertEqual(sm.snapshot.state, ConnectionState.CONNECTING)
        self.assertFalse(sm.snapshot.has_trusted_status)
        vm0 = build_shell_view_model(sm.snapshot, socket_path="/run/cyrowall/cyrowalld.sock")
        self.assertIn("Bilinmiyor", vm0.top_bar.mode_badge.text)
        self.assertEqual(vm0.pages[NavDestination.OVERVIEW].load_state, ScreenLoadState.LOADING)

        # Connected healthy
        snap_ok = sm.record_success(_sample_status(), now_monotonic=100.0, now_wall=1700000000.0)
        self.assertEqual(snap_ok.state, ConnectionState.CONNECTED_HEALTHY)
        self.assertTrue(snap_ok.has_trusted_status)

        # Single failure within 15s -> STALE_DATA
        snap_stale = sm.record_failure(
            unauthorized=False,
            error_code="TIMEOUT",
            error_message="timed out",
            now_monotonic=105.0,
        )
        self.assertEqual(snap_stale.state, ConnectionState.STALE_DATA)
        self.assertEqual(snap_stale.next_retry_seconds, BACKOFF_SCHEDULE_SECONDS[0])
        vm_stale = build_shell_view_model(snap_stale, socket_path="/run/cyrowall/cyrowalld.sock")
        self.assertTrue(vm_stale.banner.visible)
        self.assertIn("Bayat", vm_stale.banner.title)

        # Second consecutive failure -> DISCONNECTED, status cleared to None ("Bilinmiyor")
        snap_disc = sm.record_failure(
            unauthorized=False,
            error_code="ENOENT",
            error_message="no socket",
            now_monotonic=108.0,
        )
        self.assertEqual(snap_disc.state, ConnectionState.DISCONNECTED)
        self.assertIsNone(snap_disc.status)
        self.assertFalse(snap_disc.has_trusted_status)
        self.assertEqual(snap_disc.next_retry_seconds, BACKOFF_SCHEDULE_SECONDS[1])
        vm_disc = build_shell_view_model(snap_disc, socket_path="/run/cyrowall/cyrowalld.sock")
        self.assertIn("Bilinmiyor", vm_disc.top_bar.mode_badge.text)
        self.assertIn("Bağlantı Yok", vm_disc.top_bar.connection_badge.text)
        self.assertEqual(
            vm_disc.pages[NavDestination.OVERVIEW].load_state, ScreenLoadState.DISCONNECTED
        )

        # Unauthorized clears status immediately
        snap_unauth = sm.record_failure(
            unauthorized=True,
            error_code="EACCES",
            error_message="permission denied",
            now_monotonic=110.0,
        )
        self.assertEqual(snap_unauth.state, ConnectionState.UNAUTHORIZED)
        self.assertIsNone(snap_unauth.status)
        vm_unauth = build_shell_view_model(snap_unauth, socket_path="/run/cyrowall/cyrowalld.sock")
        self.assertIn("Bilinmiyor", vm_unauth.top_bar.mode_badge.text)

    def test_degraded_and_restart_recovery_banner(self) -> None:
        sm = ConnectionStateMachine()
        snap = sm.record_success(
            _sample_status(
                health=ServiceHealth.DEGRADED,
                restart_recovery_pending=True,
                degraded_reasons=("<b>html_injection_test</b>",),
            ),
            now_monotonic=10.0,
            now_wall=1700000000.0,
        )
        self.assertEqual(snap.state, ConnectionState.CONNECTED_DEGRADED)
        vm = build_shell_view_model(snap, socket_path="/run/cyrowall/cyrowalld.sock")
        self.assertTrue(vm.banner.visible)
        self.assertIn("yeniden başladı", vm.banner.title)


if __name__ == "__main__":
    unittest.main()
