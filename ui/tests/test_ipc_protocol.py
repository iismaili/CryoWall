"""Golden contract and security tests for CyroWall IPC v1 wire protocol and socket verification."""

from __future__ import annotations

import json
import os
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from cyrowall_ui.ipc.client import (
    IpcDisconnectedError,
    IpcUnauthorizedError,
    verify_socket_endpoint,
)
from cyrowall_ui.ipc.protocol import (
    IPC_SCHEMA_VERSION,
    MAX_IPC_FRAME_BYTES,
    AttributionConfidence,
    DaemonErrorDto,
    IpcPrivilegeScope,
    IpcValidationError,
    OperationModeWire,
    RedactedIncidentsDto,
    ServiceHealth,
    StatusDto,
    build_request_frame,
    decode_length_prefixed_frame,
    decode_response_json_bytes,
    encode_length_prefixed_frame,
    request_privilege_scope,
)


class IpcProtocolContractTests(unittest.TestCase):
    def test_get_status_request_wire_format_matches_rust_serde(self) -> None:
        frame = build_request_frame(7, {"type": "get_status"})
        wire = encode_length_prefixed_frame(frame)
        (length,) = struct.unpack(">I", wire[:4])
        payload = json.loads(wire[4:].decode("utf-8"))
        self.assertEqual(length, len(wire) - 4)
        self.assertEqual(
            payload,
            {
                "schema_version": IPC_SCHEMA_VERSION,
                "request_id": 7,
                "body": {
                    "direction": "request",
                    "payload": {"type": "get_status"},
                },
            },
        )

    def test_decode_golden_rust_status_response(self) -> None:
        rust_json = json.dumps(
            {
                "schema_version": 1,
                "request_id": 3,
                "body": {
                    "direction": "response",
                    "payload": {
                        "type": "status",
                        "mode": "ALERT_ONLY",
                        "health": "healthy",
                        "protected_roots_count": 2,
                        "open_suspended_count": 0,
                        "dropped_events_total": 0,
                        "ebpf_active": False,
                        "active_canaries_count": 4,
                        "protected_root_labels": ["Documents", "Work"],
                        "unresolved_incidents_count": 1,
                        "agent_connected": True,
                    },
                },
            }
        ).encode("utf-8")
        wire = struct.pack(">I", len(rust_json)) + rust_json
        frame = decode_length_prefixed_frame(wire)
        self.assertEqual(frame.schema_version, 1)
        self.assertEqual(frame.request_id, 3)
        self.assertIsInstance(frame.payload, StatusDto)
        status = frame.payload
        assert isinstance(status, StatusDto)
        self.assertEqual(status.mode, OperationModeWire.ALERT_ONLY)
        self.assertEqual(status.health, ServiceHealth.HEALTHY)
        self.assertEqual(status.protected_root_labels, ("Documents", "Work"))
        self.assertTrue(status.agent_connected)

    def test_decode_golden_redacted_incidents_and_error(self) -> None:
        incidents_raw = json.dumps(
            {
                "schema_version": 1,
                "request_id": 9,
                "body": {
                    "direction": "response",
                    "payload": {
                        "type": "redacted_incidents",
                        "items": [
                            {
                                "incident_id": "inc-001",
                                "wall_time_ms": 1700000000000,
                                "action": "ALERT",
                                "process_comm_sanitized": "tar",
                                "confidence": "high",
                                "protected_root_label": "Documents",
                                "affected_file_count": 5,
                                "is_open_suspended": False,
                            }
                        ],
                    },
                },
            }
        ).encode("utf-8")
        frame = decode_response_json_bytes(incidents_raw)
        self.assertIsInstance(frame.payload, RedactedIncidentsDto)
        assert isinstance(frame.payload, RedactedIncidentsDto)
        self.assertEqual(frame.payload.items[0].confidence, AttributionConfidence.HIGH)

        err_raw = json.dumps(
            {
                "schema_version": 1,
                "request_id": 10,
                "body": {
                    "direction": "response",
                    "payload": {
                        "type": "error",
                        "code": "CYROWALL-E3001",
                        "message": "authorization denied",
                    },
                },
            }
        ).encode("utf-8")
        err_frame = decode_response_json_bytes(err_raw)
        self.assertIsInstance(err_frame.payload, DaemonErrorDto)

    def test_rejects_oversized_frame_unknown_fields_and_schema_mismatch(self) -> None:
        oversized_hdr = struct.pack(">I", MAX_IPC_FRAME_BYTES + 1) + b"{}"
        with self.assertRaises(IpcValidationError):
            decode_length_prefixed_frame(oversized_hdr)

        unknown_field = json.dumps(
            {
                "schema_version": 1,
                "request_id": 1,
                "extra": True,
                "body": {"direction": "response", "payload": {"type": "ack", "message": "ok"}},
            }
        ).encode("utf-8")
        with self.assertRaises(IpcValidationError):
            decode_response_json_bytes(unknown_field)

        wrong_schema = json.dumps(
            {
                "schema_version": 2,
                "request_id": 1,
                "body": {"direction": "response", "payload": {"type": "ack", "message": "ok"}},
            }
        ).encode("utf-8")
        with self.assertRaises(IpcValidationError):
            decode_response_json_bytes(wrong_schema)

    def test_forbids_arbitrary_commands_and_register_agent_from_gui(self) -> None:
        with self.assertRaises(IpcValidationError):
            build_request_frame(1, {"type": "exec", "cmd": "id"})
        with self.assertRaises(IpcValidationError):
            build_request_frame(2, {"type": "register_agent", "locale": "tr"})
        with self.assertRaises(IpcValidationError):
            build_request_frame(
                3,
                {"type": "protect_root", "label": "Root", "path": "/", "user_confirmed": True},
            )
        with self.assertRaises(IpcValidationError):
            build_request_frame(
                4,
                {
                    "type": "protect_root",
                    "label": "Docs",
                    "path": "/home/alice/../etc",
                    "user_confirmed": True,
                },
            )

    def test_privilege_scope_separates_read_only_and_privileged(self) -> None:
        self.assertEqual(request_privilege_scope("get_status"), IpcPrivilegeScope.USER_READ_ONLY)
        self.assertEqual(
            request_privilege_scope("list_redacted_incidents"), IpcPrivilegeScope.USER_READ_ONLY
        )
        self.assertEqual(
            request_privilege_scope("request_resume"), IpcPrivilegeScope.PRIVILEGED_POLKIT
        )
        self.assertEqual(
            request_privilege_scope("request_mode_change"), IpcPrivilegeScope.PRIVILEGED_POLKIT
        )

    def test_verify_socket_endpoint_rejects_regular_file_symlink_and_world_writable_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            safe_dir = Path(tmp) / "safe"
            safe_dir.mkdir(mode=0o750)
            missing = safe_dir / "missing.sock"
            with self.assertRaises(IpcDisconnectedError):
                verify_socket_endpoint(missing, expected_owner_uid=None)

            reg = safe_dir / "regular.sock"
            reg.write_text("not a socket", encoding="utf-8")
            with self.assertRaises(IpcUnauthorizedError):
                verify_socket_endpoint(reg, expected_owner_uid=None)

            real_sock_path = safe_dir / "real.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(real_sock_path))
                verify_socket_endpoint(real_sock_path, expected_owner_uid=os.geteuid())

                symlink_sock = safe_dir / "link.sock"
                os.symlink(real_sock_path, symlink_sock)
                with self.assertRaises(IpcUnauthorizedError):
                    verify_socket_endpoint(symlink_sock, expected_owner_uid=None)

                # World-writable parent must be rejected
                os.chmod(safe_dir, 0o777)
                try:
                    with self.assertRaises(IpcUnauthorizedError):
                        verify_socket_endpoint(real_sock_path, expected_owner_uid=None)
                finally:
                    os.chmod(safe_dir, 0o750)
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
