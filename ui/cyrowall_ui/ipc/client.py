"""Local AF_UNIX IPC v1 client matching Rust `LocalIpcClient` security checks."""

from __future__ import annotations

import errno
import os
import socket
import stat
import struct
import threading
import time
from pathlib import Path

from cyrowall_ui.ipc.protocol import (
    DEFAULT_SOCKET_PATH,
    IPC_LENGTH_PREFIX_BYTES,
    MAX_IPC_FRAME_BYTES,
    PRIVILEGED_TIMEOUT_MS,
    READ_ONLY_TIMEOUT_MS,
    AckDto,
    DaemonErrorDto,
    IpcPrivilegeScope,
    IpcValidationError,
    MAX_IPC_NOTIFICATIONS_PER_POLL,
    NotificationsDto,
    RedactedIncidentDetailDto,
    RedactedIncidentsDto,
    ResponsePayload,
    StatusDto,
    build_request_frame,
    decode_response_json_bytes,
    encode_length_prefixed_frame,
    request_privilege_scope,
)
from cyrowall_ui.security import log_ipc_event


class IpcClientError(Exception):
    """Base error for CyroWall local IPC client operations."""

    def __init__(self, message: str, *, error_code: str | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code


class IpcDisconnectedError(IpcClientError):
    """Raised when the daemon socket does not exist or refuses connection."""


class IpcUnauthorizedError(IpcClientError):
    """Raised when socket permissions or polkit authorization deny access."""


class IpcTimeoutError(IpcClientError):
    """Raised when an IPC operation exceeds its bounded timeout."""


class IpcProtocolError(IpcClientError):
    """Raised on schema mismatch, invalid frame, or request_id mismatch."""


class IpcDaemonError(IpcClientError):
    """Raised when cyrowalld returns an explicit `IpcResponse::Error`."""


def verify_socket_endpoint(socket_path: str | Path, expected_owner_uid: int | None = 0) -> None:
    """Verifies socket parent directory and endpoint match Rust `verify_socket_endpoint`."""
    path = Path(socket_path)
    parent = path.parent
    if not str(parent):
        raise IpcProtocolError("IPC socket path must have a parent directory")

    try:
        parent_st = os.lstat(parent)
    except FileNotFoundError as exc:
        raise IpcDisconnectedError("IPC socket directory not found", error_code="ENOENT") from exc
    except PermissionError as exc:
        raise IpcUnauthorizedError("IPC socket directory access denied", error_code="EACCES") from exc
    except OSError as exc:
        raise IpcDisconnectedError(f"IPC socket directory unavailable: {exc.errno}") from exc

    if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
        raise IpcUnauthorizedError(
            "IPC socket parent must be a real directory (symlinks forbidden)",
            error_code="CYROWALL-E3001",
        )
    parent_mode = stat.S_IMODE(parent_st.st_mode)
    if (parent_mode & 0o002) != 0:
        raise IpcUnauthorizedError(
            "IPC socket parent is world-writable; refusing unsafe socket directory",
            error_code="CYROWALL-E3001",
        )
    if expected_owner_uid is not None and parent_st.st_uid != expected_owner_uid:
        raise IpcUnauthorizedError(
            f"IPC socket parent owned by uid={parent_st.st_uid}, expected uid={expected_owner_uid}",
            error_code="CYROWALL-E3001",
        )

    try:
        sock_st = os.lstat(path)
    except FileNotFoundError as exc:
        raise IpcDisconnectedError("cyrowalld socket unavailable", error_code="ENOENT") from exc
    except PermissionError as exc:
        raise IpcUnauthorizedError("cyrowalld socket access denied", error_code="EACCES") from exc
    except OSError as exc:
        raise IpcDisconnectedError(f"cyrowalld socket unavailable: {exc.errno}") from exc

    if stat.S_ISLNK(sock_st.st_mode) or not stat.S_ISSOCK(sock_st.st_mode):
        raise IpcUnauthorizedError(
            "IPC endpoint must be a real Unix domain socket (symlinks/regular files forbidden)",
            error_code="CYROWALL-E3001",
        )
    if expected_owner_uid is not None and sock_st.st_uid != expected_owner_uid:
        raise IpcUnauthorizedError(
            f"IPC socket owned by uid={sock_st.st_uid}, expected uid={expected_owner_uid}",
            error_code="CYROWALL-E3001",
        )


def _recv_exact(sock: socket.socket, num_bytes: int, cancel_event: threading.Event | None) -> bytes:
    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        if cancel_event is not None and cancel_event.is_set():
            raise IpcTimeoutError("IPC operation cancelled", error_code="CANCELLED")
        chunk = sock.recv(remaining)
        if not chunk:
            raise IpcProtocolError("IPC stream closed before full frame arrived", error_code="TRUNCATED")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class LocalIpcClient:
    """Short-lived connection-per-request local AF_UNIX IPC v1 client."""

    def __init__(
        self,
        socket_path: str | Path = DEFAULT_SOCKET_PATH,
        *,
        expected_owner_uid: int | None = 0,
        read_only_timeout_ms: int = READ_ONLY_TIMEOUT_MS,
        privileged_timeout_ms: int = PRIVILEGED_TIMEOUT_MS,
    ) -> None:
        self._socket_path = Path(socket_path)
        self._expected_owner_uid = expected_owner_uid
        self._read_only_timeout_s = max(0.1, read_only_timeout_ms / 1000.0)
        self._privileged_timeout_s = max(1.0, privileged_timeout_ms / 1000.0)
        self._lock = threading.Lock()
        self._next_request_id = 1

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    def _allocate_request_id(self) -> int:
        with self._lock:
            req_id = self._next_request_id
            self._next_request_id += 1
            return req_id

    def send_request(
        self,
        payload: dict[str, object],
        *,
        cancel_event: threading.Event | None = None,
    ) -> ResponsePayload:
        """Sends one validated IPC v1 request and returns its validated DTO response."""
        req_type = str(payload.get("type", "unknown"))
        scope = request_privilege_scope(req_type)
        request_id = self._allocate_request_id()
        start = time.monotonic()

        try:
            frame = build_request_frame(request_id, payload)
            wire_bytes = encode_length_prefixed_frame(frame)
        except IpcValidationError as exc:
            raise IpcProtocolError(str(exc), error_code="CYROWALL-E2002") from exc

        connect_timeout = self._read_only_timeout_s
        read_timeout = (
            self._privileged_timeout_s
            if scope is IpcPrivilegeScope.PRIVILEGED_POLKIT
            else self._read_only_timeout_s
        )

        outcome = "error"
        err_code: str | None = None
        try:
            if cancel_event is not None and cancel_event.is_set():
                raise IpcTimeoutError("IPC operation cancelled", error_code="CANCELLED")
            verify_socket_endpoint(self._socket_path, self._expected_owner_uid)

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(connect_timeout)
                try:
                    sock.connect(str(self._socket_path))
                except FileNotFoundError as exc:
                    raise IpcDisconnectedError("cyrowalld socket not found", error_code="ENOENT") from exc
                except ConnectionRefusedError as exc:
                    raise IpcDisconnectedError(
                        "cyrowalld connection refused", error_code="ECONNREFUSED"
                    ) from exc
                except PermissionError as exc:
                    raise IpcUnauthorizedError(
                        "cyrowalld socket access denied", error_code="EACCES"
                    ) from exc
                except TimeoutError as exc:
                    raise IpcTimeoutError("cyrowalld connect timed out", error_code="TIMEOUT") from exc
                except OSError as exc:
                    if exc.errno in (errno.ENOENT, errno.ECONNREFUSED, errno.ENOTSOCK):
                        raise IpcDisconnectedError(
                            f"cyrowalld unavailable ({exc.errno})", error_code="DISCONNECTED"
                        ) from exc
                    if exc.errno in (errno.EACCES, errno.EPERM):
                        raise IpcUnauthorizedError(
                            "cyrowalld socket permission denied", error_code="EACCES"
                        ) from exc
                    raise IpcDisconnectedError(f"cyrowalld socket error ({exc.errno})") from exc

                sock.sendall(wire_bytes)
                sock.settimeout(read_timeout)
                try:
                    header = _recv_exact(sock, IPC_LENGTH_PREFIX_BYTES, cancel_event)
                    (declared_len,) = struct.unpack(">I", header)
                    if declared_len == 0:
                        raise IpcProtocolError("IPC response length is zero", error_code="CYROWALL-E2002")
                    if declared_len > MAX_IPC_FRAME_BYTES:
                        raise IpcProtocolError(
                            f"IPC response exceeds {MAX_IPC_FRAME_BYTES} bytes",
                            error_code="CYROWALL-E2002",
                        )
                    body_bytes = _recv_exact(sock, declared_len, cancel_event)
                except TimeoutError as exc:
                    raise IpcTimeoutError("cyrowalld response timed out", error_code="TIMEOUT") from exc
                except OSError as exc:
                    raise IpcDisconnectedError(
                        f"cyrowalld stream error ({exc.errno})", error_code="IO_ERROR"
                    ) from exc

            try:
                response_frame = decode_response_json_bytes(body_bytes)
            except IpcValidationError as exc:
                raise IpcProtocolError(str(exc), error_code="CYROWALL-E2002") from exc

            if response_frame.request_id != 0 and response_frame.request_id != request_id:
                raise IpcProtocolError(
                    f"IPC request_id mismatch (sent={request_id}, got={response_frame.request_id})",
                    error_code="CYROWALL-E2002",
                )

            resp_payload = response_frame.payload
            if isinstance(resp_payload, DaemonErrorDto):
                err_code = resp_payload.code
                if resp_payload.code == "CYROWALL-E3001":
                    raise IpcUnauthorizedError(resp_payload.message, error_code=resp_payload.code)
                raise IpcDaemonError(resp_payload.message, error_code=resp_payload.code)

            outcome = "ok"
            return resp_payload
        except IpcClientError as exc:
            err_code = exc.error_code
            raise
        finally:
            duration_ms = int((time.monotonic() - start) * 1000)
            log_ipc_event(
                request_id=request_id,
                operation=req_type,
                duration_ms=duration_ms,
                outcome=outcome,
                error_code=err_code,
            )

    def get_status(self, *, cancel_event: threading.Event | None = None) -> StatusDto:
        """Queries `get_status` (read-only) and verifies `StatusDto` response."""
        resp = self.send_request({"type": "get_status"}, cancel_event=cancel_event)
        if not isinstance(resp, StatusDto):
            raise IpcProtocolError(
                f"Expected Status response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def list_redacted_incidents(
        self,
        *,
        limit: int = 5,
        open_only: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentsDto:
        """Queries `list_redacted_incidents` (read-only) and verifies `RedactedIncidentsDto`."""
        resp = self.send_request(
            {
                "type": "list_redacted_incidents",
                "limit": limit,
                "open_only": open_only,
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, RedactedIncidentsDto):
            raise IpcProtocolError(
                f"Expected RedactedIncidents response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def get_redacted_incident(
        self,
        incident_id: str,
        *,
        cancel_event: threading.Event | None = None,
    ) -> RedactedIncidentDetailDto:
        """Queries `get_redacted_incident` (read-only) and verifies `RedactedIncidentDetailDto`."""
        resp = self.send_request(
            {
                "type": "get_redacted_incident",
                "incident_id": incident_id,
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, RedactedIncidentDetailDto):
            raise IpcProtocolError(
                f"Expected RedactedIncidentDetail response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def poll_notifications(
        self,
        *,
        since_seq: int = 0,
        limit: int = MAX_IPC_NOTIFICATIONS_PER_POLL,
        cancel_event: threading.Event | None = None,
    ) -> NotificationsDto:
        """Queries `poll_notifications` (read-only) and verifies `NotificationsDto`."""
        bounded_limit = max(1, min(int(limit), MAX_IPC_NOTIFICATIONS_PER_POLL))
        resp = self.send_request(
            {
                "type": "poll_notifications",
                "since_seq": max(0, int(since_seq)),
                "limit": bounded_limit,
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, NotificationsDto):
            raise IpcProtocolError(
                f"Expected Notifications response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def request_resume(
        self,
        incident_id: str,
        *,
        user_confirmed: bool,
        confirm_ambiguous: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        """Sends privileged `request_resume` (polkit, 0 retry) after explicit confirmation."""
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to resume a suspended process",
                error_code="CYROWALL-E1003",
            )
        resp = self.send_request(
            {
                "type": "request_resume",
                "incident_id": incident_id,
                "user_confirmed": True,
                "confirm_ambiguous": bool(confirm_ambiguous),
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, AckDto):
            raise IpcProtocolError(
                f"Expected Ack response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def report_false_positive(
        self,
        incident_id: str,
        *,
        note: str = "",
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        """Sends privileged `report_false_positive` (polkit, 0 retry) to backend audit journal."""
        resp = self.send_request(
            {
                "type": "report_false_positive",
                "incident_id": incident_id,
                "note": note,
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, AckDto):
            raise IpcProtocolError(
                f"Expected Ack response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def request_mode_change(
        self,
        target_mode: str,
        *,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        """Sends privileged `request_mode_change` (polkit, 0 retry) after explicit confirmation."""
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to change protection mode",
                error_code="CYROWALL-E1003",
            )
        if target_mode == "SUSPEND" and not suspend_risk_acknowledged:
            raise IpcProtocolError(
                "Enabling SUSPEND mode requires explicit risk acknowledgment",
                error_code="CYROWALL-E1003",
            )
        resp = self.send_request(
            {
                "type": "request_mode_change",
                "target_mode": target_mode,
                "user_confirmed": True,
                "suspend_risk_acknowledged": bool(suspend_risk_acknowledged),
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, AckDto):
            raise IpcProtocolError(
                f"Expected Ack response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def protect_root(
        self,
        label: str,
        path: str,
        *,
        user_confirmed: bool,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        """Sends privileged `protect_root` (polkit, 0 retry) after explicit confirmation."""
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to add a protected root",
                error_code="CYROWALL-E1003",
            )
        if isinstance(path, str) and path and os.path.islink(path):
            raise IpcProtocolError(
                "Protected root path cannot be a symbolic link",
                error_code="CYROWALL-E1003",
            )
        resp = self.send_request(
            {
                "type": "protect_root",
                "label": label,
                "path": path,
                "user_confirmed": True,
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, AckDto):
            raise IpcProtocolError(
                f"Expected Ack response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp

    def unprotect_root(
        self,
        label: str,
        *,
        user_confirmed: bool,
        cancel_event: threading.Event | None = None,
    ) -> AckDto:
        """Sends privileged `unprotect_root` (polkit, 0 retry) after explicit confirmation."""
        if not user_confirmed:
            raise IpcProtocolError(
                "Explicit user confirmation is required to remove a protected root",
                error_code="CYROWALL-E1003",
            )
        resp = self.send_request(
            {
                "type": "unprotect_root",
                "label": label,
                "user_confirmed": True,
            },
            cancel_event=cancel_event,
        )
        if not isinstance(resp, AckDto):
            raise IpcProtocolError(
                f"Expected Ack response, got {type(resp).__name__}",
                error_code="CYROWALL-E2002",
            )
        return resp
