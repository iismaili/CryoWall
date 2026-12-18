"""CyroWall IPC v1 wire schema, immutable DTOs, and strict frame validation.

Mirrors `crates/cyrowall-events/src/ipc.rs` (`IPC_SCHEMA_VERSION = 1`,
`MAX_IPC_FRAME_BYTES = 4096`, `#[serde(deny_unknown_fields)]`).
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from enum import Enum
from typing import Any

IPC_SCHEMA_VERSION = 1
MAX_IPC_FRAME_BYTES = 4096
IPC_LENGTH_PREFIX_BYTES = 4
DEFAULT_SOCKET_PATH = "/run/cyrowall/cyrowalld.sock"

READ_ONLY_TIMEOUT_MS = 2000
PRIVILEGED_TIMEOUT_MS = 30000

MAX_INCIDENT_ID_BYTES = 64
MAX_IPC_SUMMARIES_PER_RESPONSE = 16
MAX_IPC_NOTIFICATIONS_PER_POLL = 8
MAX_DEGRADED_REASONS = 12
MAX_DEGRADED_REASON_BYTES = 128
MAX_IPC_ROOT_LABELS = 32
MAX_IPC_LABEL_BYTES = 64
MAX_IPC_PATH_BYTES = 512
MAX_IPC_NOTE_BYTES = 256
MAX_IPC_REASONS = 8
MAX_IPC_REASON_BYTES = 128
MAX_IPC_SAFE_ACTIONS = 6

_SENSITIVE_PATH_PREFIXES = ("/home/", "/root/", "/var/lib/cyrowall/")


class IpcValidationError(ValueError):
    """Raised when an IPC v1 frame violates schema, bounds, or security invariants."""


class IpcPrivilegeScope(Enum):
    """Privilege classification matching Rust `IpcPrivilegeScope`."""

    USER_READ_ONLY = "user_read_only"
    PRIVILEGED_POLKIT = "privileged_polkit"


class OperationModeWire(Enum):
    OFF = "OFF"
    OBSERVE = "OBSERVE"
    ALERT_ONLY = "ALERT_ONLY"
    SUSPEND = "SUSPEND"


class ServiceHealth(Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    OBSERVE_FALLBACK = "observe_fallback"


class AttributionConfidence(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class NotificationUrgencyWire(Enum):
    LOW = "low"
    NORMAL = "normal"
    CRITICAL = "critical"


class NotificationKindWire(Enum):
    ALERT_ONLY = "alert_only"
    PROCESS_SUSPENDED = "process_suspended"
    SELF_SIGCONT_EVASION = "self_sigcont_evasion"
    QUEUE_DEGRADED = "queue_degraded"
    DAEMON_RESTARTED = "daemon_restarted"
    PROTECTION_DISABLED = "protection_disabled"
    SNAPSHOT_NOTICE = "snapshot_notice"


_REQUEST_PRIVILEGE_SCOPE: dict[str, IpcPrivilegeScope] = {
    "get_status": IpcPrivilegeScope.USER_READ_ONLY,
    "list_redacted_incidents": IpcPrivilegeScope.USER_READ_ONLY,
    "get_redacted_incident": IpcPrivilegeScope.USER_READ_ONLY,
    "poll_notifications": IpcPrivilegeScope.USER_READ_ONLY,
    "request_mode_change": IpcPrivilegeScope.PRIVILEGED_POLKIT,
    "request_resume": IpcPrivilegeScope.PRIVILEGED_POLKIT,
    "protect_root": IpcPrivilegeScope.PRIVILEGED_POLKIT,
    "unprotect_root": IpcPrivilegeScope.PRIVILEGED_POLKIT,
    "report_false_positive": IpcPrivilegeScope.PRIVILEGED_POLKIT,
}


def request_privilege_scope(request_type: str) -> IpcPrivilegeScope:
    """Returns privilege scope for a GUI-permitted IPC v1 request type."""
    if request_type not in _REQUEST_PRIVILEGE_SCOPE:
        raise IpcValidationError(f"Unsupported or forbidden GUI IPC request type: {request_type}")
    return _REQUEST_PRIVILEGE_SCOPE[request_type]


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\x1b" for ch in value)


def _validate_no_control_chars(value: Any, field: str, max_bytes: int) -> str:
    if not isinstance(value, str):
        raise IpcValidationError(f"Field '{field}' must be a string")
    if len(value.encode("utf-8")) > max_bytes or _has_control_chars(value):
        raise IpcValidationError(f"Field '{field}' exceeds max length or contains control chars")
    return value


def _validate_incident_id(value: Any) -> str:
    if not isinstance(value, str):
        raise IpcValidationError("Field 'incident_id' must be a string")
    if (
        not value
        or len(value) > MAX_INCIDENT_ID_BYTES
        or not all(ch.isascii() and (ch.isalnum() or ch in "-_.") for ch in value)
    ):
        raise IpcValidationError("Field 'incident_id' must be 1..=64 ASCII identifier chars")
    return value


def _validate_safe_label(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise IpcValidationError(f"Field '{field}' must be a string")
    if (
        not value
        or len(value.encode("utf-8")) > MAX_IPC_LABEL_BYTES
        or "/" in value
        or "\\" in value
        or _has_control_chars(value)
    ):
        raise IpcValidationError(f"Field '{field}' must be 1..=64 safe chars without path separators")
    return value


def _validate_redacted_string_list(
    value: Any, field: str, max_items: int, max_item_bytes: int
) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > max_items:
        raise IpcValidationError(f"Field '{field}' must be a list of at most {max_items} items")
    cleaned: list[str] = []
    for item in value:
        text = _validate_no_control_chars(item, field, max_item_bytes)
        if any(prefix in text for prefix in _SENSITIVE_PATH_PREFIXES):
            raise IpcValidationError(f"Field '{field}' must not contain full sensitive paths")
        cleaned.append(text)
    return tuple(cleaned)


def _validate_user_path(value: Any) -> str:
    if not isinstance(value, str):
        raise IpcValidationError("Field 'path' must be a string")
    if (
        not value
        or len(value.encode("utf-8")) > MAX_IPC_PATH_BYTES
        or not value.startswith("/")
        or value == "/"
        or "\x00" in value
        or _has_control_chars(value)
        or any(segment == ".." for segment in value.split("/"))
    ):
        raise IpcValidationError("Field 'path' must be a clean non-root absolute path")
    return value


def _require_int(obj: dict[str, Any], field: str, default: int | None = None, min_val: int = 0) -> int:
    if field not in obj:
        if default is not None:
            return default
        raise IpcValidationError(f"Missing required integer field '{field}'")
    val = obj[field]
    if isinstance(val, bool) or not isinstance(val, int) or val < min_val:
        raise IpcValidationError(f"Field '{field}' must be an integer >= {min_val}")
    return val


def _require_bool(obj: dict[str, Any], field: str, default: bool | None = None) -> bool:
    if field not in obj:
        if default is not None:
            return default
        raise IpcValidationError(f"Missing required boolean field '{field}'")
    val = obj[field]
    if not isinstance(val, bool):
        raise IpcValidationError(f"Field '{field}' must be a boolean")
    return val


def _reject_unknown_keys(obj: dict[str, Any], allowed: set[str], context: str) -> None:
    extra = set(obj.keys()) - allowed
    if extra:
        raise IpcValidationError(f"Unknown field(s) in {context}: {', '.join(sorted(extra))}")


@dataclass(frozen=True)
class StatusDto:
    mode: OperationModeWire
    health: ServiceHealth
    protected_roots_count: int
    open_suspended_count: int
    dropped_events_total: int
    ebpf_active: bool
    ebpf_dropped_total: int = 0
    kernel_overflow_total: int = 0
    userspace_dropped_total: int = 0
    permission_timeouts_total: int = 0
    ignore_excluded_total: int = 0
    privilege_degraded: bool = False
    restart_recovery_pending: bool = False
    active_canaries_count: int = 0
    degraded_reasons: tuple[str, ...] = ()
    protected_root_labels: tuple[str, ...] = ()
    unresolved_incidents_count: int = 0
    agent_connected: bool = False

    @classmethod
    def from_wire(cls, payload: dict[str, Any]) -> StatusDto:
        allowed = {
            "type",
            "mode",
            "health",
            "protected_roots_count",
            "open_suspended_count",
            "dropped_events_total",
            "ebpf_active",
            "ebpf_dropped_total",
            "kernel_overflow_total",
            "userspace_dropped_total",
            "permission_timeouts_total",
            "ignore_excluded_total",
            "privilege_degraded",
            "restart_recovery_pending",
            "active_canaries_count",
            "degraded_reasons",
            "protected_root_labels",
            "unresolved_incidents_count",
            "agent_connected",
        }
        _reject_unknown_keys(payload, allowed, "Status")
        try:
            mode = OperationModeWire(payload["mode"])
            health = ServiceHealth(payload["health"])
        except (KeyError, ValueError) as exc:
            raise IpcValidationError(f"Invalid Status mode/health: {exc}") from exc

        raw_reasons = payload.get("degraded_reasons", [])
        if not isinstance(raw_reasons, list) or len(raw_reasons) > MAX_DEGRADED_REASONS:
            raise IpcValidationError("Invalid degraded_reasons list")
        degraded_reasons = tuple(
            _validate_no_control_chars(r, "degraded_reasons", MAX_DEGRADED_REASON_BYTES)
            for r in raw_reasons
        )

        raw_labels = payload.get("protected_root_labels", [])
        if not isinstance(raw_labels, list) or len(raw_labels) > MAX_IPC_ROOT_LABELS:
            raise IpcValidationError("Invalid protected_root_labels list")
        protected_root_labels = tuple(
            _validate_safe_label(lbl, "protected_root_labels") for lbl in raw_labels
        )

        return cls(
            mode=mode,
            health=health,
            protected_roots_count=_require_int(payload, "protected_roots_count"),
            open_suspended_count=_require_int(payload, "open_suspended_count"),
            dropped_events_total=_require_int(payload, "dropped_events_total"),
            ebpf_active=_require_bool(payload, "ebpf_active"),
            ebpf_dropped_total=_require_int(payload, "ebpf_dropped_total", default=0),
            kernel_overflow_total=_require_int(payload, "kernel_overflow_total", default=0),
            userspace_dropped_total=_require_int(payload, "userspace_dropped_total", default=0),
            permission_timeouts_total=_require_int(payload, "permission_timeouts_total", default=0),
            ignore_excluded_total=_require_int(payload, "ignore_excluded_total", default=0),
            privilege_degraded=_require_bool(payload, "privilege_degraded", default=False),
            restart_recovery_pending=_require_bool(payload, "restart_recovery_pending", default=False),
            active_canaries_count=_require_int(payload, "active_canaries_count", default=0),
            degraded_reasons=degraded_reasons,
            protected_root_labels=protected_root_labels,
            unresolved_incidents_count=_require_int(payload, "unresolved_incidents_count", default=0),
            agent_connected=_require_bool(payload, "agent_connected", default=False),
        )


@dataclass(frozen=True)
class RedactedIncidentSummaryDto:
    incident_id: str
    wall_time_ms: int
    action: str
    process_comm_sanitized: str
    confidence: AttributionConfidence
    protected_root_label: str
    affected_file_count: int
    is_open_suspended: bool

    @classmethod
    def from_wire(cls, payload: dict[str, Any]) -> RedactedIncidentSummaryDto:
        allowed = {
            "incident_id",
            "wall_time_ms",
            "action",
            "process_comm_sanitized",
            "confidence",
            "protected_root_label",
            "affected_file_count",
            "is_open_suspended",
        }
        _reject_unknown_keys(payload, allowed, "RedactedIncidentSummary")
        try:
            confidence = AttributionConfidence(payload["confidence"])
        except (KeyError, ValueError) as exc:
            raise IpcValidationError(f"Invalid confidence: {exc}") from exc
        return cls(
            incident_id=_validate_incident_id(payload.get("incident_id")),
            wall_time_ms=_require_int(payload, "wall_time_ms"),
            action=_validate_no_control_chars(payload.get("action"), "action", 32),
            process_comm_sanitized=_validate_no_control_chars(
                payload.get("process_comm_sanitized"), "process_comm_sanitized", 64
            ),
            confidence=confidence,
            protected_root_label=_validate_safe_label(
                payload.get("protected_root_label"), "protected_root_label"
            ),
            affected_file_count=_require_int(payload, "affected_file_count"),
            is_open_suspended=_require_bool(payload, "is_open_suspended"),
        )


@dataclass(frozen=True)
class RedactedIncidentDetailDto:
    summary: RedactedIncidentSummaryDto
    risk_score: int
    risk_level: str
    stop_ownership: str
    exe_basename: str | None = None
    reasons: tuple[str, ...] = ()
    attribution_evidence: tuple[str, ...] = ()
    evasion_count: int = 0
    safe_actions: tuple[str, ...] = ()
    allowlist_suggestion_eligible: bool = False

    @classmethod
    def from_wire(cls, payload: dict[str, Any]) -> RedactedIncidentDetailDto:
        allowed = {
            "summary",
            "risk_score",
            "risk_level",
            "exe_basename",
            "reasons",
            "attribution_evidence",
            "stop_ownership",
            "evasion_count",
            "safe_actions",
            "allowlist_suggestion_eligible",
        }
        _reject_unknown_keys(payload, allowed, "RedactedIncidentDetail")
        raw_summary = payload.get("summary")
        if not isinstance(raw_summary, dict):
            raise IpcValidationError("Field 'summary' must be an object")
        raw_exe = payload.get("exe_basename")
        exe_basename = None if raw_exe is None else _validate_safe_label(raw_exe, "exe_basename")
        return cls(
            summary=RedactedIncidentSummaryDto.from_wire(raw_summary),
            risk_score=_require_int(payload, "risk_score"),
            risk_level=_validate_no_control_chars(payload.get("risk_level"), "risk_level", 32),
            exe_basename=exe_basename,
            reasons=_validate_redacted_string_list(
                payload.get("reasons", []), "reasons", MAX_IPC_REASONS, MAX_IPC_REASON_BYTES
            ),
            attribution_evidence=_validate_redacted_string_list(
                payload.get("attribution_evidence", []),
                "attribution_evidence",
                MAX_IPC_REASONS,
                MAX_IPC_REASON_BYTES,
            ),
            stop_ownership=_validate_no_control_chars(
                payload.get("stop_ownership"), "stop_ownership", 48
            ),
            evasion_count=_require_int(payload, "evasion_count", default=0),
            safe_actions=_validate_redacted_string_list(
                payload.get("safe_actions", []), "safe_actions", MAX_IPC_SAFE_ACTIONS, 32
            ),
            allowlist_suggestion_eligible=_require_bool(
                payload, "allowlist_suggestion_eligible", default=False
            ),
        )


@dataclass(frozen=True)
class RedactedNotificationDto:
    seq: int
    wall_time_ms: int
    kind: NotificationKindWire
    urgency: NotificationUrgencyWire
    suppressible: bool
    incident_id: str | None
    process_comm_sanitized: str
    risk_level: str
    confidence: AttributionConfidence
    protected_root_label: str
    affected_file_count: int
    reasons: tuple[str, ...] = ()
    safe_actions: tuple[str, ...] = ()

    @classmethod
    def from_wire(cls, payload: dict[str, Any]) -> RedactedNotificationDto:
        allowed = {
            "seq",
            "wall_time_ms",
            "kind",
            "urgency",
            "suppressible",
            "incident_id",
            "process_comm_sanitized",
            "risk_level",
            "confidence",
            "protected_root_label",
            "affected_file_count",
            "reasons",
            "safe_actions",
        }
        _reject_unknown_keys(payload, allowed, "RedactedNotificationEvent")
        try:
            kind = NotificationKindWire(payload["kind"])
            urgency = NotificationUrgencyWire(payload["urgency"])
            confidence = AttributionConfidence(payload["confidence"])
        except (KeyError, ValueError) as exc:
            raise IpcValidationError(f"Invalid notification enum: {exc}") from exc
        raw_id = payload.get("incident_id")
        incident_id = None if raw_id is None else _validate_incident_id(raw_id)
        return cls(
            seq=_require_int(payload, "seq"),
            wall_time_ms=_require_int(payload, "wall_time_ms"),
            kind=kind,
            urgency=urgency,
            suppressible=_require_bool(payload, "suppressible"),
            incident_id=incident_id,
            process_comm_sanitized=_validate_no_control_chars(
                payload.get("process_comm_sanitized"), "process_comm_sanitized", 64
            ),
            risk_level=_validate_no_control_chars(payload.get("risk_level"), "risk_level", 32),
            confidence=confidence,
            protected_root_label=_validate_safe_label(
                payload.get("protected_root_label"), "protected_root_label"
            ),
            affected_file_count=_require_int(payload, "affected_file_count"),
            reasons=_validate_redacted_string_list(
                payload.get("reasons", []), "reasons", MAX_IPC_REASONS, MAX_IPC_REASON_BYTES
            ),
            safe_actions=_validate_redacted_string_list(
                payload.get("safe_actions", []), "safe_actions", MAX_IPC_SAFE_ACTIONS, 32
            ),
        )


@dataclass(frozen=True)
class AckDto:
    message: str


@dataclass(frozen=True)
class DaemonErrorDto:
    code: str
    message: str


@dataclass(frozen=True)
class RedactedIncidentsDto:
    items: tuple[RedactedIncidentSummaryDto, ...]


@dataclass(frozen=True)
class NotificationsDto:
    next_seq: int
    items: tuple[RedactedNotificationDto, ...]


ResponsePayload = (
    StatusDto
    | RedactedIncidentsDto
    | RedactedIncidentDetailDto
    | NotificationsDto
    | AckDto
    | DaemonErrorDto
)


@dataclass(frozen=True)
class IpcFrame:
    schema_version: int
    request_id: int
    direction: str
    payload: dict[str, Any] | ResponsePayload


def build_request_frame(request_id: int, payload: dict[str, Any]) -> IpcFrame:
    """Validates and constructs an IPC v1 request frame allowed for the GUI."""
    if isinstance(request_id, bool) or not isinstance(request_id, int) or request_id < 0:
        raise IpcValidationError("request_id must be a non-negative integer")
    req_type = payload.get("type")
    if not isinstance(req_type, str):
        raise IpcValidationError("Request payload must include string 'type'")
    request_privilege_scope(req_type)

    if req_type == "get_status":
        _reject_unknown_keys(payload, {"type"}, "GetStatus")
    elif req_type == "list_redacted_incidents":
        _reject_unknown_keys(payload, {"type", "limit", "open_only"}, "ListRedactedIncidents")
        limit = _require_int(payload, "limit", min_val=1)
        if limit > MAX_IPC_SUMMARIES_PER_RESPONSE:
            raise IpcValidationError("limit exceeds MAX_IPC_SUMMARIES_PER_RESPONSE")
        _require_bool(payload, "open_only", default=False)
    elif req_type == "get_redacted_incident":
        _reject_unknown_keys(payload, {"type", "incident_id"}, "GetRedactedIncident")
        _validate_incident_id(payload.get("incident_id"))
    elif req_type == "poll_notifications":
        _reject_unknown_keys(payload, {"type", "since_seq", "limit"}, "PollNotifications")
        _require_int(payload, "since_seq")
        limit = _require_int(payload, "limit", min_val=1)
        if limit > MAX_IPC_NOTIFICATIONS_PER_POLL:
            raise IpcValidationError("limit exceeds MAX_IPC_NOTIFICATIONS_PER_POLL")
    elif req_type == "request_mode_change":
        _reject_unknown_keys(
            payload,
            {"type", "target_mode", "user_confirmed", "suspend_risk_acknowledged"},
            "RequestModeChange",
        )
        try:
            OperationModeWire(payload["target_mode"])
        except (KeyError, ValueError) as exc:
            raise IpcValidationError(f"Invalid target_mode: {exc}") from exc
        _require_bool(payload, "user_confirmed", default=False)
        _require_bool(payload, "suspend_risk_acknowledged", default=False)
    elif req_type == "request_resume":
        _reject_unknown_keys(
            payload,
            {"type", "incident_id", "user_confirmed", "confirm_ambiguous"},
            "RequestResume",
        )
        _validate_incident_id(payload.get("incident_id"))
        _require_bool(payload, "user_confirmed", default=False)
        _require_bool(payload, "confirm_ambiguous", default=False)
    elif req_type == "protect_root":
        _reject_unknown_keys(payload, {"type", "label", "path", "user_confirmed"}, "ProtectRoot")
        _validate_safe_label(payload.get("label"), "label")
        _validate_user_path(payload.get("path"))
        _require_bool(payload, "user_confirmed", default=False)
    elif req_type == "unprotect_root":
        _reject_unknown_keys(payload, {"type", "label", "user_confirmed"}, "UnprotectRoot")
        _validate_safe_label(payload.get("label"), "label")
        _require_bool(payload, "user_confirmed", default=False)
    elif req_type == "report_false_positive":
        _reject_unknown_keys(payload, {"type", "incident_id", "note"}, "ReportFalsePositive")
        _validate_incident_id(payload.get("incident_id"))
        _validate_no_control_chars(payload.get("note", ""), "note", MAX_IPC_NOTE_BYTES)

    return IpcFrame(
        schema_version=IPC_SCHEMA_VERSION,
        request_id=request_id,
        direction="request",
        payload=dict(payload),
    )


def encode_length_prefixed_frame(frame: IpcFrame) -> bytes:
    """Encodes an IPC v1 request frame with a 4-byte big-endian length prefix."""
    if frame.schema_version != IPC_SCHEMA_VERSION:
        raise IpcValidationError(
            f"Unsupported IPC schema version {frame.schema_version} (expected {IPC_SCHEMA_VERSION})"
        )
    if frame.direction != "request" or not isinstance(frame.payload, dict):
        raise IpcValidationError("Client may only encode validated request frames")
    wire_obj = {
        "schema_version": frame.schema_version,
        "request_id": frame.request_id,
        "body": {
            "direction": frame.direction,
            "payload": frame.payload,
        },
    }
    raw = json.dumps(wire_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_IPC_FRAME_BYTES:
        raise IpcValidationError(
            f"IPC frame exceeds maximum size of {MAX_IPC_FRAME_BYTES} bytes (got {len(raw)})"
        )
    return struct.pack(">I", len(raw)) + raw


def decode_response_json_bytes(raw: bytes) -> IpcFrame:
    """Parses and strictly validates an IPC v1 response frame from UTF-8 JSON bytes."""
    if not raw:
        raise IpcValidationError("IPC frame is empty or truncated")
    if len(raw) > MAX_IPC_FRAME_BYTES:
        raise IpcValidationError(
            f"IPC frame exceeds maximum size of {MAX_IPC_FRAME_BYTES} bytes (got {len(raw)})"
        )
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IpcValidationError(f"Invalid IPC frame JSON: {exc}") from exc

    if not isinstance(obj, dict):
        raise IpcValidationError("IPC frame must be a JSON object")
    _reject_unknown_keys(obj, {"schema_version", "request_id", "body"}, "IpcFrame")

    schema_version = _require_int(obj, "schema_version")
    if schema_version != IPC_SCHEMA_VERSION:
        raise IpcValidationError(
            f"Unsupported IPC schema version {schema_version} (expected {IPC_SCHEMA_VERSION})"
        )
    request_id = _require_int(obj, "request_id")

    body = obj.get("body")
    if not isinstance(body, dict):
        raise IpcValidationError("IPC frame 'body' must be an object")
    _reject_unknown_keys(body, {"direction", "payload"}, "IpcBody")
    direction = body.get("direction")
    if direction != "response":
        raise IpcValidationError(f"Expected response direction, got {direction!r}")
    payload = body.get("payload")
    if not isinstance(payload, dict):
        raise IpcValidationError("IPC response 'payload' must be an object")

    resp_type = payload.get("type")
    parsed: ResponsePayload
    if resp_type == "status":
        parsed = StatusDto.from_wire(payload)
    elif resp_type == "redacted_incidents":
        _reject_unknown_keys(payload, {"type", "items"}, "RedactedIncidents")
        raw_items = payload.get("items")
        if not isinstance(raw_items, list) or len(raw_items) > MAX_IPC_SUMMARIES_PER_RESPONSE:
            raise IpcValidationError("Invalid RedactedIncidents items list")
        parsed = RedactedIncidentsDto(
            items=tuple(RedactedIncidentSummaryDto.from_wire(item) for item in raw_items)
        )
    elif resp_type == "redacted_incident_detail":
        _reject_unknown_keys(payload, {"type", "detail"}, "RedactedIncidentDetailResponse")
        raw_detail = payload.get("detail")
        if not isinstance(raw_detail, dict):
            raise IpcValidationError("Missing detail object")
        parsed = RedactedIncidentDetailDto.from_wire(raw_detail)
    elif resp_type == "notifications":
        _reject_unknown_keys(payload, {"type", "next_seq", "items"}, "Notifications")
        next_seq = _require_int(payload, "next_seq")
        raw_items = payload.get("items")
        if not isinstance(raw_items, list) or len(raw_items) > MAX_IPC_NOTIFICATIONS_PER_POLL:
            raise IpcValidationError("Invalid Notifications items list")
        parsed = NotificationsDto(
            next_seq=next_seq,
            items=tuple(RedactedNotificationDto.from_wire(item) for item in raw_items),
        )
    elif resp_type == "ack":
        _reject_unknown_keys(payload, {"type", "message"}, "Ack")
        parsed = AckDto(message=_validate_no_control_chars(payload.get("message"), "message", 256))
    elif resp_type == "error":
        _reject_unknown_keys(payload, {"type", "code", "message"}, "Error")
        parsed = DaemonErrorDto(
            code=_validate_no_control_chars(payload.get("code"), "code", 32),
            message=_validate_no_control_chars(payload.get("message"), "message", 256),
        )
    else:
        raise IpcValidationError(f"Unknown IPC response type: {resp_type!r}")

    return IpcFrame(
        schema_version=schema_version,
        request_id=request_id,
        direction="response",
        payload=parsed,
    )


def decode_length_prefixed_frame(data: bytes) -> IpcFrame:
    """Decodes a complete length-prefixed IPC v1 response frame."""
    if len(data) < IPC_LENGTH_PREFIX_BYTES:
        raise IpcValidationError("IPC frame header is truncated")
    (declared_len,) = struct.unpack(">I", data[:IPC_LENGTH_PREFIX_BYTES])
    if declared_len == 0:
        raise IpcValidationError("IPC frame length is zero")
    if declared_len > MAX_IPC_FRAME_BYTES:
        raise IpcValidationError(
            f"IPC frame exceeds maximum size of {MAX_IPC_FRAME_BYTES} bytes (got {declared_len})"
        )
    end = IPC_LENGTH_PREFIX_BYTES + declared_len
    if len(data) < end:
        raise IpcValidationError("IPC frame payload is truncated")
    return decode_response_json_bytes(data[IPC_LENGTH_PREFIX_BYTES:end])
