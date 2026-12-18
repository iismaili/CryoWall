"""QThread-backed off-UI-thread IPC worker with single-flight polling, detail queries, and verified actions."""

from __future__ import annotations

import threading
from dataclasses import dataclass

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot

from cyrowall_ui.ipc.client import (
    IpcClientError,
    IpcUnauthorizedError,
    LocalIpcClient,
)
from cyrowall_ui.ipc.protocol import (
    MAX_IPC_NOTIFICATIONS_PER_POLL,
    MAX_IPC_SUMMARIES_PER_RESPONSE,
    RedactedIncidentDetailDto,
    RedactedIncidentSummaryDto,
    RedactedNotificationDto,
    StatusDto,
)
from cyrowall_ui.state.connection import (
    ConnectionSnapshot,
    ConnectionState,
    ConnectionStateMachine,
)

DEFAULT_POLL_INTERVAL_MS = 4000
DASHBOARD_RECENT_INCIDENTS_LIMIT = 5


@dataclass(frozen=True)
class _PollOutcome:
    ok: bool
    status: StatusDto | None
    unauthorized: bool
    error_code: str | None
    error_message: str
    worker_thread_id: int
    recent_incidents: tuple[RedactedIncidentSummaryDto, ...] = ()
    incidents_error_code: str | None = None
    incidents_error_message: str | None = None


@dataclass(frozen=True)
class AlertsListOutcome:
    """Result of an off-UI-thread `list_redacted_incidents` query."""

    request_seq: int
    open_only: bool
    ok: bool
    items: tuple[RedactedIncidentSummaryDto, ...]
    unauthorized: bool
    error_code: str | None
    error_message: str
    worker_thread_id: int


@dataclass(frozen=True)
class IncidentDetailOutcome:
    """Result of an off-UI-thread `get_redacted_incident` query."""

    request_seq: int
    incident_id: str
    ok: bool
    detail: RedactedIncidentDetailDto | None
    unauthorized: bool
    error_code: str | None
    error_message: str
    worker_thread_id: int


@dataclass(frozen=True)
class ActionOutcome:
    """Result of a privileged mutation (`request_resume` / `report_false_positive`) + backend verification."""

    action_kind: str
    incident_id: str
    ok: bool
    ack_received: bool
    verified: bool
    ack_message: str
    unauthorized: bool
    error_code: str | None
    error_message: str
    verified_status: StatusDto | None
    verified_incidents: tuple[RedactedIncidentSummaryDto, ...] | None
    verified_detail: RedactedIncidentDetailDto | None
    open_only_filter: bool
    worker_thread_id: int


@dataclass(frozen=True)
class ConfigMutationOutcome:
    """Result of a privileged config mutation (`mode_change` / `protect_root` / `unprotect_root`) + backend verification."""

    action_kind: str
    target_summary: str
    ok: bool
    ack_received: bool
    verified: bool
    ack_message: str
    unauthorized: bool
    error_code: str | None
    error_message: str
    verified_status: StatusDto | None
    worker_thread_id: int


@dataclass(frozen=True)
class RecoveryDataOutcome:
    """Result of an off-UI-thread recovery snapshot-notice + open-suspended query."""

    request_seq: int
    ok: bool
    open_suspended_items: tuple[RedactedIncidentSummaryDto, ...]
    notifications: tuple[RedactedNotificationDto, ...]
    next_seq: int
    unauthorized: bool
    incidents_error_code: str | None
    incidents_error_message: str
    notifications_error_code: str | None
    notifications_error_message: str
    worker_thread_id: int


class _IpcStatusWorker(QObject):
    """Executes blocking AF_UNIX IPC calls strictly inside a dedicated QThread."""

    poll_finished = Signal(object)
    alerts_list_finished = Signal(object)
    incident_detail_finished = Signal(object)
    action_finished = Signal(object)
    config_mutation_finished = Signal(object)
    recovery_data_finished = Signal(object)

    def __init__(self, client: LocalIpcClient, cancel_event: threading.Event) -> None:
        super().__init__()
        self._client = client
        self._cancel_event = cancel_event

    @Slot()
    def fetch_status(self) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        try:
            status = self._client.get_status(cancel_event=self._cancel_event)
            recent_incidents: tuple[RedactedIncidentSummaryDto, ...] = ()
            incidents_err_code: str | None = None
            incidents_err_msg: str | None = None
            if not self._cancel_event.is_set():
                try:
                    incidents_dto = self._client.list_redacted_incidents(
                        limit=DASHBOARD_RECENT_INCIDENTS_LIMIT,
                        open_only=False,
                        cancel_event=self._cancel_event,
                    )
                    recent_incidents = incidents_dto.items[:DASHBOARD_RECENT_INCIDENTS_LIMIT]
                except IpcClientError as exc:
                    if not self._cancel_event.is_set():
                        incidents_err_code = exc.error_code or "IPC_ERROR"
                        incidents_err_msg = str(exc)
            outcome = _PollOutcome(
                ok=True,
                status=status,
                unauthorized=False,
                error_code=None,
                error_message="",
                worker_thread_id=thread_id,
                recent_incidents=recent_incidents,
                incidents_error_code=incidents_err_code,
                incidents_error_message=incidents_err_msg,
            )
        except IpcUnauthorizedError as exc:
            outcome = _PollOutcome(
                ok=False,
                status=None,
                unauthorized=True,
                error_code=exc.error_code or "EACCES",
                error_message=str(exc),
                worker_thread_id=thread_id,
            )
        except IpcClientError as exc:
            outcome = _PollOutcome(
                ok=False,
                status=None,
                unauthorized=False,
                error_code=exc.error_code or "DISCONNECTED",
                error_message=str(exc),
                worker_thread_id=thread_id,
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            outcome = _PollOutcome(
                ok=False,
                status=None,
                unauthorized=False,
                error_code="UNEXPECTED",
                error_message=type(exc).__name__,
                worker_thread_id=thread_id,
            )

        if not self._cancel_event.is_set():
            self.poll_finished.emit(outcome)

    @Slot(int, bool, int)
    def fetch_alerts_list(self, request_seq: int, open_only: bool, limit: int) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        bounded_limit = max(1, min(limit, MAX_IPC_SUMMARIES_PER_RESPONSE))
        try:
            dto = self._client.list_redacted_incidents(
                limit=bounded_limit,
                open_only=open_only,
                cancel_event=self._cancel_event,
            )
            outcome = AlertsListOutcome(
                request_seq=request_seq,
                open_only=open_only,
                ok=True,
                items=dto.items[:bounded_limit],
                unauthorized=False,
                error_code=None,
                error_message="",
                worker_thread_id=thread_id,
            )
        except IpcUnauthorizedError as exc:
            outcome = AlertsListOutcome(
                request_seq=request_seq,
                open_only=open_only,
                ok=False,
                items=(),
                unauthorized=True,
                error_code=exc.error_code or "EACCES",
                error_message=str(exc),
                worker_thread_id=thread_id,
            )
        except IpcClientError as exc:
            outcome = AlertsListOutcome(
                request_seq=request_seq,
                open_only=open_only,
                ok=False,
                items=(),
                unauthorized=False,
                error_code=exc.error_code or "IPC_ERROR",
                error_message=str(exc),
                worker_thread_id=thread_id,
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            outcome = AlertsListOutcome(
                request_seq=request_seq,
                open_only=open_only,
                ok=False,
                items=(),
                unauthorized=False,
                error_code="UNEXPECTED",
                error_message=type(exc).__name__,
                worker_thread_id=thread_id,
            )

        if not self._cancel_event.is_set():
            self.alerts_list_finished.emit(outcome)

    @Slot(int, str)
    def fetch_incident_detail(self, request_seq: int, incident_id: str) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        try:
            detail = self._client.get_redacted_incident(
                incident_id,
                cancel_event=self._cancel_event,
            )
            outcome = IncidentDetailOutcome(
                request_seq=request_seq,
                incident_id=incident_id,
                ok=True,
                detail=detail,
                unauthorized=False,
                error_code=None,
                error_message="",
                worker_thread_id=thread_id,
            )
        except IpcUnauthorizedError as exc:
            outcome = IncidentDetailOutcome(
                request_seq=request_seq,
                incident_id=incident_id,
                ok=False,
                detail=None,
                unauthorized=True,
                error_code=exc.error_code or "EACCES",
                error_message=str(exc),
                worker_thread_id=thread_id,
            )
        except IpcClientError as exc:
            outcome = IncidentDetailOutcome(
                request_seq=request_seq,
                incident_id=incident_id,
                ok=False,
                detail=None,
                unauthorized=False,
                error_code=exc.error_code or "IPC_ERROR",
                error_message=str(exc),
                worker_thread_id=thread_id,
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            outcome = IncidentDetailOutcome(
                request_seq=request_seq,
                incident_id=incident_id,
                ok=False,
                detail=None,
                unauthorized=False,
                error_code="UNEXPECTED",
                error_message=type(exc).__name__,
                worker_thread_id=thread_id,
            )

        if not self._cancel_event.is_set():
            self.incident_detail_finished.emit(outcome)

    @Slot(int, int)
    def fetch_recovery_data(self, request_seq: int, since_seq: int) -> None:
        """Fetches backend open suspended recovery targets and notification notices off-UI-thread."""
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return

        open_items: tuple[RedactedIncidentSummaryDto, ...] = ()
        notifications: tuple[RedactedNotificationDto, ...] = ()
        next_seq = max(0, since_seq)
        unauthorized = False
        inc_err_code: str | None = None
        inc_err_msg = ""
        notif_err_code: str | None = None
        notif_err_msg = ""

        try:
            inc_dto = self._client.list_redacted_incidents(
                limit=MAX_IPC_SUMMARIES_PER_RESPONSE,
                open_only=True,
                cancel_event=self._cancel_event,
            )
            open_items = inc_dto.items[:MAX_IPC_SUMMARIES_PER_RESPONSE]
        except IpcUnauthorizedError as exc:
            unauthorized = True
            inc_err_code = exc.error_code or "EACCES"
            inc_err_msg = str(exc)
        except IpcClientError as exc:
            inc_err_code = exc.error_code or "IPC_ERROR"
            inc_err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            inc_err_code = "UNEXPECTED"
            inc_err_msg = type(exc).__name__

        if not self._cancel_event.is_set():
            try:
                notif_dto = self._client.poll_notifications(
                    since_seq=max(0, since_seq),
                    limit=MAX_IPC_NOTIFICATIONS_PER_POLL,
                    cancel_event=self._cancel_event,
                )
                notifications = notif_dto.items[:MAX_IPC_NOTIFICATIONS_PER_POLL]
                next_seq = notif_dto.next_seq
            except IpcUnauthorizedError as exc:
                unauthorized = True
                notif_err_code = exc.error_code or "EACCES"
                notif_err_msg = str(exc)
            except IpcClientError as exc:
                notif_err_code = exc.error_code or "IPC_ERROR"
                notif_err_msg = str(exc)
            except Exception as exc:  # pragma: no cover - defensive boundary
                notif_err_code = "UNEXPECTED"
                notif_err_msg = type(exc).__name__

        outcome = RecoveryDataOutcome(
            request_seq=request_seq,
            ok=(inc_err_code is None and notif_err_code is None),
            open_suspended_items=open_items,
            notifications=notifications,
            next_seq=next_seq,
            unauthorized=unauthorized,
            incidents_error_code=inc_err_code,
            incidents_error_message=inc_err_msg,
            notifications_error_code=notif_err_code,
            notifications_error_message=notif_err_msg,
            worker_thread_id=thread_id,
        )
        if not self._cancel_event.is_set():
            self.recovery_data_finished.emit(outcome)

    def _requery_backend_state(
        self,
        incident_id: str,
        open_only_filter: bool,
    ) -> tuple[
        StatusDto | None,
        tuple[RedactedIncidentSummaryDto, ...] | None,
        RedactedIncidentDetailDto | None,
        str | None,
        str | None,
    ]:
        """Re-queries real backend truth after a privileged action (no optimistic state)."""
        verified_status: StatusDto | None = None
        verified_incidents: tuple[RedactedIncidentSummaryDto, ...] | None = None
        verified_detail: RedactedIncidentDetailDto | None = None
        verify_err_code: str | None = None
        verify_err_msg: str | None = None

        try:
            verified_status = self._client.get_status(cancel_event=self._cancel_event)
            list_dto = self._client.list_redacted_incidents(
                limit=MAX_IPC_SUMMARIES_PER_RESPONSE,
                open_only=open_only_filter,
                cancel_event=self._cancel_event,
            )
            verified_incidents = list_dto.items[:MAX_IPC_SUMMARIES_PER_RESPONSE]
            verified_detail = self._client.get_redacted_incident(
                incident_id,
                cancel_event=self._cancel_event,
            )
        except IpcClientError as exc:
            verify_err_code = exc.error_code or "VERIFY_FAILED"
            verify_err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            verify_err_code = "VERIFY_UNEXPECTED"
            verify_err_msg = type(exc).__name__

        return verified_status, verified_incidents, verified_detail, verify_err_code, verify_err_msg

    @Slot(str, bool, bool, bool)
    def run_resume_action(
        self,
        incident_id: str,
        user_confirmed: bool,
        confirm_ambiguous: bool,
        open_only_filter: bool,
    ) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        ack_received = False
        ack_message = ""
        unauthorized = False
        err_code: str | None = None
        err_msg = ""

        # Strictly single attempt (0 auto-retry) for privileged mutations.
        try:
            ack = self._client.request_resume(
                incident_id,
                user_confirmed=user_confirmed,
                confirm_ambiguous=confirm_ambiguous,
                cancel_event=self._cancel_event,
            )
            ack_received = True
            ack_message = ack.message
        except IpcUnauthorizedError as exc:
            unauthorized = True
            err_code = exc.error_code or "CYROWALL-E3001"
            err_msg = str(exc)
        except IpcClientError as exc:
            err_code = exc.error_code or "IPC_ERROR"
            err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            err_code = "UNEXPECTED"
            err_msg = type(exc).__name__

        if self._cancel_event.is_set():
            return

        # Always re-query real backend state after the action attempt.
        (
            verified_status,
            verified_incidents,
            verified_detail,
            verify_err_code,
            verify_err_msg,
        ) = self._requery_backend_state(incident_id, open_only_filter)

        verified = (
            verified_status is not None
            and verified_incidents is not None
            and verified_detail is not None
            and verify_err_code is None
        )
        ok = ack_received and verified
        if ack_received and not verified:
            err_code = verify_err_code or "VERIFY_FAILED"
            err_msg = verify_err_msg or "İşlem sonrası backend doğrulaması tamamlanamadı"

        outcome = ActionOutcome(
            action_kind="resume",
            incident_id=incident_id,
            ok=ok,
            ack_received=ack_received,
            verified=verified,
            ack_message=ack_message,
            unauthorized=unauthorized,
            error_code=err_code,
            error_message=err_msg,
            verified_status=verified_status,
            verified_incidents=verified_incidents,
            verified_detail=verified_detail,
            open_only_filter=open_only_filter,
            worker_thread_id=thread_id,
        )
        if not self._cancel_event.is_set():
            self.action_finished.emit(outcome)

    @Slot(str, str, bool)
    def run_false_positive_action(
        self,
        incident_id: str,
        note: str,
        open_only_filter: bool,
    ) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        ack_received = False
        ack_message = ""
        unauthorized = False
        err_code: str | None = None
        err_msg = ""

        # Strictly single attempt (0 auto-retry) for privileged mutations.
        try:
            ack = self._client.report_false_positive(
                incident_id,
                note=note,
                cancel_event=self._cancel_event,
            )
            ack_received = True
            ack_message = ack.message
        except IpcUnauthorizedError as exc:
            unauthorized = True
            err_code = exc.error_code or "CYROWALL-E3001"
            err_msg = str(exc)
        except IpcClientError as exc:
            err_code = exc.error_code or "IPC_ERROR"
            err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            err_code = "UNEXPECTED"
            err_msg = type(exc).__name__

        if self._cancel_event.is_set():
            return

        # Always re-query real backend state after the action attempt.
        (
            verified_status,
            verified_incidents,
            verified_detail,
            verify_err_code,
            verify_err_msg,
        ) = self._requery_backend_state(incident_id, open_only_filter)

        verified = (
            verified_status is not None
            and verified_incidents is not None
            and verified_detail is not None
            and verify_err_code is None
        )
        ok = ack_received and verified
        if ack_received and not verified:
            err_code = verify_err_code or "VERIFY_FAILED"
            err_msg = verify_err_msg or "İşlem sonrası backend doğrulaması tamamlanamadı"

        outcome = ActionOutcome(
            action_kind="false_positive",
            incident_id=incident_id,
            ok=ok,
            ack_received=ack_received,
            verified=verified,
            ack_message=ack_message,
            unauthorized=unauthorized,
            error_code=err_code,
            error_message=err_msg,
            verified_status=verified_status,
            verified_incidents=verified_incidents,
            verified_detail=verified_detail,
            open_only_filter=open_only_filter,
            worker_thread_id=thread_id,
        )
        if not self._cancel_event.is_set():
            self.action_finished.emit(outcome)

    def _requery_status_only(self) -> tuple[StatusDto | None, str | None, str | None]:
        """Re-queries real backend status after a config mutation (single authority, no optimistic state)."""
        try:
            status = self._client.get_status(cancel_event=self._cancel_event)
            return status, None, None
        except IpcClientError as exc:
            return None, exc.error_code or "VERIFY_FAILED", str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            return None, "VERIFY_UNEXPECTED", type(exc).__name__

    def _emit_config_mutation_result(
        self,
        *,
        action_kind: str,
        target_summary: str,
        ack_received: bool,
        ack_message: str,
        unauthorized: bool,
        err_code: str | None,
        err_msg: str,
        thread_id: int,
    ) -> None:
        if self._cancel_event.is_set():
            return
        verified_status, verify_err_code, verify_err_msg = self._requery_status_only()
        verified = verified_status is not None and verify_err_code is None
        ok = ack_received and verified
        if ack_received and not verified:
            err_code = verify_err_code or "VERIFY_FAILED"
            err_msg = verify_err_msg or "İşlem sonrası backend durum doğrulaması tamamlanamadı"
        outcome = ConfigMutationOutcome(
            action_kind=action_kind,
            target_summary=target_summary,
            ok=ok,
            ack_received=ack_received,
            verified=verified,
            ack_message=ack_message,
            unauthorized=unauthorized,
            error_code=err_code,
            error_message=err_msg,
            verified_status=verified_status,
            worker_thread_id=thread_id,
        )
        if not self._cancel_event.is_set():
            self.config_mutation_finished.emit(outcome)

    @Slot(str, bool, bool)
    def run_mode_change_action(
        self,
        target_mode: str,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool,
    ) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        ack_received = False
        ack_message = ""
        unauthorized = False
        err_code: str | None = None
        err_msg = ""

        # Strictly single attempt (0 auto-retry) for privileged mutations.
        try:
            ack = self._client.request_mode_change(
                target_mode,
                user_confirmed=user_confirmed,
                suspend_risk_acknowledged=suspend_risk_acknowledged,
                cancel_event=self._cancel_event,
            )
            ack_received = True
            ack_message = ack.message
        except IpcUnauthorizedError as exc:
            unauthorized = True
            err_code = exc.error_code or "CYROWALL-E3001"
            err_msg = str(exc)
        except IpcClientError as exc:
            err_code = exc.error_code or "IPC_ERROR"
            err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            err_code = "UNEXPECTED"
            err_msg = type(exc).__name__

        self._emit_config_mutation_result(
            action_kind="mode_change",
            target_summary=target_mode,
            ack_received=ack_received,
            ack_message=ack_message,
            unauthorized=unauthorized,
            err_code=err_code,
            err_msg=err_msg,
            thread_id=thread_id,
        )

    @Slot(str, str, bool)
    def run_protect_root_action(
        self,
        label: str,
        path: str,
        user_confirmed: bool,
    ) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        ack_received = False
        ack_message = ""
        unauthorized = False
        err_code: str | None = None
        err_msg = ""

        # Strictly single attempt (0 auto-retry) for privileged mutations.
        try:
            ack = self._client.protect_root(
                label,
                path,
                user_confirmed=user_confirmed,
                cancel_event=self._cancel_event,
            )
            ack_received = True
            ack_message = ack.message
        except IpcUnauthorizedError as exc:
            unauthorized = True
            err_code = exc.error_code or "CYROWALL-E3001"
            err_msg = str(exc)
        except IpcClientError as exc:
            err_code = exc.error_code or "IPC_ERROR"
            err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            err_code = "UNEXPECTED"
            err_msg = type(exc).__name__

        self._emit_config_mutation_result(
            action_kind="protect_root",
            target_summary=label,
            ack_received=ack_received,
            ack_message=ack_message,
            unauthorized=unauthorized,
            err_code=err_code,
            err_msg=err_msg,
            thread_id=thread_id,
        )

    @Slot(str, bool)
    def run_unprotect_root_action(
        self,
        label: str,
        user_confirmed: bool,
    ) -> None:
        thread_id = threading.get_ident()
        if self._cancel_event.is_set():
            return
        ack_received = False
        ack_message = ""
        unauthorized = False
        err_code: str | None = None
        err_msg = ""

        # Strictly single attempt (0 auto-retry) for privileged mutations.
        try:
            ack = self._client.unprotect_root(
                label,
                user_confirmed=user_confirmed,
                cancel_event=self._cancel_event,
            )
            ack_received = True
            ack_message = ack.message
        except IpcUnauthorizedError as exc:
            unauthorized = True
            err_code = exc.error_code or "CYROWALL-E3001"
            err_msg = str(exc)
        except IpcClientError as exc:
            err_code = exc.error_code or "IPC_ERROR"
            err_msg = str(exc)
        except Exception as exc:  # pragma: no cover - defensive boundary
            err_code = "UNEXPECTED"
            err_msg = type(exc).__name__

        self._emit_config_mutation_result(
            action_kind="unprotect_root",
            target_summary=label,
            ack_received=ack_received,
            ack_message=ack_message,
            unauthorized=unauthorized,
            err_code=err_code,
            err_msg=err_msg,
            thread_id=thread_id,
        )


class IpcWorkerController(QObject):
    """Owns the background QThread, polling timer, and connection state machine."""

    snapshot_changed = Signal(object)
    alerts_list_loaded = Signal(object)
    incident_detail_loaded = Signal(object)
    action_started = Signal(str, str)
    action_finished = Signal(object)
    config_mutation_started = Signal(str, str)
    config_mutation_finished = Signal(object)
    recovery_data_loaded = Signal(object)

    _trigger_fetch = Signal()
    _trigger_alerts_list = Signal(int, bool, int)
    _trigger_incident_detail = Signal(int, str)
    _trigger_resume_action = Signal(str, bool, bool, bool)
    _trigger_false_positive_action = Signal(str, str, bool)
    _trigger_mode_change_action = Signal(str, bool, bool)
    _trigger_protect_root_action = Signal(str, str, bool)
    _trigger_unprotect_root_action = Signal(str, bool)
    _trigger_recovery_data = Signal(int, int)

    def __init__(
        self,
        client: LocalIpcClient,
        *,
        poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS,
        auto_poll: bool = True,
        is_demo_mode: bool = False,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._client = client
        self._poll_interval_ms = max(500, poll_interval_ms)
        self._auto_poll = auto_poll
        self._cancel_event = threading.Event()
        self._state_machine = ConnectionStateMachine(is_demo_mode=is_demo_mode)
        self._in_flight = False
        self._action_in_flight = False
        self._stopped = False
        self._last_worker_thread_id: int | None = None

        self._list_seq = 0
        self._detail_seq = 0
        self._recovery_seq = 0
        self._pending_list_args: tuple[int, bool, int] | None = None
        self._pending_detail_args: tuple[int, str] | None = None
        self._pending_recovery_args: tuple[int, int] | None = None

        self._thread = QThread(self)
        self._thread.setObjectName("cyrowall-ipc-worker")
        self._worker = _IpcStatusWorker(client, self._cancel_event)
        self._worker.moveToThread(self._thread)
        self._thread_ready = False
        self._pending_poll = False

        self._thread.started.connect(self._on_thread_started, Qt.ConnectionType.QueuedConnection)
        self._trigger_fetch.connect(self._worker.fetch_status, Qt.ConnectionType.QueuedConnection)
        self._trigger_alerts_list.connect(
            self._worker.fetch_alerts_list, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_incident_detail.connect(
            self._worker.fetch_incident_detail, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_resume_action.connect(
            self._worker.run_resume_action, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_false_positive_action.connect(
            self._worker.run_false_positive_action, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_mode_change_action.connect(
            self._worker.run_mode_change_action, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_protect_root_action.connect(
            self._worker.run_protect_root_action, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_unprotect_root_action.connect(
            self._worker.run_unprotect_root_action, Qt.ConnectionType.QueuedConnection
        )
        self._trigger_recovery_data.connect(
            self._worker.fetch_recovery_data, Qt.ConnectionType.QueuedConnection
        )

        self._worker.poll_finished.connect(
            self._on_poll_finished, Qt.ConnectionType.QueuedConnection
        )
        self._worker.alerts_list_finished.connect(
            self._on_alerts_list_finished, Qt.ConnectionType.QueuedConnection
        )
        self._worker.incident_detail_finished.connect(
            self._on_incident_detail_finished, Qt.ConnectionType.QueuedConnection
        )
        self._worker.action_finished.connect(
            self._on_action_finished, Qt.ConnectionType.QueuedConnection
        )
        self._worker.config_mutation_finished.connect(
            self._on_config_mutation_finished, Qt.ConnectionType.QueuedConnection
        )
        self._worker.recovery_data_finished.connect(
            self._on_recovery_data_finished, Qt.ConnectionType.QueuedConnection
        )

        self._poll_timer = QTimer(self)
        self._poll_timer.setSingleShot(True)
        self._poll_timer.timeout.connect(self._poll_once)

    @property
    def client(self) -> LocalIpcClient:
        return self._client

    @property
    def snapshot(self) -> ConnectionSnapshot:
        return self._state_machine.snapshot

    @property
    def last_worker_thread_id(self) -> int | None:
        return self._last_worker_thread_id

    @property
    def action_in_flight(self) -> bool:
        return self._action_in_flight

    def _ensure_thread_started(self) -> None:
        if not self._thread.isRunning() and not self._stopped:
            self._thread.start()

    def start(self) -> None:
        """Starts the background IPC thread and schedules an initial status check."""
        if self._stopped:
            return
        self.snapshot_changed.emit(self._state_machine.snapshot)
        if not self._thread.isRunning():
            if self._auto_poll:
                self._pending_poll = True
            self._thread.start()
        elif self._auto_poll:
            self._poll_once()

    def request_refresh(self) -> None:
        """Triggers an immediate off-UI-thread status refresh and resets backoff."""
        if self._stopped or self._action_in_flight:
            return
        self._poll_timer.stop()
        snap = self._state_machine.mark_connecting()
        self.snapshot_changed.emit(snap)
        if not self._thread.isRunning():
            self._pending_poll = True
            self._thread.start()
        elif not self._thread_ready:
            self._pending_poll = True
        else:
            self._poll_once()

    def request_alerts_list(
        self, *, open_only: bool = False, limit: int = MAX_IPC_SUMMARIES_PER_RESPONSE
    ) -> int:
        """Triggers an off-UI-thread `list_redacted_incidents` query; returns request seq."""
        if self._stopped:
            return 0
        self._list_seq += 1
        seq = self._list_seq
        bounded = max(1, min(limit, MAX_IPC_SUMMARIES_PER_RESPONSE))
        self._ensure_thread_started()
        if not self._thread_ready:
            self._pending_list_args = (seq, open_only, bounded)
        else:
            self._trigger_alerts_list.emit(seq, open_only, bounded)
        return seq

    def request_incident_detail(self, incident_id: str) -> int:
        """Triggers an off-UI-thread `get_redacted_incident` query; returns request seq."""
        if self._stopped or not incident_id:
            return 0
        self._detail_seq += 1
        seq = self._detail_seq
        self._ensure_thread_started()
        if not self._thread_ready:
            self._pending_detail_args = (seq, incident_id)
        else:
            self._trigger_incident_detail.emit(seq, incident_id)
        return seq

    def request_recovery_data(self, *, since_seq: int = 0) -> int:
        """Triggers off-UI-thread fetch of open suspended targets and backend snapshot/recovery notices."""
        if self._stopped:
            return 0
        self._recovery_seq += 1
        seq = self._recovery_seq
        safe_since = max(0, int(since_seq))
        self._ensure_thread_started()
        if not self._thread_ready:
            self._pending_recovery_args = (seq, safe_since)
        else:
            self._trigger_recovery_data.emit(seq, safe_since)
        return seq

    def request_resume_process(
        self,
        incident_id: str,
        *,
        user_confirmed: bool,
        confirm_ambiguous: bool = False,
        open_only_filter: bool = False,
    ) -> bool:
        """Dispatches a single-shot privileged `request_resume` + post-action verification."""
        if self._stopped or self._action_in_flight or not user_confirmed or not incident_id:
            return False
        self._action_in_flight = True
        self._poll_timer.stop()
        self.action_started.emit("resume", incident_id)
        self._ensure_thread_started()
        self._trigger_resume_action.emit(
            incident_id,
            True,
            bool(confirm_ambiguous),
            bool(open_only_filter),
        )
        return True

    def request_false_positive(
        self,
        incident_id: str,
        *,
        note: str = "",
        open_only_filter: bool = False,
    ) -> bool:
        """Dispatches a single-shot privileged `report_false_positive` + post-action verification."""
        if self._stopped or self._action_in_flight or not incident_id:
            return False
        self._action_in_flight = True
        self._poll_timer.stop()
        self.action_started.emit("false_positive", incident_id)
        self._ensure_thread_started()
        self._trigger_false_positive_action.emit(
            incident_id,
            note,
            bool(open_only_filter),
        )
        return True

    def request_mode_change(
        self,
        target_mode: str,
        *,
        user_confirmed: bool,
        suspend_risk_acknowledged: bool = False,
    ) -> bool:
        """Dispatches a single-shot privileged `request_mode_change` + post-action status check."""
        if self._stopped or self._action_in_flight or not user_confirmed or not target_mode:
            return False
        if target_mode == "SUSPEND" and not suspend_risk_acknowledged:
            return False
        self._action_in_flight = True
        self._poll_timer.stop()
        self.config_mutation_started.emit("mode_change", target_mode)
        self._ensure_thread_started()
        self._trigger_mode_change_action.emit(
            target_mode,
            True,
            bool(suspend_risk_acknowledged),
        )
        return True

    def request_protect_root(
        self,
        label: str,
        path: str,
        *,
        user_confirmed: bool,
    ) -> bool:
        """Dispatches a single-shot privileged `protect_root` + post-action status check."""
        if self._stopped or self._action_in_flight or not user_confirmed or not label or not path:
            return False
        self._action_in_flight = True
        self._poll_timer.stop()
        self.config_mutation_started.emit("protect_root", label)
        self._ensure_thread_started()
        self._trigger_protect_root_action.emit(label, path, True)
        return True

    def request_unprotect_root(
        self,
        label: str,
        *,
        user_confirmed: bool,
    ) -> bool:
        """Dispatches a single-shot privileged `unprotect_root` + post-action status check."""
        if self._stopped or self._action_in_flight or not user_confirmed or not label:
            return False
        self._action_in_flight = True
        self._poll_timer.stop()
        self.config_mutation_started.emit("unprotect_root", label)
        self._ensure_thread_started()
        self._trigger_unprotect_root_action.emit(label, True)
        return True

    @Slot()
    def _on_thread_started(self) -> None:
        self._thread_ready = True
        if self._pending_poll and not self._stopped:
            self._pending_poll = False
            self._poll_once()
        if self._pending_list_args is not None and not self._stopped:
            seq, open_only, limit = self._pending_list_args
            self._pending_list_args = None
            self._trigger_alerts_list.emit(seq, open_only, limit)
        if self._pending_detail_args is not None and not self._stopped:
            seq, incident_id = self._pending_detail_args
            self._pending_detail_args = None
            self._trigger_incident_detail.emit(seq, incident_id)
        if self._pending_recovery_args is not None and not self._stopped:
            seq, since_seq = self._pending_recovery_args
            self._pending_recovery_args = None
            self._trigger_recovery_data.emit(seq, since_seq)

    def _poll_once(self) -> None:
        if self._stopped or self._in_flight or self._action_in_flight:
            return
        if not self._thread_ready:
            self._pending_poll = True
            return
        self._in_flight = True
        self._trigger_fetch.emit()

    @Slot(object)
    def _on_poll_finished(self, outcome: _PollOutcome) -> None:
        self._in_flight = False
        if self._stopped:
            return
        self._last_worker_thread_id = outcome.worker_thread_id
        if outcome.ok and outcome.status is not None:
            snap = self._state_machine.record_success(
                outcome.status,
                recent_incidents=outcome.recent_incidents,
                incidents_error_code=outcome.incidents_error_code,
                incidents_error_message=outcome.incidents_error_message,
            )
        else:
            snap = self._state_machine.record_failure(
                unauthorized=outcome.unauthorized,
                error_code=outcome.error_code,
                error_message=outcome.error_message,
            )
        self.snapshot_changed.emit(snap)
        self._schedule_next_poll(snap)

    @Slot(object)
    def _on_alerts_list_finished(self, outcome: AlertsListOutcome) -> None:
        if self._stopped or outcome.request_seq != self._list_seq:
            return
        self._last_worker_thread_id = outcome.worker_thread_id
        self.alerts_list_loaded.emit(outcome)

    @Slot(object)
    def _on_incident_detail_finished(self, outcome: IncidentDetailOutcome) -> None:
        if self._stopped or outcome.request_seq != self._detail_seq:
            return
        self._last_worker_thread_id = outcome.worker_thread_id
        self.incident_detail_loaded.emit(outcome)

    @Slot(object)
    def _on_recovery_data_finished(self, outcome: RecoveryDataOutcome) -> None:
        if self._stopped or outcome.request_seq != self._recovery_seq:
            return
        self._last_worker_thread_id = outcome.worker_thread_id
        self.recovery_data_loaded.emit(outcome)

    @Slot(object)
    def _on_action_finished(self, outcome: ActionOutcome) -> None:
        self._action_in_flight = False
        if self._stopped:
            return
        self._last_worker_thread_id = outcome.worker_thread_id
        if outcome.verified_status is not None:
            recent = (
                outcome.verified_incidents[:DASHBOARD_RECENT_INCIDENTS_LIMIT]
                if outcome.verified_incidents is not None and not outcome.open_only_filter
                else self._state_machine.snapshot.recent_incidents
            )
            snap = self._state_machine.record_success(
                outcome.verified_status,
                recent_incidents=recent,
            )
            self.snapshot_changed.emit(snap)
            self._schedule_next_poll(snap)
        else:
            self._schedule_next_poll(self._state_machine.snapshot)
        self.action_finished.emit(outcome)

    @Slot(object)
    def _on_config_mutation_finished(self, outcome: ConfigMutationOutcome) -> None:
        self._action_in_flight = False
        if self._stopped:
            return
        self._last_worker_thread_id = outcome.worker_thread_id
        if outcome.verified_status is not None:
            snap = self._state_machine.record_success(
                outcome.verified_status,
                recent_incidents=self._state_machine.snapshot.recent_incidents,
            )
            self.snapshot_changed.emit(snap)
            self._schedule_next_poll(snap)
        else:
            self._schedule_next_poll(self._state_machine.snapshot)
        self.config_mutation_finished.emit(outcome)

    def _schedule_next_poll(self, snap: ConnectionSnapshot) -> None:
        if self._stopped or not self._auto_poll or self._action_in_flight:
            return
        if snap.state in (
            ConnectionState.CONNECTED_HEALTHY,
            ConnectionState.CONNECTED_DEGRADED,
        ):
            delay_ms = self._poll_interval_ms
        else:
            delay_ms = max(500, snap.next_retry_seconds * 1000)
        self._poll_timer.start(delay_ms)

    def shutdown(self) -> None:
        """Cancels pending IPC reads and stops the worker thread cleanly without touching cyrowalld."""
        if self._stopped:
            return
        self._stopped = True
        self._poll_timer.stop()
        self._cancel_event.set()
        if self._thread.isRunning():
            self._thread.quit()
            self._thread.wait(2500)
        self._worker.deleteLater()
