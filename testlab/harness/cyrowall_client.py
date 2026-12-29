"""Read-only CyroWall health/status/log client and isolated ALERT_ONLY sandbox config manager.

Strictly follows CyroWall's documented CLI/IPC interfaces (`crates/cyrowalld/src/main.rs`,
`crates/cyrowallctl/src/main.rs`, `crates/cyrowall-events/src/ipc.rs`). Never touches
production paths (`/etc/cyrowall`, `/run/cyrowall`, `/var/lib/cyrowall`, `/var/log/cyrowall`),
never modifies production settings, never uses shell execution, and never uses network sockets.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

from ..errors import TestLabError, mask_path

CYROWALL_SYSTEM_PATHS: Final[tuple[str, ...]] = (
    "/etc/cyrowall",
    "/run/cyrowall",
    "/var/lib/cyrowall",
    "/var/log/cyrowall",
)

DEFAULT_CMD_TIMEOUT_SECS: Final[float] = 5.0
MAX_OBSERVE_MS: Final[int] = 60_000
MAX_SERVE_MS: Final[int] = 600_000
MAX_PROTECTED_ROOTS: Final[int] = 32


class CyroWallClientError(TestLabError):
    """Base error for CyroWall CLI/daemon integration failures."""


class CyroWallDaemonOfflineError(CyroWallClientError):
    """Raised when `cyrowalld` IPC socket is unreachable or daemon is stopped."""


class CyroWallPermissionError(CyroWallClientError):
    """Raised when CyroWall denies access (polkit denial, socket permissions, or EPERM)."""


class CyroWallTimeoutError(CyroWallClientError):
    """Raised when a read-only CyroWall health/status/observe call exceeds its timeout."""


def _assert_not_system_cyrowall_path(path: Path) -> None:
    """Fail closed if any path targets production CyroWall config/state/socket directories."""
    raw = os.path.abspath(os.fspath(path))
    for sys_prefix in CYROWALL_SYSTEM_PATHS:
        if raw == sys_prefix or raw.startswith(sys_prefix + "/"):
            raise CyroWallPermissionError(
                f"Refusing to touch production CyroWall path: {mask_path(raw)}"
            )


def _classify_cli_error(stderr: str, stdout: str, returncode: int) -> CyroWallClientError:
    combined = f"{stderr}\n{stdout}".strip()
    lowered = combined.lower()
    if any(
        tok in lowered
        for tok in (
            "permission denied",
            "polkit",
            "cyrowall-e2",
            "cyrowall-e1",
            "access denied",
            "denied",
            "eperm",
            "eacces",
            "not owned by",
        )
    ):
        return CyroWallPermissionError(
            f"CyroWall access denied (rc={returncode}): {mask_path(combined[:300])}"
        )
    if any(
        tok in lowered
        for tok in (
            "no such file",
            "connection refused",
            "unreachable",
            "offline",
            "cyrowalld çalışmıyor",
            "daemon is not running",
            "socket",
        )
    ):
        return CyroWallDaemonOfflineError(
            f"CyroWall daemon unreachable (rc={returncode}): {mask_path(combined[:300])}"
        )
    return CyroWallClientError(
        f"CyroWall CLI failed (rc={returncode}): {mask_path(combined[:300])}"
    )


def _run_readonly_cmd(
    argv: list[str],
    *,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> subprocess.CompletedProcess[str]:
    if not argv or not os.path.isabs(argv[0]):
        raise CyroWallClientError("CyroWall command must use an absolute binary path")
    try:
        return subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CyroWallTimeoutError(
            f"CyroWall command timed out after {timeout_secs:.2f}s: {Path(argv[0]).name}"
        ) from exc
    except PermissionError as exc:
        raise CyroWallPermissionError(
            f"Permission denied executing {Path(argv[0]).name}: {exc}"
        ) from exc
    except OSError as exc:
        raise CyroWallClientError(f"Failed to invoke {Path(argv[0]).name}: {exc}") from exc


@dataclass(frozen=True)
class CyroWallBinaries:
    """Resolved absolute paths to real `cyrowalld` and `cyrowallctl` executables."""

    cyrowalld: Path
    cyrowallctl: Path

    def to_dict(self) -> dict[str, str]:
        return {
            "cyrowalld": mask_path(self.cyrowalld),
            "cyrowallctl": mask_path(self.cyrowallctl),
        }


def discover_cyrowall_binaries(repo_root: Path | None = None) -> CyroWallBinaries:
    """Locate real installed or locally built `cyrowalld` and `cyrowallctl` binaries."""
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[2]
    daemon_candidates = [
        root / "target" / "release" / "cyrowalld",
        Path("/usr/libexec/cyrowalld"),
        root / "target" / "debug" / "cyrowalld",
    ]
    ctl_candidates = [
        root / "target" / "release" / "cyrowallctl",
        Path("/usr/bin/cyrowallctl"),
        root / "target" / "debug" / "cyrowallctl",
    ]

    daemon_bin = next((p for p in daemon_candidates if p.is_file() and os.access(p, os.X_OK)), None)
    ctl_bin = next((p for p in ctl_candidates if p.is_file() and os.access(p, os.X_OK)), None)

    if daemon_bin is None or ctl_bin is None:
        raise CyroWallClientError(
            f"Missing CyroWall binaries (cyrowalld={daemon_bin is not None}, "
            f"cyrowallctl={ctl_bin is not None})"
        )
    return CyroWallBinaries(cyrowalld=daemon_bin, cyrowallctl=ctl_bin)


def probe_platform_readonly(
    binaries: CyroWallBinaries,
    *,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Run `cyrowalld --probe` (read-only Linux fanotify/pidfd/eBPF/Btrfs capability check)."""
    proc = _run_readonly_cmd([str(binaries.cyrowalld), "--probe"], timeout_secs=timeout_secs)
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CyroWallClientError(f"Invalid JSON from cyrowalld --probe: {exc}") from exc


def check_config_readonly(
    binaries: CyroWallBinaries,
    config_path: Path,
    *,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Validate an isolated TOML config via `cyrowallctl check-config <path>`."""
    _assert_not_system_cyrowall_path(config_path)
    proc = _run_readonly_cmd(
        [str(binaries.cyrowallctl), "check-config", str(config_path)],
        timeout_secs=timeout_secs,
    )
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    return {
        "valid": True,
        "output": proc.stdout.strip(),
    }


def get_status_readonly(
    binaries: CyroWallBinaries,
    socket_path: Path,
    *,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Query live read-only daemon status via `cyrowallctl status --socket <sock> --json`."""
    _assert_not_system_cyrowall_path(socket_path)
    proc = _run_readonly_cmd(
        [
            str(binaries.cyrowallctl),
            "status",
            "--socket",
            str(socket_path),
            "--json",
            "--allow-unprivileged-sandbox",
        ],
        timeout_secs=timeout_secs,
    )
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CyroWallClientError(f"Invalid JSON from cyrowallctl status: {exc}") from exc


def get_health_check_readonly(
    binaries: CyroWallBinaries,
    *,
    config_path: Path,
    journal_path: Path,
    socket_path: Path,
    require_daemon: bool = True,
    post_restart: bool = False,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> tuple[int, dict[str, Any]]:
    """Run `cyrowallctl health-check --json` read-only and return `(exit_code, parsed_json)`."""
    _assert_not_system_cyrowall_path(config_path)
    _assert_not_system_cyrowall_path(journal_path)
    _assert_not_system_cyrowall_path(socket_path)
    argv = [
        str(binaries.cyrowallctl),
        "health-check",
        "--config",
        str(config_path),
        "--journal",
        str(journal_path),
        "--socket",
        str(socket_path),
        "--json",
        "--allow-unprivileged-sandbox",
    ]
    if require_daemon:
        argv.append("--require-daemon")
    if post_restart:
        argv.append("--post-restart")

    proc = _run_readonly_cmd(argv, timeout_secs=timeout_secs)
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode) from exc
    return proc.returncode, parsed


def list_events_readonly(
    binaries: CyroWallBinaries,
    *,
    socket_path: Path | None = None,
    journal_path: Path | None = None,
    limit: int = 16,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> list[dict[str, Any]]:
    """Query redacted incidents/events via `cyrowallctl events --json` (read-only)."""
    if socket_path is None and journal_path is None:
        raise CyroWallClientError("list_events_readonly requires socket_path or journal_path")
    argv = [
        str(binaries.cyrowallctl),
        "events",
        "--limit",
        str(max(1, min(16, limit))),
        "--json",
        "--allow-unprivileged-sandbox",
    ]
    if socket_path is not None:
        _assert_not_system_cyrowall_path(socket_path)
        argv.extend(["--socket", str(socket_path)])
    if journal_path is not None:
        _assert_not_system_cyrowall_path(journal_path)
        argv.extend(["--journal", str(journal_path)])

    proc = _run_readonly_cmd(argv, timeout_secs=timeout_secs)
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        doc = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CyroWallClientError(f"Invalid JSON from cyrowallctl events: {exc}") from exc
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict) and isinstance(doc.get("items"), list):
        return doc["items"]
    return []


def emergency_status_readonly(
    binaries: CyroWallBinaries,
    journal_path: Path,
    *,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Query daemonless suspended-process status via `cyrowallctl emergency-status`."""
    _assert_not_system_cyrowall_path(journal_path)
    proc = _run_readonly_cmd(
        [
            str(binaries.cyrowallctl),
            "emergency-status",
            "--journal",
            str(journal_path),
            "--allow-unprivileged-sandbox",
        ],
        timeout_secs=timeout_secs,
    )
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CyroWallClientError(f"Invalid JSON from cyrowallctl emergency-status: {exc}") from exc


def get_incident_show_readonly(
    binaries: CyroWallBinaries,
    incident_id: str,
    journal_path: Path,
    *,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Query redacted incident details via `cyrowallctl incident show <id> --journal`."""
    _assert_not_system_cyrowall_path(journal_path)
    if not incident_id or not incident_id.strip():
        raise CyroWallClientError("incident_id must be non-empty")
    proc = _run_readonly_cmd(
        [
            str(binaries.cyrowallctl),
            "incident",
            "show",
            incident_id,
            "--journal",
            str(journal_path),
            "--allow-unprivileged-sandbox",
        ],
        timeout_secs=timeout_secs,
    )
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CyroWallClientError(f"Invalid JSON from cyrowallctl incident show: {exc}") from exc


def emergency_resume_verified(
    binaries: CyroWallBinaries,
    incident_id: str,
    journal_path: Path,
    *,
    confirm: bool = True,
    confirm_ambiguous: bool = False,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Resume a CyroWall-owned suspended incident via `cyrowallctl emergency-resume`."""
    _assert_not_system_cyrowall_path(journal_path)
    if not incident_id or not incident_id.strip():
        raise CyroWallClientError("incident_id must be non-empty")
    argv = [
        str(binaries.cyrowallctl),
        "emergency-resume",
        incident_id,
        "--journal",
        str(journal_path),
        "--allow-unprivileged-sandbox",
    ]
    if confirm:
        argv.append("--confirm")
    if confirm_ambiguous:
        argv.append("--confirm-ambiguous")

    proc = _run_readonly_cmd(argv, timeout_secs=timeout_secs)
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise CyroWallClientError(f"Invalid JSON from cyrowallctl emergency-resume: {exc}") from exc


def resume_via_socket_verified(
    binaries: CyroWallBinaries,
    incident_id: str,
    socket_path: Path,
    *,
    confirm: bool = True,
    confirm_ambiguous: bool = False,
    timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Resume a CyroWall-owned suspended incident via live IPC `cyrowallctl resume --socket`."""
    _assert_not_system_cyrowall_path(socket_path)
    if not incident_id or not incident_id.strip():
        raise CyroWallClientError("incident_id must be non-empty")
    argv = [
        str(binaries.cyrowallctl),
        "resume",
        incident_id,
        "--socket",
        str(socket_path),
        "--allow-unprivileged-sandbox",
    ]
    if confirm:
        argv.append("--confirm")
    if confirm_ambiguous:
        argv.append("--confirm-ambiguous")

    proc = _run_readonly_cmd(argv, timeout_secs=timeout_secs)
    if proc.returncode != 0:
        raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {"raw_output": proc.stdout.strip(), "parse_note": str(exc)}


@dataclass(frozen=True)
class ParsedAuditEvent:
    """Parsed `cyrowall::audit` `normalized_event` JSON log line."""

    timestamp_utc: str
    sequence_id: int
    source: str
    kind: str
    redacted_root: str
    pid: int | None
    uid: int | None
    sanitized_comm: str | None
    confidence: str | None
    is_canary: bool
    canary_id: str | None
    dropped_before: int


@dataclass(frozen=True)
class ParsedRiskEvent:
    """Parsed `cyrowall::response` `behavioral_risk_handled` JSON log line."""

    timestamp_utc: str
    score: int
    level: str
    confidence: str
    telemetry_degraded: bool
    action_eligible: bool
    decision: str


@dataclass(frozen=True)
class ParsedJournalEntry:
    """Parsed read-only record from `journal.jsonl`."""

    seq: int
    incident_id: str
    wall_time_ms: int
    event_type: str
    risk_score: int | None
    risk_level: str | None
    protected_root_label: str | None
    affected_file_count: int | None
    reason: str | None
    evidence_signals: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObserveRunResult:
    """Structured result parsed from one bounded `cyrowalld --observe-ms` execution."""

    returncode: int
    stderr: str
    audit_events: tuple[ParsedAuditEvent, ...]
    risk_events: tuple[ParsedRiskEvent, ...]
    canary_alerts: tuple[dict[str, Any], ...]
    session_alerts: tuple[dict[str, Any], ...]
    summary: dict[str, Any]
    journal_entries: tuple[ParsedJournalEntry, ...] = ()


def _parse_optional_int(raw: Any) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        m = re.fullmatch(r"Some\((\d+)\)", raw.strip())
        if m:
            return int(m.group(1))
        if raw.strip().isdigit():
            return int(raw.strip())
    return None


def _parse_optional_str(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        s = raw.strip()
        if s == "None":
            return None
        m = re.fullmatch(r'Some\("(.*)"\)', s)
        if m:
            return m.group(1)
        return s
    return str(raw)


def read_journal_readonly(journal_path: Path) -> list[ParsedJournalEntry]:
    """Read and parse CyroWall's append-only `journal.jsonl` strictly read-only."""
    _assert_not_system_cyrowall_path(journal_path)
    if not journal_path.is_file():
        return []
    entries: list[ParsedJournalEntry] = []
    with open(journal_path, "r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            rec = json.loads(stripped)
            ev = rec.get("event", {})
            evidence_items = ev.get("evidence") or []
            signals = tuple(
                str(item.get("signal"))
                for item in evidence_items
                if isinstance(item, dict) and item.get("signal") is not None
            )
            entries.append(
                ParsedJournalEntry(
                    seq=int(rec["seq"]),
                    incident_id=str(rec["incident_id"]),
                    wall_time_ms=int(rec.get("wall_time_ms", 0)),
                    event_type=str(ev.get("event_type", "")),
                    risk_score=(
                        int(ev["risk_score"]) if ev.get("risk_score") is not None else None
                    ),
                    risk_level=(
                        str(ev["risk_level"]) if ev.get("risk_level") is not None else None
                    ),
                    protected_root_label=(
                        str(ev["protected_root_label"])
                        if ev.get("protected_root_label") is not None
                        else None
                    ),
                    affected_file_count=(
                        int(ev["affected_file_count"])
                        if ev.get("affected_file_count") is not None
                        else None
                    ),
                    reason=str(ev["reason"]) if ev.get("reason") is not None else None,
                    evidence_signals=signals,
                )
            )
    return entries


def parse_observe_stdout(
    stdout: str,
    *,
    returncode: int = 0,
    stderr: str = "",
    journal_path: Path | None = None,
) -> ObserveRunResult:
    """Parse JSON tracing lines and the trailing JSON summary emitted by `cyrowalld --observe-ms`."""
    lines = stdout.splitlines()
    audit_events: list[ParsedAuditEvent] = []
    risk_events: list[ParsedRiskEvent] = []
    canary_alerts: list[dict[str, Any]] = []
    session_alerts: list[dict[str, Any]] = []
    summary: dict[str, Any] = {}

    summary_start: int | None = None
    for idx, line in enumerate(lines):
        if line == "{":
            summary_start = idx
            break
        stripped = line.strip()
        if not stripped or not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        target = obj.get("target", "")
        ts = str(obj.get("timestamp", ""))
        fields = obj.get("fields", {})
        if not isinstance(fields, dict):
            continue
        msg = fields.get("message", "")
        if target == "cyrowall::audit" and msg == "normalized_event":
            audit_events.append(
                ParsedAuditEvent(
                    timestamp_utc=ts,
                    sequence_id=int(fields.get("sequence_id", 0)),
                    source=str(fields.get("source", "")),
                    kind=str(fields.get("kind", "")),
                    redacted_root=str(fields.get("redacted_root", "")),
                    pid=_parse_optional_int(fields.get("pid")),
                    uid=_parse_optional_int(fields.get("uid")),
                    sanitized_comm=_parse_optional_str(fields.get("sanitized_comm")),
                    confidence=_parse_optional_str(fields.get("confidence")),
                    is_canary=bool(fields.get("is_canary", False)),
                    canary_id=_parse_optional_str(fields.get("canary_id")),
                    dropped_before=int(fields.get("dropped_before", 0)),
                )
            )
        elif target == "cyrowall::response" and msg == "behavioral_risk_handled":
            risk_events.append(
                ParsedRiskEvent(
                    timestamp_utc=ts,
                    score=int(fields.get("score", 0)),
                    level=str(fields.get("level", "")),
                    confidence=str(fields.get("confidence", "")),
                    telemetry_degraded=bool(fields.get("telemetry_degraded", False)),
                    action_eligible=bool(fields.get("action_eligible", False)),
                    decision=str(fields.get("decision", "")),
                )
            )
        elif target == "cyrowall::canary" and msg == "canary_alert_triggered":
            canary_alerts.append({"timestamp_utc": ts, **fields})
        elif target == "cyrowall::session_alert" and msg == "session_alert_emitted":
            session_alerts.append({"timestamp_utc": ts, **fields})

    if summary_start is not None:
        raw_summary = "\n".join(lines[summary_start:])
        try:
            parsed_summary = json.loads(raw_summary)
            if isinstance(parsed_summary, dict):
                summary = parsed_summary
        except json.JSONDecodeError as exc:
            raise CyroWallClientError(f"Failed to parse cyrowalld observe summary JSON: {exc}") from exc

    journal_entries = tuple(read_journal_readonly(journal_path)) if journal_path is not None else ()
    return ObserveRunResult(
        returncode=returncode,
        stderr=stderr,
        audit_events=tuple(audit_events),
        risk_events=tuple(risk_events),
        canary_alerts=tuple(canary_alerts),
        session_alerts=tuple(session_alerts),
        summary=summary,
        journal_entries=journal_entries,
    )


def parse_protected_root_labels_from_toml(config_path: Path) -> list[str]:
    """Read `[[protected_roots]]` labels from an isolated TOML file without external deps."""
    _assert_not_system_cyrowall_path(config_path)
    text = config_path.read_text(encoding="utf-8")
    labels: list[str] = []
    in_root = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("[["):
            in_root = line == "[[protected_roots]]"
            continue
        if line.startswith("["):
            in_root = False
            continue
        if in_root and line.startswith("label"):
            m = re.match(r'^label\s*=\s*"([^"]+)"', line)
            if m:
                labels.append(m.group(1))
    return labels


@dataclass
class SandboxCyroWallConfig:
    """Isolated temporary ALERT_ONLY CyroWall config + state dir under `/tmp`.

    Never modifies production `/etc/cyrowall`, `/run/cyrowall`, or `/var/lib/cyrowall`.
    Always tracks protected labels and restores the config to its exact initial empty
    `protected_roots` state via `cyrowallctl unprotect`.
    """

    binaries: CyroWallBinaries
    base_dir: Path
    config_path: Path
    incident_dir: Path
    canary_dir: Path
    socket_path: Path
    mode: str = "ALERT_ONLY"
    canary_enabled: bool = False
    window_secs: int = 30
    _protected_labels: list[str] = field(default_factory=list)
    _initial_labels: tuple[str, ...] = ()
    _tempdir: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def create(
        cls,
        binaries: CyroWallBinaries,
        *,
        mode: str = "ALERT_ONLY",
        canary_enabled: bool = False,
        window_secs: int = 30,
    ) -> SandboxCyroWallConfig:
        if mode not in ("ALERT_ONLY", "SUSPEND"):
            raise CyroWallClientError(f"Unsupported CyroWall config mode: {mode!r}")
        td = tempfile.TemporaryDirectory(prefix="cyrowall-testlab-cfg-", dir="/tmp")
        base = Path(td.name)
        os.chmod(base, 0o700)
        inc_dir = base / "incidents"
        can_dir = base / "canary"
        inc_dir.mkdir(mode=0o700)
        can_dir.mkdir(mode=0o700)
        cfg_path = base / "cyrowall.toml"
        sock_path = base / "cyrowalld.sock"

        # Defaults strictly to ALERT_ONLY; SUSPEND is allowed only for explicit opt-in VM tests.
        toml_body = (
            "schema_version = 1\n"
            f'mode = "{mode}"\n'
            'log_format = "json"\n'
            "\n"
            "[queues]\n"
            "event_queue_capacity = 4096\n"
            "max_tracked_processes = 2048\n"
            f"window_secs = {int(window_secs)}\n"
            "\n"
            "[canary]\n"
            f"enabled = {'true' if canary_enabled else 'false'}\n"
            f'metadata_dir = "{can_dir}"\n'
            "\n"
            "[response]\n"
            f'incident_dir = "{inc_dir}"\n'
            "\n"
            "[optional_features]\n"
            "ebpf_telemetry = false\n"
            "btrfs_snapshots = false\n"
            "local_llm_explainer = false\n"
            "permission_gating = false\n"
        )
        cfg_path.write_text(toml_body, encoding="utf-8")
        os.chmod(cfg_path, 0o600)

        inst = cls(
            binaries=binaries,
            base_dir=base,
            config_path=cfg_path,
            incident_dir=inc_dir,
            canary_dir=can_dir,
            socket_path=sock_path,
            mode=mode,
            canary_enabled=canary_enabled,
            window_secs=window_secs,
            _initial_labels=tuple(parse_protected_root_labels_from_toml(cfg_path)),
            _tempdir=td,
        )
        check_config_readonly(binaries, cfg_path)
        return inst

    @property
    def journal_path(self) -> Path:
        return self.incident_dir / "journal.jsonl"

    @property
    def protected_labels(self) -> list[str]:
        return list(self._protected_labels)

    def protect_root(
        self,
        target_dir: Path,
        label: str,
        *,
        timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
    ) -> None:
        """Register a sandbox directory via real `cyrowallctl protect --config --confirm`."""
        _assert_not_system_cyrowall_path(target_dir)
        if len(self._protected_labels) >= MAX_PROTECTED_ROOTS:
            raise CyroWallClientError(
                f"Cannot protect more than {MAX_PROTECTED_ROOTS} roots in CyroWall config"
            )
        proc = _run_readonly_cmd(
            [
                str(self.binaries.cyrowallctl),
                "protect",
                str(target_dir),
                "--label",
                label,
                "--config",
                str(self.config_path),
                "--confirm",
                "--allow-unprivileged-sandbox",
            ],
            timeout_secs=timeout_secs,
        )
        if proc.returncode != 0:
            raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
        os.chmod(self.config_path, 0o600)
        self._protected_labels.append(label)

    def set_mode(
        self,
        mode: str,
        *,
        timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
    ) -> None:
        """Update isolated sandbox config mode via official `cyrowallctl mode --config`."""
        mode_map = {
            "ALERT_ONLY": "alert-only",
            "SUSPEND": "suspend",
            "OBSERVE": "observe",
            "OFF": "off",
        }
        cli_mode = mode_map.get(mode.upper())
        if cli_mode is None:
            raise CyroWallClientError(f"Unsupported CyroWall mode: {mode!r}")
        argv = [
            str(self.binaries.cyrowallctl),
            "mode",
            cli_mode,
            "--config",
            str(self.config_path),
            "--confirm",
            "--allow-unprivileged-sandbox",
        ]
        if cli_mode == "suspend":
            argv.append("--confirm-suspend-risk")
        proc = _run_readonly_cmd(argv, timeout_secs=timeout_secs)
        if proc.returncode != 0:
            raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
        os.chmod(self.config_path, 0o600)
        self.mode = mode.upper()

    def unprotect_root(
        self,
        label: str,
        *,
        timeout_secs: float = DEFAULT_CMD_TIMEOUT_SECS,
    ) -> None:
        """Remove a sandbox directory via real `cyrowallctl unprotect --config --confirm`."""
        proc = _run_readonly_cmd(
            [
                str(self.binaries.cyrowallctl),
                "unprotect",
                label,
                "--config",
                str(self.config_path),
                "--confirm",
                "--allow-unprivileged-sandbox",
            ],
            timeout_secs=timeout_secs,
        )
        if proc.returncode != 0:
            raise _classify_cli_error(proc.stderr, proc.stdout, proc.returncode)
        os.chmod(self.config_path, 0o600)
        if label in self._protected_labels:
            self._protected_labels.remove(label)

    def restore_scope(self) -> dict[str, Any]:
        """Unprotect every added sandbox root and verify config returned to its initial state."""
        errors: list[str] = []
        for label in list(reversed(self._protected_labels)):
            try:
                self.unprotect_root(label)
            except CyroWallClientError as exc:
                errors.append(str(exc))
        final_labels = parse_protected_root_labels_from_toml(self.config_path)
        valid_check = check_config_readonly(self.binaries, self.config_path)
        restored = (
            not errors
            and tuple(final_labels) == self._initial_labels
            and bool(valid_check.get("valid"))
        )
        return {
            "config_restored": restored,
            "initial_protected_roots": list(self._initial_labels),
            "final_protected_roots": final_labels,
            "errors": errors,
            "production_config_untouched": True,
        }

    def start_ipc_daemon(
        self,
        *,
        serve_ms: int = 5000,
        polkit_mode: str = "allow",
        restarted: bool = False,
        ready_timeout_secs: float = 2.0,
    ) -> subprocess.Popen[str]:
        """Launch isolated `cyrowalld --serve-ms` on the sandbox socket (ALERT_ONLY)."""
        if polkit_mode not in ("live", "allow", "deny", "unavailable"):
            raise CyroWallClientError(f"Unsupported polkit_mode: {polkit_mode!r}")
        bounded_ms = max(100, min(MAX_SERVE_MS, int(serve_ms)))
        argv = [
            str(self.binaries.cyrowalld),
            "--config",
            str(self.config_path),
            "--socket",
            str(self.socket_path),
            "--serve-ms",
            str(bounded_ms),
            "--allow-unprivileged-sandbox",
            "--polkit-mode",
            polkit_mode,
        ]
        if restarted:
            argv.append("--restarted")

        proc = subprocess.Popen(
            argv,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + ready_timeout_secs
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=1.0)
                raise _classify_cli_error(err, out, proc.returncode)
            if self.socket_path.exists():
                return proc
            time.sleep(0.02)
        stop_daemon_process(proc)
        raise CyroWallTimeoutError("Timed out waiting for isolated cyrowalld IPC socket to appear")

    def start_observer(
        self,
        *,
        observe_ms: int,
        restarted: bool = False,
    ) -> subprocess.Popen[str]:
        """Launch isolated `cyrowalld --observe-ms` watching the configured sandbox roots."""
        bounded_ms = max(200, min(MAX_OBSERVE_MS, int(observe_ms)))
        argv = [
            str(self.binaries.cyrowalld),
            "--config",
            str(self.config_path),
            "--observe-ms",
            str(bounded_ms),
        ]
        if restarted:
            argv.append("--restarted")
        return subprocess.Popen(
            argv,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def close(self) -> dict[str, Any]:
        """Restore monitoring scope to original empty state and clean up isolated temp config dir."""
        restoration = self.restore_scope()
        if self._tempdir is not None:
            self._tempdir.cleanup()
            self._tempdir = None
        return restoration


def stop_daemon_process(proc: subprocess.Popen[str], *, grace_secs: float = 2.0) -> tuple[str, str]:
    """Gracefully terminate a harness-spawned `cyrowalld` child process and collect output."""
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            return proc.communicate(timeout=grace_secs)
        except subprocess.TimeoutExpired:
            proc.kill()
            return proc.communicate(timeout=grace_secs)
    return proc.communicate(timeout=grace_secs)
