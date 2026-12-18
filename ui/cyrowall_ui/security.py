"""Security boundaries, untrusted text sanitization, and PII-safe logging."""

from __future__ import annotations

import logging
import os
import re
from typing import Callable

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

logger = logging.getLogger("cyrowall_ui")


class RootExecutionForbiddenError(PermissionError):
    """Raised when the desktop GUI is launched with effective UID 0."""


def ensure_unprivileged_user(geteuid_fn: Callable[[], int] = os.geteuid) -> None:
    """Enforces ADR-UI-001: cyrowall-ui must never run as root (euid == 0)."""
    if geteuid_fn() == 0:
        raise RootExecutionForbiddenError(
            "CyroWall GUI cannot run as root (euid == 0). "
            "Launch as a normal desktop user; privileged actions are handled by cyrowalld via polkit."
        )


def sanitize_plain_text(value: str, max_chars: int = 256) -> str:
    """Strips ANSI escapes and control characters from untrusted backend strings."""
    if not value:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _CONTROL_CHAR_RE.sub(" ", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 1] + "…"
    return cleaned


def log_ipc_event(
    *,
    request_id: int,
    operation: str,
    duration_ms: int,
    outcome: str,
    error_code: str | None = None,
) -> None:
    """Logs strictly redacted IPC metadata without paths, usernames, or notes (DH-04)."""
    safe_op = sanitize_plain_text(operation, max_chars=48)
    safe_outcome = sanitize_plain_text(outcome, max_chars=32)
    safe_code = sanitize_plain_text(error_code, max_chars=32) if error_code else "none"
    logger.info(
        "ipc request_id=%d op=%s duration_ms=%d outcome=%s error_code=%s",
        request_id,
        safe_op,
        duration_ms,
        safe_outcome,
        safe_code,
    )
