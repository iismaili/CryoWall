"""Standalone entrypoint for the unprivileged CyroWall desktop GUI (`cyrowall-ui`)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from cyrowall_ui import __version__
from cyrowall_ui.ipc.client import LocalIpcClient
from cyrowall_ui.ipc.demo import DemoIpcClient
from cyrowall_ui.ipc.protocol import DEFAULT_SOCKET_PATH
from cyrowall_ui.security import RootExecutionForbiddenError, ensure_unprivileged_user
from cyrowall_ui.theme.tokens import ThemeMode, apply_theme
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.workers.ipc_worker import DEFAULT_POLL_INTERVAL_MS, IpcWorkerController


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cyrowall-ui",
        description="CyroWall unprivileged desktop GUI thin client (IPC v1).",
    )
    parser.add_argument(
        "--socket",
        default=DEFAULT_SOCKET_PATH,
        help=f"Local cyrowalld Unix domain socket path (default: {DEFAULT_SOCKET_PATH})",
    )
    parser.add_argument(
        "--allow-unprivileged-sandbox",
        action="store_true",
        help="Allow non-root socket owner for isolated sandbox testing (never use on production /run/cyrowall).",
    )
    parser.add_argument(
        "--theme",
        choices=[m.value for m in ThemeMode],
        default=ThemeMode.SYSTEM.value,
        help="Initial local UI appearance theme (system, light, dark).",
    )
    parser.add_argument(
        "--poll-interval-ms",
        type=int,
        default=DEFAULT_POLL_INTERVAL_MS,
        help=f"Read-only status poll interval in ms (default: {DEFAULT_POLL_INTERVAL_MS}).",
    )
    parser.add_argument(
        "--no-poll",
        action="store_true",
        help="Disable automatic background polling (manual refresh still works).",
    )
    parser.add_argument(
        "--dev-demo",
        action="store_true",
        help="Development-only preview mode with explicitly labeled DEMO sample data (forbidden in production).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"cyrowall-ui {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        ensure_unprivileged_user()
    except RootExecutionForbiddenError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.dev_demo and os.environ.get("CYROWALL_PRODUCTION") == "1":
        print(
            "ERROR: --dev-demo is strictly forbidden when CYROWALL_PRODUCTION=1.",
            file=sys.stderr,
        )
        return 2

    if args.allow_unprivileged_sandbox and str(args.socket).startswith("/run/cyrowall"):
        print(
            "ERROR: --allow-unprivileged-sandbox cannot be combined with production /run/cyrowall socket path.",
            file=sys.stderr,
        )
        return 2

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    app = QApplication(sys.argv[:1])
    app.setApplicationName("CyroWall")
    app.setApplicationDisplayName("CyroWall")
    app.setDesktopFileName("org.cyrowall.CyroWall")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("CyroWall")

    theme_mode = ThemeMode(args.theme)
    apply_theme(app, theme_mode)

    if args.dev_demo:
        client: LocalIpcClient = DemoIpcClient()
        is_demo_mode = True
    else:
        expected_uid = None if args.allow_unprivileged_sandbox else 0
        client = LocalIpcClient(args.socket, expected_owner_uid=expected_uid)
        is_demo_mode = False

    worker = IpcWorkerController(
        client,
        poll_interval_ms=args.poll_interval_ms,
        auto_poll=not args.no_poll,
        is_demo_mode=is_demo_mode,
    )

    window = CyroWallMainWindow(worker, initial_theme=theme_mode)
    window.theme_change_requested.connect(lambda mode: apply_theme(app, mode))
    app.aboutToQuit.connect(worker.shutdown)

    window.show()
    worker.start()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
