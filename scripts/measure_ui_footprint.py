#!/usr/bin/env python3
"""Measure CyroWall GUI (`cyrowall-ui`) startup latency and idle RSS memory footprint.

Runs isolated headless (`QT_QPA_PLATFORM=offscreen`) subprocesses of the real
`CyroWallMainWindow` + `IpcWorkerController` so numbers reflect actual Python +
PySide6 import, theme application, shell construction, first render, and steady
idle memory (`VmRSS` / `VmHWM` from `/proc/self/status`).
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ROOT = REPO_ROOT / "ui"

PROBE_SCRIPT = r"""
import json, os, sys, time
t_start = time.perf_counter()

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from cyrowall_ui.ipc.client import LocalIpcClient
from cyrowall_ui.ipc.demo import DemoIpcClient
from cyrowall_ui.theme.tokens import ThemeMode, apply_theme
from cyrowall_ui.views.main_window import CyroWallMainWindow
from cyrowall_ui.workers.ipc_worker import IpcWorkerController

t_imported = time.perf_counter()

QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
    Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
)
app = QApplication(["cyrowall-ui"])
app.setApplicationName("CyroWall")
app.setDesktopFileName("org.cyrowall.CyroWall")
apply_theme(app, ThemeMode.SYSTEM)

sock_path = os.environ.get("CYROWALL_BENCH_SOCKET", "")
if sock_path:
    client = LocalIpcClient(sock_path, expected_owner_uid=os.getuid())
    is_demo = False
else:
    client = DemoIpcClient()
    is_demo = True

worker = IpcWorkerController(client, auto_poll=True, poll_interval_ms=4000, is_demo_mode=is_demo)
window = CyroWallMainWindow(worker)
window.show()
app.processEvents()
t_first_render = time.perf_counter()

worker.start()

def read_proc_mem_kib():
    rss_kib = 0
    hwm_kib = 0
    with open("/proc/self/status", "r", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                rss_kib = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm_kib = int(line.split()[1])
    return rss_kib, hwm_kib

idle_ms = int(os.environ.get("CYROWALL_BENCH_IDLE_MS", "1500"))
result = {}

def finish():
    rss_kib, hwm_kib = read_proc_mem_kib()
    result["import_ms"] = round((t_imported - t_start) * 1000.0, 2)
    result["first_render_ms"] = round((t_first_render - t_start) * 1000.0, 2)
    result["idle_rss_mib"] = round(rss_kib / 1024.0, 2)
    result["peak_hwm_mib"] = round(hwm_kib / 1024.0, 2)
    result["state"] = worker.snapshot.state.value
    window.close()
    worker.shutdown()
    app.quit()

QTimer.singleShot(idle_ms, finish)
app.exec()
print(json.dumps(result))
"""


def measure_runs(runs: int, idle_ms: int, socket_path: str = "") -> dict[str, object]:
    samples: list[dict[str, object]] = []
    env = os.environ.copy()
    env["QT_QPA_PLATFORM"] = "offscreen"
    env["PYTHONPATH"] = str(UI_ROOT)
    env["CYROWALL_BENCH_IDLE_MS"] = str(idle_ms)
    if socket_path:
        env["CYROWALL_BENCH_SOCKET"] = socket_path
    else:
        env.pop("CYROWALL_BENCH_SOCKET", None)

    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-c", PROBE_SCRIPT],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        line = proc.stdout.strip().splitlines()[-1]
        data = json.loads(line)
        data["process_wall_to_exit_ms"] = wall_ms
        samples.append(data)

    first_renders = [float(s["first_render_ms"]) for s in samples]
    idle_rss = [float(s["idle_rss_mib"]) for s in samples]
    peak_hwm = [float(s["peak_hwm_mib"]) for s in samples]
    imports = [float(s["import_ms"]) for s in samples]

    return {
        "runs": runs,
        "idle_window_ms": idle_ms,
        "platform": "QT_QPA_PLATFORM=offscreen",
        "python": sys.version.split()[0],
        "import_ms_median": round(statistics.median(imports), 2),
        "first_render_ms_median": round(statistics.median(first_renders), 2),
        "first_render_ms_max": round(max(first_renders), 2),
        "idle_rss_mib_median": round(statistics.median(idle_rss), 2),
        "idle_rss_mib_max": round(max(idle_rss), 2),
        "peak_hwm_mib_max": round(max(peak_hwm), 2),
        "samples": samples,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure CyroWall GUI startup time and idle RSS.")
    parser.add_argument("--runs", type=int, default=5, help="Number of subprocess runs (default: 5)")
    parser.add_argument(
        "--idle-ms", type=int, default=1500, help="Idle settle time in ms before reading VmRSS (default: 1500)"
    )
    parser.add_argument("--socket", default="", help="Optional cyrowalld Unix socket path")
    parser.add_argument("--json", action="store_true", help="Print JSON output only")
    args = parser.parse_args()

    summary = measure_runs(max(1, args.runs), max(200, args.idle_ms), socket_path=args.socket)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"CyroWall GUI Footprint ({summary['runs']} runs, {summary['platform']}, Python {summary['python']}):\n"
            f"  Import median:       {summary['import_ms_median']} ms\n"
            f"  First render median: {summary['first_render_ms_median']} ms (max {summary['first_render_ms_max']} ms)\n"
            f"  Idle VmRSS median:   {summary['idle_rss_mib_median']} MiB (max {summary['idle_rss_mib_max']} MiB)\n"
            f"  Peak VmHWM max:      {summary['peak_hwm_mib_max']} MiB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
