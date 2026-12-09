#!/usr/bin/env python3
"""
KORU Phase 02 PoC: Source attribution (/proc + pidfd + cgroup + exe SHA-256 + lineage)
latency measurement and spoofing indicator verification.

Safety: Read-only against own process & synthetic child processes only.
"""
import ctypes
import hashlib
import os
import signal
import statistics
import subprocess
import sys
import tempfile
import time

libc = ctypes.CDLL("libc.so.6", use_errno=True)
SYS_pidfd_open = 434
PR_SET_NAME = 15


def read_hot_path_identity(pid: int):
    """Minimal identity check suitable for hot path / verification."""
    pfd = libc.syscall(SYS_pidfd_open, pid, 0)
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            raw = f.read()
        rparen = raw.rfind(b")")
        fields = raw[rparen + 2 :].split()
        starttime = int(fields[19])
        ppid = int(fields[1])
        st = os.stat(f"/proc/{pid}")
        return (starttime, ppid, st.st_uid)
    finally:
        if pfd >= 0:
            os.close(pfd)


def read_full_attribution(pid: int, max_depth: int = 5):
    """Off-hot-path full evidence collection."""
    hot = read_hot_path_identity(pid)
    exe_path = os.readlink(f"/proc/{pid}/exe")
    is_deleted = exe_path.endswith(" (deleted)") or exe_path.startswith("/memfd:")

    # Bounded SHA-256 of exe (only if regular readable file)
    h = hashlib.sha256()
    exe_hash = None
    try:
        with open(f"/proc/{pid}/exe", "rb") as ef:
            while True:
                chunk = ef.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        exe_hash = h.hexdigest()
    except OSError:
        exe_hash = None

    with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as cf:
        cgroup = cf.read().strip()

    pid_ns = os.readlink(f"/proc/{pid}/ns/pid")

    # Parent lineage up to max_depth
    lineage = []
    cur = hot[1]
    for _ in range(max_depth):
        if cur <= 1:
            break
        try:
            with open(f"/proc/{cur}/stat", "rb") as sf:
                raw = sf.read()
            rp = raw.rfind(b")")
            flds = raw[rp + 2 :].split()
            nxt_ppid = int(flds[1])
            p_exe = None
            try:
                p_exe = os.readlink(f"/proc/{cur}/exe")
            except OSError:
                pass
            lineage.append((cur, p_exe))
            cur = nxt_ppid
        except OSError:
            break

    return {
        "hot": hot,
        "exe_path": exe_path,
        "exe_hash": exe_hash,
        "is_deleted": is_deleted,
        "cgroup": cgroup,
        "pid_ns": pid_ns,
        "lineage": lineage,
    }


def pct(sorted_vals, p):
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * p))
    return sorted_vals[idx]


def bench_attribution():
    pid = os.getpid()
    print("=== 1. Attribution Latency Benchmark (1 warmup + 5 runs x 200 iters) ===")
    for label, fn in [
        ("hot_path (pidfd+stat+uid)", lambda: read_hot_path_identity(pid)),
        ("off_hot_path (full+exe_sha256+lineage+cgroup+ns)", lambda: read_full_attribution(pid)),
    ]:
        print(f"  -- {label} --")
        for run in range(6):
            samples_us = []
            for _ in range(200):
                t0 = time.perf_counter_ns()
                fn()
                t1 = time.perf_counter_ns()
                samples_us.append((t1 - t0) / 1000.0)
            if run == 0:
                continue
            samples_us.sort()
            print(
                f"    run {run}: p50={pct(samples_us, 0.50):.1f} us "
                f"p95={pct(samples_us, 0.95):.1f} us p99={pct(samples_us, 0.99):.1f} us"
            )


def test_spoofing_indicators():
    print("\n=== 2. Source Attribution Spoofing Indicator Tests ===")
    # 2a. Spoofed comm via prctl(PR_SET_NAME)
    code = (
        "import ctypes, time; "
        "ctypes.CDLL('libc.so.6').prctl(15, b'rsync', 0, 0, 0); "
        "print('READY', flush=True); time.sleep(5)"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        proc.stdout.readline()
        comm = open(f"/proc/{proc.pid}/comm").read().strip()
        exe = os.readlink(f"/proc/{proc.pid}/exe")
        mismatch = (comm != os.path.basename(exe))
        is_interpreter = os.path.basename(exe).startswith("python")
        print(f"  Spoofed comm test: comm={comm!r} real_exe={exe!r} mismatch={mismatch} interpreter={is_interpreter}")
    finally:
        proc.kill()
        proc.wait()

    # 2b. Deleted executable indicator
    with tempfile.TemporaryDirectory(prefix="koru-poc-del-") as td:
        bin_copy = os.path.join(td, "ephemeral_bin")
        with open("/usr/bin/sleep", "rb") as src, open(bin_copy, "wb") as dst:
            dst.write(src.read())
        os.chmod(bin_copy, 0o700)
        p2 = subprocess.Popen([bin_copy, "5"])
        try:
            time.sleep(0.05)
            os.unlink(bin_copy)
            exe2 = os.readlink(f"/proc/{p2.pid}/exe")
            print(f"  Deleted binary test: exe={exe2!r} flagged_deleted={exe2.endswith(' (deleted)')}")
        finally:
            p2.kill()
            p2.wait()


if __name__ == "__main__":
    bench_attribution()
    test_spoofing_indicators()
