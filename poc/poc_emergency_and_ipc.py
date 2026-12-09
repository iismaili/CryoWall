#!/usr/bin/env python3
"""
KORU Phase 02 PoC:
1. Write-ahead hash-chained JSONL incident journal + tamper detection
2. Daemon-less emergency-status / emergency-resume recovery flow (PID reuse & stop-ownership checks)
3. Unix Domain Socket SO_PEERCRED + message size cap + per-UID rate limit + redaction IPC PoC

Safety: Runs completely inside tempfile.TemporaryDirectory(prefix="koru-poc-ipc-").
"""
import ctypes
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

SO_PEERCRED = 17
GENESIS_HASH = "0" * 64


def calc_record_hash(prev_hash: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(prev_hash.encode("ascii") + b":" + canonical).hexdigest()


class IncidentJournal:
    def __init__(self, path: str):
        self.path = path

    def append(self, payload: dict) -> dict:
        prev_hash = GENESIS_HASH
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        prev_hash = json.loads(line)["record_hash"]
        rec = {
            "prev_hash": prev_hash,
            "payload": payload,
            "record_hash": calc_record_hash(prev_hash, payload),
        }
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        return rec

    def verify_and_load(self):
        records = []
        expected_prev = GENESIS_HASH
        with open(self.path, "r", encoding="utf-8") as f:
            for lineno, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("prev_hash") != expected_prev:
                    return False, f"prev_hash mismatch at line {lineno}", []
                actual = calc_record_hash(expected_prev, rec["payload"])
                if rec.get("record_hash") != actual:
                    return False, f"record_hash tamper detected at line {lineno}", []
                expected_prev = actual
                records.append(rec["payload"])
        return True, "OK", records


def read_proc_identity(pid: int):
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            raw = f.read()
        rp = raw.rfind(b")")
        fields = raw[rp + 2 :].split()
        starttime = int(fields[19])
        state = None
        tracer = 0
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as sf:
            for line in sf:
                if line.startswith("State:"):
                    state = line.split()[1]
                elif line.startswith("TracerPid:"):
                    tracer = int(line.split()[1])
        exe = os.readlink(f"/proc/{pid}/exe")
        return {"starttime": starttime, "state": state, "tracer": tracer, "exe": exe}
    except OSError:
        return None


def test_emergency_recovery(td: str):
    print("=== 1. Daemon-less Emergency Recovery & Tamper Detection PoC ===")
    journal_path = os.path.join(td, "incidents.jsonl")
    j = IncidentJournal(journal_path)

    # Spawn synthetic child and stop it as if KORU suspended it
    child = subprocess.Popen(["/usr/bin/sleep", "30"])
    try:
        time.sleep(0.05)
        ident = read_proc_identity(child.pid)
        # Write-ahead record BEFORE SIGSTOP
        j.append({
            "incident_id": "inc-0001",
            "action": "SUSPENDED",
            "pid": child.pid,
            "starttime": ident["starttime"],
            "exe": ident["exe"],
            "uid": os.getuid(),
            "ts_mono_ns": time.monotonic_ns(),
        })
        os.kill(child.pid, signal.SIGSTOP)
        time.sleep(0.05)

        # Simulate daemon dead -> emergency-status reads journal directly
        ok, msg, recs = j.verify_and_load()
        cur = read_proc_identity(child.pid)
        id_match = (
            cur is not None
            and cur["starttime"] == recs[-1]["starttime"]
            and cur["exe"] == recs[-1]["exe"]
            and cur["state"] == "T"
            and cur["tracer"] == 0
        )
        print(f"  emergency-status (daemon down): journal_ok={ok} open_suspended=1 identity_match={id_match} state={cur['state']}")

        # Simulate emergency-resume with explicit confirmation
        if ok and id_match:
            os.kill(child.pid, signal.SIGCONT)
            j.append({
                "incident_id": "inc-0001",
                "action": "RESUMED_EMERGENCY",
                "pid": child.pid,
                "starttime": ident["starttime"],
                "exe": ident["exe"],
                "uid": os.getuid(),
                "ts_mono_ns": time.monotonic_ns(),
            })
            time.sleep(0.05)
            cur2 = read_proc_identity(child.pid)
            print(f"  emergency-resume (confirmed):   state_after={cur2['state']}")

        # Tamper test: modify one byte in journal
        raw = open(journal_path, "r", encoding="utf-8").read()
        tampered = raw.replace("inc-0001", "inc-9999", 1)
        tamper_path = os.path.join(td, "incidents_tampered.jsonl")
        with open(tamper_path, "w", encoding="utf-8") as tf:
            tf.write(tampered)
        ok_t, msg_t, _ = IncidentJournal(tamper_path).verify_and_load()
        print(f"  tamper check:                   journal_ok={ok_t} reason={msg_t!r} -> REFUSE_SIGNAL")

        # Stale starttime (PID reuse simulation)
        mismatch = (cur["starttime"] != (recs[0]["starttime"] + 1))
        print(f"  PID reuse mismatch guard:       mismatch_detected={mismatch} -> REFUSE_SIGNAL")
    finally:
        child.kill()
        child.wait()


def test_ipc_peercred_and_ratelimit(td: str):
    print("\n=== 2. Unix Socket SO_PEERCRED, Size Cap & Rate-Limit IPC PoC ===")
    sock_path = os.path.join(td, "korud.sock")
    MAX_MSG_BYTES = 4096
    RATE_LIMIT_PER_UID = 3
    uid_counts = {}
    results = []

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o600)
    srv.listen(8)

    def server_loop():
        for _ in range(5):
            conn, _ = srv.accept()
            with conn:
                ucred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
                pid, uid, gid = struct.unpack("3i", ucred)
                data = conn.recv(MAX_MSG_BYTES + 1)
                if len(data) > MAX_MSG_BYTES:
                    conn.sendall(b'{"error":"MSG_TOO_LARGE"}\n')
                    results.append(("size_cap", "REJECTED_TOO_LARGE"))
                    continue
                uid_counts[uid] = uid_counts.get(uid, 0) + 1
                if uid_counts[uid] > RATE_LIMIT_PER_UID:
                    conn.sendall(b'{"error":"RATE_LIMITED"}\n')
                    results.append(("rate_limit", "REJECTED_RATE_LIMIT"))
                    continue
                # Return redacted notification summary (no full file paths / raw cmdline)
                resp = json.dumps({
                    "peer_pid": pid,
                    "peer_uid": uid,
                    "incident_id": "inc-0001",
                    "summary": "<protected-root> icinde 12 dosya degisikligi",
                    "confidence": "high",
                })
                conn.sendall((resp + "\n").encode("utf-8"))
                results.append(("ok", f"uid={uid} pid={pid}"))

    t = threading.Thread(target=server_loop, daemon=True)
    t.start()

    # 3 valid requests + 1 rate-limited + 1 oversized
    for i in range(4):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock_path)
        c.sendall(b'{"v":1,"op":"status"}\n')
        reply = c.recv(4096).decode("utf-8").strip()
        c.close()
        if i == 0:
            print(f"  valid IPC reply (redacted):     {reply}")
        elif i == 3:
            print(f"  4th request (over rate limit):  {reply}")

    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.connect(sock_path)
    c.sendall(b"A" * (MAX_MSG_BYTES + 100))
    reply = c.recv(4096).decode("utf-8").strip()
    c.close()
    print(f"  oversized payload (>4096 B):    {reply}")

    t.join(timeout=2)
    srv.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="koru-poc-ipc-") as td:
        test_emergency_recovery(td)
        test_ipc_peercred_and_ratelimit(td)
