#!/usr/bin/env bash
# KORU Phase 02 VM PoC: cgroup v2 cgroup.freeze vs SIGSTOP against same-UID SIGCONT & fan-out (ADR-010)
# Safety: Runs ONLY synthetic child processes inside /tmp/koru-vm-poc-* and a dedicated temporary cgroup.
set -euo pipefail

ROOT="${1:-}"
if [[ -z "$ROOT" || "$ROOT" != /tmp/koru-vm-poc-* || "$ROOT" == *..* ]]; then
    echo "SAFETY REFUSAL: pass a canonical /tmp/koru-vm-poc-* directory" >&2
    exit 2
fi
if [[ "$EUID" -ne 0 ]]; then
    echo "Requires root inside disposable Fedora VM." >&2
    exit 1
fi

CG="/sys/fs/cgroup/koru_poc_freeze_test"
mkdir -p "$CG"
cleanup() {
    echo 0 > "$CG/cgroup.freeze" 2>/dev/null || true
    for p in $(cat "$CG/cgroup.procs" 2>/dev/null || true); do
        kill -9 "$p" 2>/dev/null || true
    done
    sleep 0.1
    rmdir "$CG" 2>/dev/null || true
}
trap cleanup EXIT

echo "=== cgroup v2 cgroup.freeze vs Same-UID SIGCONT & Multi-Process Fan-Out ==="
OUTFILE="$ROOT/cg_writes.log"
: > "$OUTFILE"

# Spawn 2 synthetic workers inside the test cgroup as unprivileged user (nobody / UID 65534)
su -s /bin/bash nobody -c "
  for i in \$(seq 1 200); do echo w1 >> '$OUTFILE'; sleep 0.005; done
" &
P1=$!
su -s /bin/bash nobody -c "
  for i in \$(seq 1 200); do echo w2 >> '$OUTFILE'; sleep 0.005; done
" &
P2=$!
echo "$P1" > "$CG/cgroup.procs"
echo "$P2" > "$CG/cgroup.procs"
sleep 0.05

# Freeze cgroup
echo 1 > "$CG/cgroup.freeze"
sleep 0.05
LINES_FROZEN=$(wc -l < "$OUTFILE")
FROZEN_STATE=$(grep '^frozen ' "$CG/cgroup.events" || true)

# Attempt same-UID SIGCONT from outside the cgroup
su -s /bin/bash nobody -c "kill -CONT $P1 $P2" 2>/dev/null || true
sleep 0.08
LINES_AFTER_SIGCONT=$(wc -l < "$OUTFILE")

echo "  cgroup.events: $FROZEN_STATE"
echo "  lines_at_freeze=$LINES_FROZEN lines_80ms_after_same_uid_SIGCONT=$LINES_AFTER_SIGCONT"
if [[ "$LINES_AFTER_SIGCONT" -eq "$LINES_FROZEN" ]]; then
    echo "  Result: cgroup.freeze BLOCKED same-UID SIGCONT AND froze all workers in cgroup!"
else
    echo "  Result: UNEXPECTED writes continued ($LINES_FROZEN -> $LINES_AFTER_SIGCONT)"
fi

# Unfreeze cleanly
echo 0 > "$CG/cgroup.freeze"
kill -9 "$P1" "$P2" 2>/dev/null || true
wait "$P1" "$P2" 2>/dev/null || true
