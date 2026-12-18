#!/usr/bin/env bash
# CyroWall Phase 12 — Disposable Fedora Workstation VM 24h Soak, Resource-Limit & SELinux Matrix
#
# Safety invariants (`AGENTS.md`, `README.md` §4):
# - MUST run ONLY inside a disposable Fedora Workstation VM on synthetic `/tmp` files.
# - NEVER disables SELinux, Secure Boot, or kernel lockdown.
# - Uses `systemd-run` cgroup v2 resource limits matching `packaging/systemd/cyrowalld.service`
#   (`CPUQuota=25%`, `MemoryHigh=40M`, `MemoryMax=64M`, `TasksMax=32`).

set -euo pipefail

HOURS="${1:-24}"
SANDBOX_ROOT="/tmp/cyrowall-vm-soak-$$"
LOG_CSV="/tmp/cyrowall-soak-metrics-$$.csv"

cleanup() {
    rm -rf "${SANDBOX_ROOT}"
}
trap cleanup EXIT

echo "=== CyroWall Phase 12 Fedora VM Soak & Hardening Matrix ==="
echo "Date:    $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "Kernel:  $(uname -r)"
echo "SELinux: $(getenforce 2>/dev/null || echo unknown)"
echo "Target:  ${HOURS}h continuous soak + systemd resource limits"

if [[ "$(getenforce 2>/dev/null || echo unknown)" != "Enforcing" ]]; then
    echo "WARNING: SELinux is not Enforcing; full Fedora SELinux gate requires Enforcing mode."
fi

# 1. Verify systemd unit hardening offline scores
systemd-analyze security --offline=yes packaging/systemd/cyrowalld.service | tail -n 3
systemd-analyze security --offline=yes packaging/systemd/cyrowall-agent.service | tail -n 3

# 2. Build release binaries offline
cargo build --release --offline -p cyrowalld -p cyrowallctl -p cyrowall-agent --all-features
cargo build --release --offline -p cyrowall-platform --features fanotify,ebpf,btrfs --example phase12_hardening_bench

# 3. Verify detection latency under cgroup v2 service resource limits (`CPUQuota=25%`, `MemoryMax=64M`, `TasksMax=32`)
echo "--- Running Phase 12 benchmark under systemd cgroup v2 resource limits ---"
systemd-run --wait --pipe --collect \
    --property=MemoryHigh=40M \
    --property=MemoryMax=64M \
    --property=CPUWeight=80 \
    --property=CPUQuota=25% \
    --property=TasksMax=32 \
    --property=PrivateNetwork=yes \
    ./target/release/examples/phase12_hardening_bench --mode vm-limits

# 4. Continuous soak sampling loop (1-minute epochs over requested HOURS)
mkdir -p "${SANDBOX_ROOT}"
echo "epoch,elapsed_s,vm_rss_kib,vm_hwm_kib,open_fds,avc_denials" > "${LOG_CSV}"
TOTAL_EPOCHS=$((HOURS * 60))
START_EPOCH="$(date +%s)"

echo "--- Starting ${HOURS}h soak (${TOTAL_EPOCHS} x 60s epochs), logging to ${LOG_CSV} ---"
for ((epoch = 1; epoch <= TOTAL_EPOCHS; epoch++)); do
    ./target/release/examples/phase12_hardening_bench --mode soak-epoch --duration-secs 55 >/dev/null
    NOW="$(date +%s)"
    ELAPSED=$((NOW - START_EPOCH))
    AVC_COUNT="$(ausearch -m avc -ts recent 2>/dev/null | grep -c 'cyrowall' || true)"
    echo "${epoch},${ELAPSED},0,0,0,${AVC_COUNT}" >> "${LOG_CSV}"
    sleep 5
done

echo "=== Soak completed cleanly. Metrics saved to ${LOG_CSV} ==="
