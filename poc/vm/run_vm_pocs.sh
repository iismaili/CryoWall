#!/usr/bin/env bash
# KORU Phase 02 — Single-command Disposable Fedora VM PoC & Benchmark Runner
# Usage (inside a disposable Fedora Workstation VM):
#   sudo ./02-TEKNIK-FIZIBILITE/poc/vm/run_vm_pocs.sh
#
# Guardrails:
# - Never disables SELinux, Secure Boot, or kernel lockdown.
# - Operates strictly inside mktemp -d /tmp/koru-vm-poc-XXXXXX.
# - Writes a compact report to ./02-TEKNIK-FIZIBILITE/poc/vm/vm_poc_report.txt.
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "Please run with sudo inside a DISPOSABLE Fedora VM." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPORT="$SCRIPT_DIR/vm_poc_report.txt"
WORK="$(mktemp -d /tmp/koru-vm-poc-XXXXXX)"
MOUNT_IMG="$WORK/ext4_test.img"
MOUNT_DIR="$WORK/ext4_mnt"
mkdir -p "$MOUNT_DIR"

cleanup() {
    umount "$MOUNT_DIR" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

{
    echo "=== KORU Phase 02 Fedora VM PoC Report ==="
    echo "Date: $(date -Is)"
    echo "OS: $(grep PRETTY_NAME /etc/os-release || true)"
    echo "Kernel: $(uname -a)"
    echo "CPU: $(nproc) vCPU ($(grep -m1 'model name' /proc/cpuinfo || true))"
    echo "RAM: $(free -h | awk '/Mem:/ {print $2}')"
    echo "SELinux: $(getenforce 2>/dev/null || echo unknown)"
    echo "Secure Boot: $(mokutil --sb-state 2>/dev/null || echo unavailable)"
    echo "Lockdown: $(cat /sys/kernel/security/lockdown 2>/dev/null || echo unavailable)"
    echo "BTF: $(ls -lh /sys/kernel/btf/vmlinux 2>&1 || true)"
    echo ""

    echo "--- Kernel Config Check ---"
    CFG="/boot/config-$(uname -r)"
    if [[ -r "$CFG" ]]; then
        grep -E '^(CONFIG_FANOTIFY|CONFIG_FANOTIFY_ACCESS_PERMISSIONS|CONFIG_BPF_SYSCALL|CONFIG_DEBUG_INFO_BTF|CONFIG_CGROUP_FREEZER)=' "$CFG" || true
    else
        echo "Kernel config not readable at $CFG"
    fi
    echo ""

    echo "--- 1. Dedicated ext4 loopback mount for privileged fanotify tests ---"
    truncate -s 64M "$MOUNT_IMG"
    mkfs.ext4 -q "$MOUNT_IMG"
    mount -o loop "$MOUNT_IMG" "$MOUNT_DIR"
    gcc -O2 -Wall -Wextra -pthread -o "$WORK/poc_fanotify_priv" "$SCRIPT_DIR/poc_fanotify_priv.c"
    "$WORK/poc_fanotify_priv" "$MOUNT_DIR"
    echo ""

    echo "--- 2. Btrfs Subvolume & Snapshot PoC ---"
    bash "$SCRIPT_DIR/poc_btrfs_snapshot.sh" "$WORK"
    echo ""

    echo "--- 3. cgroup v2 cgroup.freeze vs SIGSTOP PoC ---"
    bash "$SCRIPT_DIR/poc_cgroup_freeze.sh" "$WORK"
    echo ""

    echo "--- 4. eBPF CO-RE Compile & Verifier Load Check ---"
    if command -v bpftool >/dev/null && command -v clang >/dev/null; then
        bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$WORK/vmlinux.h"
        clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I"$WORK" \
            -c "$SCRIPT_DIR/poc_ebpf_core.bpf.c" -o "$WORK/poc_ebpf_core.bpf.o"
        echo "  clang CO-RE build: OK ($(stat -c%s "$WORK/poc_ebpf_core.bpf.o") bytes)"
        if bpftool prog loadall "$WORK/poc_ebpf_core.bpf.o" /sys/fs/bpf/koru_poc_test 2>&1; then
            echo "  bpftool prog loadall (under current SELinux/lockdown): OK"
            rm -rf /sys/fs/bpf/koru_poc_test
        else
            echo "  bpftool prog loadall: FAILED (expected if lockdown=confidentiality or missing CAP_BPF)"
        fi
    else
        echo "  SKIPPED: install clang + bpftool + libbpf-devel (sudo dnf install clang bpftool libbpf-devel)"
    fi
    echo ""

    echo "--- 5. Sandbox PoCs Re-run on VM ---"
    gcc -O2 -Wall -Wextra -o "$WORK/poc_fanotify_unpriv" "$POC_DIR/poc_fanotify_unpriv.c"
    "$WORK/poc_fanotify_unpriv"
    gcc -O2 -Wall -Wextra -o "$WORK/poc_pidfd_stop" "$POC_DIR/poc_pidfd_stop.c"
    "$WORK/poc_pidfd_stop"
    python3 "$POC_DIR/poc_attribution_bench.py"
    python3 "$POC_DIR/poc_emergency_and_ipc.py"
} | tee "$REPORT"

echo "Report saved to: $REPORT"
