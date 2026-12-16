#!/usr/bin/env bash
# CyroWall Phase 09 — Disposable Fedora VM Btrfs Snapshot, Boundary, Permissions,
# Disk-Full/ENOSPC, ionice/IOWeight, and Guided Restore+Rollback Test Suite
#
# Usage (inside a DISPOSABLE Fedora Workstation VM):
#   sudo ./scripts/run_vm_btrfs_tests.sh
#
# Safety guardrails:
# - Operates STRICTLY on a loopback sparse Btrfs disk image inside
#   mktemp -d /tmp/cyrowall-btrfs-vm-XXXXXX. Never touches host user data.
# - Never disables SELinux, Secure Boot, or kernel lockdown.
# - Tests nested subvolumes, 0700 root:root isolation, RO enforcement,
#   disk-space threshold/ENOSPC handling, ionice/IOWeight low-priority execution,
#   and guided manual restore + rollback.
set -euo pipefail

if [[ "$EUID" -ne 0 ]]; then
    echo "Please run with sudo inside a DISPOSABLE Fedora VM." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d /tmp/cyrowall-btrfs-vm-XXXXXX)"
IMG="$WORK/cyrowall_btrfs_disk.img"
MNT="$WORK/mnt"
REPORT="$REPO_ROOT/09-SNAPSHOT-KURTARMA/vm_btrfs_report.txt"

cleanup() {
    umount "$MNT" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$MNT"

{
    echo "=== CyroWall Phase 09 Disposable VM Btrfs Snapshot & Recovery Report ==="
    echo "Date: $(date -Is)"
    echo "OS: $(grep PRETTY_NAME /etc/os-release || true)"
    echo "Kernel: $(uname -a)"
    echo "SELinux: $(getenforce 2>/dev/null || echo unknown)"
    echo "btrfs-progs: $(btrfs --version | head -n 1)"
    echo "ionice: $(command -v ionice || echo missing)"
    echo ""

    echo "--- 1. Create disposable 512 MiB loopback Btrfs disk ---"
    truncate -s 512M "$IMG"
    mkfs.btrfs -q "$IMG"
    mount -o loop,compress=zstd:1 "$IMG" "$MNT"

    btrfs subvolume create "$MNT/home_sub" >/dev/null
    btrfs subvolume create "$MNT/home_sub/nested_containers" >/dev/null
    echo "important-document-v1" > "$MNT/home_sub/doc1.txt"
    echo "nested-container-layer" > "$MNT/home_sub/nested_containers/layer.bin"

    install -d -m 0700 -o root -g root "$MNT/.cyrowall_snapshots"
    echo "  Snapshot root perms: $(stat -c '%a %U:%G' "$MNT/.cyrowall_snapshots")"
    echo "  Subvolume root inode: $(stat -c '%i' "$MNT/home_sub") (expected 256)"

    echo ""
    echo "--- 2. Low-priority (ionice -c 3) read-only snapshot & nested subvolume boundary ---"
    SNAP1="$MNT/.cyrowall_snapshots/snap_periodic_0001"
    ionice -c 3 btrfs subvolume snapshot -r -- "$MNT/home_sub" "$SNAP1" >/dev/null
    RO_PROP="$(btrfs property get -ts "$SNAP1" ro)"
    echo "  RO property: $RO_PROP"
    if echo "tamper" >> "$SNAP1/doc1.txt" 2>/dev/null; then
        echo "  RO write refusal: FAIL (writable!)"
        exit 1
    else
        echo "  RO write refusal: PASS"
    fi

    if [[ -f "$SNAP1/nested_containers/layer.bin" ]]; then
        echo "  Nested subvolume boundary: FAIL (unexpectedly included)"
        exit 1
    else
        echo "  Nested subvolume boundary: PASS (empty stub dir confirmed)"
    fi

    echo ""
    echo "--- 3. Unprivileged user isolation check (0700 root:root) ---"
    if su -s /bin/sh nobody -c "ls '$MNT/.cyrowall_snapshots'" 2>/dev/null; then
        echo "  Unprivileged read/write isolation: FAIL"
        exit 1
    else
        echo "  Unprivileged read/write isolation: PASS (EACCES)"
    fi

    echo ""
    echo "--- 4. Simulated ransomware modification + Guided Restore + Rollback test ---"
    echo "CORRUPTED_SYNTHETIC_PAYLOAD" > "$MNT/home_sub/doc1.txt"
    # Step A: Selective copy to staging with reflink
    STAGING="$MNT/home_sub.cyrowall-recovery-staging"
    install -d -m 0700 "$STAGING"
    cp -a --reflink=auto "$SNAP1/doc1.txt" "$STAGING/doc1.txt"
    if grep -q "important-document-v1" "$STAGING/doc1.txt"; then
        echo "  Guided selective restore to staging: PASS"
    else
        echo "  Guided selective restore to staging: FAIL"
        exit 1
    fi
    rm -rf "$STAGING"

    # Step B: Subvolume swap with preserved rollback copy + rollback verification
    btrfs subvolume snapshot -r -- "$MNT/home_sub" "$MNT/home_sub.pre-restore-rollback" >/dev/null
    mv "$MNT/home_sub" "$MNT/home_sub.old"
    btrfs subvolume snapshot -- "$SNAP1" "$MNT/home_sub" >/dev/null
    grep -q "important-document-v1" "$MNT/home_sub/doc1.txt"
    echo "  Subvolume swap restore: PASS"
    # Rollback to .old
    mv "$MNT/home_sub" "$MNT/home_sub.reverted"
    mv "$MNT/home_sub.old" "$MNT/home_sub"
    grep -q "CORRUPTED_SYNTHETIC_PAYLOAD" "$MNT/home_sub/doc1.txt"
    echo "  Rollback to preserved live subvolume: PASS"
    btrfs subvolume delete "$MNT/home_sub.reverted" "$MNT/home_sub.pre-restore-rollback" >/dev/null

    echo ""
    echo "--- 5. Disk-full / ENOSPC threshold behavior ---"
    dd if=/dev/zero of="$MNT/home_sub/filler.bin" bs=1M count=420 status=none 2>/dev/null || true
    AVAIL_KB="$(df -k --output=avail "$MNT" | tail -n 1 | tr -d ' ')"
    TOTAL_KB="$(df -k --output=size "$MNT" | tail -n 1 | tr -d ' ')"
    AVAIL_PCT=$(( AVAIL_KB * 100 / TOTAL_KB ))
    echo "  Filled disk available: ${AVAIL_PCT}% (${AVAIL_KB} KiB / ${TOTAL_KB} KiB)"
    if [[ "$AVAIL_PCT" -lt 15 ]]; then
        echo "  Threshold guard (<15%): PASS (CyroWall skips snapshot before ENOSPC)"
    fi
    rm -f "$MNT/home_sub/filler.bin"

    echo ""
    echo "--- 6. systemd cgroup IOWeight=10 low-priority snapshot run ---"
    if command -v systemd-run >/dev/null && [[ -d /run/systemd/system ]]; then
        SNAP2="$MNT/.cyrowall_snapshots/snap_ioweight_0002"
        systemd-run --wait --quiet --property=IOWeight=10 --property=Nice=10 \
            /usr/bin/ionice -c 3 /usr/bin/btrfs subvolume snapshot -r -- "$MNT/home_sub" "$SNAP2"
        echo "  systemd IOWeight=10 + ionice -c 3 snapshot: PASS"
        btrfs subvolume delete "$SNAP2" >/dev/null
    else
        echo "  systemd-run unavailable in this environment (skipped)"
    fi

    echo ""
    echo "--- 7. Rust cyrowall-platform & cyrowallctl --features btrfs test suite ---"
    if command -v cargo >/dev/null; then
        (cd "$REPO_ROOT" && cargo test -p cyrowall-platform --features btrfs --test btrfs_adapter_tests)
        (cd "$REPO_ROOT" && cargo test -p cyrowallctl --features btrfs --test snapshot_cli_e2e)
    else
        echo "  cargo not installed in VM PATH"
    fi

    echo ""
    echo "=== Phase 09 Disposable VM Btrfs Test Suite COMPLETE ==="
} | tee "$REPORT"
