#!/usr/bin/env bash
# KORU Phase 02 VM PoC: Btrfs subvolume, nested subvolume boundary, RO snapshot, ENOSPC, permissions.
# Safety: Operates ONLY on a loopback sparse image inside /tmp/koru-vm-poc-*.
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

IMG="$ROOT/btrfs_test.img"
MNT="$ROOT/btrfs_mnt"
mkdir -p "$MNT"
cleanup() {
    umount "$MNT" 2>/dev/null || true
    rm -f "$IMG"
}
trap cleanup EXIT

echo "=== Btrfs Subvolume & Snapshot PoC ==="
truncate -s 256M "$IMG"
mkfs.btrfs -q "$IMG"
mount -o loop "$IMG" "$MNT"

# 1. Create protected subvolume and nested subvolume
btrfs subvolume create "$MNT/home_sub" >/dev/null
btrfs subvolume create "$MNT/home_sub/nested_sub" >/dev/null
echo "parent-secret-v1" > "$MNT/home_sub/doc1.txt"
echo "nested-secret-v1" > "$MNT/home_sub/nested_sub/nested_doc.txt"

# 2. Root-only managed snapshot root (0700 root:root)
mkdir -p "$MNT/.koru_snapshots"
chmod 0700 "$MNT/.koru_snapshots"

# 3. Read-only snapshot of parent subvolume
btrfs subvolume snapshot -r "$MNT/home_sub" "$MNT/.koru_snapshots/snap_01" >/dev/null
echo "  RO snapshot created: $(btrfs property get "$MNT/.koru_snapshots/snap_01" ro)"

# Verify RO enforcement
if echo "tamper" >> "$MNT/.koru_snapshots/snap_01/doc1.txt" 2>/dev/null; then
    echo "  RO enforcement: FAILED (writable!)"
else
    echo "  RO enforcement: OK (read-only filesystem refused write)"
fi

# Verify nested subvolume boundary (Btrfs does NOT snapshot nested subvolumes!)
if [[ -f "$MNT/.koru_snapshots/snap_01/nested_sub/nested_doc.txt" ]]; then
    echo "  Nested subvolume included in snapshot: YES (unexpected)"
else
    echo "  Nested subvolume included in snapshot: NO (confirmed Btrfs boundary — empty stub dir!)"
fi

# Verify permission isolation (unprivileged user cannot access 0700 root:root dir)
echo "  Snapshot root perms: $(stat -c '%a %U:%G' "$MNT/.koru_snapshots")"

# 4. ENOSPC disk-full behavior test (fill remaining space with synthetic file)
dd if=/dev/zero of="$MNT/home_sub/filler.bin" bs=1M count=220 status=none 2>/dev/null || true
if btrfs subvolume snapshot -r "$MNT/home_sub" "$MNT/.koru_snapshots/snap_enospc" 2>/dev/null; then
    echo "  ENOSPC snapshot: succeeded (metadata space still available; free-space threshold check required!)"
    btrfs subvolume delete "$MNT/.koru_snapshots/snap_enospc" >/dev/null || true
else
    echo "  ENOSPC snapshot: FAILED cleanly with error (disk-full check required before snapshot)"
fi
rm -f "$MNT/home_sub/filler.bin"
echo "  Btrfs PoC complete."
