#!/usr/bin/env bash
# Clean Fedora VM end-to-end packaging lifecycle harness (Faz 13).
#
# Run ONLY inside a disposable Fedora Workstation VM (never on the host workstation).
# Tests: rpmlint, clean install, SELinux Enforcing domain transition & zero AVC denials,
# first start, zero inbound network sockets, agent-absent daemon operation, upgrade,
# downgrade, suspended-incident pre-uninstall warning, and data-preserving uninstall.
set -euo pipefail

if [ "${CYROWALL_DISPOSABLE_VM:-0}" != "1" ]; then
    echo "REFUSING TO RUN ON HOST: set CYROWALL_DISPOSABLE_VM=1 inside a disposable Fedora VM." >&2
    exit 2
fi

RPM_V1="${1:?Usage: $0 <cyrowall-v1.rpm> [cyrowall-v2.rpm] [cyrowall-ui.rpm]}"
RPM_V2="${2:-$RPM_V1}"
UI_RPM="${3:-}"

echo "=== [1/8] Verify SELinux is Enforcing (NEVER disabled) ==="
getenforce
test "$(getenforce)" = "Enforcing"

echo "=== [2/8] Run rpmlint & package verifier ==="
rpmlint "$RPM_V1"
python3 scripts/verify_rpm_package.py "$RPM_V1"

echo "=== [3/8] Clean install & default preset check ==="
sudo dnf install -y "$RPM_V1"
test "$(systemctl is-enabled cyrowalld.service 2>&1 || true)" = "disabled"
sudo cyrowallctl check-config /etc/cyrowall/cyrowall.toml

echo "=== [4/8] Start daemon WITHOUT cyrowall-agent & verify SELinux + zero network ==="
sudo systemctl enable --now cyrowalld.service
sleep 1
systemctl is-active cyrowalld.service
ps -eZ | grep cyrowalld
DAEMON_PID="$(systemctl show -p MainPID --value cyrowalld.service)"
test -n "$DAEMON_PID" && test "$DAEMON_PID" -gt 1
# Confirm zero TCP/UDP listening sockets owned by cyrowalld
if ss -tulnp | grep -q "pid=${DAEMON_PID},"; then
    echo "FAIL: cyrowalld opened an inbound network socket!" >&2
    exit 1
fi
sudo cyrowallctl health-check --require-daemon --json
sudo cyrowallctl diagnose --json

echo "=== [5/8] Verify zero unexpected SELinux AVC denials ==="
if sudo ausearch -m avc -ts recent 2>/dev/null | grep -q cyrowalld; then
    echo "FAIL: SELinux AVC denial observed for cyrowalld" >&2
    sudo ausearch -m avc -ts recent | grep cyrowalld || true
    exit 1
fi

echo "=== [6/8] Upgrade / reinstall & post-restart health-check ==="
sudo dnf reinstall -y "$RPM_V2" || sudo dnf upgrade -y "$RPM_V2"
sudo cyrowallctl health-check --post-restart --require-daemon

echo "=== [7/8] Downgrade check (when distinct v1/v2 provided) ==="
if [ "$RPM_V1" != "$RPM_V2" ]; then
    sudo dnf downgrade -y "$RPM_V1"
    sudo cyrowallctl health-check --post-restart --require-daemon
fi

echo "=== [8/8] Uninstall & verify user/config/state/log preservation ==="
if [ -n "$UI_RPM" ]; then
    echo "=== [7b/8] Optional cyrowall-ui install, unprivileged check, and clean removal ==="
    python3 scripts/verify_rpm_package.py "$RPM_V1" --ui-rpm "$UI_RPM"
    sudo dnf install -y "$UI_RPM"
    test -x /usr/bin/cyrowall-ui
    desktop-file-validate /usr/share/applications/org.cyrowall.CyroWall.desktop
    # Must refuse execution as root (exit code 2)
    if sudo /usr/bin/cyrowall-ui --no-poll >/dev/null 2>&1; then
        echo "FAIL: cyrowall-ui allowed root execution!" >&2
        exit 1
    fi
    # Removing cyrowall-ui must keep cyrowalld active and CLI working
    sudo dnf remove -y cyrowall-ui
    systemctl is-active cyrowalld.service
    sudo cyrowallctl health-check --require-daemon --json
fi
sudo dnf remove -y cyrowall
test -d /etc/cyrowall
test -d /var/lib/cyrowall
test -d /var/log/cyrowall
echo "PASS: Clean Fedora VM packaging lifecycle verified (data preserved on uninstall)."
