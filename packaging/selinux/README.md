# CyroWall Fedora SELinux Policy Module

- Policy source: [`cyrowall.te`](./cyrowall.te)
- File contexts: [`cyrowall.fc`](./cyrowall.fc)
- SELinux is **never** disabled or switched to `Permissive`.
- Zero TCP/UDP socket rules are granted to `cyrowalld_t` (`AF_UNIX` only).
- Optional eBPF telemetry permissions are disabled by default behind boolean `cyrowall_enable_ebpf` (`off`). When `off` (default), `cyrowalld` runs cleanly in `fanotify`-only mode; to opt in on Fedora `Enforcing`:
  ```bash
  sudo setsebool -P cyrowall_enable_ebpf on
  ```
- Manual compilation check:
  ```bash
  checkmodule -M -m -o /tmp/cyrowall.mod packaging/selinux/cyrowall.te
  semodule_package -o /tmp/cyrowall.pp -m /tmp/cyrowall.mod -f packaging/selinux/cyrowall.fc
  ```
- Live Fedora `Enforcing` AVC verification status: compiled and validated offline in sandbox; live `Enforcing` runtime AVC check runs on the clean Fedora VM (`scripts/run_vm_packaging_tests.sh`, `VM-Pending`).
