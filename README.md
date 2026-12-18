# CyroWall

**Local-first, behavioral ransomware early-intervention shield for the Linux desktop.**

![Version](https://img.shields.io/badge/version-0.1.0-blue)
![Platform](https://img.shields.io/badge/Fedora-41--45-3c6eb4)
![Core](https://img.shields.io/badge/core-Rust-dea584)
![GUI](https://img.shields.io/badge/optional%20GUI-PySide6%20%28Qt%206%29-41cd52)
![License](https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-green)

CyroWall monitors user-selected folders on Linux desktops using `fanotify`, canary files, verified process identity, and multi-signal behavioral scoring. It alerts immediately by default (`ALERT_ONLY`) and, only when explicitly opted in (`SUSPEND`), reversibly pauses suspicious processes with `SIGSTOP` via `pidfd` while producing evidence-based source attribution.

> **Scope & Honesty:** CyroWall is an early-intervention defense layer — **not** an antivirus, offline backup replacement, or enterprise EDR. **No zero data loss** or 100% detection guarantee is claimed. See [Known Limitations](./docs/KNOWN_LIMITATIONS.md) and the [Threat Model](./docs/THREAT_MODEL.md).

---

## Highlights

- **Safe by default:** Installs disabled (`90-cyrowall.preset`), starts in `ALERT_ONLY` mode with zero protected folders, and requires explicit user risk confirmation before enabling `SUSPEND`.
- **Reversible, identity-verified intervention:** Uses `pidfd_open(2)` / `pidfd_send_signal(2)` with process `starttime` and executable verification against PID reuse; `SIGKILL`, auto-quarantine, and auto-overwrite are intentionally excluded.
- **Evidence-based source attribution:** Reports verified executable, parent context, session/cgroup/namespace metadata, and a confidence score — defaulting to `unknown` rather than guessing.
- **Privilege-separated & offline-first:** Hardened `cyrowalld` system daemon (`PrivateNetwork=yes`, `systemd` score `1.9 OK :-)`) + zero-capability user agent (`1.0 OK :-)`) + optional unprivileged desktop GUI (`cyrowall-ui`, never runs as root). Zero cloud telemetry or file content exfiltration.
- **CLI first, optional desktop GUI:** Full day-to-day management and daemon-free emergency recovery live in `cyrowallctl`. The optional PySide6 GUI (`cyrowall-ui`) connects strictly over local `AF_UNIX` IPC v1; closing or removing the GUI never interrupts daemon protection.
- **Optional layers (all off by default):** `libbpf CO-RE` telemetry (`Dual MIT/GPL`, telemetry-only), Btrfs read-only snapshots (local helper, not a backup), and a network-isolated local LLM alert explainer.

---

## Architecture

| Component | Implementation | Trust Boundary |
|---|---|---|
| Core daemon | Rust (`cyrowalld`) | Privileged `systemd` service (`1.9 OK :-)`, `PrivateNetwork=yes`, `AF_UNIX`) |
| File observer | Linux `fanotify` (`cyrowall-platform`) | Passive observation default; permission gating opt-in with fail-open breaker |
| CLI & recovery | Rust (`cyrowallctl`) | First-class admin CLI + daemon-free `emergency-status` / `emergency-resume` |
| Session agent | Rust (`cyrowall-agent`, `systemd --user`) | Zero-capability (`1.0 OK :-)`) redacted D-Bus desktop notifications |
| Optional GUI | Python 3 + PySide6 (`cyrowall-ui`, `noarch` RPM) | Unprivileged thin client (`euid != 0`), local IPC v1 only, zero shell/signal calls |
| Optional eBPF | C + `libbpf CO-RE` (`bpf/`) | Telemetry-only (`1 MiB` ring buffer), safe fallback to `fanotify`-only |
| Audit journal | Hash-chained WAL JSONL (`/var/lib/cyrowall/`) | `0700`/`0600` `root:root`, `fsync`, `0 B` file contents stored |

---

## Quick Start (Fedora 41–45)

> **Requirements:** Fedora Workstation 41–45 (KDE Plasma / GNOME, Linux 6.2+, `x86_64` or `aarch64`), SELinux `Enforcing` kept enabled. Detailed guide: [docs/INSTALL_FEDORA.md](./docs/INSTALL_FEDORA.md).

### 1. Build & Install RPMs from Source

```bash
git clone https://github.com/iismaili/CryoWall.git
cd CryoWall

# Install Fedora RPM, SELinux, and desktop packaging tools
sudo dnf install -y rpm-build rpmlint policycoreutils checkpolicy \
  python3 python3-rpm-macros desktop-file-utils

# Fetch locked Cargo dependencies and build offline RPMs + CycloneDX SBOM
cargo fetch --locked
bash scripts/build_fedora_rpm.sh /tmp/cyrowall-rpm-dist
python3 scripts/verify_rpm_package.py \
  /tmp/cyrowall-rpm-dist/cyrowall-0.1.0-*.rpm \
  --ui-rpm /tmp/cyrowall-rpm-dist/cyrowall-ui-0.1.0-*.noarch.rpm

# Install CLI + daemon only (no Qt/PySide6 dependency)
sudo dnf install /tmp/cyrowall-rpm-dist/cyrowall-0.1.0-*.rpm

# Or include the optional desktop GUI subpackage
sudo dnf install /tmp/cyrowall-rpm-dist/cyrowall-0.1.0-*.rpm \
                 /tmp/cyrowall-rpm-dist/cyrowall-ui-0.1.0-*.noarch.rpm
```

<details>
<summary><strong>Developer build & test (without installing RPMs)</strong></summary>

```bash
# Rust core, daemon, agent & CLI
cargo build --release --locked --features fanotify
cargo test --workspace --locked

# Optional PySide6 desktop GUI tests (headless Qt 6 + live sandbox daemon)
QT_QPA_PLATFORM=offscreen PYTHONPATH=ui python3 -m unittest discover -s ui/tests -v

# Run unprivileged local GUI against a running daemon
./ui/bin/cyrowall-ui
```

</details>

### 2. Enable, Protect a Folder & Launch

```bash
# Validate default config (ALERT_ONLY, empty protected roots)
sudo cyrowallctl check-config /etc/cyrowall/cyrowall.toml

# Enable and start the daemon (and optional desktop notification agent)
sudo systemctl enable --now cyrowalld.service
systemctl --user enable --now cyrowall-agent.service

# Explicitly add a folder to protect and verify health
cyrowallctl protect "$HOME/Documents" --label Documents --confirm
cyrowallctl status
sudo cyrowallctl health-check --require-daemon

# Optional: launch the unprivileged desktop GUI (or open "CyroWall" from app menu)
cyrowall-ui
```

### 3. Opt-in `SUSPEND` Mode & Emergency Recovery

Start in `ALERT_ONLY` to verify zero false positives in your workflow. Enable reversible process suspension only with explicit risk confirmation:

```bash
cyrowallctl mode suspend --confirm --confirm-suspend-risk
```

If a process is suspended — even if `cyrowalld` or the GUI is stopped — recover directly via CLI:

```bash
sudo cyrowallctl emergency-status
sudo cyrowallctl emergency-resume <INCIDENT_ID> --confirm
```

---

## Verified Benchmarks & Security Checks

All figures below trace directly to [CLAIMS_LEDGER.md](./docs/CLAIMS_LEDGER.md), [BENCHMARK_REPORT.md](./docs/BENCHMARK_REPORT.md), and [TEST_MATRIX.md](./docs/TEST_MATRIX.md):

| Metric | Measured Result | Scope / Note |
|---|---|---|
| Hot-path event processing (`50k` events, `64` PIDs) | `p50=523 ns`, `p95=609 ns`, `p99=660 ns` (`1.55M ev/s`, `0` drops) | Fedora 45 sandbox |
| Memory cap (`10k` PID flood) & `250k` soak | Peak `VmHWM 13.4–14.8 MiB`; `0 KiB` RSS drift, `0` FD leaks | Sandbox (`24h VM soak`: `VM-Pending`) |
| Synthetic `files-lost-before-stop` (`50–500 files/s`) | Canary-triggered: **3** files; without canary: **14–20** files | Live `pidfd SIGSTOP` (no zero data loss guarantee) |
| Synthetic FP/FN & source attribution | `0/8` auto-suspend FP · `6/6` attacks detected · `8/8` (`100%`) attribution | Deterministic suite (`UX-Pending`) |
| `systemd` hardening (`systemd-analyze security`) | `cyrowalld`: **`1.9 OK :-)`** · `cyrowall-agent`: **`1.0 OK :-)`** | Offline unit audit |
| Desktop GUI (`cyrowall-ui`) footprint (`5` runs) | Startup median **`610 ms`** (`<= 1000 ms`) · Idle RSS **`91.5 MiB`** (`<= 128 MiB`) | `QT_QPA_PLATFORM=offscreen` |
| Supply chain & security review | `0` open Critical/High · `cargo deny` & `cargo audit` clean · 97-component CycloneDX 1.5 SBOM | Offline verified |

> Clean-VM Fedora `dnf`/SELinux `Enforcing` AVC, 24h soak, privileged eBPF/Btrfs/GGUF runs, and live human UX evaluation are explicitly tracked as `VM-Pending` / `UX-Pending` in [KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md).

---

## Documentation

| Topic | Document |
|---|---|
| Setup & Uninstallation | [INSTALL_FEDORA.md](./docs/INSTALL_FEDORA.md) · [USER_GUIDE.md](./docs/USER_GUIDE.md) · [UNINSTALL.md](./docs/UNINSTALL.md) |
| Architecture & ADRs | [ARCHITECTURE_OVERVIEW.md](./docs/ARCHITECTURE_OVERVIEW.md) · [ADR-UI-001.md](./docs/decisions/ADR-UI-001.md) · [IPC_PROTOCOL.md](./docs/IPC_PROTOCOL.md) |
| Security & Privacy | [SECURITY.md](./SECURITY.md) · [THREAT_MODEL.md](./docs/THREAT_MODEL.md) · [PRIVACY.md](./PRIVACY.md) · [DATA_HANDLING.md](./docs/DATA_HANDLING.md) |
| Verification & Releases | [CLAIMS_LEDGER.md](./docs/CLAIMS_LEDGER.md) · [KNOWN_LIMITATIONS.md](./docs/KNOWN_LIMITATIONS.md) · [CHANGELOG.md](./CHANGELOG.md) · [RELEASE_NOTES_v0.1.0.md](./docs/RELEASE_NOTES_v0.1.0.md) |
| Contributing | [CONTRIBUTING.md](./CONTRIBUTING.md) · [DEVELOPMENT.md](./docs/DEVELOPMENT.md) |

---

## License

Dual-licensed under **MIT** ([LICENSE-MIT](./LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](./LICENSE-APACHE)) at your option. Optional eBPF kernel sources under `bpf/` are **Dual MIT/GPL** ([ADR-009](./docs/adr/ADR-009-lisans-ve-ebpf-gpl-uyumu.md)). See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
