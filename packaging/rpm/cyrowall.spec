# CyroWall Fedora RPM Spec (Faz 13, ADR-015)
#
# Build modes:
# - Default (offline/vendored or local workspace tarball): compiles from source with
#   `cargo build --release --offline --locked --features fanotify`.
# - Prebuilt staging (`--with prebuilt`): installs binaries, SELinux `.pp`, and CycloneDX SBOM
#   prepared offline by `scripts/build_fedora_rpm.sh` (zero build-time network access).
#
# Security & lifecycle invariants (`README.md` §4, `docs/DATA_HANDLING.md`):
# - Default configuration is strictly `ALERT_ONLY` with empty `protected_roots`.
# - Service is disabled by default via systemd preset (`90-cyrowall.preset`) for explicit opt-in.
# - SELinux, Secure Boot, and kernel lockdown are NEVER disabled.
# - Zero self-updater, zero inbound network listener (`PrivateNetwork=yes`, `AF_UNIX` only).
# - Pre-upgrade and pre-uninstall warn loudly if any CyroWall-suspended incident is open.
# - Uninstall NEVER deletes `/etc/cyrowall`, `/var/lib/cyrowall`, `/var/log/cyrowall`,
#   user documents, or `/.cyrowall-snapshots` automatically.

%bcond_with prebuilt
%global debug_package %{nil}

Name:           cyrowall
Version:        0.1.0
Release:        1%{?dist}
Summary:        Local desktop ransomware early-response daemon and CLI for Fedora

License:        MIT OR Apache-2.0
URL:            https://github.com/cyrowall/cyrowall
Source0:        %{name}-%{version}.tar.gz

ExclusiveArch:  x86_64 aarch64

BuildRequires:  systemd-rpm-macros
BuildRequires:  policycoreutils
BuildRequires:  checkpolicy
BuildRequires:  python3-rpm-macros
BuildRequires:  desktop-file-utils
%if %{without prebuilt}
BuildRequires:  cargo
BuildRequires:  rust >= 1.100
%endif

Requires:       systemd
Requires:       polkit
Requires:       dbus-common
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
Recommends:     policycoreutils-python-utils
Recommends:     btrfs-progs

%description
CyroWall is a local-only, privacy-preserving ransomware early-response daemon
for Fedora Linux desktops. It monitors only user-selected directories using
Linux fanotify, starts in safe ALERT_ONLY mode by default, performs verified
reversible process suspension only after explicit opt-in, exposes zero inbound
network listeners, includes no self-updater, and never disables SELinux or
Secure Boot.

%package ui
Summary:        Optional unprivileged PySide6 desktop GUI thin client for CyroWall
BuildArch:      noarch
Requires:       %{name} = %{version}-%{release}
Requires:       python3-pyside6
Requires:       hicolor-icon-theme

%description ui
Optional unprivileged Qt 6 / PySide6 desktop GUI thin client for CyroWall.
It runs strictly as a regular user (never root), communicates solely with the
local cyrowalld daemon over Unix socket IPC v1, opens zero network sockets,
and never issues shell commands or OS process signals directly. Installing or
removing cyrowall-ui does not affect CLI-only cyrowall or cyrowalld protection.

%prep
%setup -q -n %{name}-%{version}

%build
%if %{without prebuilt}
export CARGO_NET_OFFLINE=true
cargo build --release --offline --locked --features fanotify \
    -p cyrowalld -p cyrowallctl -p cyrowall-agent
%endif

# Compile Fedora SELinux Type Enforcement module (never disables SELinux)
checkmodule -M -m -o packaging/selinux/cyrowall.mod packaging/selinux/cyrowall.te
semodule_package -o packaging/selinux/cyrowall.pp \
    -m packaging/selinux/cyrowall.mod \
    -f packaging/selinux/cyrowall.fc

# Generate deterministic CycloneDX 1.5 SBOM bound to Cargo.lock
python3 scripts/generate_sbom.py \
    --repo-root . \
    --output packaging/sbom/cyrowall-%{version}-sbom.cdx.json

%install
# Binaries (daemon in libexec, CLI & unprivileged user-session agent in bin)
install -Dpm 0755 target/release/cyrowalld %{buildroot}%{_libexecdir}/cyrowalld
install -Dpm 0755 target/release/cyrowallctl %{buildroot}%{_bindir}/cyrowallctl
install -Dpm 0755 target/release/cyrowall-agent %{buildroot}%{_bindir}/cyrowall-agent

# Least-privilege config, state, and log directories
install -dm 0700 %{buildroot}%{_sysconfdir}/cyrowall
install -Dpm 0600 packaging/config/cyrowall.toml %{buildroot}%{_sysconfdir}/cyrowall/cyrowall.toml
install -dm 0700 %{buildroot}%{_sharedstatedir}/cyrowall
install -dm 0700 %{buildroot}%{_sharedstatedir}/cyrowall/incidents
install -dm 0700 %{buildroot}%{_sharedstatedir}/cyrowall/canary
install -dm 0700 %{buildroot}%{_localstatedir}/log/cyrowall

# Hardened systemd system & user-session units, preset, drop-in example, and tmpfiles
install -Dpm 0644 packaging/systemd/cyrowalld.service %{buildroot}%{_unitdir}/cyrowalld.service
install -Dpm 0644 packaging/systemd/cyrowall-agent.service %{buildroot}%{_userunitdir}/cyrowall-agent.service
install -Dpm 0644 packaging/systemd/90-cyrowall.preset %{buildroot}%{_presetdir}/90-cyrowall.preset
install -Dpm 0644 packaging/systemd/cyrowalld-no-ebpf.conf.example \
    %{buildroot}%{_datadir}/cyrowall/examples/10-no-ebpf.conf
install -Dpm 0644 packaging/tmpfiles/cyrowall.conf %{buildroot}%{_tmpfilesdir}/cyrowall.conf

# Polkit action policy and deny-by-default system D-Bus namespace protection
install -Dpm 0644 packaging/polkit/org.cyrowall.policy \
    %{buildroot}%{_datadir}/polkit-1/actions/org.cyrowall.policy
install -Dpm 0644 packaging/dbus/org.cyrowall.conf \
    %{buildroot}%{_datadir}/dbus-1/system.d/org.cyrowall.conf

# Compiled SELinux policy package (.pp) and source reference
install -Dpm 0644 packaging/selinux/cyrowall.pp \
    %{buildroot}%{_datadir}/selinux/packages/cyrowall/cyrowall.pp
install -Dpm 0644 packaging/selinux/cyrowall.te \
    %{buildroot}%{_datadir}/cyrowall/selinux/cyrowall.te
install -Dpm 0644 packaging/selinux/cyrowall.fc \
    %{buildroot}%{_datadir}/cyrowall/selinux/cyrowall.fc

# CycloneDX 1.5 SBOM attached to package output
install -Dpm 0644 packaging/sbom/cyrowall-%{version}-sbom.cdx.json \
    %{buildroot}%{_datadir}/cyrowall/sbom/cyrowall-%{version}-sbom.cdx.json

# Optional unprivileged desktop GUI subpackage (`cyrowall-ui`)
install -Dpm 0755 ui/bin/cyrowall-ui %{buildroot}%{_bindir}/cyrowall-ui
install -dm 0755 %{buildroot}%{python3_sitelib}/cyrowall_ui
cp -a ui/cyrowall_ui/. %{buildroot}%{python3_sitelib}/cyrowall_ui/
find %{buildroot}%{python3_sitelib}/cyrowall_ui -name '__pycache__' -type d -exec rm -rf {} +
find %{buildroot}%{python3_sitelib}/cyrowall_ui -name '*.pyc' -delete
install -Dpm 0644 packaging/desktop/org.cyrowall.CyroWall.desktop \
    %{buildroot}%{_datadir}/applications/org.cyrowall.CyroWall.desktop
install -Dpm 0644 packaging/desktop/org.cyrowall.CyroWall.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/org.cyrowall.CyroWall.svg

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/org.cyrowall.CyroWall.desktop

%pre
# Pre-upgrade check: warn loudly if any CyroWall-suspended process is still open
# before restarting/upgrading the daemon (`ADR-007`, Faz 13). Never auto-resumes.
if [ "$1" -ge 2 ] && [ -x "%{_bindir}/cyrowallctl" ]; then
    "%{_bindir}/cyrowallctl" health-check --pre-lifecycle upgrade || \
        echo "[CyroWall WARNING] Review open suspended incidents via 'sudo cyrowallctl emergency-status' before/after upgrade." >&2
fi

%post
# Install SELinux module BEFORE creating runtime directories so labels apply immediately
if [ -x /usr/sbin/selinuxenabled ] && /usr/sbin/selinuxenabled; then
    if [ -x /usr/sbin/semodule ]; then
        /usr/sbin/semodule -i %{_datadir}/selinux/packages/cyrowall/cyrowall.pp >/dev/null 2>&1 || \
            echo "[CyroWall NOTE] SELinux module install reported a warning; run 'sudo semodule -i %{_datadir}/selinux/packages/cyrowall/cyrowall.pp' to inspect." >&2
    fi
fi
if [ -x /usr/bin/systemd-tmpfiles ]; then
    /usr/bin/systemd-tmpfiles --create %{_tmpfilesdir}/cyrowall.conf >/dev/null 2>&1 || :
fi
if [ -x /usr/sbin/selinuxenabled ] && /usr/sbin/selinuxenabled; then
    if [ -x /usr/sbin/restorecon ]; then
        /usr/sbin/restorecon -RF \
            %{_libexecdir}/cyrowalld \
            %{_sysconfdir}/cyrowall \
            %{_sharedstatedir}/cyrowall \
            %{_localstatedir}/log/cyrowall \
            /run/cyrowall >/dev/null 2>&1 || :
    fi
fi
%systemd_post cyrowalld.service

%preun
# Pre-uninstall / pre-upgrade suspended-incident risk check (`ADR-007`, Faz 13).
# Never auto-resumes suspended processes; always shows explicit recovery commands.
if [ -x "%{_bindir}/cyrowallctl" ]; then
    if [ "$1" -eq 0 ]; then
        "%{_bindir}/cyrowallctl" health-check --pre-lifecycle uninstall || \
            echo "[CyroWall WARNING] Open suspended incident(s) detected before uninstall! Run 'sudo cyrowallctl emergency-status' and 'emergency-resume <ID> --confirm'." >&2
    else
        "%{_bindir}/cyrowallctl" health-check --pre-lifecycle upgrade || \
            echo "[CyroWall WARNING] Open suspended incident(s) detected before upgrade! Run 'sudo cyrowallctl emergency-status'." >&2
    fi
fi
%systemd_preun cyrowalld.service

%postun
if [ "$1" -ge 1 ]; then
    # Upgrade: restart daemon only if it was active and check for orphaned suspended incidents
    %systemd_postun_with_restart cyrowalld.service
    if [ -x "%{_bindir}/cyrowallctl" ]; then
        "%{_bindir}/cyrowallctl" health-check --post-restart >/dev/null 2>&1 || \
            echo "[CyroWall WARNING] Post-upgrade health-check reported attention needed. Run 'sudo cyrowallctl health-check --post-restart'." >&2
    fi
else
    # Final uninstall: remove SELinux module; NEVER delete user data, config, logs, or snapshots!
    %systemd_postun cyrowalld.service
    if [ -x /usr/sbin/selinuxenabled ] && /usr/sbin/selinuxenabled; then
        if [ -x /usr/sbin/semodule ]; then
            /usr/sbin/semodule -r cyrowall >/dev/null 2>&1 || :
        fi
    fi
    echo "[CyroWall] Package removed. Configuration (/etc/cyrowall), incident state (/var/lib/cyrowall), logs (/var/log/cyrowall), and any Btrfs snapshots (/.cyrowall-snapshots) were intentionally PRESERVED." >&2
    echo "[CyroWall] See docs/UNINSTALL.md for explicit-confirmation removal steps." >&2
fi

%files
%license LICENSE-MIT LICENSE-APACHE THIRD_PARTY_NOTICES.md
%doc README.md SECURITY.md PRIVACY.md CHANGELOG.md docs/INSTALL_FEDORA.md docs/UNINSTALL.md docs/RELEASE_NOTES_v0.1.0.md docs/KNOWN_LIMITATIONS.md
%attr(0755,root,root) %{_libexecdir}/cyrowalld
%attr(0755,root,root) %{_bindir}/cyrowallctl
%attr(0755,root,root) %{_bindir}/cyrowall-agent
%dir %attr(0700,root,root) %{_sysconfdir}/cyrowall
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/cyrowall/cyrowall.toml
%dir %attr(0700,root,root) %{_sharedstatedir}/cyrowall
%dir %attr(0700,root,root) %{_sharedstatedir}/cyrowall/incidents
%dir %attr(0700,root,root) %{_sharedstatedir}/cyrowall/canary
%dir %attr(0700,root,root) %{_localstatedir}/log/cyrowall
%attr(0644,root,root) %{_unitdir}/cyrowalld.service
%attr(0644,root,root) %{_userunitdir}/cyrowall-agent.service
%attr(0644,root,root) %{_presetdir}/90-cyrowall.preset
%attr(0644,root,root) %{_tmpfilesdir}/cyrowall.conf
%attr(0644,root,root) %{_datadir}/polkit-1/actions/org.cyrowall.policy
%attr(0644,root,root) %{_datadir}/dbus-1/system.d/org.cyrowall.conf
%dir %{_datadir}/selinux/packages/cyrowall
%attr(0644,root,root) %{_datadir}/selinux/packages/cyrowall/cyrowall.pp
%dir %{_datadir}/cyrowall
%dir %{_datadir}/cyrowall/examples
%attr(0644,root,root) %{_datadir}/cyrowall/examples/10-no-ebpf.conf
%dir %{_datadir}/cyrowall/selinux
%attr(0644,root,root) %{_datadir}/cyrowall/selinux/cyrowall.te
%attr(0644,root,root) %{_datadir}/cyrowall/selinux/cyrowall.fc
%dir %{_datadir}/cyrowall/sbom
%attr(0644,root,root) %{_datadir}/cyrowall/sbom/cyrowall-%{version}-sbom.cdx.json

%files ui
%license LICENSE-MIT LICENSE-APACHE THIRD_PARTY_NOTICES.md
%doc README.md docs/INSTALL_FEDORA.md docs/UNINSTALL.md docs/RELEASE_NOTES_v0.1.0.md docs/KNOWN_LIMITATIONS.md
%attr(0755,root,root) %{_bindir}/cyrowall-ui
%{python3_sitelib}/cyrowall_ui/
%attr(0644,root,root) %{_datadir}/applications/org.cyrowall.CyroWall.desktop
%attr(0644,root,root) %{_datadir}/icons/hicolor/scalable/apps/org.cyrowall.CyroWall.svg

%changelog
* Fri Dec 18 2026 CyroWall Maintainers <security@cyrowall.invalid> - 0.1.0-1
- Initial Fedora RPM package with least-privilege systemd units, polkit and D-Bus policies,
  SELinux policy module, CycloneDX 1.5 SBOM, suspended-incident lifecycle safety checks,
  and optional unprivileged `cyrowall-ui` desktop subpackage.
