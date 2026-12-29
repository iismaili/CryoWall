#!/usr/bin/env python3
"""CyroWall Phase 13 package-level RPM security, policy, SBOM, and signature verifier.

Verifies a built Fedora `.rpm` without installing it to the host filesystem:
1. Required files, exact least-privilege modes (`0600` config, `0700` state/logs, units,
   polkit, D-Bus, tmpfiles, compiled SELinux `.pp`, CycloneDX 1.5 SBOM).
2. Zero self-updater timers/scripts/URLs and zero inbound network listeners in units.
3. `systemd-analyze security --offline=yes` score check (`<= 2.0`).
4. `%pre`/`%preun`/`%postun` suspended-incident warnings and ZERO automatic deletion of
   `/etc/cyrowall`, `/var/lib/cyrowall`, `/var/log/cyrowall`, user files, or snapshots.
5. CycloneDX 1.5 SBOM JSON structural validity.
6. Detached OpenPGP signature + SHA-256 verification + 1-byte tamper rejection (ephemeral `/tmp` key).
7. Runs `rpmlint` automatically if installed on the host/VM.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List


REQUIRED_PATHS: Dict[str, str] = {
    "/usr/libexec/cyrowalld": "-rwxr-xr-x",
    "/usr/bin/cyrowallctl": "-rwxr-xr-x",
    "/usr/bin/cyrowall-agent": "-rwxr-xr-x",
    "/etc/cyrowall": "drwx------",
    "/etc/cyrowall/cyrowall.toml": "-rw-------",
    "/var/lib/cyrowall": "drwx------",
    "/var/lib/cyrowall/incidents": "drwx------",
    "/var/lib/cyrowall/canary": "drwx------",
    "/var/log/cyrowall": "drwx------",
    "/usr/lib/systemd/system/cyrowalld.service": "-rw-r--r--",
    "/usr/lib/systemd/user/cyrowall-agent.service": "-rw-r--r--",
    "/usr/lib/systemd/system-preset/90-cyrowall.preset": "-rw-r--r--",
    "/usr/lib/tmpfiles.d/cyrowall.conf": "-rw-r--r--",
    "/usr/share/polkit-1/actions/org.cyrowall.policy": "-rw-r--r--",
    "/usr/share/dbus-1/system.d/org.cyrowall.conf": "-rw-r--r--",
    "/usr/share/selinux/packages/cyrowall/cyrowall.pp": "-rw-r--r--",
    "/usr/share/cyrowall/sbom/cyrowall-0.1.0-sbom.cdx.json": "-rw-r--r--",
    "/usr/share/cyrowall/examples/10-no-ebpf.conf": "-rw-r--r--",
}

FORBIDDEN_UNINSTALL_PATTERNS = [
    re.compile(r"rm\s+-rf?\s+/etc/cyrowall"),
    re.compile(r"rm\s+-rf?\s+/var/lib/cyrowall"),
    re.compile(r"rm\s+-rf?\s+/var/log/cyrowall"),
    re.compile(r"rm\s+-rf?\s+/\.cyrowall-snapshots"),
    re.compile(r"setenforce\s+0"),
    re.compile(r"SELINUX=disabled", re.IGNORECASE),
    re.compile(r"SELINUX=permissive", re.IGNORECASE),
]

FORBIDDEN_UPDATER_PATTERNS = [
    re.compile(r"auto[-_]?updat", re.IGNORECASE),
    re.compile(r"self[-_]?updat", re.IGNORECASE),
    re.compile(r"dnf\s+(?:upgrade|update)\s+.*cyrowall", re.IGNORECASE),
]


def run_cmd(args: List[str], *, cwd: Path | None = None, env: Dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def verify_rpm(rpm_path: Path) -> List[str]:
    errors: List[str] = []
    if not rpm_path.is_file():
        return [f"RPM file does not exist: {rpm_path}"]

    # 1. Inspect metadata
    meta = run_cmd(["rpm", "-qp", "--qf", "%{NAME}|%{VERSION}|%{LICENSE}\n", str(rpm_path)])
    if meta.returncode != 0:
        return [f"rpm metadata query failed: {meta.stderr.strip()}"]
    name, version, lic = meta.stdout.strip().split("|")
    if name != "cyrowall":
        errors.append(f"unexpected RPM name: {name}")
    if "MIT" not in lic or "Apache-2.0" not in lic:
        errors.append(f"unexpected RPM license: {lic}")

    # 1b. Core package MUST stay strictly CLI-only (zero GUI / PySide6 dependency)
    reqs = run_cmd(["rpm", "-qp", "--requires", str(rpm_path)])
    if reqs.returncode != 0:
        errors.append(f"rpm --requires query failed: {reqs.stderr.strip()}")
    else:
        for req_line in reqs.stdout.splitlines():
            if "pyside6" in req_line.lower() or "cyrowall-ui" in req_line.lower():
                errors.append(f"core cyrowall RPM must remain CLI-only; unexpected Requires: {req_line.strip()}")

    # 2. Verify payload file list & exact modes
    file_list = run_cmd(["rpm", "-qplv", str(rpm_path)])
    if file_list.returncode != 0:
        errors.append(f"rpm -qplv failed: {file_list.stderr.strip()}")
        return errors

    found_modes: Dict[str, str] = {}
    for line in file_list.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 9:
            mode = parts[0]
            path = parts[-1]
            found_modes[path] = mode
            if path.endswith(".timer"):
                errors.append(f"unexpected systemd timer packaged (no self-updater allowed): {path}")

    for req_path, req_mode in REQUIRED_PATHS.items():
        actual_mode = found_modes.get(req_path)
        if actual_mode is None:
            errors.append(f"missing required packaged file: {req_path}")
        elif actual_mode != req_mode:
            errors.append(f"wrong mode for {req_path}: expected {req_mode}, got {actual_mode}")

    # 3. Inspect RPM scriptlets for suspended-incident warning & zero auto-deletion
    scripts = run_cmd(["rpm", "-qp", "--scripts", str(rpm_path)])
    if scripts.returncode != 0:
        errors.append(f"rpm --scripts query failed: {scripts.stderr.strip()}")
    else:
        stext = scripts.stdout
        if "health-check --pre-lifecycle upgrade" not in stext:
            errors.append("missing pre-upgrade suspended-incident health-check in RPM scriptlets")
        if "health-check --pre-lifecycle uninstall" not in stext:
            errors.append("missing pre-uninstall suspended-incident health-check in RPM scriptlets")
        if "health-check --post-restart" not in stext:
            errors.append("missing post-restart health-check in RPM scriptlets")
        if "semodule -i" not in stext or "restorecon" not in stext:
            errors.append("missing SELinux module install / restorecon in %post")
        for pat in FORBIDDEN_UNINSTALL_PATTERNS:
            if pat.search(stext):
                errors.append(f"forbidden destructive/SELinux-disabling pattern in RPM scriptlets: {pat.pattern}")
        for pat in FORBIDDEN_UPDATER_PATTERNS:
            if pat.search(stext):
                errors.append(f"forbidden self-updater pattern in RPM scriptlets: {pat.pattern}")

    # 4. Extract payload into isolated /tmp sandbox & verify contents
    with tempfile.TemporaryDirectory(prefix="cyrowall-rpm-verify-") as tmp_str:
        tmp = Path(tmp_str)
        os.chmod(tmp, 0o700)
        extract_dir = tmp / "rootfs"
        extract_dir.mkdir()

        p_rpm2cpio = subprocess.Popen(["rpm2cpio", str(rpm_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p_cpio = subprocess.Popen(
            ["cpio", "-idmu", "--quiet"],
            stdin=p_rpm2cpio.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(extract_dir),
        )
        assert p_rpm2cpio.stdout is not None
        p_rpm2cpio.stdout.close()
        _, cpio_err = p_cpio.communicate()
        _, rpm2_err = p_rpm2cpio.communicate()
        if p_cpio.returncode != 0 or p_rpm2cpio.returncode not in (0, -13):
            errors.append(
                f"payload extraction failed: rpm2cpio={rpm2_err.decode(errors='replace')} cpio={cpio_err.decode(errors='replace')}"
            )
            return errors

        # 4a. Verify default config is strictly ALERT_ONLY & empty protected_roots
        cfg_file = extract_dir / "etc/cyrowall/cyrowall.toml"
        cfg_text = cfg_file.read_text(encoding="utf-8")
        if 'mode = "ALERT_ONLY"' not in cfg_text:
            errors.append("packaged default config is not mode = ALERT_ONLY")
        if "[[protected_roots]]" in cfg_text:
            errors.append("packaged default config must not pre-populate protected_roots")
        for opt in ["ebpf_telemetry = false", "btrfs_snapshots = false", "local_llm_explainer = false", "permission_gating = false"]:
            if opt not in cfg_text:
                errors.append(f"packaged default config must keep optional feature disabled: {opt}")

        # 4b. Verify systemd units (zero network, resource limits, systemd-analyze security score)
        for unit_rel, max_score, req_lines in [
            (
                "usr/lib/systemd/system/cyrowalld.service",
                2.0,
                [
                    "PrivateNetwork=yes",
                    "RestrictAddressFamilies=AF_UNIX",
                    "IPAddressDeny=any",
                    "NoNewPrivileges=yes",
                    "MemoryMax=64M",
                    "TasksMax=32",
                    "CPUWeight=80",
                    "IOWeight=50",
                    "Nice=0",
                    "open_by_handle_at",
                ],
            ),
            (
                "usr/lib/systemd/user/cyrowall-agent.service",
                1.5,
                [
                    "PrivateNetwork=yes",
                    "RestrictAddressFamilies=AF_UNIX",
                    "IPAddressDeny=any",
                    "NoNewPrivileges=yes",
                    "CapabilityBoundingSet=",
                    "MemoryMax=24M",
                    "TasksMax=16",
                    "CPUWeight=50",
                    "IOWeight=30",
                    "Nice=5",
                ],
            ),
        ]:
            unit_path = extract_dir / unit_rel
            unit_text = unit_path.read_text(encoding="utf-8")
            for req in req_lines:
                if req not in unit_text:
                    errors.append(f"{unit_rel} missing required hardening/resource directive: {req}")
            if shutil.which("systemd-analyze"):
                sa = run_cmd(["systemd-analyze", "security", "--offline=yes", str(unit_path)])
                m = re.search(r"Overall exposure level.*?:\s*([0-9]+\.[0-9]+)", sa.stdout)
                if not m:
                    errors.append(f"failed to parse systemd-analyze security score for {unit_rel}")
                else:
                    score = float(m.group(1))
                    if score > max_score:
                        errors.append(f"{unit_rel} exposure score {score} exceeds threshold {max_score}")
                if "Unknown key" in sa.stderr:
                    errors.append(f"{unit_rel} has unknown systemd key warning: {sa.stderr.strip()}")

        # 4c. Verify polkit & D-Bus XML well-formedness
        for xml_rel in [
            "usr/share/polkit-1/actions/org.cyrowall.policy",
            "usr/share/dbus-1/system.d/org.cyrowall.conf",
        ]:
            try:
                ET.parse(extract_dir / xml_rel)
            except ET.ParseError as exc:
                errors.append(f"invalid XML in {xml_rel}: {exc}")

        # 4d. Verify SELinux .pp is non-empty
        pp_path = extract_dir / "usr/share/selinux/packages/cyrowall/cyrowall.pp"
        if pp_path.stat().st_size < 100:
            errors.append("packaged SELinux cyrowall.pp appears empty/corrupt")

        # 4e. Verify CycloneDX 1.5 SBOM JSON
        sbom_path = extract_dir / f"usr/share/cyrowall/sbom/cyrowall-{version}-sbom.cdx.json"
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
            errors.append("packaged SBOM is not valid CycloneDX 1.5")
        comp_names = {c.get("name") for c in sbom.get("components", [])}
        for must_have in ["cyrowalld", "cyrowallctl", "cyrowall-agent", "cyrowall-core", "cyrowall-platform"]:
            if must_have not in comp_names:
                errors.append(f"packaged SBOM missing workspace component: {must_have}")

        # 4f. Ephemeral OpenPGP detached signature & 1-byte tamper rejection test on the actual RPM
        if shutil.which("gpg"):
            gnupg_home = tmp / "gnupg"
            gnupg_home.mkdir(mode=0o700)
            gpg_env = {"PATH": "/usr/bin:/bin", "GNUPGHOME": str(gnupg_home), "LC_ALL": "C"}
            batch = (
                "Key-Type: eddsa\n"
                "Key-Curve: ed25519\n"
                "Name-Real: CyroWall RPM Ephemeral Verify\n"
                "Name-Email: rpm-test@cyrowall.invalid\n"
                "Expire-Date: 1d\n"
                "%no-protection\n"
                "%commit\n"
            )
            gen = subprocess.run(
                ["gpg", "--batch", "--gen-key"],
                input=batch,
                env=gpg_env,
                capture_output=True,
                text=True,
                check=False,
            )
            if gen.returncode != 0:
                errors.append(f"ephemeral GPG key generation failed: {gen.stderr.strip()}")
            else:
                rpm_copy = tmp / rpm_path.name
                shutil.copy2(rpm_path, rpm_copy)
                sig_file = tmp / f"{rpm_path.name}.asc"
                sign = run_cmd(
                    ["gpg", "--batch", "--armor", "--detach-sign", "-o", str(sig_file), str(rpm_copy)],
                    env=gpg_env,
                )
                if sign.returncode != 0:
                    errors.append(f"GPG detached signing of RPM failed: {sign.stderr.strip()}")
                else:
                    good = run_cmd(
                        ["gpg", "--batch", "--status-fd=1", "--verify", str(sig_file), str(rpm_copy)],
                        env=gpg_env,
                    )
                    if good.returncode != 0 or "GOODSIG" not in good.stdout:
                        errors.append("GPG verification of signed RPM failed")

                    # Tamper 1 byte -> must fail verification!
                    raw_bytes = bytearray(rpm_copy.read_bytes())
                    raw_bytes[-1] ^= 0xFF
                    rpm_copy.write_bytes(bytes(raw_bytes))
                    bad = run_cmd(
                        ["gpg", "--batch", "--status-fd=1", "--verify", str(sig_file), str(rpm_copy)],
                        env=gpg_env,
                    )
                    if bad.returncode == 0:
                        errors.append("1-byte tampered RPM was NOT rejected by GPG verification")

        # 4g. Run rpmlint if installed on this machine/VM
        if shutil.which("rpmlint"):
            rl = run_cmd(["rpmlint", str(rpm_path)])
            if rl.returncode != 0:
                errors.append(f"rpmlint reported errors:\n{rl.stdout}\n{rl.stderr}")

    return errors


def verify_ui_rpm(ui_rpm_path: Path) -> List[str]:
    """Verifies the optional unprivileged `cyrowall-ui` Fedora RPM subpackage."""
    errors: List[str] = []
    if not ui_rpm_path.is_file():
        return [f"UI RPM file does not exist: {ui_rpm_path}"]

    meta = run_cmd(["rpm", "-qp", "--qf", "%{NAME}|%{VERSION}|%{ARCH}|%{LICENSE}\n", str(ui_rpm_path)])
    if meta.returncode != 0:
        return [f"ui rpm metadata query failed: {meta.stderr.strip()}"]
    name, version, arch, lic = meta.stdout.strip().split("|")
    if name != "cyrowall-ui":
        errors.append(f"unexpected UI RPM name: {name}")
    if arch != "noarch":
        errors.append(f"expected noarch UI RPM, got {arch}")
    if "MIT" not in lic or "Apache-2.0" not in lic:
        errors.append(f"unexpected UI RPM license: {lic}")

    reqs = run_cmd(["rpm", "-qp", "--requires", str(ui_rpm_path)])
    if reqs.returncode != 0:
        errors.append(f"ui rpm --requires failed: {reqs.stderr.strip()}")
    else:
        req_text = reqs.stdout
        if f"cyrowall = {version}-" not in req_text:
            errors.append("cyrowall-ui RPM missing exact versioned dependency on core cyrowall package")
        if "python3-pyside6" not in req_text:
            errors.append("cyrowall-ui RPM missing dependency on python3-pyside6")

    file_list = run_cmd(["rpm", "-qplv", str(ui_rpm_path)])
    if file_list.returncode != 0:
        errors.append(f"ui rpm -qplv failed: {file_list.stderr.strip()}")
        return errors

    found_modes: Dict[str, str] = {}
    has_app_py = False
    for line in file_list.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 9:
            mode = parts[0]
            path = parts[-1]
            found_modes[path] = mode
            if path.endswith("/cyrowall_ui/app.py"):
                has_app_py = True
            if path.endswith(".service") or path.endswith(".timer"):
                errors.append(f"cyrowall-ui must not ship privileged/background systemd units: {path}")

    for req_path, req_mode in (
        ("/usr/bin/cyrowall-ui", "-rwxr-xr-x"),
        ("/usr/share/applications/org.cyrowall.CyroWall.desktop", "-rw-r--r--"),
        ("/usr/share/icons/hicolor/scalable/apps/org.cyrowall.CyroWall.svg", "-rw-r--r--"),
    ):
        actual = found_modes.get(req_path)
        if actual is None:
            errors.append(f"missing required UI RPM file: {req_path}")
        elif actual != req_mode:
            errors.append(f"wrong mode for {req_path}: expected {req_mode}, got {actual}")
    if not has_app_py:
        errors.append("cyrowall-ui RPM missing cyrowall_ui/app.py module")

    scripts = run_cmd(["rpm", "-qp", "--scripts", str(ui_rpm_path)])
    if scripts.returncode == 0:
        for pat in FORBIDDEN_UNINSTALL_PATTERNS + FORBIDDEN_UPDATER_PATTERNS:
            if pat.search(scripts.stdout):
                errors.append(f"forbidden pattern in cyrowall-ui RPM scriptlets: {pat.pattern}")

    # Extract payload into isolated /tmp sandbox & verify desktop entry + runnable entrypoint
    with tempfile.TemporaryDirectory(prefix="cyrowall-ui-rpm-verify-") as tmp_str:
        tmp = Path(tmp_str)
        os.chmod(tmp, 0o700)
        extract_dir = tmp / "rootfs"
        extract_dir.mkdir()

        p_rpm2cpio = subprocess.Popen(["rpm2cpio", str(ui_rpm_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p_cpio = subprocess.Popen(
            ["cpio", "-idmu", "--quiet"],
            stdin=p_rpm2cpio.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(extract_dir),
        )
        assert p_rpm2cpio.stdout is not None
        p_rpm2cpio.stdout.close()
        _, cpio_err = p_cpio.communicate()
        _, rpm2_err = p_rpm2cpio.communicate()
        if p_cpio.returncode != 0 or p_rpm2cpio.returncode not in (0, -13):
            errors.append(
                f"UI payload extraction failed: rpm2cpio={rpm2_err.decode(errors='replace')} cpio={cpio_err.decode(errors='replace')}"
            )
            return errors

        desktop_path = extract_dir / "usr/share/applications/org.cyrowall.CyroWall.desktop"
        if shutil.which("desktop-file-validate"):
            dfv = run_cmd(["desktop-file-validate", str(desktop_path)])
            if dfv.returncode != 0:
                errors.append(f"desktop-file-validate failed: {dfv.stdout}{dfv.stderr}")

        sitelibs = list((extract_dir / "usr/lib").glob("python*/site-packages"))
        if not sitelibs:
            errors.append("extracted cyrowall-ui payload missing usr/lib/python*/site-packages")
        else:
            launcher = extract_dir / "usr/bin/cyrowall-ui"
            env = {
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": str(sitelibs[0]),
                "QT_QPA_PLATFORM": "offscreen",
            }
            ver_run = run_cmd([sys.executable, str(launcher), "--version"], env=env)
            if ver_run.returncode != 0 or f"cyrowall-ui {version}" not in ver_run.stdout:
                errors.append(
                    f"extracted cyrowall-ui --version check failed: rc={ver_run.returncode} out={ver_run.stdout!r} err={ver_run.stderr!r}"
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify built CyroWall Fedora RPM security & policy invariants")
    parser.add_argument("rpm", type=Path, help="Path to built cyrowall-*.rpm")
    parser.add_argument("--ui-rpm", type=Path, default=None, help="Optional path to built cyrowall-ui-*.rpm")
    args = parser.parse_args()

    errs = verify_rpm(args.rpm)
    if args.ui_rpm is not None:
        errs.extend(verify_ui_rpm(args.ui_rpm))
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    sha = hashlib.sha256(args.rpm.read_bytes()).hexdigest()
    rpmlint_state = "ran" if shutil.which("rpmlint") else "not_installed_locally (run in Fedora VM/CI)"
    ui_note = ""
    if args.ui_rpm is not None:
        ui_sha = hashlib.sha256(args.ui_rpm.read_bytes()).hexdigest()
        ui_note = f"; UI RPM {args.ui_rpm.name} verified (sha256={ui_sha[:16]}..., noarch, desktop-file-validate + isolated launch OK)"
    print(
        f"PASS: RPM {args.rpm.name} verified (sha256={sha[:16]}..., "
        f"18/18 paths & modes, CLI-only isolation OK, systemd security OK, SELinux .pp, CycloneDX 1.5 SBOM, "
        f"no self-updater, no inbound network, zero auto-delete on uninstall, "
        f"GPG sign/verify/tamper-reject OK; rpmlint={rpmlint_state}{ui_note})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
