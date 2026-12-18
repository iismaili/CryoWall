#!/usr/bin/env python3
"""Deterministic, offline CycloneDX 1.5 SBOM generator for CyroWall (Faz 13).

Reads workspace `Cargo.toml` and committed `Cargo.lock` with Python's stdlib `tomllib`
(zero network access, zero extra dependencies) and emits a reproducible CycloneDX 1.5 JSON SBOM.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
import tomllib
import uuid
from pathlib import Path
from typing import Any, Dict, List


def resolve_timestamp(repo_root: Path) -> str:
    """Returns a deterministic ISO-8601 UTC timestamp via SOURCE_DATE_EPOCH or Cargo.lock mtime."""
    epoch_env = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch_env and epoch_env.isdigit():
        ts = int(epoch_env)
    else:
        lock_stat = (repo_root / "Cargo.lock").stat()
        ts = int(lock_stat.st_mtime)
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def build_sbom(repo_root: Path) -> Dict[str, Any]:
    cargo_toml_path = repo_root / "Cargo.toml"
    cargo_lock_path = repo_root / "Cargo.lock"

    cargo_toml = tomllib.loads(cargo_toml_path.read_text(encoding="utf-8"))
    lock_raw = cargo_lock_path.read_bytes()
    cargo_lock = tomllib.loads(lock_raw.decode("utf-8"))

    ws_pkg = cargo_toml.get("workspace", {}).get("package", {})
    version = str(ws_pkg.get("version", "0.1.0"))
    license_expr = str(ws_pkg.get("license", "MIT OR Apache-2.0"))

    lock_sha256 = hashlib.sha256(lock_raw).hexdigest()
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"https://cyrowall.invalid/sbom/{version}/{lock_sha256}")

    workspace_members = {
        Path(m).name for m in cargo_toml.get("workspace", {}).get("members", [])
    }

    components: List[Dict[str, Any]] = []
    packages = cargo_lock.get("package", [])
    for pkg in sorted(packages, key=lambda p: (str(p.get("name", "")), str(p.get("version", "")))):
        name = str(pkg["name"])
        pkg_ver = str(pkg["version"])
        source = pkg.get("source")
        checksum = pkg.get("checksum")
        is_internal = name in workspace_members

        comp: Dict[str, Any] = {
            "type": "application" if name in {"cyrowalld", "cyrowallctl", "cyrowall-agent"} else "library",
            "bom-ref": f"pkg:cargo/{name}@{pkg_ver}",
            "name": name,
            "version": pkg_ver,
            "purl": f"pkg:cargo/{name}@{pkg_ver}",
            "scope": "required",
        }
        if is_internal:
            comp["licenses"] = [{"expression": license_expr}]
            comp["properties"] = [{"name": "cyrowall:origin", "value": "workspace"}]
        elif source:
            comp["properties"] = [{"name": "cyrowall:source", "value": str(source)}]
        if checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": str(checksum)}]
        components.append(comp)

    # Record optional eBPF C telemetry source artifact with ADR-009 Dual MIT/GPL license notice.
    bpf_src = repo_root / "bpf" / "cyrowall_telemetry.bpf.c"
    if bpf_src.is_file():
        bpf_sha = hashlib.sha256(bpf_src.read_bytes()).hexdigest()
        components.append(
            {
                "type": "file",
                "bom-ref": f"cyrowall:bpf/cyrowall_telemetry.bpf.c@{version}",
                "name": "bpf/cyrowall_telemetry.bpf.c",
                "version": version,
                "licenses": [{"expression": "MIT OR GPL-2.0-only"}],
                "hashes": [{"alg": "SHA-256", "content": bpf_sha}],
                "properties": [
                    {"name": "cyrowall:optional", "value": "true"},
                    {"name": "cyrowall:adr", "value": "ADR-009"},
                ],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": resolve_timestamp(repo_root),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cyrowall-generate-sbom",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": f"pkg:rpm/fedora/cyrowall@{version}",
                "name": "cyrowall",
                "version": version,
                "licenses": [{"expression": license_expr}],
                "properties": [
                    {"name": "cyrowall:cargo_lock_sha256", "value": lock_sha256},
                    {"name": "cyrowall:self_updater", "value": "none"},
                    {"name": "cyrowall:inbound_network_listener", "value": "none"},
                ],
            },
        },
        "components": components,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic CycloneDX 1.5 SBOM for CyroWall")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--output", type=Path, required=True, help="Output CycloneDX JSON path")
    args = parser.parse_args()

    sbom = build_sbom(args.repo_root.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(sbom, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        f"OK: generated CycloneDX 1.5 SBOM ({len(sbom['components'])} components) -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
