#!/usr/bin/env python3
"""CyroWall Phase 12/14 release signature/checksum & static website security verifier.

Checks:
1. SHA-256 checksum file (`sha256sum`) and detached OpenPGP signature (`gpg --verify`) flow.
2. Static project website security posture (`SR-SC-04`, `privacy-supply-chain.md`):
   - HTTPS-only HSTS (`Strict-Transport-Security`)
   - Strict CSP (`Content-Security-Policy` with `default-src 'none'`, no unsafe scripts/external origins)
   - `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`
   - Zero `Set-Cookie`, zero third-party script/font/analytics/CDN URLs in HTML/CSS
   - `.well-known/security.txt` and `SECURITY.md` presence

Never stores signing keys in the repository. `--self-test` uses an ephemeral `/tmp` GPG keyring
and synthetic fixtures to prove both valid verification and tamper/policy rejection.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

EXTERNAL_ASSET_RE = re.compile(
    r"""(?:src|href|action)\s*=\s*["']https?://(?!(?:localhost|127\.0\.0\.1))""",
    re.IGNORECASE,
)
EXTERNAL_CSS_URL_RE = re.compile(r"""url\(\s*["']?https?://""", re.IGNORECASE)
INLINE_SCRIPT_RE = re.compile(r"""<script\b""", re.IGNORECASE)
INLINE_STYLE_ATTR_RE = re.compile(r"""\sstyle\s*=\s*["']""", re.IGNORECASE)

REQUIRED_PHASE14_FILES = [
    "PRIVACY.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "CHANGELOG.md",
    "docs/CLAIMS_LEDGER.md",
    "docs/KNOWN_LIMITATIONS.md",
    "docs/RELEASE_CHECKLIST.md",
    "docs/USER_POLICY_PRECEDENCE.md",
    "docs/V0_2_BACKLOG.md",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/false_positive.yml",
]

# Unprovable marketing claims forbidden unless explicitly negated in the same line.
BANNED_CLAIM_PATTERNS = [
    re.compile(r"sıfır veri kaybı", re.IGNORECASE),
    re.compile(r"zero data loss", re.IGNORECASE),
    re.compile(r"tüm (?:ransomware|fidye yazılım)", re.IGNORECASE),
    re.compile(r"edr yerine geçer", re.IGNORECASE),
]
NEGATION_HINTS = (
    "yoktur",
    "vermez",
    "değildir",
    "geçmez",
    "iddiası",
    "garanti etmez",
    "garantisi yok",
    "not guaranteed",
    "no zero data loss",
)


def audit_http_headers(headers: Dict[str, str]) -> List[str]:
    """Returns a list of security policy violations for static site HTTP response headers."""
    norm = {k.lower().strip(): v.strip() for k, v in headers.items()}
    errors: List[str] = []

    hsts = norm.get("strict-transport-security", "")
    if "max-age=" not in hsts.lower():
        errors.append("missing or invalid Strict-Transport-Security header")

    csp = norm.get("content-security-policy", "")
    if not csp:
        errors.append("missing Content-Security-Policy header")
    else:
        csp_low = csp.lower()
        if "default-src 'none'" not in csp_low:
            errors.append("CSP must enforce `default-src 'none'`")
        if "unsafe-inline" in csp_low or "unsafe-eval" in csp_low:
            errors.append("CSP must not allow `unsafe-inline` or `unsafe-eval`")
        if "http://" in csp_low or "https://" in csp_low:
            errors.append("CSP must not whitelist third-party external origins")

    if norm.get("x-content-type-options", "").lower() != "nosniff":
        errors.append("missing `X-Content-Type-Options: nosniff`")

    if not norm.get("referrer-policy"):
        errors.append("missing `Referrer-Policy` header")

    if not norm.get("permissions-policy"):
        errors.append("missing `Permissions-Policy` header")

    if "set-cookie" in norm:
        errors.append("static project website must not set cookies (`Set-Cookie` forbidden)")

    return errors


def audit_static_site_dir(site_dir: Path) -> List[str]:
    """Audits static site HTML/CSS files for zero third-party resources and security.txt presence."""
    errors: List[str] = []
    if not site_dir.is_dir():
        return [f"site directory does not exist: {site_dir}"]

    sec_txt = site_dir / ".well-known" / "security.txt"
    if not sec_txt.is_file():
        errors.append("missing `.well-known/security.txt`")
    else:
        sec_body = sec_txt.read_text(encoding="utf-8", errors="replace")
        if "Contact:" not in sec_body:
            errors.append("`.well-known/security.txt` missing `Contact:` field (RFC 9116)")
        if "Expires:" not in sec_body:
            errors.append("`.well-known/security.txt` missing `Expires:` field (RFC 9116)")

    for path in sorted(site_dir.rglob("*")):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix in {".html", ".htm", ".css"}:
            text = path.read_text(encoding="utf-8", errors="replace")
            if suffix in {".html", ".htm"}:
                if INLINE_SCRIPT_RE.search(text):
                    errors.append(f"<script> tag forbidden in {path.relative_to(site_dir)}")
                if INLINE_STYLE_ATTR_RE.search(text):
                    errors.append(f"inline style= attribute forbidden in {path.relative_to(site_dir)}")
                for m in EXTERNAL_ASSET_RE.finditer(text):
                    # Allow plain informational `<a href="https://...">` links, forbid `<script|link|img|iframe>`
                    prefix = text[max(0, m.start() - 40) : m.start()].lower()
                    if not re.search(r"<a\b[^>]*$", prefix):
                        errors.append(
                            f"third-party external resource reference in {path.relative_to(site_dir)}"
                        )
                        break
            if EXTERNAL_CSS_URL_RE.search(text):
                errors.append(
                    f"third-party external CSS url() forbidden in {path.relative_to(site_dir)}"
                )
    return errors


def parse_headers_file(headers_file: Path) -> Dict[str, str]:
    """Parses a static host `_headers` file (`Header-Name: value` lines)."""
    parsed: Dict[str, str] = {}
    for raw_line in headers_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("/"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def audit_release_docs(repo_root: Path) -> List[str]:
    """Verifies required Phase 14 compliance/release files and scans for affirmative banned claims."""
    errors: List[str] = []
    for rel in REQUIRED_PHASE14_FILES:
        if not (repo_root / rel).is_file():
            errors.append(f"missing required Phase 14 document: {rel}")

    scan_targets = [
        repo_root / "README.md",
        repo_root / "site" / "index.html",
        repo_root / "docs" / "RELEASE_NOTES_v0.1.0.md",
    ]
    for target in scan_targets:
        if not target.is_file():
            errors.append(f"missing release doc target: {target.relative_to(repo_root)}")
            continue
        for idx, line in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
            low = line.lower()
            for pat in BANNED_CLAIM_PATTERNS:
                if pat.search(line) and not any(neg in low for neg in NEGATION_HINTS):
                    errors.append(
                        f"unnegated banned claim in {target.relative_to(repo_root)}:{idx}: {line.strip()[:120]}"
                    )
    return errors


def verify_sha256_file(artifact: Path, checksum_file: Path) -> Tuple[bool, str]:
    """Verifies `artifact` against a standard `sha256sum` file."""
    actual = hashlib.sha256(artifact.read_bytes()).hexdigest()
    for line in checksum_file.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and Path(parts[-1]).name == artifact.name:
            expected = parts[0].lower()
            if actual == expected:
                return True, f"SHA-256 verified ({actual[:16]}...)"
            return False, f"SHA-256 mismatch: expected {expected}, got {actual}"
    return False, f"artifact {artifact.name} not found in checksum file"


def verify_gpg_signature(artifact: Path, sig_file: Path, gnupghome: Path) -> Tuple[bool, str]:
    """Verifies a detached OpenPGP signature using an isolated GNUPGHOME."""
    env = {"PATH": "/usr/bin:/bin", "GNUPGHOME": str(gnupghome), "LC_ALL": "C"}
    proc = subprocess.run(
        ["gpg", "--batch", "--status-fd=1", "--verify", str(sig_file), str(artifact)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and "GOODSIG" in proc.stdout:
        return True, "detached OpenPGP signature GOODSIG verified"
    return False, f"OpenPGP verification failed (rc={proc.returncode})"


def run_self_test() -> int:
    """Runs offline end-to-end self-tests for checksum, GPG signing/tamper, and static site audit."""
    if shutil.which("gpg") is None:
        print("ERROR: gpg binary not installed", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="cyrowall-p12-verify-") as tmp_str:
        tmp = Path(tmp_str)
        os.chmod(tmp, 0o700)

        # 1. Checksum + Ephemeral GPG signature & tamper detection test
        gnupg_home = tmp / "gnupg"
        gnupg_home.mkdir(mode=0o700)
        env = {"PATH": "/usr/bin:/bin", "GNUPGHOME": str(gnupg_home), "LC_ALL": "C"}

        batch_key = (
            "%echo Generating ephemeral test key\n"
            "Key-Type: eddsa\n"
            "Key-Curve: ed25519\n"
            "Name-Real: CyroWall Ephemeral Test\n"
            "Name-Email: test@cyrowall.invalid\n"
            "Expire-Date: 1d\n"
            "%no-protection\n"
            "%commit\n"
        )
        gen = subprocess.run(
            ["gpg", "--batch", "--gen-key"],
            input=batch_key,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if gen.returncode != 0:
            print(f"ERROR: ephemeral GPG key generation failed: {gen.stderr}", file=sys.stderr)
            return 1

        artifact = tmp / "cyrowall-0.1.0-synthetic.tar.xz"
        artifact.write_bytes(b"cyrowall-synthetic-release-artifact-v1\n")

        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        checksum_file = tmp / "SHA256SUMS"
        checksum_file.write_text(f"{digest}  {artifact.name}\n", encoding="utf-8")

        sig_file = tmp / f"{artifact.name}.asc"
        sign = subprocess.run(
            ["gpg", "--batch", "--armor", "--detach-sign", "-o", str(sig_file), str(artifact)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if sign.returncode != 0:
            print(f"ERROR: GPG signing failed: {sign.stderr}", file=sys.stderr)
            return 1

        ok_sha, msg_sha = verify_sha256_file(artifact, checksum_file)
        ok_gpg, msg_gpg = verify_gpg_signature(artifact, sig_file, gnupg_home)
        if not (ok_sha and ok_gpg):
            print(f"ERROR: valid artifact failed verification: {msg_sha}; {msg_gpg}", file=sys.stderr)
            return 1

        # 1-byte tamper MUST fail both SHA-256 and GPG verification!
        tampered = tmp / "cyrowall-0.1.0-synthetic.tar.xz"
        tampered.write_bytes(b"cyrowall-synthetic-release-artifact-v2\n")
        ok_sha_t, _ = verify_sha256_file(tampered, checksum_file)
        ok_gpg_t, _ = verify_gpg_signature(tampered, sig_file, gnupg_home)
        if ok_sha_t or ok_gpg_t:
            print("ERROR: 1-byte tampered artifact was NOT rejected!", file=sys.stderr)
            return 1

        # 2. Static website headers + asset audit self-test (compliant passes, hostile fails)
        good_headers = {
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
        }
        if audit_http_headers(good_headers):
            print("ERROR: compliant headers reported false errors", file=sys.stderr)
            return 1

        bad_headers = {
            "Content-Security-Policy": "default-src * 'unsafe-inline' https://cdn.example.com",
            "Set-Cookie": "tracker=1",
        }
        bad_errs = audit_http_headers(bad_headers)
        if len(bad_errs) < 5:
            print(f"ERROR: hostile headers missed checks: {bad_errs}", file=sys.stderr)
            return 1

        good_site = tmp / "good_site"
        (good_site / ".well-known").mkdir(parents=True)
        (good_site / ".well-known" / "security.txt").write_text(
            "Contact: mailto:security@cyrowall.invalid\nExpires: 2027-12-31T00:00:00Z\n",
            encoding="utf-8",
        )
        (good_site / "index.html").write_text(
            '<!doctype html><html lang="en"><head><link rel="stylesheet" href="/style.css"></head>'
            '<body><h1>CyroWall</h1><a href="https://github.com/cyrowall/cyrowall">Repo</a></body></html>\n',
            encoding="utf-8",
        )
        if audit_static_site_dir(good_site):
            print("ERROR: compliant static site reported false errors", file=sys.stderr)
            return 1

        bad_site = tmp / "bad_site"
        bad_site.mkdir()
        (bad_site / "index.html").write_text(
            '<script src="https://cdn.evil.invalid/analytics.js"></script><script>alert(1)</script>',
            encoding="utf-8",
        )
        bad_site_errs = audit_static_site_dir(bad_site)
        if len(bad_site_errs) < 3:
            print(f"ERROR: hostile static site missed checks: {bad_site_errs}", file=sys.stderr)
            return 1

    print(
        "PASS: release SHA-256 + detached OpenPGP sign/verify/tamper-reject + "
        "static site CSP/HSTS/no-3p/no-cookie/security.txt self-tests passed"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CyroWall release & static website security verifier")
    parser.add_argument("--self-test", action="store_true", help="Run offline synthetic verification self-test")
    parser.add_argument("--site-dir", type=Path, help="Audit a static website directory")
    parser.add_argument("--headers-file", type=Path, help="Audit a static host `_headers` policy file")
    parser.add_argument(
        "--check-docs",
        action="store_true",
        help="Verify required Phase 14 compliance/release files and scan for unnegated banned claims",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root for --check-docs",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if not (args.site_dir or args.headers_file or args.check_docs):
        parser.print_help()
        return 2

    all_errs: List[str] = []
    if args.site_dir:
        all_errs.extend(audit_static_site_dir(args.site_dir))
    if args.headers_file:
        if not args.headers_file.is_file():
            all_errs.append(f"headers file does not exist: {args.headers_file}")
        else:
            all_errs.extend(audit_http_headers(parse_headers_file(args.headers_file)))
    if args.check_docs:
        all_errs.extend(audit_release_docs(args.repo_root.resolve()))

    if all_errs:
        for e in all_errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    print("PASS: static site, HTTP security headers, and Phase 14 release/claims checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
