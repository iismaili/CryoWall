#!/usr/bin/env bash
# Offline, reproducible Fedora RPM build script for CyroWall (Faz 13, ADR-015).
#
# Never installs onto the host system, never performs network fetches, and never reads
# signing keys from the repository. Outputs RPM, CycloneDX SBOM, and SHA256SUMS into
# an isolated output directory (default: /tmp/cyrowall-rpm-dist).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="0.1.0"
OUT_DIR="${1:-/tmp/cyrowall-rpm-dist}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO_ROOT" log -1 --format=%ct 2>/dev/null || date -u +%s)}"
export SOURCE_DATE_EPOCH

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d /tmp/cyrowall-rpmbuild-XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "[1/5] Building offline release binaries (--locked --features fanotify)..."
cargo build \
    --manifest-path "$REPO_ROOT/Cargo.toml" \
    --release \
    --offline \
    --locked \
    --features fanotify \
    -p cyrowalld \
    -p cyrowallctl \
    -p cyrowall-agent

echo "[2/5] Preparing deterministic source/staging tarball (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})..."
STAGE_DIR="$WORK_DIR/cyrowall-${VERSION}"
mkdir -p \
    "$STAGE_DIR/target/release" \
    "$STAGE_DIR/packaging/sbom" \
    "$STAGE_DIR/docs" \
    "$STAGE_DIR/scripts" \
    "$STAGE_DIR/bpf" \
    "$STAGE_DIR/ui/bin" \
    "$STAGE_DIR/ui/cyrowall_ui"

cp "$REPO_ROOT/target/release/cyrowalld" "$STAGE_DIR/target/release/"
cp "$REPO_ROOT/target/release/cyrowallctl" "$STAGE_DIR/target/release/"
cp "$REPO_ROOT/target/release/cyrowall-agent" "$STAGE_DIR/target/release/"
cp -a "$REPO_ROOT/packaging/." "$STAGE_DIR/packaging/"
cp "$REPO_ROOT/ui/bin/cyrowall-ui" "$STAGE_DIR/ui/bin/"
cp "$REPO_ROOT/ui/pyproject.toml" "$STAGE_DIR/ui/"
cp -a "$REPO_ROOT/ui/cyrowall_ui/." "$STAGE_DIR/ui/cyrowall_ui/"
find "$STAGE_DIR/ui/cyrowall_ui" -name '__pycache__' -type d -exec rm -rf {} +
find "$STAGE_DIR/ui/cyrowall_ui" -name '*.pyc' -delete
cp "$REPO_ROOT/Cargo.toml" "$REPO_ROOT/Cargo.lock" "$STAGE_DIR/"
cp "$REPO_ROOT/LICENSE-MIT" "$REPO_ROOT/LICENSE-APACHE" "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$REPO_ROOT/README.md" "$REPO_ROOT/SECURITY.md" "$REPO_ROOT/PRIVACY.md" "$REPO_ROOT/CHANGELOG.md" "$STAGE_DIR/"
cp "$REPO_ROOT/scripts/generate_sbom.py" "$STAGE_DIR/scripts/"
cp "$REPO_ROOT/bpf/cyrowall_telemetry.bpf.c" "$STAGE_DIR/bpf/"

for doc in INSTALL_FEDORA.md UNINSTALL.md RELEASE_NOTES_v0.1.0.md KNOWN_LIMITATIONS.md; do
    if [ -f "$REPO_ROOT/docs/$doc" ]; then
        cp "$REPO_ROOT/docs/$doc" "$STAGE_DIR/docs/"
    else
        echo "# CyroWall ${doc}" > "$STAGE_DIR/docs/$doc"
    fi
done

RPM_TOPDIR="$WORK_DIR/rpmbuild"
RPM_TMP="$WORK_DIR/tmp"
mkdir -p "$RPM_TOPDIR"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS} "$RPM_TMP"
tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner \
    -czf "$RPM_TOPDIR/SOURCES/cyrowall-${VERSION}.tar.gz" \
    -C "$WORK_DIR" "cyrowall-${VERSION}"
cp "$REPO_ROOT/packaging/rpm/cyrowall.spec" "$RPM_TOPDIR/SPECS/"

echo "[3/5] Running rpmbuild -bb --with prebuilt..."
TMPDIR="$RPM_TMP" rpmbuild \
    --define "_topdir ${RPM_TOPDIR}" \
    --define "_tmppath ${RPM_TMP}" \
    --define "source_date_epoch_from_changelog 0" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --with prebuilt \
    -bb "$RPM_TOPDIR/SPECS/cyrowall.spec"

echo "[4/5] Copying artifacts and generating SHA256SUMS..."
RPM_FILE="$(find "$RPM_TOPDIR/RPMS" -name "cyrowall-${VERSION}-*.rpm" -type f | head -n 1)"
UI_RPM_FILE="$(find "$RPM_TOPDIR/RPMS" -name "cyrowall-ui-${VERSION}-*.rpm" -type f | head -n 1)"
if [ -z "$RPM_FILE" ]; then
    echo "ERROR: rpmbuild did not produce core cyrowall RPM file" >&2
    exit 1
fi
if [ -z "$UI_RPM_FILE" ]; then
    echo "ERROR: rpmbuild did not produce optional cyrowall-ui RPM file" >&2
    exit 1
fi
cp "$RPM_FILE" "$OUT_DIR/"
cp "$UI_RPM_FILE" "$OUT_DIR/"
python3 "$REPO_ROOT/scripts/generate_sbom.py" \
    --repo-root "$REPO_ROOT" \
    --output "$OUT_DIR/cyrowall-${VERSION}-sbom.cdx.json"

RPM_BASENAME="$(basename "$RPM_FILE")"
UI_RPM_BASENAME="$(basename "$UI_RPM_FILE")"
(
    cd "$OUT_DIR"
    sha256sum "$RPM_BASENAME" "$UI_RPM_BASENAME" "cyrowall-${VERSION}-sbom.cdx.json" > SHA256SUMS
)

if [ -n "${CYROWALL_GPG_KEY_ID:-}" ]; then
    echo "[5/5] Creating detached OpenPGP signatures using external key ${CYROWALL_GPG_KEY_ID}..."
    gpg --batch --yes --armor --local-user "$CYROWALL_GPG_KEY_ID" \
        --detach-sign -o "$OUT_DIR/${RPM_BASENAME}.asc" "$OUT_DIR/${RPM_BASENAME}"
    gpg --batch --yes --armor --local-user "$CYROWALL_GPG_KEY_ID" \
        --detach-sign -o "$OUT_DIR/${UI_RPM_BASENAME}.asc" "$OUT_DIR/${UI_RPM_BASENAME}"
    gpg --batch --yes --armor --local-user "$CYROWALL_GPG_KEY_ID" \
        --detach-sign -o "$OUT_DIR/SHA256SUMS.asc" "$OUT_DIR/SHA256SUMS"
else
    echo "[5/5] Skipped release GPG signing (set CYROWALL_GPG_KEY_ID with external GNUPGHOME to sign)."
fi

echo "SUCCESS: RPM packages ready at $OUT_DIR/$RPM_BASENAME and $OUT_DIR/$UI_RPM_BASENAME"
