#!/usr/bin/env bash
# Helper: download a package wheel (no build, no code execution), scan the unpacked content,
# then install THAT SAME wheel if you approve. Usage: scripts/package_scan_and_install.sh requests==2.33.1
#
# - Wheels only (--only-binary :all:): `pip download` of an sdist runs its setup.py, i.e. the
#   very code we have not audited yet.
# - The install uses the downloaded file (--no-index), so what is installed is exactly what was
#   scanned (no second download that could differ).
set -uo pipefail
PKG_SPEC="${1:?usage: $0 <package[==version]>}"
WORKDIR="$(mktemp -d /tmp/suscheck_pkg_scan.XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "Downloading wheel for $PKG_SPEC (no build)..."
if ! pip download --no-deps --only-binary :all: --dest "$WORKDIR/dl" "$PKG_SPEC"; then
  echo "No wheel available for $PKG_SPEC. Refusing to build an sdist; use: suscheck scan $PKG_SPEC"
  exit 2
fi

EXTRACT_DIR="$WORKDIR/extracted"
mkdir -p "$EXTRACT_DIR"
for f in "$WORKDIR"/dl/*.whl; do
  python -m zipfile -e "$f" "$EXTRACT_DIR"
done

echo "Running suscheck scan on $EXTRACT_DIR"
suscheck scan "$EXTRACT_DIR" --profile deep
RC=$?
if [ "$RC" -ne 0 ]; then
  echo "suscheck scan returned non-zero ($RC). Inspect findings before installing."
  exit "$RC"
fi

read -r -p "Install the scanned wheel for $PKG_SPEC now? [y/N] " yn
case "$yn" in
  [Yy]*) pip install --no-deps --no-index "$WORKDIR"/dl/*.whl ;;
  *) echo "Installation cancelled"; exit 0 ;;
esac
