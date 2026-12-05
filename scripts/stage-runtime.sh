#!/usr/bin/env bash
# Stages the built runtime artifact into the app bundle's Resources (SPEC OC-1,
# §12.7). The artifact inside the bundle is integrity-protected by the app's
# code signature; the SHA-256 sidecar is a corruption guard checked at unpack
# time by RuntimeInstaller.installEmbedded.
#
# Runs as a pre-build script phase (see project.yml). Fails loudly when
# dist/ has no artifact — no silent empty bundles.
set -euo pipefail

SRC="${SRCROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
DIST="$SRC/dist"

if [ -z "${UNLOCALIZED_RESOURCES_FOLDER_PATH:-}" ] || [ -z "${BUILT_PRODUCTS_DIR:-}" ]; then
  echo "error: stage-runtime.sh must run inside an Xcode build phase" >&2
  exit 1
fi

ART="$(ls "$DIST"/caddy-*-darwin-* 2>/dev/null | grep -v -e '\.sha256' -e '\.minisig' | head -1 || true)"
if [ -z "$ART" ]; then
  echo "error: no runtime artifact in dist/ — run 'make runtime' before building the app." >&2
  exit 1
fi

DEST="$BUILT_PRODUCTS_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/runtime"
mkdir -p "$DEST"
cp "$ART" "$DEST/caddy"
cp "$ART.sha256" "$DEST/caddy.sha256"
cp "$DIST/provenance.json" "$DEST/provenance.json"
chmod 755 "$DEST/caddy"
echo "Staged embedded runtime: $(basename "$ART")"