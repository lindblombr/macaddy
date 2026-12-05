#!/usr/bin/env bash
# Verifies the dist/ runtime artifact per SPEC §7 UP-1:
#   1. SHA-256 checksum matches the sidecar .sha256
#   2. minisign detached signature verifies against the committed public key
#   3. Smoke run: the binary executes and reports its version
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
PUB="$ROOT/runtime/signing-key.pub"

ART="$(ls -t "$DIST"/caddy-*-darwin-* 2>/dev/null | grep -v -e '\.sha256' -e '\.minisig' | head -1 || true)"
if [ -z "$ART" ]; then
  echo "No artifact found in dist/ — run 'make runtime' first." >&2
  exit 1
fi

echo "Verifying: $ART"
( cd "$DIST" && shasum -a 256 -c "$(basename "$ART").sha256" )
minisign -Vm "$ART" -p "$PUB"
"$ART" version
echo ""
echo "OK: checksum, signature, and smoke run all passed."