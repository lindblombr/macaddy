#!/usr/bin/env bash
# Builds the pinned custom Caddy runtime for mac-gateway.
# SPEC §2 (build strategy) + §7 UP-1/UP-2 (trusted artifact, provenance).
#
# This script is the single source of truth for pinned versions.
# Output: dist/caddy-<version>-<os>-<arch> + .sha256 + .minisig + provenance.json
set -euo pipefail

CADDY_VERSION="v2.11.9"
SECURITY_VERSION="v1.8.1"
# Coraza WAF (OWASP CRS-compatible). v2.6.1 is the latest stable release and
# tracks the caddy 2.11 line (go.mod pins caddy/v2 v2.11.4).
CORAZA_VERSION="v2.6.1"
# cloudflare: pinned to the commit that adds cfut_/cfat_ token support
# (newCloudflareTokenRegexp). v0.2.4 (last tag) only matches legacy 35-50
# char tokens and rejects modern user/account API tokens. Tracked upstream;
# revert to a tag once one ships with the fix. See SPEC §12.9.
CLOUDFLARE_VERSION="a8737d095ad5a48ca031cea6ab704057dbc2d250"
DESEC_VERSION="v1.1.0"
ROUTE53_VERSION="v1.6.3"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
KEY="$ROOT/.signing/caddy-signing.key"
PUB="$ROOT/runtime/signing-key.pub"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"   # darwin
ARCH="$(uname -m)"                              # arm64 | x86_64
ART="$DIST/caddy-${CADDY_VERSION}-${OS}-${ARCH}"

XCADDY="$(go env GOPATH)/bin/xcaddy"
if [ ! -x "$XCADDY" ]; then
  echo "xcaddy not found at $XCADDY" >&2
  echo "Install with: go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest" >&2
  exit 1
fi

mkdir -p "$DIST" "$ROOT/.signing"

# One-time minisign keypair. Private key lives in .signing/ (gitignored) and
# never leaves this machine unless the user chooses to publish it. The public
# half is committed so any clone can verify artifacts (UP-1).
if [ ! -f "$KEY" ]; then
  echo "Generating minisign keypair (empty passphrase)..."
  printf '\n\n' | minisign -G -p "$PUB" -s "$KEY" -t "mac-gateway runtime signing" >/dev/null
  echo "Wrote public key to $PUB — commit it. Private key at $KEY — back it up."
fi

echo "Building caddy ${CADDY_VERSION} with pinned plugins (first build downloads modules)..."
"$XCADDY" build "$CADDY_VERSION" \
  --with "github.com/greenpau/caddy-security@${SECURITY_VERSION}" \
  --with "github.com/corazawaf/coraza-caddy/v2@${CORAZA_VERSION}" \
  --with "github.com/caddy-dns/cloudflare@${CLOUDFLARE_VERSION}" \
  --with "github.com/caddy-dns/desec@${DESEC_VERSION}" \
  --with "github.com/caddy-dns/route53@${ROUTE53_VERSION}" \
  --output "$ART"

# Checksum + detached signature (UP-1 verification inputs)
( cd "$DIST" && shasum -a 256 "$(basename "$ART")" > "$(basename "$ART").sha256" )
printf '\n' | minisign -Sm "$ART" -s "$KEY"

# Provenance record (UP-2): what exactly produced this binary
SHA="$(shasum -a 256 "$ART" | cut -d' ' -f1)"
cat > "$DIST/provenance.json" <<EOF
{
  "caddy": "${CADDY_VERSION}",
  "plugins": {
    "github.com/greenpau/caddy-security": "${SECURITY_VERSION}",
    "github.com/corazawaf/coraza-caddy/v2": "${CORAZA_VERSION}",
    "github.com/caddy-dns/cloudflare": "${CLOUDFLARE_VERSION}",
    "github.com/caddy-dns/desec": "${DESEC_VERSION}",
    "github.com/caddy-dns/route53": "${ROUTE53_VERSION}"
  },
  "target": "${OS}-${ARCH}",
  "built_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "go": "$(go version | awk '{print $1, $3, $4}')",
  "xcaddy": "$("$XCADDY" version 2>/dev/null | head -1 || echo unknown)",
  "repo_commit": "$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)",
  "sha256": "${SHA}"
}
EOF

echo ""
echo "Built: $ART"
shasum -a 256 "$ART"
echo "Signed + checksummed. Run 'make verify' to check."