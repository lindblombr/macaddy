# mac-gateway

Mac-native reverse proxy manager (SwiftUI). Manages a pinned custom **Caddy**
runtime: lifecycle, config via UI, automatic Let's Encrypt, OIDC auth, DDNS,
WAF (Coraza/OWASP CRS), Kubernetes route backends (HTTPRoute resolution with
a last-known-good watcher), verified updates, and config rollback.

**Start here:** [`SPEC.md`](SPEC.md) (formal specification, v0.1.1) and
[`ADR-0001-caddy-vs-traefik.md`](ADR-0001-caddy-vs-traefik.md).

## Commands

| Command | What it does |
|---|---|
| `make generate` | Regenerate `MacGateway.xcodeproj` from `project.yml` (XcodeGen) |
| `make build` | Build the app (ad-hoc signed, Debug) |
| `make runtime` | Build the pinned custom Caddy artifact (xcaddy) → `dist/` with SHA-256 + minisign signature + provenance |
| `make verify` | Verify the artifact: checksum, signature, smoke run (SPEC UP-1) |
| `make check` | runtime + build + verify |

`make build` stages the verified artifact into the app bundle (pre-build phase). The app unpacks it on first run — no user steps, no network for the initial install (SPEC OC-1, §12.7).

## Runtime pinning

`runtime/build-caddy.sh` is the single source of truth for pinned versions
(Caddy + caddy-security + DNS plugins). Every build emits `dist/provenance.json`
recording versions, Go toolchain, repo commit, and the artifact SHA-256.

Signing: a minisign keypair is generated on first `make runtime`. The private
key stays in `.signing/` (gitignored); the public key is committed at
`runtime/signing-key.pub` so any checkout can verify artifacts.

## Status

M0 in progress — see SPEC.md §11 for the milestone plan.