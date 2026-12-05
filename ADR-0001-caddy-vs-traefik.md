# ADR-0001: Proxy implementation choice — Caddy over Traefik

**Status:** Accepted (proposed, pending review)
**Date:** 2026-12-05
**Context:** mac-gateway targets exactly one proxy implementation. Candidates: Caddy 2.11.x, Traefik v3.8.x. (nginx/HAProxy rejected: no built-in ACME ergonomics for a desktop app, no dynamic hot-reload API suitable for UI-driven config, nginx requires reload-not-reload semantics and C-code attack surface; HAProxy lacks native ACME and HTTP/3 maturity on macOS.)

## Decision

Target **Caddy**, shipped as a custom `xcaddy` build pinned per app release, with the `caddy-security` plugin for OIDC/OAuth2.

## Rationale

1. **ACME/Let's Encrypt is first-class and zero-config.** Caddy's automatic HTTPS (issuance, renewal, OCSP stapling, HTTP↔HTTPS redirect) is the single biggest lever for the "one-click secure front door" goal. Traefik supports ACME but with more moving parts (resolvers, challenge config, DNS provider plugins compiled in via modules).
2. **Admin API fits a UI-driven app.** Caddy's config API is a REST interface that accepts a fully-rendered JSON config, validates it, and applies it atomically with zero dropped connections. This maps 1:1 to mac-gateway's Config Engine + CF-1/CF-2 requirements, including validate-before-apply. Traefik's file-provider model is workable but its dynamic-config API is oriented at service discovery, not "the UI owns the config".
3. **Protocols.** Both do HTTP/1.1/2/3. Caddy: HTTP/3 stable + default; gRPC/h2c backends natively via `reverse_proxy` transport config. Traefik v3: HTTP/3 GA; gRPC supported. Tie, slight edge Caddy for default-on HTTP/3 and simpler gRPC story.
4. **Auth.** Caddy + `caddy-security` gives OIDC (Google, Apple via generic/OIDC driver), OAuth2, MFA, and per-route policies in-process. Traefik has **no** built-in auth providers — you must run oauth2-proxy or similar as a sidecar and wire forward-auth, which contradicts the single-binary, one-click philosophy. This is the decisive requirement (req. 6).
5. **Operational simplicity.** One static Go binary, no runtime deps, trivial to sandbox into app storage, easy checksum/signature management (UP-1), easy version pinning and rollback (UP-4).
6. **Licensing.** Apache-2.0 (Caddy) vs MIT (Traefik) — both fine for a proprietary app that ships the binary unmodified-but-recompiled. caddy-security is MIT.

## Costs accepted

- **Custom build required.** Stock Caddy releases lack OIDC; we must publish our own xcaddy builds and own that release pipeline (M0). Mitigation: recipe is version-controlled; artifacts published to our GitHub Releases with checksums + signatures.
- **Plugin coupling.** caddy-security is a third-party plugin; version pinning and update cadence become ours to manage. Mitigation: pin plugin version per runtime release; UP-5 changelog surfacing covers it.
- **Less service-discovery magic than Traefik.** Irrelevant for v1: our backends are static upstreams (localhost, LAN, k8s NodePort).

## Consequences

- SPEC §2 (build strategy), §4.4 (auth via plugin), §7 (artifact pipeline) depend on this decision.
- If caddy-security proves unmaintainable for our needs, fallback is a forward-auth sidecar design (oauth2-proxy bundled as a second managed process) — flagged as risk R1 in the project risk register; would add a second lifecycle-managed process and complicate OC-1.