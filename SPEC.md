# mac-gateway — Formal Specification

**Version:** 0.2.0-draft
**Date:** 2026-12-05
**Status:** Draft for review — all open questions resolved or deferred (see §12)
**Target platform:** macOS 15+ (Apple Silicon & Intel), SwiftUI, Swift 6 strict concurrency
**Deployment context:** personal project, single user, one gateway config + one proxy process per machine. Distribution channel deferred.

---

## 1. Vision & Scope

mac-gateway is a Mac-native reverse proxy manager. A user installs one app, and the app:

1. Downloads, verifies, and manages a bundled reverse proxy runtime (Caddy).
2. Generates and owns the proxy's configuration through a SwiftUI UI.
3. Runs the proxy as a supervised child process (start/stop/restart/reload, crash-restart, auto-start at login).
4. Issues and renews TLS certificates via Let's Encrypt automatically.
5. Optionally maintains a DDNS record so the gateway is reachable from anywhere behind NAT.
6. Optionally fronts services with OAuth2/OIDC authentication (Google, Apple, generic).

**Non-goals (v1):** container-based deployment, Linux/Windows support, multi-proxy backends, **Kubernetes-aware backends** (backends are opaque internal endpoints — whether they run on k8s is not this application's concern), **third-party tunnel/relay services in the data path** (Cloudflare Tunnel, Tailscale, ngrok): the data path stays direct — DDNS + the user's own port-forward is the sole point of entry, by design — mDNS/Bonjour service discovery, UI for arbitrary Caddyfile editing (escape hatch only).

**Primary use cases:**
- Expose AI model endpoints (oMLX) and Hindsight front-end/APIs running on the same or LAN machines.
- Expose services in a lab Kubernetes environment (via a NodePort/LoadBalancer on the LAN).
- Single global hostname(s), TLS, DDNS, port-forward on the user's router as the only manual network step.

---

## 2. Proxy Implementation Decision

**Decision: Caddy** (pinned release line 2.11.x, Apache-2.0). See `ADR-0001-caddy-vs-traefik.md` for the full comparison.

| Requirement | Caddy | Traefik v3 |
|---|---|---|
| Let's Encrypt / ACME out of the box | ✅ Built-in, automatic issuance + renewal + OCSP | ⚠️ Built-in but weaker ergonomics; DNS-01 requires provider plugins |
| HTTP/1.1, HTTP/2 | ✅ | ✅ |
| HTTP/3 (QUIC) | ✅ Stable, on by default | ✅ GA in v3 |
| gRPC / h2c backends | ✅ Native (`transport http { versions h2c }`) | ⚠️ Supported via protocol config |
| OIDC/OAuth2 (Google, Apple, generic) | ✅ Via `caddy-security` plugin (custom build) | ❌ None; requires forward-auth sidecar (oauth2-proxy) per deployment |
| Programmatic config + validation before apply | ✅ Admin REST API: `POST /config/` (atomic, validated), `POST /load` | ⚠️ Static file + dynamic providers; validation API is weaker |
| Hot reload without dropping connections | ✅ Atomic reload is a core design goal | ✅ |
| Single static binary, easy to embed | ✅ One Go binary, zero deps | ✅ One Go binary |
| Prometheus metrics | ✅ `/metrics` | ✅ |
| License | Apache-2.0 | MIT (v3 moved off some deps; check plugin licensing) |

**Caddy build strategy:** mac-gateway ships a **custom Caddy build** produced with `xcaddy`, pinned to an exact upstream version + plugin set:

```
xcaddy build v2.11.9 \
  --with github.com/greenpau/caddy-security@v1.8.1 \
  --with github.com/caddy-dns/cloudflare@v0.2.4 \
  --with github.com/caddy-dns/desec@v1.1.0 \
  --with github.com/caddy-dns/route53@v1.6.3
```

(Pins verified against upstream tags 2026-12-05; `runtime/build-caddy.sh` is the
single source of truth and emits `provenance.json` per build.)

The build recipe is version-controlled in this repo; every released mac-gateway build artifact includes the exact xcaddy command, upstream commit, plugin versions, and SHA-256 of the produced binary (§7).

---

## 3. Architecture

```
┌─────────────────────────────────────────────────────────┐
│ mac-gateway.app (SwiftUI, non-sandboxed)                │
│                                                         │
│  ┌─────────────┐  ┌──────────────┐  ┌────────────────┐  │
│  │ Config UI   │→ │ Config       │→ │ Proxy Runtime  │  │
│  │ (SwiftUI)   │  │ Engine       │  │ Manager        │  │
│  └─────────────┘  │ (render JSON │  │ (Process,     │  │
│  ┌─────────────┐  │  + validate) │  │  watchdog)    │  │
│  │ Gateway     │  └──────────────┘  └────────────────┘  │
│  │ Models      │  ┌──────────────┐  ┌────────────────┐  │
│  │ (SwiftData/ │  │ Updater      │  │ Cert Manager   │  │
│  │  JSON store)│  │ (fetch,     │  │ (ACME state,   │  │
│  └─────────────┘  │  verify)    │  │  renewal)      │  │
│                   └──────────────┘  └────────────────┘  │
│                   ┌──────────────┐  ┌────────────────┐  │
│                   │ DDNS Client  │  │ Log/Metrics    │  │
│                   │ (provider    │  │ tailer (JSON   │  │
│                   │  adapters)   │  │ logs, Prom)    │  │
│                   └──────────────┘  └────────────────┘  │
└─────────────────────────────────────────────────────────┘
         │ admin API (127.0.0.1:<random>)     │ listens
         ▼                                     ▼
   Caddy child process  ────────────────►  :80/:443 (configurable)
   (localhost-only admin API,             backends: localhost, LAN,
    token-authenticated)                   k8s NodePort, TLS/h2c
```

**Key decisions:**

- **App is non-sandboxed.** It must spawn a child process, bind privileged ports if configured, and write to Application Support. Mac App Store distribution is explicitly out of scope; distribution is direct download + notarization.
- **Privileged ports (one-click, one-time admin auth):** default listeners are 8080/8443 (unprivileged). If the user selects 80/443, the UI's "Enable privileged ports" button triggers exactly one macOS admin-authorization dialog (Authorization Services), which installs a tiny code-signed root LaunchDaemon (`com.mac-gateway.portbind`). The daemon performs `pfctl` rdr from 80/443 → the unprivileged Caddy ports; **Caddy itself never runs as root**. No Terminal interaction, no per-launch prompts. The daemon is signed, updates with the app, and uninstalls cleanly when the user disables the feature. Fallback: MDM-managed machines may block LaunchDaemon installation — the Doctor screen detects this and presents documented manual steps (pfctl rules or unprivileged ports).
- **Admin API binding:** Caddy's admin API binds to `127.0.0.1` on a random high port with a generated bearer token stored in the app's Keychain entry. Never exposed externally.
- **Config ownership:** The app is the single writer of Caddy config. Caddy is started with `--config <generated.json> --adapter json` (programmatic JSON, not Caddyfile) so the app owns a lossless round-trip model. The UI can show "advanced: edit JSON" read-mostly.
- **State location:** `~/Library/Application Support/mac-gateway/` — contains `caddy/` (binary, versions), `config/` (generated JSON, history snapshots), `certs/` (ACME account + cert storage dir passed via `--storage`), `logs/`.
- **Auto-start:** `SMAppService` login item, plus optional keep-alive LaunchAgent for "proxy runs even when app is closed" (user chooses; default: proxy runs with app, per "start proxy automatically on app start" requirement).

## 4. Functional Requirements

Requirement levels: **MUST** (hard), **SHOULD** (strongly desired), **MAY** (optional).

### 4.1 Runtime lifecycle
| ID | Level | Requirement |
|---|---|---|
| LR-1 | MUST | Start, stop, restart the proxy from the UI and from app launch/quit events. |
| LR-2 | MUST | Reload config without dropping in-flight connections (Caddy atomic reload via admin API). |
| LR-3 | MUST | Watchdog: detect process exit; auto-restart with exponential backoff (1s, 2s, 4s… capped 60s); surface consecutive-crash state to UI. |
| LR-4 | MUST | Auto-start proxy on app start when previously running or when user enabled "always on". |
| LR-5 | SHOULD | Graceful shutdown on app quit with configurable drain timeout (default 10s). |
| LR-6 | SHOULD | Health probe: after (re)start, verify listener ports are open and admin API responds; mark "healthy" only after probe passes. |

### 4.2 Listeners
| ID | Level | Requirement |
|---|---|---|
| L-1 | MUST | Multiple listeners (ports), each with: address, port, TLS on/off, protocol toggles (HTTP/1.1, HTTP/2, HTTP/3). |
| L-2 | MUST | Default HTTP→HTTPS redirect option per TLS listener; standalone non-TLS listeners permitted (e.g., LAN-only debug). |
| L-3 | MUST | Listener-level TLS config: mode = `automatic` (ACME), `manual` (user-supplied cert/key files or Keychain-imported PKCS#12), `none`. |
| L-4 | SHOULD | Per-listener mTLS: client CA bundle, require-or-verify mode, optional per-route client-cert identity forwarding to backends. |
| L-5 | MUST | Port conflict detection at bind time; surface clear error naming the conflicting process (via `lsof`). |

### 4.3 Virtual hosts & routes
| ID | Level | Requirement |
|---|---|---|
| VH-1 | MUST | Virtual hosts with host-based matching (exact, wildcard `*.example.com`) and path-based matching (prefix, regex), per listener. |
| VH-2 | MUST | Route priority: most-specific wins (exact host > wildcard; longest path prefix > regex), consistent with Caddy matcher semantics; UI shows resolved order. |
| VH-3 | MUST | Backends: multiple upstreams per route, each with scheme (`http`, `https`, `h2c`), host:port, optional TLS settings (verify on/off, custom CA, client cert for mTLS-to-backend). |
| VH-4 | MUST | Both TLS and non-TLS route backends (requirement 4). |
| VH-5 | MUST | Path rewriting UI: strip-prefix, replace-prefix, regex rewrite; header add/set/del; request/response header manipulation. |
| VH-6 | SHOULD | Load balancing: round-robin, least-conn, IP hash; active + passive health checks per upstream. |
| VH-7 | SHOULD | Per-route: compression, static response/file fallback, rate limiting, IP allow/deny lists, basic auth (as fallback when no OIDC). |
| VH-8 | MUST | HTTP/3 and gRPC handling: HTTP/3 negotiated per listener (L-1); gRPC backends via h2c transport selection in VH-3; gRPC over TLS end-to-end supported. |
| VH-9 | SHOULD | WebSocket passthrough (native in Caddy `reverse_proxy`; expose timeout controls). |

### 4.4 Authentication (OAuth2/OIDC)
| ID | Level | Requirement |
|---|---|---|
| A-1 | MUST | OIDC providers: Google, Apple (Sign in with Apple), plus generic OIDC (discovery URL + client id/secret). |
| A-2 | MUST | Generic OAuth2 (authorization-code + PKCE) for non-OIDC providers. |
| A-3 | MUST | Per-route (and per-vhost) auth requirement: `none` \| `oidc` \| `oauth2`; unauthenticated → redirect to portal or 401 for API routes (configurable per route). |
| A-4 | MUST | Session handling: cookie-based sessions with configurable TTL, secure flags, optional MFA passthrough (provider-side). |
| A-5 | SHOULD | Authorization rules: allow/deny by email domain, email list, group claim; per-route overrides. |
| A-6 | SHOULD | mTLS client identity as an auth source (client cert → allowed identities) — extends A-1..A-5. |
| A-7 | MUST | Secrets (client secrets, signing keys) stored in macOS Keychain, never in plaintext config on disk. |

Implementation: via the `caddy-security` plugin compiled into the shipped binary (§2). The app renders `security`/`authentication`/`authorization` policy JSON programmatically.

### 4.5 Configuration application & rollback
| ID | Level | Requirement |
|---|---|---|
| CF-1 | MUST | Every UI change produces a full config render → **dry-run validation** against Caddy admin API (`POST /config/` in validate mode or `/validate` endpoint) before committing. Validation errors surface in UI with field-level mapping where parseable. |
| CF-2 | MUST | On successful validation, apply via admin API (atomic, zero-downtime). |
| CF-3 | MUST | Config history: last N (default 20) applied configs snapshotted with timestamp + change summary. |
| CF-4 | MUST | **Automatic rollback:** if the proxy fails to start/reload, or crashes repeatedly (LR-3) within a soak window (default 120s) after applying a config, automatically revert to the last known-good snapshot and restart. Surface "reverted due to X" prominently in UI + notification. |
| CF-5 | MUST | Manual rollback: one-click "revert to this version" from history. |
| CF-6 | MUST | Config errors in the running proxy (ACME failures, backend unreachable warnings, admin API errors) surfaced in a Problems panel. |
| CF-7 | SHOULD | Diff view between any two snapshots. |

### 4.6 Logs & metrics
| ID | Level | Requirement |
|---|---|---|
| LM-1 | MUST | Structured JSON access logs + error logs tailed into the UI (filter by vhost, status class, method, path; live tail + persisted ring buffer on disk, default 7 days). |
| LM-2 | MUST | Prometheus metrics endpoint (`/metrics` on admin/localhost) scraped by the app; UI shows: request rate, p50/p95/p99 latency, error rate, bytes, per-vhost and per-upstream breakdowns, upstream health. |
| LM-3 | SHOULD | Charts (Swift Charts) with 1h/24h/7d windows; export raw metrics. |
| LM-4 | MAY | Alerting on sustained 5xx rate or upstream-down (local notifications). |

### 4.7 One-click enablement
| ID | Level | Requirement |
|---|---|---|
| OC-1 | MUST | First-run flow: install app → **Enable Gateway** button → app (1) unpacks the **embedded runtime from the app bundle** into app storage (integrity: the app's code signature over the bundle + SHA-256 corruption guard at unpack; no network, no user steps), (2) generates base config (localhost admin, default listener), (3) creates ACME account if Let's Encrypt enabled [M3], (4) starts proxy, (5) verifies health. User sees progress per step; any failure is recoverable and reported. |
| OC-2 | MUST | On subsequent launches, no user action needed: runtime present → start proxy per LR-4. |
| OC-3 | SHOULD | "Doctor" screen: checks ports, cert validity/expiry, DDNS record freshness, backend reachability, app version vs runtime version. |

## 5. TLS & Let's Encrypt

| ID | Level | Requirement |
|---|---|---|
| TLS-1 | MUST | Automatic certificate issuance + renewal via ACME (Let's Encrypt by default; ZeroSSL/LetsEncrypt-dev/staging selectable). |
| TLS-2 | MUST | Challenge types: `HTTP-01` (default when port 80/443 reachable) and `DNS-01` (when DDNS provider plugin available — works behind NAT without port forwarding). Auto-select per vhost with manual override. |
| TLS-3 | MUST | Automatic renewal (Caddy-managed, checked daily; app surfaces expiry countdown and renewal results). |
| TLS-4 | SHOULD | Staging CA toggle for testing (avoids LE rate limits). |
| TLS-5 | MUST | Onboarding: user enters domain(s) + chooses ACME email + (for DNS-01) provider credentials; app handles the rest, including CAA/propagation diagnostics on failure. |
| TLS-6 | SHOULD | mTLS: per-listener client CA management, CRL/OCSP considerations, revocation workflow documentation. |

## 6. DDNS

| ID | Level | Requirement |
|---|---|---|
| DD-1 | SHOULD | Built-in DDNS client maintaining A/AAAA (and CNAME) records for the gateway's hostnames. |
| DD-2 | SHOULD | Provider adapters v1: Cloudflare, DuckDNS, deSEC, Hurricane Electric, Route53. Adapter API designed for community additions. |
| DD-3 | MUST (if DD-1 used) | Record update on IP change (poll external echo services for public IP; interval default 60s), with provider API TTL respected. |
| DD-4 | MUST | Link DDNS hostnames to virtual hosts so ACME DNS-01 and vhost config stay consistent automatically. |
| DD-5 | SHOULD | NAT traversal helper: detect router WAN IP vs. local default gateway; warn when DDNS points at a private IP; document port-forward expectation (TCP 80/443 + UDP 443 for HTTP/3). |
| DD-6 | MAY | UPnP/IGD port mapping attempt (off by default, explicit opt-in, with clear warnings). |

## 7. Proxy Runtime Acquisition & Updates

| ID | Level | Requirement |
|---|---|---|
| UP-1 | MUST | **Scope: network-fetched artifacts only** (update feed per UP-3..UP-6). The initial runtime ships embedded in the app bundle (OC-1); its integrity comes from the app's code signature plus a SHA-256 corruption guard at unpack — no minisign/network step there. For downloaded artifacts: fetch only from the project's trusted source, verify SHA-256 **and** minisign signature against a pinned key; re-verify on every launch. Mismatch ⇒ quarantine + refuse to run + alert. |
| UP-2 | MUST | Pin a known-good runtime version per app release; app records installed version + provenance (build recipe, upstream commit). |
| UP-3 | MUST | Periodic update check (default weekly, user-adjustable) against the releases feed. |
| UP-4 | MUST | Update flow: download → verify → stage → validate config compatibility → swap → health probe → if failure, auto-revert to previous runtime binary and config snapshot (composes with CF-4). |
| UP-5 | MUST | Update UI: show version delta, changelog/release-notes summary, and **explicitly flag security-related changes** (CVE references, "security" labels in release notes) with higher-visibility styling. |
| UP-6 | MUST | Automatic updates when enabled: apply per UP-4 during a safe window (no in-flight config apply), with post-update health verification and auto-rollback. |
| UP-7 | SHOULD | Channel selection: stable / pre-release. |
| UP-8 | SHOULD | Offline/air-gapped mode: import a runtime artifact manually (still checksum-verified against a user-provided or bundled checksum). |
| UP-9 | MUST | **Upstream security-fix relay:** CI watches upstream Caddy and caddy-security releases; when a security-relevant release lands, CI automatically rebuilds the pinned custom artifacts and publishes them through the same UP-1 verification pipeline, so mac-gateway users receive upstream security fixes without waiting for a mac-gateway app release. Changelog aggregation (UP-5) merges upstream release notes so security flags survive the custom-build indirection. |
| UP-10 | MUST | **We own the update feed:** because artifacts are custom builds, upstream Caddy releases are *not* the update source — our verified artifacts are. Update availability therefore lags upstream by one CI cycle at most (see UP-9); the update UI shows "upstream latest vs installed" so the lag is visible, not hidden. |

## 8. UI Requirements (SwiftUI)

- **Navigation:** sidebar — Overview (status, health, doctor), Listeners, Virtual Hosts, Authentication, TLS/Certificates, DDNS, Logs, Metrics, Updates/History, Settings.
- **Editor model:** form-driven, declarative models (SwiftData or Codable JSON store); no free-form config editing in the happy path; "Advanced" JSON view is read-mostly with validation-on-edit.
- **State:** `@Observable` view models; async/await for admin-API and process control; strict concurrency (Swift 6).
- **Feedback:** toast + Problems panel for CF-6/L-5/TLS failures; notifications (UNUserNotificationCenter) for rollback events, cert renewal failures, update availability, crash-restart loops.
- **Accessibility:** full VoiceOver + Dynamic Type support (per project SwiftUI standards).

## 9. Security Posture

1. Admin API localhost-only + token; token in Keychain.
2. Client secrets/keys in Keychain; config files contain references, not secrets (Caddy `security` plugin secrets rendered at apply-time from Keychain into memory, not persisted — verify plugin behavior; fallback: encrypted blob with Keychain-wrapped key).
3. Notarized + Developer ID signed app; hardened runtime where compatible with child-process spawning.
4. Runtime binary verification on launch (UP-1).
5. Least privilege: proxy runs as the user (no root) unless privileged-port helper is enabled; helper scope limited to binding ports + `pfctl` rules.
6. Threat model doc to follow in `docs/threat-model.md` (v1 draft before beta).

## 10. Testing & Acceptance

- Unit: config engine (model→Caddy JSON), rollback state machine, checksum verifier, DDNS adapters (mocked APIs).
- Integration: spawn real Caddy in CI (macOS runner), apply configs, assert validation-error surfacing, crash-rollback (kill -9 mid-soak), cert issuance against LE staging.
- E2E smoke: one-click enable against localhost backend; HTTP/3 check via `curl --http3`; gRPC echo backend check; OIDC login flow against a mock provider.
- Acceptance gate for v1.0: every MUST in §4–§7 demonstrated by an automated test or a scripted acceptance run recorded in `docs/acceptance/`.

## 11. Milestones

| M | Scope | Exit criteria |
|---|---|---|
| M0 | Repo skeleton, Xcode project, CI, xcaddy build pipeline publishing verified artifacts | CI produces signed+checksummed Caddy artifact — **DONE 2026-12-05** (local pipeline; CI deferral per §12.5) |
| M1 | Runtime manager + one-click enablement (OC-1/2), basic listeners + one vhost, logs tail | "Install → Enable → serve localhost app over HTTP" demo — **DONE 2026-12-05**: supervised runtime actor (backoff watchdog, health probe), ConfigEngine validate-before-apply, verified installer (SHA-256+minisign, fails closed), SwiftUI Overview/Listeners/Logs UI; 16/16 tests incl. full-chain integration against the real binary |
| M2 | Full config engine: VH-1..VH-9, CF-1..CF-6, validation UI | Route/rewrite/LB matrix passing integration tests — **DONE 2026-12-05**: rewrite (strip prefix/suffix + regex), request/response headers, LB policies, active+passive health checks, compression, IP allow/deny — all rendered from probe-verified Caddy 2.11 schemas and validated against the real binary; CF-4 RollbackCoordinator (soak window + crash threshold, clock-injectable) wired into the model with auto + manual revert (CF-5) and a History UI; M1 JSON back-compat verified; 33/33 tests |
| M3 | TLS: ACME auto + staging, cert UI, TLS-5 onboarding | LE staging issuance + renewal observed — **DONE 2026-12-05**: full live DNS-01 issuance against Let's Encrypt staging succeeded end-to-end (mac-gateway ConfigEngine → Caddy → Cloudflare TXT → LE validation → cert in storage: CN=gatese2e.lab4t.xyz, issuer (STAGING) Artificial Amaranth, 90-day validity). Live test caught + fixed a real renderer bug: `automatic_https.disable` suppressed the entire ACME lifecycle. ACME certs now persist to the app's certsDir via the file_system storage module. Remaining: renewal observation (Caddy renews at <30d; cert too new to force), cert expiry browser UI. |
| M4 | Auth: caddy-security integration, Google/Apple/generic OIDC, per-route policies | Mock-provider login gate on a route — **DONE (engine+UI+keychain) 2026-12-05**: caddy-security v1.8.1 app rendering (identity providers w/ google driver + generic discovery, portal, policy w/ ACL rules + bypass), per-route authenticator gates w/ opt-out, guards for half-configured auth, Authentication panel + per-route auth picker; full auth chain validates against the real binary (validate provisions but never contacts IdPs — probe-verified); **A-7 keychain secrets LANDED 2026-12-05**: SecretStore protocol + KeychainSecretStore (Security.framework, live-probed) + InMemorySecretStore; model carries keychain refs only (dns.<kind>.token, oidc.<name>.client_secret), ConfigEngine + DDNSCoordinator resolve at render/request time, fail-closed on missing secret; legacy inline secrets auto-migrated on launch; provider removal deletes the keychain entry; 92/92 tests. **Remaining:** live login against a real/mock IdP, mTLS-as-identity-source (A-6). |
| M5 | Updates: UP-1..UP-6, rollback-on-bad-runtime | Forced-bad-runtime rollback demo — **DONE (engine+UI+activity) 2026-12-05**: RuntimeUpdater (fetch→verify SHA-256+minisign→stage→swap→health probe→auto-revert, UP-1/UP-4), update records with changelog+security flags (UP-2/UP-5), configurable feed per §12.5 (default: embedded mode, feed disabled), Runtime card on Overview; **Activity feed** (user request 2026-12-05): categorized event stream (certificate/dns/runtime/config/update) fed by app events + classified Caddy log lines, JSONL-persisted, Activity panel with filters; 72/72 tests incl. updater fail-closed paths. **Remaining:** UP-3 periodic feed check + UP-6 auto-apply scheduler (needs a live feed — personal agent per §12.5), forced-bad-runtime live demo. |
| M6 | DDNS adapters + DNS-01 auto-selection | Cloudflare + deSEC record lifecycle demo — **DONE (Cloudflare) 2026-12-05**: DDNSConfig model + PublicIPResolver (3 echo services, failover) + DNSRecordManager (Cloudflare CRUD, probe-verified) + DDNSCoordinator poll loop with activity events; DDNS panel UI (shares DNS-01 credentials — one onboarding, two jobs); live E2E against the real lab4t.xyz zone PASSED (resolve → create/verify → idempotent no-op → cleanup); 80/80 tests. **Remaining:** deSEC/Route53 record adapters (shape proven, live tests pending), DD-5 NAT-traversal warnings + DD-6 UPnP (opt-in), wiring DDNS hostname ↔ vhost auto-consistency (DD-4). |
| M7 | Metrics UI, doctor, polish, notarized beta | Acceptance gate §10 — **PARTIAL 2026-12-05**: **DONE**: Doctor screen (OC-3): MetricsParser (Prometheus text exposition, probe-verified against live /metrics: 49 series), Doctor engine (runtime/admin reachability, version vs pin, listener ports, cert expiry, DDNS freshness, backend TCP-dial reachability), CertScanner (PEM→DER→SecCertificateCopyValues, OID 2.16.840.1.113741.2.1.1.1.7 probe-verified), DoctorView UI panel; live verification against the running runtime passed; 117/117 tests. **Remaining:** §10 acceptance-gate recording (docs/acceptance/), cert-expiry browser depth, notarized beta (**BLOCKED: no codesigning identities on this machine — needs a Developer ID cert**), final polish pass. |

## 12. Open Questions

1. ~~**Privileged ports:** ship the root launchd helper in M1, or defer to pfctl instructions?~~ **DECIDED 2026-12-05:** one-click "Enable privileged ports" button → single macOS admin dialog → signed root LaunchDaemon doing pfctl rdr; Caddy never runs as root. MDM fallback documented via Doctor screen. (See §3, key decisions.)
2. **caddy-security secret persistence:** confirm whether plugin secrets can be kept out of on-disk config; if not, implement the Keychain-wrapped encrypted blob fallback. *Spiked in M4-early, not M4-late.*
3. ~~**k8s backends:** v1 uses static upstreams (NodePort IPs). Should we add a "kubernetes service" provider?~~ **DECIDED 2026-12-05:** out of scope entirely. Backends are opaque internal endpoints; k8s awareness is explicitly a non-goal (§1).
4. ~~**Multi-user/multi-profile:** single gateway config per machine assumed.~~ **DECIDED 2026-12-05:** one configuration, one proxy process, per machine. No multi-profile design.
5. ~~**Distribution:** direct-download DMG + appcast (Sparkle) vs. homebrew cask only.~~ **DEFERRED 2026-12-05:** personal project; distribution channel undecided ("cross that bridge when we get there"). Consequences accepted for now: (a) no Sparkle/appcast work in M0–M7; (b) the runtime update feed (§7) may target a local/self-hosted artifact location instead of public GitHub Releases — UP-1/UP-4 verification semantics are unchanged, only the feed URL is configurable; (c) upstream-update integration for the custom Caddy build (UP-9) will be handled by the user's own agent rather than a published CI pipeline — the spec keeps UP-9's *semantics* (rebuild on upstream security release, re-verify, surface in changelog) but the *execution* is a personal automation, not a product feature.
6. **Data-path policy (decided 2026-12-05):** no third-party tunnels/relays in the data path, ever. Reachability = DDNS + user's port-forward. Trade accepted: availability tied to the user's IP and forward correctness; DD-5 + Doctor screen exist to catch misconfiguration.
7. **Embedded runtime (decided 2026-12-05):** the Caddy artifact is built by `make runtime` and **staged into the app bundle** at build time (`scripts/stage-runtime.sh`, pre-build phase). Enable Gateway unpacks it from the bundle — zero user steps, zero network for first run. Trust anchor = the app's code signature (Developer ID/notarization); the embedded SHA-256 is a corruption guard. App releases pin the runtime version (app update = runtime update); upstream tracking stays with the user's automation per §12.5/UP-9 semantics. Consequences: app binary grows ~73 MB; `make build` fails loudly if `dist/` has no verified artifact.
8. **Registrar vs DNS provider (noted 2026-12-05):** mac-gateway integrates with DNS *providers* that have APIs (Cloudflare, deSEC, Route53, …), not registrars. Squarespace Domains (the user's registrar, ex-Google Domains) has **no public API** — dashboard-only DNS. Resolution: keep the registration at Squarespace and delegate its nameservers to an API-capable provider (Cloudflare free tier recommended; the cloudflare adapter already ships in the runtime for DNS-01 and will power M6 DDNS). Registrar and DNS provider are decoupled; this is a one-time manual nameserver change. Consistent with §12.6: delegation affects the control path only — traffic stays direct to the user's IP.

---

* Companion docs: `ADR-0001-caddy-vs-traefik.md` (decision record), `docs/threat-model.md` (planned). *