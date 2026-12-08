import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M4 render: caddy-security shapes")
struct M4RenderTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    func baseConfig(routeAuth: RouteAuth? = nil) -> GatewayConfig {
        var route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8000")])
        route.auth = routeAuth
        let auth = AuthSettings(
            portal: AuthPortal(name: "gw-portal", providerNames: ["google"]),
            policy: AuthPolicy(name: "gw-policy", authURLPath: "/login",
                               bypassPrefixes: ["/healthz"]),
            providers: [IdentityProvider.googlePreset(clientID: "gid", clientSecret: "***")]
        )
        return GatewayConfig(
            listeners: [Listener(port: 8080, vhosts: [
                VHost(hosts: ["gw.test"], routes: [route])
            ])],
            auth: auth)
    }

    func securityConfig(_ data: Data) throws -> [String: Any] {
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let apps = obj["apps"] as! [String: Any]
        return (apps["security"] as! [String: Any])["config"] as! [String: Any]
    }

    func routes(_ data: Data) throws -> [[String: Any]] {
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let apps = obj["apps"] as! [String: Any]
        let servers = (apps["http"] as! [String: Any])["servers"] as! [String: Any]
        return (servers["srv0"] as! [String: Any])["routes"] as! [[String: Any]]
    }

    /// Find the first route whose path match contains the given pattern.
    /// Robust to route reordering (the single-provider login redirect shifts
    /// indices), unlike raw rs[n] access.
    func route(matchingPath path: String, in routes: [[String: Any]]) throws -> [String: Any] {
        for r in routes {
            let match = r["match"] as? [[String: Any]] ?? []
            for m in match {
                if let paths = m["path"] as? [String], paths.contains(path) {
                    return r
                }
            }
        }
        throw NSError(domain: "test", code: 1,
                      userInfo: [NSLocalizedDescriptionKey: "no route matches \(path)"])
    }

    @Test("google provider renders oauth identity with driver google")
    func googleProvider() throws {
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let sec = try securityConfig(data)
        let providers = sec["identity_providers"] as! [[String: Any]]
        #expect(providers.count == 1)
        #expect(providers[0]["name"] as? String == "google")
        #expect(providers[0]["kind"] as? String == "oauth")
        let params = providers[0]["params"] as! [String: Any]
        #expect(params["driver"] as? String == "google")
        #expect(params["client_id"] as? String == "gid")
        #expect(params["metadata_url"] == nil) // google driver presets it
    }

    @Test("apple preset renders generic driver with metadata_url")
    func applePreset() throws {
        var cfg = baseConfig()
        cfg.auth?.providers = [.applePreset(clientID: "aid", clientSecret: "***")]
        cfg.auth?.portal.providerNames = ["apple"]
        let data = try engine.render(cfg, adminPort: 19090)
        let sec = try securityConfig(data)
        let params = ((sec["identity_providers"] as! [[String: Any]])[0]["params"]) as! [String: Any]
        #expect(params["driver"] as? String == "generic")
        #expect(params["metadata_url"] as? String == "https://appleid.apple.com/.well-known/openid-configuration")
    }

    @Test("portal renders with provider wiring + token lifetime")
    func portal() throws {
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let sec = try securityConfig(data)
        let portals = sec["authentication_portals"] as! [[String: Any]]
        #expect(portals.count == 1)
        #expect(portals[0]["name"] as? String == "gw-portal")
        #expect(portals[0]["identity_providers"] as? [String] == ["google"])
        let store = portals[0]["crypto_key_store_config"] as! [String: Any]
        #expect(store["token_lifetime"] as? Int == 900)
        #expect(store["auto_generate_algo"] as? String == "ES512")
    }

    @Test("policy renders acl rules + bypass + token sources")
    func policy() throws {
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let sec = try securityConfig(data)
        let policies = sec["authorization_policies"] as! [[String: Any]]
        #expect(policies.count == 1)
        #expect(policies[0]["auth_url_path"] as? String == "/login")
        #expect(policies[0]["allowed_token_sources"] as? [String] == ["cookie", "header"])
        let bypass = policies[0]["bypass_configs"] as! [[String: Any]]
        #expect(bypass[0]["match_type"] as? String == "prefix")
        #expect(bypass[0]["uri"] as? String == "/healthz")
        let rules = policies[0]["access_list_rules"] as! [[String: Any]]
        #expect((rules[0]["conditions"] as? [String])?.first == "match roles authp/user")
    }

    @Test("requiredRole renders role condition")
    func requiredRole() throws {
        var cfg = baseConfig()
        cfg.auth?.policy.requiredRole = "authp/admin"
        let data = try engine.render(cfg, adminPort: 19090)
        let sec = try securityConfig(data)
        let rules = ((sec["authorization_policies"] as! [[String: Any]])[0]["access_list_rules"]) as! [[String: Any]]
        #expect((rules[0]["conditions"] as? [String])?.first == "match roles authp/admin")
    }

    @Test("portal trusts login redirects to configured vhost domains")
    func trustedLoginRedirects() throws {
        // go-authcrunch v1.7+ blanks redirect_url without an explicit trust
        // config (open-redirect protection). The engine must emit
        // trusted_login_redirect_uri_configs derived from the vhost hosts,
        // or users never return to the original path after login.
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let sec = try securityConfig(data)
        let portals = sec["authentication_portals"] as! [[String: Any]]
        let trust = portals[0]["trusted_login_redirect_uri_configs"] as? [[String: Any]]
        #expect(trust != nil, "portal must carry trusted_login_redirect_uri_configs")
        let entry = try #require(trust?.first)
        #expect(entry["domain_match_type"] as? String == "suffix")
        #expect(entry["domain"] as? String == "gw.test")
        #expect(entry["path_match_type"] as? String == "prefix")
        #expect(entry["path"] as? String == "/")
    }

    @Test("portal assigns the policy's required role to every authenticated user")
    func portalUserRoleTransformer() throws {
        // Root cause of the 2026-12-06 403: caddy-security's role tiers give
        // every login only `authp/guest` unless a portal user transformer
        // adds the role the gate's ACL matches. Debug capture showed
        // "acl rule miss ... roles:[authp/guest]". The engine must inject the
        // role via user_transformer_configs, tracking the policy's required
        // role so gate and portal can never drift.
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let sec = try securityConfig(data)
        let portals = sec["authentication_portals"] as! [[String: Any]]
        let transforms = portals[0]["user_transformer_configs"] as? [[String: Any]]
        let entry = try #require(transforms?.first)
        #expect(entry["matchers"] as? [String] == ["match any"])
        let actions = try #require(entry["actions"] as? [String])
        #expect(actions == ["action add role authp/user"])  // default requiredRole

        // And it tracks a custom requiredRole.
        var cfg = baseConfig()
        cfg.auth?.policy.requiredRole = "authp/admin"
        let data2 = try engine.render(cfg, adminPort: 19090)
        let sec2 = try securityConfig(data2)
        let portals2 = sec2["authentication_portals"] as! [[String: Any]]
        let transforms2 = portals2[0]["user_transformer_configs"] as? [[String: Any]]
        let actions2 = try #require(transforms2?.first?["actions"] as? [String])
        #expect(actions2 == ["action add role authp/admin"])
    }

    @Test("policy carries an explicit crypto keystore config")
    func policyCryptoKeystore() throws {
        // M4 fix (2026-12-06): the policy must render raw_crypto_key_store_config
        // (the form PolicyConfig.Validate() consumes — it rebuilds the
        // structured field from raw directives). Without it the gate provisions
        // on library defaults; matching the canonical adapter shape keeps the
        // signing key consistent with the portal via the shared state store.
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let sec = try securityConfig(data)
        let policies = sec["authorization_policies"] as! [[String: Any]]
        let raw = policies[0]["raw_crypto_key_store_config"] as? [String]
        #expect(raw != nil, "policy must carry raw_crypto_key_store_config")
        #expect(raw?.contains { $0.hasPrefix("crypto default token lifetime") } == true)
    }

    @Test("protected route gets the authorization (policy) gate, not the portal handler")
    func routeGate() throws {
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let rs = try routes(data)
        // M4 fix (2026-12-06): the protected route must carry the
        // `authorization` handler (policy gate) — NOT `authenticator` (portal
        // UI), which 404'd non-portal paths. Found by path (single-provider
        // redirect route shifts indices).
        let protected = try route(matchingPath: "/*", in: rs)
        let protectedHandle = protected["handle"] as! [[String: Any]]
        #expect(protectedHandle.first?["handler"] as? String == "authorization")
    }

    @Test("login-path route serves the portal via the authenticator handler")
    func portalRoute() throws {
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let rs = try routes(data)
        // The portal route (found by /oauth2/* — unique to it).
        let portal = try route(matchingPath: "/oauth2/*", in: rs)
        let match = portal["match"] as! [[String: Any]]
        let paths = match[0]["path"] as! [String]
        // CRITICAL: the route must ALSO match /oauth2/* — the authenticator
        // serves provider login initiation + callbacks from that namespace;
        // without it /oauth2/<provider> matches no route → bare 401 (the
        // dead-ended login flow reported 2026-12-06).
        #expect(paths.contains("/oauth2/*"), "portal route must match /oauth2/*")
        // The login page references assets at the ROOT (/assets/..., /favicon),
        // not under /login. go-authcrunch serves those namespaces from the
        // authenticator; without them a catch-all gated vhost (memory.lab4t.xyz)
        // intercepts /assets/* and 302s it to /login, breaking portal styling
        // (user-reported 2026-12-06).
        #expect(paths.contains("/assets/*"), "portal route must match /assets/*")
        #expect(paths.contains("/favicon*"), "portal route must match /favicon*")
        #expect(paths.contains("/logout"), "portal route must match /logout")
        // Its handle is a subroute wrapping the authenticator (portal UI).
        let outer = portal["handle"] as! [[String: Any]]
        #expect(outer.first?["handler"] as? String == "subroute")
        let inner = outer[0]["routes"] as! [[String: Any]]
        let ih = inner[0]["handle"] as! [[String: Any]]
        #expect(ih.first?["handler"] as? String == "authenticator")
        #expect(ih.first?["portal_name"] as? String == "gw-portal")
    }

    @Test("single-provider portal auto-redirects the login path to the provider")
    func singleProviderAutoRedirect() throws {
        // caddy-security always renders a provider chooser (auto_redirect_url
        // is a dead field). With exactly one provider, the engine must skip the
        // chooser: a static_response route redirects /login -> /oauth2/<realm>
        // preserving the query (redirect_url). It must WIN the match, so it
        // precedes the portal route.
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let rs = try routes(data)
        let redirectRoute = try route(matchingPath: "/login", in: rs)
        let handle = redirectRoute["handle"] as! [[String: Any]]
        let inner = handle[0]["routes"] as! [[String: Any]]
        let resp = inner[0]["handle"] as! [[String: Any]]
        #expect(resp[0]["handler"] as? String == "static_response")
        #expect(resp[0]["status_code"] as? Int == 302)
        let headers = resp[0]["headers"] as! [String: [String]]
        // baseConfig's single provider is named "google" (realm falls back to name).
        #expect(headers["Location"]?.first?.hasPrefix("/oauth2/google") == true,
                "login must redirect to the single provider")
        #expect(headers["Location"]?.first?.contains("{http.request.uri.query}") == true,
                "redirect must preserve the query string (redirect_url)")
        // The redirect must come BEFORE the portal route (so it wins /login).
        func hasPath(_ p: String) -> Bool {
            rs.contains { r in
                let match = (r["match"] as? [[String: Any]]) ?? []
                return match.contains { ($0["path"] as? [String])?.contains(p) == true }
            }
        }
        let redirectIdx = rs.firstIndex { r in
            let match = (r["match"] as? [[String: Any]]) ?? []
            return match.contains { ($0["path"] as? [String])?.contains("/login") == true }
        }
        let portalIdx = rs.firstIndex { r in
            let match = (r["match"] as? [[String: Any]]) ?? []
            return match.contains { ($0["path"] as? [String])?.contains("/oauth2/*") == true }
        }
        #expect(redirectIdx != nil && portalIdx != nil && redirectIdx! < portalIdx!,
                "login redirect route must precede the portal route")
        #expect(hasPath("/login") && hasPath("/oauth2/*"))
        // The chooser portal route is still present (for assets/oauth2/etc.).
        let portal = try route(matchingPath: "/oauth2/*", in: rs)
        let portalPaths = (portal["match"] as! [[String: Any]])[0]["path"] as! [String]
        #expect(portalPaths.contains("/assets/*"))
    }

    // MARK: - Issue #5: portal routes must not capture opted-out vhosts

    /// Render helper: find the portal (authenticator) route and return its
    /// host matcher, if any.
    func portalHosts(_ data: Data) throws -> [String]? {
        let rs = try routes(data)
        let portal = try route(matchingPath: "/oauth2/*", in: rs)
        let match = portal["match"] as! [[String: Any]]
        #expect(match.count == 1, "portal route must be ONE matcher set (issue #6)")
        return match[0]["host"] as? [String]
    }

    @Test("opted-out vhost is excluded from the portal's host scope (issue #5)")
    func portalScopedAwayFromOptedOutVhost() throws {
        // The live registry.lab4t.xyz case: one auth vhost, one opted-out
        // vhost on the same listener. The portal must scope to the auth host
        // only, so the public vhost's /login and /assets/* reach its own
        // backend instead of being captured.
        var publicRoute = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8675")])
        // Explicit RouteAuth.none — a bare .none would resolve to Optional.none
        // (the same trap M4Tests.routeOptOut documents).
        publicRoute.auth = RouteAuth.none
        var cfg = baseConfig()
        // baseConfig's gw.test route has auth == nil → inherit → gated.
        cfg.listeners[0].vhosts.append(VHost(hosts: ["registry.test"], routes: [publicRoute]))
        let data = try engine.render(cfg, adminPort: 19090)
        let hosts = try portalHosts(data)
        #expect(hosts == ["gw.test"], "portal must scope to the non-opted-out host only")
    }

    @Test("all vhosts opted out → no portal routes at all (issue #5)")
    func noPortalWhenEverythingOptedOut() throws {
        // Safety direction: if every vhost explicitly opted out, emitting a
        // host-agnostic portal would recreate the bug (capturing public
        // vhosts). Nothing is gated, so nothing needs logging into — emit
        // nothing. The portal reappears automatically once a route is gated.
        var cfg = baseConfig(routeAuth: RouteAuth.none)
        let data = try engine.render(cfg, adminPort: 19090)
        let rs = try routes(data)
        let hasPortal = rs.contains { r in
            let match = (r["match"] as? [[String: Any]]) ?? []
            return match.contains { ($0["path"] as? [String])?.contains("/oauth2/*") == true }
        }
        #expect(!hasPortal, "no portal route may be emitted when every vhost opted out")
    }

    @Test("nothing opted out → portal stays host-agnostic (no behavior change)")
    func portalUnscopedWhenNothingOptedOut() throws {
        // baseConfig: single vhost, route inherits auth → gated. No opt-outs,
        // so scoping would be a no-op; the portal must stay host-agnostic
        // (pre-#5 shape) and the login flow must keep working.
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let hosts = try portalHosts(data)
        #expect(hosts == nil, "portal must have no host matcher when nothing opted out")
    }

    @Test("multi-provider portal keeps the chooser (no login redirect route)")
    func multiProviderKeepsChooser() throws {
        var cfg = baseConfig()
        cfg.auth?.providers.append(
            IdentityProvider(name: "github", driver: .generic, clientID: "gid",
                             clientSecret: "gsec", metadataURL: "https://example.com/.well-known/openid-configuration"))
        cfg.auth?.portal.providerNames.append("github")
        let data = try engine.render(cfg, adminPort: 19090)
        let rs = try routes(data)
        // No static_response login-redirect route may exist; the login path
        // must be served by the authenticator portal route.
        let login = try route(matchingPath: "/login*", in: rs)
        let handle = login["handle"] as! [[String: Any]]
        let inner = handle[0]["routes"] as! [[String: Any]]
        let ih = inner[0]["handle"] as! [[String: Any]]
        #expect(ih.first?["handler"] as? String == "authenticator",
                "multi-provider portal must render the chooser, not auto-redirect")
    }

    @Test("route.auth = .none opts the route out of the gate")
    func routeOptOut() throws {
        // Explicit RouteAuth.none — a bare .none would resolve to Optional.none.
        let data = try engine.render(baseConfig(routeAuth: RouteAuth.none), adminPort: 19090)
        let rs = try routes(data)
        // The protected route must NOT be gated. Found by path (auth-enabled
        // configs also render portal/redirect routes).
        let protected = try route(matchingPath: "/*", in: rs)
        let handle = protected["handle"] as! [[String: Any]]
        #expect(handle.first?["handler"] as? String != "authorization")
    }

    @Test("no auth configured → no security app, no gates (back-compat)")
    func noAuth() throws {
        let cfg = GatewayConfig(listeners: [Listener(port: 8080, vhosts: [
            VHost(hosts: ["x.test"], routes: [Route(upstreams: [Upstream(dial: "127.0.0.1:8000")])])
        ])])
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect((obj["apps"] as! [String: Any])["security"] == nil)
        let rs = try routes(data)
        let handle = rs[0]["handle"] as! [[String: Any]]
        #expect(handle.first?["handler"] as? String == "reverse_proxy")
    }

    // MARK: - Guards

    @Test("portal with no providers throws")
    func noProviders() {
        var cfg = baseConfig()
        cfg.auth?.portal.providerNames = []
        #expect(throws: ConfigError.authPortalHasNoProviders) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("portal enabling a missing provider throws")
    func missingProvider() {
        var cfg = baseConfig()
        cfg.auth?.portal.providerNames = ["ghost"]
        #expect(throws: ConfigError.authProviderMissing("ghost")) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("generic driver without metadata_url throws")
    func genericNoMetadata() {
        var cfg = baseConfig()
        cfg.auth?.providers = [IdentityProvider(name: "g", driver: .generic, clientID: "i", clientSecret: "***")]
        cfg.auth?.portal.providerNames = ["g"]
        #expect(throws: ConfigError.authGenericNeedsMetadata("g")) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("missing client credentials throws")
    func missingCreds() {
        var cfg = baseConfig()
        cfg.auth?.providers = [IdentityProvider(name: "google", driver: .google, clientID: "", clientSecret: "")]
        #expect(throws: ConfigError.authProviderCredentialsMissing("google")) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("M3-era persisted JSON (no auth key) still decodes")
    func backCompat() throws {
        let json = """
        {"listeners":[{"id":"\(UUID().uuidString)","port":8080,"vhosts":[{"id":"\(UUID().uuidString)","hosts":["localhost"],"routes":[{"id":"\(UUID().uuidString)","pathPrefix":"/*","upstreams":[{"id":"\(UUID().uuidString)","dial":"127.0.0.1:8000"}]}]}]}]}
        """
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: Data(json.utf8))
        #expect(decoded.auth == nil)
        let data = try engine.render(decoded, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect((obj["apps"] as! [String: Any])["security"] == nil)
    }
}

@Suite("M4 validate against real Caddy binary")
struct M4ValidateIT {
    static var binaryURL: URL? {
        let p = "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64"
        return FileManager.default.isExecutableFile(atPath: p) ? URL(fileURLWithPath: p) : nil
    }

    /// The full auth chain (google + apple providers, portal, policy, route
    /// gate) must validate against the real binary. validate provisions
    /// modules but does NOT contact IdPs (probe-verified), so this is safe
    /// and offline.
    @Test("full auth config validates")
    func fullAuthValidates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        var route = Route(pathPrefix: "/api/*", upstreams: [Upstream(dial: "127.0.0.1:8000")])
        route.auth = .portal
        let cfg = GatewayConfig(
            listeners: [Listener(port: 8080, vhosts: [
                VHost(hosts: ["gw.test"], routes: [route])
            ])],
            auth: AuthSettings(
                portal: AuthPortal(name: "gw-portal", providerNames: ["google", "apple"],
                                   tokenLifetimeSeconds: 1800),
                policy: AuthPolicy(name: "gw-policy", authURLPath: "/login",
                                   bypassPrefixes: ["/healthz"]),
                providers: [
                    .googlePreset(clientID: "gid.apps.googleusercontent.com", clientSecret: "***"),
                    .applePreset(clientID: "com.example.apple", clientSecret: "***"),
                ]))
        let data = try engine.render(cfg, adminPort: 19090)
        let outcome = try await engine.validate(data)
        if !outcome.valid {
            Issue.record("auth config rejected: \(outcome.errors.joined(separator: "; "))")
        }
        #expect(outcome.valid)
    }

    @Test("opt-out route still validates with auth enabled")
    func optOutValidates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        var publicRoute = Route(pathPrefix: "/public/*", upstreams: [Upstream(dial: "127.0.0.1:8000")])
        publicRoute.auth = .none
        var privateRoute = Route(pathPrefix: "/private/*", upstreams: [Upstream(dial: "127.0.0.1:8001")])
        privateRoute.auth = .portal
        let cfg = GatewayConfig(
            listeners: [Listener(port: 8080, vhosts: [
                VHost(hosts: ["gw.test"], routes: [publicRoute, privateRoute])
            ])],
            auth: AuthSettings(
                portal: AuthPortal(name: "gw-portal", providerNames: ["google"]),
                providers: [.googlePreset(clientID: "gid", clientSecret: "***")]))
        let data = try engine.render(cfg, adminPort: 19090)
        let outcome = try await engine.validate(data)
        if !outcome.valid {
            Issue.record("mixed auth config rejected: \(outcome.errors.joined(separator: "; "))")
        }
        #expect(outcome.valid)
    }
}