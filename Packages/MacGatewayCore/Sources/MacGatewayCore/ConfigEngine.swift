import Foundation
import Darwin

/// Renders GatewayConfig → Caddy JSON and provides dry-run validation
/// (SPEC CF-1: validate before apply).
public struct ConfigEngine: Sendable {
    public let binaryURL: URL
    /// A-7: resolves keychain-backed secrets (DNS tokens, OAuth client
    /// secrets) at render time. Nil = inline secrets only (tests/previews).
    public let secrets: (any SecretStore)?

    public init(binaryURL: URL, secrets: (any SecretStore)? = nil) {
        self.binaryURL = binaryURL
        self.secrets = secrets
    }

    // MARK: - Render

    /// Deterministic render: sorted keys, stable formatting, so snapshots
    /// and diffs are meaningful (CF-3/CF-7 groundwork).
    ///
    /// M2 handler chain per route (all shapes probe-verified against the
    /// pinned binary 2026-12-05):
    ///   [deny 403] → [rewrite] → [headers] → [encode?] → reverse_proxy
    /// IP deny becomes an earlier sibling route so it wins; IP allow is
    /// folded into the route matchers.
    ///
    /// storageRoot: when set, emits the file_system storage module so ACME
    /// certs persist where the app wants them (SPEC §3 certsDir; probe-
    /// verified shape {"module": "file_system", "root": …}). Nil = Caddy
    /// default storage.
    ///
    /// accessLogURL: when set, EVERY server gets a per-server JSON access
    /// logger writing to this file (probe-verified shape 2026-12-05:
    /// server.logs.default_logger_name + app logging.logs with
    /// include/exclude http.log.access.*). Records carry ts/status/duration/
    /// request.{host,uri,method} — the raw material for per-vhost/route
    /// metrics. Nil = no access logging (tests).
    public func render(_ config: GatewayConfig, adminPort: Int, storageRoot: URL? = nil,
                       accessLogURL: URL? = nil, logLevel: String = "INFO") throws -> Data {
        var servers: [String: Any] = [:]
        var automationPolicies: [[String: Any]] = []
        var loadedCertificates: [[String: Any]] = []

        for (index, listener) in config.listeners.enumerated() {
            guard (1...65535).contains(listener.port) else {
                throw ConfigError.invalidListenerPort(listener.port)
            }
            var routes: [[String: Any]] = []
            var tlsConnectionPolicies: [[String: Any]] = []
            let tlsMode = listener.tlsMode ?? .plainHTTP
            // Issue #24: disabled vhosts/routes stay editable in the model but
            // have no effect on the running configuration. Disabled vhosts are
            // excluded from route, auth, and TLS rendering; disabled routes
            // are skipped individually below.
            let enabledVhosts = listener.vhosts.filter { $0.isEnabled }
            // Route/auth/TLS rendering only includes vhosts with an enabled
            // route. Redirect host discovery separately retains enabled empty
            // vhosts for backward compatibility (see allVHostHosts).
            let activeVhosts = enabledVhosts.filter {
                $0.routes.contains { $0.isEnabled }
            }
            // Distinguish an intentionally empty listener from one whose
            // configured entries were all disabled. The former remains an
            // error; the latter is a valid 404-only listener. An enabled vhost
            // with no routes is also an incomplete configuration, not a
            // deliberate disable action.
            let hasConfiguredEntries = listener.vhosts.contains { vhost in
                !vhost.routes.isEmpty
            }
            let onlyDisabledEntries = hasConfiguredEntries && activeVhosts.isEmpty

            // Listener-level redirect (SPEC L-2): a redirect listener serves
            // no vhosts/routes — it redirects plaintext HTTP to HTTPS.
            // Shape probe-verified against Caddy 2.11.9 (`redir` adapts to
            // static_response + Location header + status_code; validates).
            //
            // Issue #22 (follow-up): the redirect MUST only fire for KNOWN
            // vhosts. The old single catch-all route redirected EVERY host
            // (including unknown domains / bots) to one hardcoded target, and
            // `{host}` does NOT expand in a static_response Location (probed
            // 2026-12-17 — it comes through literally). So we emit ONE redirect
            // route PER configured vhost host, with the concrete host baked into
            // the Location, then a trailing 404 catch-all so unknown hosts get a
            // 404 on this port too (not a redirect). When no vhost hosts exist,
            // we fall back to the legacy single catch-all (back-compat).
            if let redirect = listener.redirect, !redirect.uri.isEmpty {
                guard (300...399).contains(redirect.statusCode) else {
                    throw ConfigError.invalidRedirectStatus(redirect.statusCode)
                }
                let vhostHosts = Self.allVHostHosts(config)
                if vhostHosts.isEmpty {
                    // Legacy behavior: single catch-all redirect (no known vhosts
                    // to scope to). Unknown hosts redirect too — back-compat.
                    routes = [[
                        "handle": [[
                            "handler": "static_response",
                            "headers": ["Location": [redirect.uri]],
                            "status_code": redirect.statusCode,
                        ]],
                    ]]
                } else {
                    // Per-vhost redirect routes + 404 catch-all for unknown hosts.
                    for host in vhostHosts {
                        routes.append([
                            "match": [["host": [host]]],
                            "handle": [[
                                "handler": "static_response",
                                "headers": ["Location": [Self.redirectLocation(redirect.uri, forHost: host)]],
                                "status_code": redirect.statusCode,
                            ]],
                            "terminal": true,
                        ])
                    }
                    routes.append([
                        "handle": [[
                            "handler": "static_response",
                            "status_code": 404,
                            "body": "404 not found",
                        ]],
                        "terminal": true,
                    ])
                }
                let redirectServer: [String: Any] = [
                    "listen": [":\(listener.port)"], "routes": routes,
                ]
                servers["srv\(index)"] = try Self.attachAccessLog(redirectServer, accessLogURL: accessLogURL)
                continue
            }

            // Issue #5: the portal routes below are emitted ONCE per listener
            // and would otherwise match on PATH ONLY — host-agnostic. That made
            // them capture the portal namespaces (/login*, /oauth2/*, /assets/*,
            // /favicon*, /logout) on EVERY vhost of the listener, including
            // vhosts whose routes explicitly opted out of auth (RouteAuth.none):
            // registry.lab4t.xyz's /login 302'd to the Google portal and its
            // /assets/* was swallowed instead of proxied (user-reported
            // 2026-12-08).
            //
            // Scoping rule: a vhost "opts out of the portal" when ALL of its
            // routes are RouteAuth.none. Opted-out hosts are excluded from the
            // portal's host set. Safety valve: if EVERY vhost opted out (the
            // pre-gating setup state — auth configured, no routes gated yet),
            // the portal stays host-agnostic exactly as before, so the login
            // page never disappears mid-setup. Mixed listeners scope correctly:
            // public vhosts keep their own paths, auth vhosts keep the portal.
            var portalOptOutHosts: [String] = []
            for vhost in activeVhosts {
                let enabledRoutes = vhost.routes.filter { $0.isEnabled }
                let allOptedOut = !enabledRoutes.isEmpty
                    && enabledRoutes.allSatisfy { $0.auth == RouteAuth.none }
                guard allOptedOut else { continue }
                for h in vhost.hosts where !portalOptOutHosts.contains(h) {
                    portalOptOutHosts.append(h)
                }
            }
            // The portal's host set: every known host minus the opted-out ones.
            // Emit/scope decision:
            //  - no hosts declared anywhere (catch-all vhosts): cannot scope →
            //    host-agnostic portal (pre-#5 shape).
            //  - every host opted out: the portal would ONLY capture public
            //    vhosts (the reported bug) → emit no portal routes at all.
            //    Nothing is gated, so nothing needs logging into; the portal
            //    reappears automatically as soon as a route is gated.
            //  - mixed: scope to the non-opted-out hosts.
            //  - nothing opted out: host-agnostic == scoping to everything.
            var allHosts: [String] = []
            for vhost in activeVhosts {
                for h in vhost.hosts where !allHosts.contains(h) { allHosts.append(h) }
            }
            let portalHosts = allHosts.filter { !portalOptOutHosts.contains($0) }
            let portalEmit = allHosts.isEmpty || !portalHosts.isEmpty
            let portalScopeHosts: [String]? =
                (allHosts.isEmpty || portalHosts.count == allHosts.count) ? nil : portalHosts

            for vhost in activeVhosts {
                for route in vhost.routes where route.isEnabled {
                    // M8: a route declaring a k8s back-end is allowed to have
                    // no upstreams yet — the watcher resolves it after apply.
                    // Rendering it then emits a temporary 503 route instead of
                    // refusing the whole config (which would block the very
                    // apply that carries the declaration).
                    if route.upstreams.isEmpty, route.k8sBackend == nil {
                        throw ConfigError.emptyUpstreams(vhostID: vhost.id, routeID: route.id)
                    }
                    let rendered = try Self.renderRoute(route, vhostHosts: vhost.hosts)
                    // M4: prepend the authenticator gate unless the route
                    // explicitly opted out (RouteAuth.none). A nil route.auth
                    // means "inherit" → gate it when auth is enabled.
                    let optedOut = route.auth == RouteAuth.none
                    if let auth = config.auth, auth.isEnabled, !optedOut {
                        // M4 fix (2026-12-06): protected routes get the
                        // `authorization` handler (policy gate) — NOT
                        // `authenticator` (the portal UI handler). The old
                        // wiring sent unauthenticated requests to the portal's
                        // page dispatcher, which 404'd any non-portal path
                        // ("Authentication Portal - Page Not Found"). The
                        // `authorization` handler 302s to the policy's auth url
                        // (login path) instead — probe-verified at runtime:
                        // `authorize with <policy>` adapts to
                        // {"handler":"authorization","route_matcher":"*"} and
                        // takes NO policy_name (policy resolved from the
                        // security app config).
                        let gated = rendered.map { entry -> [String: Any] in
                            var e = entry
                            var handle = e["handle"] as? [[String: Any]] ?? []
                            if handle.first?["handler"] as? String != "authorization" {
                                // Insert the gate AFTER any WAF handler so the
                                // WAF inspects the raw request first (attacks
                                // are blocked before they reach the auth gate).
                                let afterWAF = handle.firstIndex { $0["handler"] as? String == "waf" }.map { $0 + 1 } ?? 0
                                handle.insert(Self.authorizationHandler(policyName: auth.policy.name), at: afterWAF)
                                e["handle"] = handle
                            }
                            return e
                        }
                        routes.append(contentsOf: gated)
                    } else {
                        routes.append(contentsOf: rendered)
                    }
                }

                // M3: per-vhost TLS handling.
                let vhostTLS = vhost.tls ?? VHostTLS(mode: tlsMode == .automaticHTTPS ? .automatic : .none)
                if tlsMode == .automaticHTTPS && vhostTLS.mode == .automatic {
                    // Collect subjects for the ACME automation policy.
                    let subjects = vhost.hosts.isEmpty ? ["_"] : vhost.hosts
                    try Self.addAutomationPolicy(
                        &automationPolicies, subjects: subjects,
                        config: config, vhost: vhost, vhostTLS: vhostTLS,
                        secrets: secrets)
                }

                // mTLS client auth (SPEC TLS-6) attaches to the server's
                // tls_connection_policies via SNI.
                if let clientCA = vhostTLS.clientCAFile, !clientCA.isEmpty,
                   let mode = vhostTLS.clientAuthMode {
                    for host in vhost.hosts {
                        tlsConnectionPolicies.append([
                            "match": ["sni": [host]],
                            "client_authentication": [
                                "mode": mode,
                                "ca": ["provider": "file", "pem_files": [clientCA]],
                            ],
                        ])
                    }
                }
            }

            // M4: the login portal must be served under the policy's auth url
            // (default /login) via the `authenticator` handler — the same
            // handler the Caddyfile adapter emits for
            // `route /login* { authenticate with <portal> }` (canonical form
            // probe-verified 2026-12-06). Emitted ONCE per listener, ahead of
            // the gated routes, so it wins the match. Without it the portal
            // has no page to serve and logins 404.
            //
            // The route MUST also match /oauth2/* : the authenticator serves
            // the whole portal namespace from there — provider login
            // initiation (/oauth2/<provider>), the authorization-code
            // callback, logout, assets (go-authcrunch extract_base_path.go:
            // "/oauth2/" is a first-class namespace). Matching only /login*
            // left /oauth2/Google unmatched → bare 401, dead-ending the login
            // flow (user-reported 2026-12-06).
            //
            // It MUST ALSO match the portal's root-level namespaces, because
            // the login page references assets at the ROOT (/assets/...,
            // /favicon), not under /login. go-authcrunch serves these from
            // extract_base_path.go: /assets/, /favicon, /logout (plus /api/,
            // /register, etc. when those features are enabled). Without them
            // a vhost with a catch-all gated route (e.g. memory.lab4t.xyz /*)
            // intercepts /assets/* and 302s it to /login, so the portal renders
            // unstyled/broken (user-reported 2026-12-06). On path-specific
            // vhosts (lab4t.xyz) this was masked because /assets/* fell through
            // to no match and was served unauthenticated.
            if let auth = config.auth, auth.isEnabled, portalEmit {
                let loginPath = auth.policy.authURLPath.isEmpty ? "/login" : auth.policy.authURLPath
                // Issue #5: scope the portal namespaces to the non-opted-out
                // hosts. host+path live in ONE matcher set (issue #6: separate
                // objects would OR). `portalScopeHosts == nil` means host-
                // agnostic (catch-all vhosts, or nothing opted out) — the
                // pre-#5 shape, where scoping is impossible or a no-op.
                func portalMatcher(_ paths: [String]) -> [String: Any] {
                    var m: [String: Any] = ["path": paths]
                    if let hosts = portalScopeHosts { m["host"] = hosts }
                    return m
                }
                // Single-provider auto-redirect: caddy-security always renders
                // a provider chooser (its auto_redirect_url UI field is defined
                // but never consumed — probe-verified 2026-12-06). When the
                // portal has exactly ONE provider, skip the chooser: serve the
                // login path as a redirect straight to /oauth2/<realm>,
                // preserving the query string (which carries redirect_url).
                // The realm is `realm ?? name` (ConfigEngine providersJSON);
                // the /oauth2/ path is case-sensitive and must match it.
                let singleProviderRealm: String? =
                    auth.providers.count == 1 ? (auth.providers[0].realm ?? auth.providers[0].name) : nil
                let portalRoute: [String: Any] = [
                    "match": [portalMatcher(["\(loginPath)*", "/oauth2/*", "/assets/*", "/favicon*", "/logout"])],
                    "handle": [[
                        "handler": "subroute",
                        "routes": [[
                            "handle": [Self.authenticatorHandler(portalName: auth.portal.name)],
                        ]],
                    ]],
                ]
                // Insert the portal route FIRST, then the single-provider
                // redirect at index 0 so the redirect WINS the match for the
                // exact login path (routes are evaluated in order; the redirect
                // matches "/login" exactly, the portal matches "/login*").
                routes.insert(portalRoute, at: 0)
                if let realm = singleProviderRealm, !realm.isEmpty {
                    let loginRedirectRoute: [String: Any] = [
                        "match": [portalMatcher(["\(loginPath)", "\(loginPath)/*"])],
                        "handle": [[
                            "handler": "subroute",
                            "routes": [[
                                "handle": [[
                                    "handler": "static_response",
                                    "status_code": 302,
                                    "headers": ["Location": ["/oauth2/\(realm)?{http.request.uri.query}"]],
                                ]],
                            ]],
                        ]],
                    ]
                    routes.insert(loginRedirectRoute, at: 0)
                }
            }

            if routes.isEmpty && !onlyDisabledEntries {
                throw ConfigError.noRoutes(listenerPort: listener.port)
            }

            // Issue #22: append a default 404 catch-all to every TLS (serving)
            // listener. Without it, a request for an unlisted host matches
            // nothing and Caddy serves its default EMPTY 200 (probe-verified
            // 2026-12-16) — unknown domains silently "succeed". A terminal,
            // matcher-less static_response 404 at the end of the route list
            // catches anything not already terminally matched, so unknown
            // domains get an explicit 404 (no redirect, no auth flow). It is
            // appended LAST and is terminal, so it never shadows a real vhost
            // or portal route. Redirect listeners are handled separately above
            // and intentionally keep their catch-all redirect.
            routes.append([
                "handle": [[
                    "handler": "static_response",
                    "status_code": 404,
                    "body": "404 not found",
                ]],
                "terminal": true,
            ])

            var server: [String: Any] = ["listen": [":\(listener.port)"], "routes": routes]
            // M3 FIX (found by live DNS-01 E2E 2026-12-05): automatic_https
            // must stay ENABLED for .automaticHTTPS listeners — disabling it
            // suppresses the entire ACME lifecycle ("automatic HTTPS is
            // completely disabled" in Caddy logs, no challenge ever runs).
            // Explicit non-443 ports validate fine with it enabled (probed).
            // Caddy will also manage an HTTP→HTTPS redirect for the subjects;
            // that is the standard, desired behavior for a public gateway.
            if !tlsConnectionPolicies.isEmpty {
                server["tls_connection_policies"] = tlsConnectionPolicies + [[:]]
            }
            servers["srv\(index)"] = try Self.attachAccessLog(server, accessLogURL: accessLogURL)
        }

        // Manual-cert listener support: if any listener is manualHTTPS, the
        // listener's first vhost must carry cert/key. Rendered into
        // apps.tls.certificates.load_files + a catch-all connection policy.
        for (index, listener) in config.listeners.enumerated() where listener.tlsMode == .manualHTTPS {
            guard let vhost = listener.vhosts.first(where: { $0.isEnabled }),
                  let tls = vhost.tls, tls.mode == .manual,
                  let cert = tls.certFile, let key = tls.keyFile else {
                throw ConfigError.missingManualCert
            }
            loadedCertificates.append([
                "certificate": cert, "key": key, "tags": ["manual\(index)"],
            ])
            if var server = servers["srv\(index)"] as? [String: Any] {
                var policies: [[String: Any]] = [
                    ["match": ["sni": vhost.hosts],
                     "certificate_selection": ["any_tag": ["manual\(index)"]]],
                    [:],
                ]
                if let existing = server["tls_connection_policies"] as? [[String: Any]] {
                    policies.insert(contentsOf: existing, at: 0)
                }
                server["tls_connection_policies"] = policies
                servers["srv\(index)"] = server
            }
        }

        var apps: [String: Any] = ["http": ["servers": servers]]
        if let prometheus = config.prometheus, prometheus.enabled {
            try Self.validatePrometheusConfig(prometheus, config: config, adminPort: adminPort)
            var collection: [String: Any] = [:]
            if prometheus.perHost { collection["per_host"] = true }
            var withMetricsServer = servers
            withMetricsServer["prometheus"] = try Self.renderPrometheusServer(prometheus)
            // Caddy 2.11 warns that per-server metrics is deprecated; collection
            // belongs at the root HTTP app and applies to all serving listeners.
            apps["http"] = ["servers": withMetricsServer, "metrics": collection]
        }
        var tlsApp: [String: Any] = [:]
        if !automationPolicies.isEmpty {
            tlsApp["automation"] = ["policies": automationPolicies]
        }
        if !loadedCertificates.isEmpty {
            tlsApp["certificates"] = ["load_files": loadedCertificates]
        }
        if !tlsApp.isEmpty {
            apps["tls"] = tlsApp
        }

        // M4: caddy-security app block. Route gates were injected during the
        // listener loop (see gatedRoutes); here we only add the app block.
        if let auth = config.auth, auth.isEnabled {
            // Trusted login-redirect targets: go-authcrunch v1.7+ drops open
            // redirects by default — without an explicit trust config the
            // portal blanks `redirect_url` and users land on the portal instead
            // of the original path (probe-verified 2026-12-06). Trust the
            // suffix of every vhost host this config serves (covers subdomains
            // of lab4t.xyz), any path.
            var domains: [String] = []
            for listener in config.listeners where listener.redirect == nil {
                for vhost in listener.vhosts where vhost.isEnabled && vhost.routes.contains(where: { $0.isEnabled }) {
                    for host in vhost.hosts where !host.hasPrefix("*") && !domains.contains(host) {
                        domains.append(host)
                    }
                }
            }
            let trustConfigs: [[String: Any]] = domains.map { host in
                ["domain_match_type": "suffix", "domain": host,
                 "path_match_type": "prefix", "path": "/"]
            }
            if let securityApp = try Self.renderSecurityApp(auth, secrets: secrets,
                                                            trustedLoginRedirects: trustConfigs) {
                apps["security"] = securityApp
            }
        }

        var json: [String: Any] = [
            "admin": ["listen": "127.0.0.1:\(adminPort)"],
            "logging": ["logs": ["default": ["level": logLevel]]],
            "apps": apps,
        ]
        // M7: per-server JSON access logs (probe-verified shape 2026-12-05).
        // The default logger excludes http.log.access.*; our access logger
        // includes them and writes JSON to accessLogURL. Records carry
        // ts/status/duration/request.{host,uri,method} for per-vhost/route
        // metrics aggregation.
        if let accessLogURL {
            var logging = json["logging"] as? [String: Any] ?? [:]
            var logs = logging["logs"] as? [String: Any] ?? [:]
            logs["default"] = ["level": logLevel, "exclude": ["http.log.access.access"]]
            logs["access"] = [
                "writer": ["output": "file", "filename": accessLogURL.path],
                "encoder": ["format": "json"],
                "include": ["http.log.access.access"],
            ]
            logging["logs"] = logs
            json["logging"] = logging
        }
        // M3: ACME cert storage. file_system module with an explicit root
        // (probe-verified shape 2026-12-05). Nil storageRoot → Caddy default.
        if let storageRoot {
            json["storage"] = ["module": "file_system", "root": storageRoot.path]
        }

        return try Self.serialized(json)
    }

    /// Attach the per-server access logger reference (probe-verified shape
    /// 2026-12-05: server.logs.default_logger_name = "access"). No-op when
    /// accessLogURL is nil.
    static func attachAccessLog(_ server: [String: Any],
                                accessLogURL: URL?) throws -> [String: Any] {
        guard accessLogURL != nil else { return server }
        var s = server
        s["logs"] = ["default_logger_name": "access"]
        return s
    }

    /// Issue #26: render a dedicated plain-HTTP Prometheus listener. The first
    /// route matches the configured path AND allowed remote IP ranges; every
    /// other request receives 403. This keeps the admin API loopback-only.
    static func renderPrometheusServer(_ config: PrometheusConfig) throws -> [String: Any] {
        let listenAddress = Self.prometheusListenAddress(config.bindAddress, port: config.port)
        let matcher: [String: Any] = [
            "path": [config.path],
            "remote_ip": ["ranges": config.allowedCIDRs],
        ]
        return [
            "listen": [listenAddress],
            "routes": [
                [
                    "match": [matcher],
                    "handle": [["handler": "metrics"]],
                    "terminal": true,
                ],
                [
                    "handle": [[
                        "handler": "static_response",
                        "status_code": 403,
                        "body": "forbidden",
                    ]],
                    "terminal": true,
                ],
            ],
        ]
    }

    static func prometheusListenAddress(_ bindAddress: String, port: Int) -> String {
        let address = bindAddress.trimmingCharacters(in: .whitespaces)
        if address.contains(":") && !address.hasPrefix("[") {
            return "[\(address)]:\(port)"
        }
        return "\(address):\(port)"
    }

    static func validatePrometheusConfig(_ config: PrometheusConfig,
                                         config gateway: GatewayConfig,
                                         adminPort: Int) throws {
        guard (1...65535).contains(config.port) else {
            throw ConfigError.invalidListenerPort(config.port)
        }
        guard config.port != adminPort else {
            throw ConfigError.metricsPortConflict(config.port)
        }
        let address = config.bindAddress.trimmingCharacters(in: .whitespaces)
        guard !address.isEmpty, !address.contains("/") else {
            throw ConfigError.invalidMetricsBindAddress(address)
        }
        var addressForValidation = address
        if address.hasPrefix("[") && address.hasSuffix("]") {
            addressForValidation = String(address.dropFirst().dropLast())
        }
        var hints = addrinfo()
        var result: UnsafeMutablePointer<addrinfo>?
        let status = addressForValidation.withCString { pointer in
            getaddrinfo(pointer, nil, &hints, &result)
        }
        defer { if result != nil { freeaddrinfo(result) } }
        guard status == 0, result != nil else {
            throw ConfigError.invalidMetricsBindAddress(address)
        }
        guard config.path.hasPrefix("/"), !config.path.contains("?"), !config.path.contains("#"),
              !config.path.contains(" ") else {
            throw ConfigError.invalidMetricsPath(config.path)
        }
        let cidrs = config.allowedCIDRs.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !cidrs.isEmpty else { throw ConfigError.emptyMetricsCIDRs }
        for cidr in cidrs where !Self.isValidIPCIDR(cidr) {
            throw ConfigError.invalidCIDR(cidr)
        }
        let usedPorts = gateway.listeners.map(\.port)
        guard !usedPorts.contains(config.port) else {
            throw ConfigError.metricsPortConflict(config.port)
        }
    }

    private static func isValidIPCIDR(_ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        let address = String(parts[0])
        if address.contains(":") {
            return (0...128).contains(prefix) && isValidIPv6Address(address)
        }
        return (0...32).contains(prefix) && Self.isValidCIDR(cidr)
    }

    private static func isValidIPv6Address(_ address: String) -> Bool {
        var hints = addrinfo()
        hints.ai_family = AF_INET6
        var result: UnsafeMutablePointer<addrinfo>?
        let status = address.withCString { pointer in
            getaddrinfo(pointer, nil, &hints, &result)
        }
        defer { if result != nil { freeaddrinfo(result) } }
        return status == 0 && result != nil
    }

    /// Issue #22: every host configured as a vhost across all SERVING (non-
    /// redirect) listeners, de-duplicated, in first-seen order. Used to scope
    /// the redirect listener so it only redirects known vhosts.
    static func allVHostHosts(_ config: GatewayConfig) -> [String] {
        var seen = Set<String>()
        var ordered: [String] = []
        for listener in config.listeners where listener.redirect == nil {
            for vhost in listener.vhosts where vhost.isEnabled {
                // An enabled vhost with no routes remains a known redirect
                // target for backward compatibility. If routes exist but all
                // are disabled, the vhost is inactive and must not redirect.
                if !vhost.routes.isEmpty && !vhost.routes.contains(where: { $0.isEnabled }) { continue }
                for host in vhost.hosts where !host.isEmpty && !seen.contains(host) {
                    seen.insert(host)
                    ordered.append(host)
                }
            }
        }
        return ordered
    }

    /// Issue #22: build the redirect Location for a specific vhost host.
    ///
    /// `{host}` does NOT expand in a Caddy `static_response` Location header
    /// (probe-verified 2026-12-17 — it comes through literally), so we cannot
    /// rely on a `{host}` placeholder in the configured URI. Instead:
    /// - If the URI contains a literal `{host}` placeholder, substitute it with
    ///   the concrete host (covers URIs authored with `{host}`).
    /// - Otherwise, if the URI's authority is a hardcoded host that is NOT this
    ///   vhost's host, replace that authority host with this vhost's host (the
    ///   common case: a single hardcoded target like `https://lab4t.xyz:8443`
    ///   that should become per-vhost).
    /// - Otherwise leave the URI as-is (already host-agnostic, e.g. only path
    ///   placeholders).
    static func redirectLocation(_ uri: String, forHost host: String) -> String {
        if uri.contains("{host}") {
            return uri.replacingOccurrences(of: "{host}", with: host)
        }
        // Replace a hardcoded authority host with this vhost's host.
        // Authority = between "://" and the first terminator: "/" (path), "{"
        // (a Caddy placeholder like {uri}/{http.request.uri} that must NOT be
        // treated as part of the host), or end of string.
        guard let schemeRange = uri.range(of: "://") else { return uri }
        let authorityStart = schemeRange.upperBound
        // Authority ends at the first terminator: "/" (path), "{" (a Caddy
        // placeholder like {uri}/{http.request.uri} that must NOT be treated as
        // part of the host), or end of string.
        var authorityEnd = uri.endIndex
        if let slash = uri[authorityStart...].firstIndex(of: "/") { authorityEnd = slash }
        if let brace = uri[authorityStart...].firstIndex(of: "{"), brace < authorityEnd { authorityEnd = brace }
        let authority = String(uri[authorityStart..<authorityEnd])

        // Split off optional userinfo@ and optional :port, replace only the host.
        var userinfo = ""
        var hostPort = authority
        if let at = hostPort.lastIndex(of: "@") {
            userinfo = String(hostPort[hostPort.startIndex..<at]) + "@"
            hostPort = String(hostPort[hostPort.index(after: at)...])
        }
        var port = ""
        if let colon = hostPort.lastIndex(of: ":") {
            port = String(hostPort[colon...])
            hostPort = String(hostPort[hostPort.startIndex..<colon])
        }
        let newAuthority = userinfo + host + port
        return uri.replacingCharacters(in: authorityStart..<authorityEnd, with: newAuthority)
    }

    /// Build (or merge) an ACME automation policy for a vhost's subjects.
    /// Guards against the cryptic Caddy failures we probed:
    /// - empty email → "email must be set" style provision errors
    /// - wildcard subject without DNS-01 → HTTP-01 cannot issue wildcards
    /// - DNS-01 without a configured provider/token → provision error
    static func addAutomationPolicy(
        _ policies: inout [[String: Any]], subjects: [String],
        config: GatewayConfig, vhost: VHost, vhostTLS: VHostTLS,
        secrets: (any SecretStore)?
    ) throws {
        guard let acme = config.acme else {
            throw ConfigError.acmeNotConfigured
        }
        let email = acme.email.trimmingCharacters(in: .whitespaces)
        guard !email.isEmpty else {
            throw ConfigError.acmeEmailMissing
        }
        // Wildcards REQUIRE DNS-01 (HTTP-01 can't issue them). Otherwise, when
        // a DNS provider is configured we OFFER DNS-01 to the issuer as well:
        // behind NAT (the common mac-gateway deployment) HTTP-01/TLS-ALPN-01
        // need ports 80/443 reachable from the internet, which they usually
        // aren't. Caddy then prefers whichever challenge LE can complete, and
        // DNS-01 works with zero open ports. A vhost can still force/avoid via
        // vhostTLS.forceDNS01. (M3 proved this path live against LE staging.)
        let hasDNSProvider = config.dnsProvider != nil
        let usesDNS01 = vhostTLS.forceDNS01 == true
            || subjects.contains { $0.hasPrefix("*") }
            || (hasDNSProvider && vhostTLS.forceDNS01 != false)

        var issuer: [String: Any] = ["module": "acme", "email": email]
        if acme.caURL != ACMEConfig.letsEncryptProduction {
            issuer["ca"] = acme.caURL
        }
        if usesDNS01 {
            guard let provider = config.dnsProvider else {
                throw ConfigError.dnsProviderMissing
            }
            switch provider.kind {
            case .cloudflare:
                let token = try provider.resolveToken(from: secrets)
                guard !token.isEmpty else {
                    throw ConfigError.dnsTokenMissing(provider.kind.rawValue)
                }
                // Cloudflare's libdns plugin field is `api_token` (probe-
                // verified: desec uses `token`, route53 uses keypair fields).
                issuer["challenges"] = ["dns": ["provider": ["name": "cloudflare", "api_token": token]]]
            case .desec:
                let token = try provider.resolveToken(from: secrets)
                guard !token.isEmpty else {
                    throw ConfigError.dnsTokenMissing(provider.kind.rawValue)
                }
                issuer["challenges"] = ["dns": ["provider": ["name": "desec", "token": token]]]
            case .route53:
                let (ak, sk) = try provider.resolveRoute53Credentials(from: secrets)
                guard !ak.isEmpty, !sk.isEmpty else {
                    throw ConfigError.dnsTokenMissing("route53")
                }
                var p: [String: Any] = ["name": "route53",
                                        "access_key_id": ak,
                                        "secret_access_key": sk]
                if let region = provider.region, !region.isEmpty { p["region"] = region }
                issuer["challenges"] = ["dns": ["provider": p]]
            }
        }

        // One policy per subject set (Caddy groups by subjects).
        policies.append(["subjects": subjects, "issuers": [issuer]])
    }

    // MARK: - M4: caddy-security app block (SPEC §4.4)
    //
    // All shapes probe-verified against the pinned binary 2026-12-05 via
    // `caddy adapt` of caddy-security Caddyfiles + `caddy validate`.

    /// Render the apps.security.config block from AuthSettings.
    /// Returns nil when auth is not configured.
    /// A-7: resolves keychain-backed client secrets via `secrets`.
    static func renderSecurityApp(_ auth: AuthSettings, secrets: (any SecretStore)?,
                                  trustedLoginRedirects: [[String: Any]] = []) throws -> [String: Any]? {
        guard auth.isEnabled else { return nil }

        // Guards (A-1..A-7): fail before Caddy's cryptic provision errors.
        guard !auth.portal.providerNames.isEmpty else {
            throw ConfigError.authPortalHasNoProviders
        }
        for name in auth.portal.providerNames {
            guard auth.providers.contains(where: { $0.name == name }) else {
                throw ConfigError.authProviderMissing(name)
            }
        }
        for provider in auth.providers {
            switch provider.driver {
            case .google:
                break // driver presets endpoints
            case .generic:
                guard let meta = provider.metadataURL, !meta.isEmpty else {
                    throw ConfigError.authGenericNeedsMetadata(provider.name)
                }
            }
            // Resolve the secret (keychain or inline) before the guard.
            let resolvedSecret = try provider.resolveClientSecret(from: secrets)
            guard !provider.clientID.isEmpty, !resolvedSecret.isEmpty else {
                throw ConfigError.authProviderCredentialsMissing(provider.name)
            }
        }

        // identity_providers[]
        let providersJSON: [[String: Any]] = try auth.providers.map { p in
            let resolvedSecret = try p.resolveClientSecret(from: secrets)
            var params: [String: Any] = [
                "realm": p.realm ?? p.name,
                "driver": p.driver.rawValue,
                "client_id": p.clientID,
                "client_secret": resolvedSecret,
                "response_type": ["code"],
                "scopes": p.scopes.isEmpty ? ["openid", "email", "profile"] : p.scopes,
                "required_token_fields": ["access_token", "id_token"],
                "identity_token_field_name": "id_token",
            ]
            if p.driver == .generic {
                params["metadata_url"] = p.metadataURL
            }
            return ["name": p.name, "kind": "oauth", "params": params]
        }

        // authentication_portals[] — crypto key required by the plugin;
        // auto-generate a stable one if the user hasn't set it (SPEC A-4:
        // signing key persistence is a Keychain follow-up; M4 keeps it in the
        // model and flags the gap).
        var cryptoRaw: [String] = []
        if let key = auth.portal.signingKeyBase64, !key.isEmpty {
            cryptoRaw.append("crypto key sign-verify \(key)")
        }
        var keyStore: [String: Any] = [
            "token_lifetime": auth.portal.tokenLifetimeSeconds,
            "auto_generate_tag": "default",
            "auto_generate_algo": "ES512",
        ]
        if !cryptoRaw.isEmpty {
            keyStore["raw_key_configs"] = cryptoRaw
        }
        var portalJSONEntry: [String: Any] = [
            "name": auth.portal.name,
            "ui": [:],
            "identity_providers": auth.portal.providerNames,
            "crypto_key_store_config": keyStore,
            "api": ["profile_enabled": true],
        ]
        if !trustedLoginRedirects.isEmpty {
            portalJSONEntry["trusted_login_redirect_uri_configs"] = trustedLoginRedirects
        }
        // M4 fix (2026-12-06): assign the default user role via a portal user
        // transformer. caddy-security's built-in role tiers give every
        // authenticated user `authp/guest` (the fallback) unless a transform
        // adds `authp/user`/`authp/admin`. The authorization gate's ACL
        // (below) matches the policy's required role, so without this the gate
        // saw "acl rule miss ... roles:[authp/guest]" and returned 403 on
        // every gated route even though login succeeded (user debug capture,
        // 2026-12-06). The injected role tracks the policy's required role so
        // the two can never drift; `match any` + `action add role` is the
        // canonical shape (probe-verified against the plugin's adapt fixtures).
        let grantRole = (auth.policy.requiredRole?.isEmpty == false)
            ? auth.policy.requiredRole!
            : "authp/user"
        portalJSONEntry["user_transformer_configs"] = [
            [
                "matchers": ["match any"],
                "actions": ["action add role \(grantRole)"],
            ],
        ]
        let portalJSON: [[String: Any]] = [portalJSONEntry]

        // authorization_policies[]
        var rules: [[String: Any]] = []
        if let role = auth.policy.requiredRole, !role.isEmpty {
            rules.append(["conditions": ["match roles \(role)"], "action": "allow log debug"])
        } else {
            // Any authenticated user: the portal's default user role.
            rules.append(["conditions": ["match roles authp/user"], "action": "allow log debug"])
        }
        var policyJSON: [String: Any] = [
            "name": auth.policy.name,
            "auth_url_path": auth.policy.authURLPath,
            "auth_redirect_query_param": "redirect_url",
            "auth_redirect_status_code": 302,
            "access_list_rules": rules,
            "allowed_token_sources": ["cookie", "header"],
            "api_key_header_name": "X-Api-Key",
            "auth_realm_header_name": "X-Auth-Realm",
        ]
        // M4 fix (2026-12-06): give the POLICY an explicit crypto keystore
        // config so it provisions deterministically and matches the canonical
        // Caddyfile-adapter shape. PolicyConfig.Validate() rebuilds the
        // structured CryptoKeyStoreConfig from RawCryptoKeyStoreConfig, so the
        // raw-directive form is what must be rendered. Without it the gate
        // relies on library defaults; the auto-generated tag/algo here match
        // the portal's (default/ES512), and both share the persistent state
        // store, so the signing/verification key is consistent. (Probe-verified
        // against the real binary: this shape validates.)
        policyJSON["raw_crypto_key_store_config"] = [
            "crypto default token lifetime \(auth.portal.tokenLifetimeSeconds)",
        ]
        if !auth.policy.bypassPrefixes.isEmpty {
            policyJSON["bypass_configs"] = auth.policy.bypassPrefixes.map {
                ["match_type": "prefix", "uri": $0]
            }
        }

        return ["config": [
            "identity_providers": providersJSON,
            "authentication_portals": portalJSON,
            "authorization_policies": [policyJSON],
        ]]
    }

    /// The route-level gate handler. NOTE: portal_name must reference the
    /// PORTAL (not the policy) — probe-verified: the Caddyfile adapter wires
    /// this wrong ("portal not found"); correct rendering validates.
    static func authenticatorHandler(portalName: String) -> [String: Any] {
        ["handler": "authenticator", "portal_name": portalName, "route_matcher": "*"]
    }

    /// The route-level POLICY gate handler (M4 fix 2026-12-06). This is what
    /// `authorize with <policy>` compiles to: an unauthenticated request is
    /// 302'd to the policy's auth url. The gate is pinned by
    /// `gatekeeper_name` = the POLICY name (plugin_authz.go: the gatekeeper is
    /// the policy's runtime object; omitting it fails provisioning with
    /// "gatekeeper not found" — probe-verified). Used on PROTECTED routes;
    /// `authenticatorHandler` serves the portal UI and belongs only on the
    /// login-path route.
    static func authorizationHandler(policyName: String) -> [String: Any] {
        ["handler": "authorization", "route_matcher": "*", "gatekeeper_name": policyName]
    }

    /// Render one model route → 1 or 2 Caddy route entries.
    static func renderRoute(_ route: Route, vhostHosts: [String]) throws -> [[String: Any]] {
        // Base matchers: host + path in ONE matcher set. Caddy ORs the objects
        // in a route's `match` array and ANDs the keys WITHIN a single object
        // (docs: "Each matcher set is OR'ed, but matchers within a set are
        // AND'ed together"). Emitting host and path as two separate objects —
        // the old shape — therefore meant `host OR path`: since `path: /*`
        // matches everything, the FIRST vhost route on a listener matched ALL
        // hosts and every later vhost was unreachable (issue #6, registry.lab4t
        // 404). A single set ANDs them correctly.
        var set: [String: Any] = [:]
        if !vhostHosts.isEmpty {
            set["host"] = vhostHosts
        }
        if !route.pathPrefix.isEmpty {
            set["path"] = [route.pathPrefix]
        }
        var matchers: [[String: Any]] = set.isEmpty ? [] : [set]

        // M8 (SPEC VH-10): a k8s-declared route with no resolved upstreams
        // renders a temporary 503 — the watcher will re-resolve and re-render
        // within one poll interval. Failing the whole config here would block
        // the apply that carries the declaration itself (chicken-and-egg).
        if route.k8sBackend != nil, route.upstreams.isEmpty {
            let ns = route.k8sBackend?.namespace ?? "?"
            let name = route.k8sBackend?.name ?? "?"
            // NOTE: static_response has NO status_text field in Caddy 2.11.9
            // (probe-verified via `caddy adapt`: only body/status_code/etc.).
            // Emitting status_text made `caddy validate` reject the WHOLE
            // config ("unknown field status_text"), so every apply carrying an
            // unresolved k8s route failed validation and never landed — the
            // route kept the old (possibly dead) dial. Issue #10.
            return [[
                "match": matchers,
                "handle": [[
                    "handler": "static_response",
                    "status_code": 503,
                    "body": "503: k8s back-end \(ns)/\(name) has not resolved yet; the gateway will retry automatically.",
                ]],
            ]]
        }

        // IP filter: deny → earlier sibling route returning 403; allow → the
        // main route also restricted to the listed ranges. The remote_ip key
        // joins the SAME matcher set (AND), never a new object (which would OR).
        if let filter = route.ipFilter, !filter.isEmpty {
            for cidr in filter.cidrs {
                guard isValidCIDR(cidr) else {
                    throw ConfigError.invalidCIDR(cidr)
                }
            }
            if filter.mode == .deny {
                // Deny route first so it wins; main route unchanged.
                var denySet = set
                denySet["remote_ip"] = ["ranges": filter.cidrs]
                let deny: [String: Any] = [
                    "match": [denySet],
                    "handle": [["handler": "static_response", "status_code": 403, "body": "forbidden"]],
                ]
                return [deny] + [mainRoute(route, matchers: matchers)]
            }
            // Allow mode: main route only matches the listed ranges (AND).
            if !matchers.isEmpty {
                matchers[0]["remote_ip"] = ["ranges": filter.cidrs]
            } else {
                matchers = [["remote_ip": ["ranges": filter.cidrs]]]
            }
        }

        return [mainRoute(route, matchers: matchers)]
    }

    private static func mainRoute(_ route: Route, matchers: [[String: Any]]) -> [String: Any] {
        var handlers: [[String: Any]] = []

        // Coraza WAF — rendered FIRST so it inspects the raw request before any
        // rewrite/proxy mutates it (probe-verified 2026-12-06: the handler must
        // precede the rest of the chain; in JSON mode there is no global
        // `order` directive, position in `handle` is the ordering).
        if let waf = route.waf {
            handlers.append([
                "handler": "waf",
                "load_owasp_crs": true,
                "directives": wafDirectives(waf),
            ])
        }

        // rewrite (VH-5)
        if let rewrite = route.rewrite, !rewrite.isEmpty {
            var rw: [String: Any] = [:]
            if let prefix = rewrite.stripPrefix, !prefix.isEmpty {
                rw["strip_path_prefix"] = prefix
            }
            if let suffix = rewrite.stripSuffix, !suffix.isEmpty {
                rw["strip_path_suffix"] = suffix
            }
            if let find = rewrite.regexFind, !find.isEmpty {
                var expr: [String: Any] = ["find": find]
                if let replace = rewrite.regexReplace {
                    expr["replace"] = replace
                }
                rw["path_regexp"] = [expr]
            }
            handlers.append(merged(["handler": "rewrite"], rw))
        }

        // headers (VH-5)
        if let headers = route.headers, !headers.isEmpty {
            var hBlock: [String: Any] = [:]
            if !headers.request.isEmpty {
                hBlock["request"] = headerOps(headers.request)
            }
            if !headers.response.isEmpty {
                hBlock["response"] = headerOps(headers.response)
            }
            handlers.append(merged(["handler": "headers"], hBlock))
        }

        // compression (VH-7)
        if route.compression == true {
            handlers.append(["handler": "encode", "encodings": ["gzip": [:], "zstd": [:]]])
        }

        // reverse_proxy (VH-1..VH-6)
        var proxy: [String: Any] = [
            "handler": "reverse_proxy",
            "upstreams": route.upstreams.map { ["dial": $0.dial] },
        ]
        if let policy = route.loadBalancingPolicy {
            proxy["load_balancing"] = ["selection_policy": ["policy": policy.rawValue]]
        }
        // Issue #19: load-balancing retry tuning merges into the same block.
        if let r = route.lbRetries, !r.isEmpty {
            var lb = (proxy["load_balancing"] as? [String: Any]) ?? [:]
            if let n = r.retries { lb["retries"] = n }
            if let s = r.tryDurationSeconds { lb["try_duration"] = s * 1_000_000_000 }
            if let ms = r.tryIntervalMillis { lb["try_interval"] = ms * 1_000_000 }
            proxy["load_balancing"] = lb
        }
        if let hc = route.healthCheck, !hc.isEmpty {
            var checks: [String: Any] = [:]
            if hc.activeEnabled {
                var active: [String: Any] = ["interval": hc.activeIntervalSeconds * 1_000_000_000]
                if !hc.activeURI.isEmpty { active["uri"] = hc.activeURI }
                checks["active"] = active
            }
            if hc.passiveEnabled {
                checks["passive"] = [
                    "fail_duration": hc.passiveFailDurationSeconds * 1_000_000_000,
                    "max_fails": hc.passiveMaxFails,
                ]
            }
            proxy["health_checks"] = checks
        }
        // Issue #19: advanced proxy options (collapsible "Advanced" UI).
        // Durations render to Caddy's canonical nanosecond integers (probe-
        // verified 2026-12-13: `caddy adapt` emits ns; strings like "1h" also
        // validate but are not canonical).
        if let fi = route.flushInterval { proxy["flush_interval"] = fi }
        if let st = route.streamTimeoutSeconds { proxy["stream_timeout"] = st * 1_000_000_000 }
        if let t = route.proxyTransport, !t.isEmpty {
            var transport: [String: Any] = ["protocol": "http"]
            if let v = t.dialTimeoutSeconds { transport["dial_timeout"] = v * 1_000_000_000 }
            if let v = t.readTimeoutSeconds { transport["read_timeout"] = v * 1_000_000_000 }
            if let v = t.writeTimeoutSeconds { transport["write_timeout"] = v * 1_000_000_000 }
            if let v = t.responseHeaderTimeoutSeconds { transport["response_header_timeout"] = v * 1_000_000_000 }
            if let v = t.expectContinueTimeoutSeconds { transport["expect_continue_timeout"] = v * 1_000_000_000 }
            if let tls = t.tls {
                var tlsDict: [String: Any] = [:]
                if let v = tls.insecureSkipVerify { tlsDict["insecure_skip_verify"] = v }
                if let v = tls.serverName { tlsDict["server_name"] = v }
                if !tlsDict.isEmpty { transport["tls"] = tlsDict }
            }
            proxy["transport"] = transport
        }
        if let h = route.proxyHeaders, !h.isEmpty {
            var headersDict: [String: Any] = [:]
            if let req = h.request, !req.isEmpty {
                var d: [String: Any] = [:]
                if let set = req.set, !set.isEmpty { d["set"] = set }
                if let del = req.delete, !del.isEmpty { d["delete"] = del }
                headersDict["request"] = d
            }
            if let res = h.response, !res.isEmpty {
                var d: [String: Any] = [:]
                if let set = res.set, !set.isEmpty { d["set"] = set }
                if let del = res.delete, !del.isEmpty { d["delete"] = del }
                headersDict["response"] = d
            }
            proxy["headers"] = headersDict
        }
        if let m = route.proxyMethod, !m.isEmpty {
            proxy["rewrite"] = ["method": m]
        }
        if let tp = route.trustedProxies, !tp.isEmpty {
            proxy["trusted_proxies"] = tp
        }
        handlers.append(proxy)

        var entry: [String: Any] = ["handle": handlers]
        if !matchers.isEmpty {
            entry["match"] = matchers
        }
        // Issue #22: vhost content routes are TERMINAL by default. Each vhost
        // route is host+path scoped (issue #6 single-matcher-set), so a terminal
        // match means "this host+path is fully served here; stop evaluating" —
        // a request can never fall through into a later vhost's handlers. The
        // per-route `terminal` field (issue #19) can still force it off, but the
        // default for a vhost route is now terminal. Portal routes are built
        // separately (renderPortalRoutes) and intentionally stay non-terminal.
        entry["terminal"] = route.terminal ?? true
        return entry
    }

    /// Build the ModSecurity-syntax directive block for the Coraza WAF handler.
    ///
    /// Probe-verified 2026-12-06 against caddy v2.11.9 + coraza-caddy v2.6.1:
    /// `load_owasp_crs` (set by the caller) only mounts the rule filesystem;
    /// the rules must be Include-d explicitly. `@coraza.conf-recommended` sets
    /// up the rule engine + body handling; `@crs-setup.conf.example` provides
    /// the CRS tuning vars; `@owasp_crs/*.conf` is the rule set itself.
    ///
    /// Mode maps to `SecRuleEngine`:
    /// - `.detect` → `DetectionOnly` (log violations, allow the request) — the
    ///   safe default so a mis-tuned rule set never takes a service down.
    /// - `.block`  → `On` (deny matching requests with 403).
    ///
    /// Paranoia level is injected via the CRS-setup variable rules (900xxx) so
    /// it applies to both detection and blocking scoring.
    static func wafDirectives(_ waf: WAFConfig) -> String {
        var lines: [String] = [
            "Include @coraza.conf-recommended",
            "Include @crs-setup.conf.example",
            "Include @owasp_crs/*.conf",
        ]
        // Paranoia level (CRS 1–4). Higher = more rules evaluated = more
        // aggressive, more false positives. Set via the CRS-setup variable rule
        // (900000) so it applies to blocking scoring; detection defaults to the
        // same level. Probe-verified shape from @crs-setup.conf.example.
        let pl = min(max(waf.paranoiaLevel, 1), 4)
        let paranoiaRule = "SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.blocking_paranoia_level=" + String(pl) + "\""
        lines.append(paranoiaRule)
        // rule engine mode
        switch waf.mode {
        case .detect:
            lines.append("SecRuleEngine DetectionOnly")
        case .block:
            lines.append("SecRuleEngine On")
        }
        if let extra = waf.extraDirectives?.trimmingCharacters(in: .whitespacesAndNewlines), !extra.isEmpty {
            lines.append(extra)
        }
        return lines.joined(separator: "\n")
    }

    /// HeaderRules → Caddy ops map: set/add are {"Header": ["value"]};
    /// delete is rendered as {"~Header": ["delete"]} (probe-verified shape
    /// from caddy adapt output; the plain delete array is also accepted but
    /// we emit the one the adapter itself produces).
    static func headerOps(_ rules: HeaderRules) -> [String: Any] {
        var ops: [String: Any] = [:]
        if !rules.setHeaders.isEmpty {
            ops["set"] = Dictionary(uniqueKeysWithValues: rules.setHeaders.map { ($0, [$1]) })
        }
        if !rules.addHeaders.isEmpty {
            ops["add"] = Dictionary(uniqueKeysWithValues: rules.addHeaders.map { ($0, [$1]) })
        }
        if !rules.deleteHeaders.isEmpty {
            ops["delete"] = rules.deleteHeaders
        }
        return ops
    }

    /// Merge a base dict with extra keys (Dictionary has no `+`).
    static func merged(_ base: [String: Any], _ extra: [String: Any]) -> [String: Any] {
        base.merging(extra) { _, new in new }
    }

    /// Minimal CIDR sanity check (no dependency on getaddrinfo in M2).
    static func isValidCIDR(_ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
        guard (0...128).contains(prefix) else { return false }
        let octets = parts[0].split(separator: ".")
        guard octets.count == 4 else { return false }
        return octets.allSatisfy { o in
            guard let v = Int(o), (0...255).contains(v) else { return false }
            return true
        }
    }

    static func serialized(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
    }

    // MARK: - Validate (CF-1 dry run)

    public struct ValidationOutcome: Sendable {
        public let valid: Bool
        public let errors: [String]
        public init(valid: Bool, errors: [String]) {
            self.valid = valid
            self.errors = errors
        }
    }

    /// Runs `<binary> validate --config <tmp>` and parses structured errors.
    /// Empirically verified 2026-12-05: exit 0 = valid; exit 1 = invalid with
    /// JSON log lines on stderr carrying the reason.
    public func validate(_ configJSON: Data) async throws -> ValidationOutcome {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("mac-gateway-validate-\(UUID().uuidString).json")
        try configJSON.write(to: tmp)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let process = Process()
        process.executableURL = binaryURL
        process.arguments = ["validate", "--config", tmp.path]
        let errPipe = Pipe()
        process.standardError = errPipe
        process.standardOutput = Pipe()

        do {
            try process.run()
        } catch {
            return ValidationOutcome(valid: false, errors: ["cannot run proxy binary: \(error.localizedDescription)"])
        }

        // Bounded wait so a hung validate can't wedge the UI.
        let deadline = Date().addingTimeInterval(20)
        while process.isRunning && Date() < deadline {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        if process.isRunning {
            process.terminate()
            return ValidationOutcome(valid: false, errors: ["validation timed out"])
        }

        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        if process.terminationStatus == 0 {
            return ValidationOutcome(valid: true, errors: [])
        }
        return ValidationOutcome(valid: false, errors: Self.parseErrors(from: errData))
    }

    /// Extract `msg` from Caddy's JSON error log lines; fall back to raw text.
    static func parseErrors(from data: Data) -> [String] {
        guard let text = String(data: data, encoding: .utf8) else {
            return ["(unparseable validator output)"]
        }
        var errors: [String] = []
        for line in text.split(separator: "\n") {
            guard let lineData = line.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                  let level = obj["level"] as? String, level == "error",
                  let msg = obj["msg"] as? String else { continue }
            errors.append(msg)
        }
        if errors.isEmpty {
            errors = [text.trimmingCharacters(in: .whitespacesAndNewlines)]
        }
        return errors
    }
}

public enum ConfigError: Error, LocalizedError, Equatable {
    case invalidListenerPort(Int)
    case emptyUpstreams(vhostID: UUID, routeID: UUID)
    case noRoutes(listenerPort: Int)
    case invalidCIDR(String)
    case emptyMetricsCIDRs
    case invalidMetricsBindAddress(String)
    case invalidMetricsPath(String)
    case metricsPortConflict(Int)
    /// Listener redirect status code outside 300–399.
    case invalidRedirectStatus(Int)
    // M3 TLS
    case acmeNotConfigured
    case acmeEmailMissing
    case dnsProviderMissing
    case dnsTokenMissing(String)
    case missingManualCert
    // M4 auth
    case authPortalHasNoProviders
    case authProviderMissing(String)
    case authGenericNeedsMetadata(String)
    case authProviderCredentialsMissing(String)
    // M8 k8s backends (SPEC VH-10)
    /// A route declares a k8s back-end but the watcher has not resolved it to
    /// any upstream address yet (or resolution failed and last-known-good was
    /// dropped). Fail loud at render time, never emit a proxy with no dial.
    case k8sBackendUnresolved(namespace: String, name: String)

    public var errorDescription: String? {
        switch self {
        case .invalidListenerPort(let port):
            return "Listener port \(port) is out of range (1–65535)."
        case .emptyUpstreams:
            return "A route has no upstream backends."
        case .noRoutes(let port):
            return "Listener on port \(port) has no routes — add a virtual host with at least one route."
        case .invalidRedirectStatus(let code):
            return "Redirect status code \(code) is not a 3xx code. Use 301 (permanent) or 302 (temporary)."
        case .invalidCIDR(let cidr):
            return "Invalid CIDR in IP filter: \(cidr)."
        case .emptyMetricsCIDRs:
            return "Prometheus metrics requires at least one allowed client CIDR."
        case .invalidMetricsBindAddress(let address):
            return "Invalid Prometheus metrics bind address: \(address)."
        case .invalidMetricsPath(let path):
            return "Invalid Prometheus metrics path: \(path). Use an absolute path beginning with /."
        case .metricsPortConflict(let port):
            return "Prometheus metrics port \(port) conflicts with the admin API or another listener."
        case .acmeNotConfigured:
            return "This listener uses automatic HTTPS but ACME is not configured. Set up Let's Encrypt in TLS settings first."
        case .acmeEmailMissing:
            return "ACME requires an account email. Add one in TLS settings."
        case .dnsProviderMissing:
            return "DNS-01 challenge selected (wildcard host or forced) but no DNS provider is configured. Add one in TLS settings."
        case .dnsTokenMissing(let provider):
            return "DNS provider \(provider) is missing credentials. Add the token/keys in TLS settings."
        case .missingManualCert:
            return "Manual HTTPS listener requires a certificate and key file on its first virtual host."
        case .authPortalHasNoProviders:
            return "Authentication is enabled but the portal has no identity providers. Add one in Authentication settings."
        case .authProviderMissing(let name):
            return "The portal enables provider '\(name)' but no such provider is configured. Add it in Authentication settings."
        case .authGenericNeedsMetadata(let name):
            return "Provider '\(name)' uses the generic OIDC driver, which requires a discovery metadata URL (e.g. https://appleid.apple.com/.well-known/openid-configuration)."
        case .authProviderCredentialsMissing(let name):
            return "Provider '\(name)' is missing a client ID or client secret."
        case .k8sBackendUnresolved(let namespace, let name):
            return "Route's Kubernetes back-end HTTPRoute '\(namespace)/\(name)' has no resolved upstream address. The cluster may be unreachable, or the HTTPRoute/Gateway may not exist yet — check the route's k8s back-end settings."
        }
    }
}