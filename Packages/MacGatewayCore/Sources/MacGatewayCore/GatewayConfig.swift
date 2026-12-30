import Foundation

/// The gateway model — the single source of truth the UI edits.
/// Rendered to Caddy JSON by ConfigEngine (SPEC §3 "Config ownership").
/// One config per machine (SPEC §12.4).
public struct GatewayConfig: Codable, Sendable, Equatable {
    public var listeners: [Listener]
    /// M3: ACME account settings (SPEC TLS-1/TLS-5). Nil = no automatic certs.
    public var acme: ACMEConfig?
    /// M3: DNS provider credentials for DNS-01 (SPEC TLS-2; reused by DDNS in M6).
    public var dnsProvider: DNSProviderConfig?
    /// M6: DDNS settings (SPEC §6). Nil or enabled=false → no DDNS.
    public var ddns: DDNSConfig?
    /// M4: authentication settings (SPEC §4.4). Nil = no auth (M1-M3 behavior).
    public var auth: AuthSettings?
    /// Issue #26: optional Prometheus endpoint. Nil/disabled means no dedicated
    /// metrics listener and no change to existing persisted configurations.
    public var prometheus: PrometheusConfig?

    public init(listeners: [Listener] = [], acme: ACMEConfig? = nil,
                dnsProvider: DNSProviderConfig? = nil, auth: AuthSettings? = nil,
                ddns: DDNSConfig? = nil, prometheus: PrometheusConfig? = nil) {
        self.listeners = listeners
        self.acme = acme
        self.dnsProvider = dnsProvider
        self.auth = auth
        self.ddns = ddns
        self.prometheus = prometheus
    }

    private enum CodingKeys: String, CodingKey { case listeners, acme, dnsProvider, auth, ddns, prometheus }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        listeners = try c.decodeIfPresent([Listener].self, forKey: .listeners) ?? []
        acme = try c.decodeIfPresent(ACMEConfig.self, forKey: .acme)
        dnsProvider = try c.decodeIfPresent(DNSProviderConfig.self, forKey: .dnsProvider)
        auth = try c.decodeIfPresent(AuthSettings.self, forKey: .auth)
        ddns = try c.decodeIfPresent(DDNSConfig.self, forKey: .ddns)
        prometheus = try c.decodeIfPresent(PrometheusConfig.self, forKey: .prometheus)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(listeners, forKey: .listeners)
        try c.encodeIfPresent(acme, forKey: .acme)
        try c.encodeIfPresent(dnsProvider, forKey: .dnsProvider)
        try c.encodeIfPresent(auth, forKey: .auth)
        try c.encodeIfPresent(ddns, forKey: .ddns)
        try c.encodeIfPresent(prometheus, forKey: .prometheus)
    }

    /// Default model for one-click enablement (OC-1): one plain-HTTP listener
    /// on :8080, one vhost for localhost, one route to a placeholder upstream.
    /// The user edits the upstream in the UI; TLS/auth land in M3/M4.
    public static var starterModel: GatewayConfig {
        GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [
                VHost(hosts: ["localhost"], routes: [
                    Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8000")])
                ])
            ])
        ])
    }
}

public struct Listener: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// TCP port this listener binds. TLS mode is M3 (SPEC TLS-1); M1 is plain HTTP.
    public var port: Int
    public var vhosts: [VHost]

    // MARK: M3 TLS (SPEC L-3, TLS-1). Optional → M1/M2 persisted JSON decodes
    // unchanged. `tlsMode` nil == .plainHTTP for back-compat.
    public var tlsMode: ListenerTLSMode?
    /// ACME account email override for this listener (else global).
    public var acmeEmail: String?

    /// Listener-level redirect (SPEC L-2): when set, the listener serves NO
    /// vhosts/routes — every request gets a redirect response to this URI
    /// instead. Rendered as Caddy's `redir`/static_response (probe-verified
    /// 2026-12-05). The URI may embed Caddy placeholders ({host}, {uri},
    /// {http.request.uri}, …) so one redirect listener can forward to a TLS
    /// listener on another port while preserving hostname and path.
    public var redirect: ListenerRedirect?

    public init(id: UUID = UUID(), port: Int,
                tlsMode: ListenerTLSMode? = nil, acmeEmail: String? = nil,
                vhosts: [VHost] = [], redirect: ListenerRedirect? = nil) {
        self.id = id
        self.port = port
        self.vhosts = vhosts
        self.tlsMode = tlsMode
        self.acmeEmail = acmeEmail
        self.redirect = redirect
    }

    private enum CodingKeys: String, CodingKey {
        case id, port, vhosts, tlsMode, acmeEmail, redirect
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        port = try c.decode(Int.self, forKey: .port)
        vhosts = try c.decodeIfPresent([VHost].self, forKey: .vhosts) ?? []
        tlsMode = try c.decodeIfPresent(ListenerTLSMode.self, forKey: .tlsMode)
        acmeEmail = try c.decodeIfPresent(String.self, forKey: .acmeEmail)
        redirect = try c.decodeIfPresent(ListenerRedirect.self, forKey: .redirect)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(port, forKey: .port)
        try c.encode(vhosts, forKey: .vhosts)
        try c.encodeIfPresent(tlsMode, forKey: .tlsMode)
        try c.encodeIfPresent(acmeEmail, forKey: .acmeEmail)
        try c.encodeIfPresent(redirect, forKey: .redirect)
    }
}

/// Listener-level redirect (SPEC L-2). A plaintext listener with a redirect
/// serves nothing but a redirect response — the "port 80 → HTTPS" pattern,
/// or any other static redirect target.
public struct ListenerRedirect: Codable, Sendable, Equatable {
    /// Redirect target URI. May contain Caddy placeholders: {host}, {uri},
    /// {http.request.uri}, {segment*}, etc. Example:
    /// "https://lab4t.xyz:8443{http.request.uri}".
    public var uri: String
    /// HTTP status code. 301 (permanent, default) or 302 (temporary).
    public var statusCode: Int

    public init(uri: String, statusCode: Int = 301) {
        self.uri = uri
        self.statusCode = statusCode
    }

    private enum CodingKeys: String, CodingKey { case uri, statusCode }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        uri = try c.decode(String.self, forKey: .uri)
        statusCode = try c.decodeIfPresent(Int.self, forKey: .statusCode) ?? 301
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(uri, forKey: .uri)
        try c.encode(statusCode, forKey: .statusCode)
    }
}

public struct VHost: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// Host matchers, e.g. ["localhost"] or ["*.example.com"]. Empty = match all hosts.
    public var hosts: [String]
    public var routes: [Route]
    /// M3: per-vhost TLS override (SPEC TLS-1..TLS-3). Nil = inherit listener.
    public var tls: VHostTLS?
    /// Issue #24: keep the vhost editable without rendering it. Defaults to
    /// true so persisted configs written before this field still decode
    /// unchanged.
    public var enabled: Bool

    public init(id: UUID = UUID(), hosts: [String] = [], routes: [Route] = [], tls: VHostTLS? = nil) {
        self.id = id
        self.hosts = hosts
        self.routes = routes
        self.tls = tls
        self.enabled = true
    }

    private enum CodingKeys: String, CodingKey { case id, hosts, routes, tls, enabled }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        hosts = try c.decodeIfPresent([String].self, forKey: .hosts) ?? []
        routes = try c.decodeIfPresent([Route].self, forKey: .routes) ?? []
        tls = try c.decodeIfPresent(VHostTLS.self, forKey: .tls)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(hosts, forKey: .hosts)
        try c.encode(routes, forKey: .routes)
        try c.encodeIfPresent(tls, forKey: .tls)
        // Omit the default to keep existing persisted JSON stable.
        if !enabled { try c.encode(false, forKey: .enabled) }
    }

    /// False only when explicitly disabled; omitted/legacy values are enabled.
    public var isEnabled: Bool { enabled }
}

public struct Route: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// Path prefix matcher, e.g. "/*" or "/api/*". Empty = match all paths.
    public var pathPrefix: String
    public var upstreams: [Upstream]

    // MARK: M2 features (SPEC VH-5..VH-7). All optional → M1-era persisted
    // JSON decodes unchanged (absent keys decode to nil/false defaults).

    /// Path rewriting (rewrite handler).
    public var rewrite: PathRewrite?
    /// Request/response header manipulation (headers handler).
    public var headers: RouteHeaderConfig?
    /// Load balancing selection policy (reverse_proxy load_balancing).
    public var loadBalancingPolicy: LoadBalancingPolicy?
    /// Upstream health checks (reverse_proxy health_checks).
    public var healthCheck: HealthCheckConfig?
    /// Client-IP allow/deny (remote_ip matcher + respond).
    public var ipFilter: IPFilter?
    /// gzip/zstd response compression (encode handler).
    public var compression: Bool?
    /// M4: auth requirement for this route (SPEC A-3). Nil = inherit gateway
    /// default (.none when no auth configured).
    public var auth: RouteAuth?
    /// Coraza WAF (OWASP CRS). Nil = WAF off for this route.
    public var waf: WAFConfig?
    /// M8: Kubernetes-sourced back-end (SPEC VH-10). Nil = bare-host upstreams.
    /// When set, `upstreams` holds the watcher-resolved dial addresses.
    public var k8sBackend: K8sBackend?

    // MARK: Issue #19 — advanced reverse-proxy options (collapsible "Advanced" UI).
    // All optional → M1/M2-era persisted JSON decodes unchanged.

    /// reverse_proxy flush_interval. -1 = streaming (disable buffering); nil = Caddy default.
    public var flushInterval: Int?
    /// reverse_proxy stream_timeout, seconds. Nil = Caddy default.
    public var streamTimeoutSeconds: Int?
    /// reverse_proxy transport (http) timeouts + TLS-upstream options.
    public var proxyTransport: ProxyTransport?
    /// reverse_proxy request/response header manipulation.
    public var proxyHeaders: ProxyHeaderConfig?
    /// reverse_proxy method override (e.g. "GET"). Nil = pass through.
    public var proxyMethod: String?
    /// reverse_proxy trusted_proxies (CIDR list). Nil = default.
    public var trustedProxies: [String]?
    /// reverse_proxy load_balancing retries / try_duration / try_interval.
    public var lbRetries: ProxyLBRetries?
    /// Route-level terminal flag. Nil/false = default (route not terminal).
    public var terminal: Bool?
    /// Issue #24: omit this route from the rendered configuration while keeping
    /// it editable. Defaults to true for backward compatibility.
    public var enabled: Bool

    public init(id: UUID = UUID(), pathPrefix: String = "/*", upstreams: [Upstream] = []) {
        self.id = id
        self.pathPrefix = pathPrefix
        self.upstreams = upstreams
        self.enabled = true
    }

    private enum CodingKeys: String, CodingKey {
        case id, pathPrefix, upstreams, rewrite, headers, loadBalancingPolicy, healthCheck, ipFilter, compression, auth, waf, k8sBackend,
             flushInterval, streamTimeoutSeconds, proxyTransport, proxyHeaders, proxyMethod, trustedProxies, lbRetries, terminal, enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        pathPrefix = try c.decodeIfPresent(String.self, forKey: .pathPrefix) ?? "/*"
        upstreams = try c.decodeIfPresent([Upstream].self, forKey: .upstreams) ?? []
        rewrite = try c.decodeIfPresent(PathRewrite.self, forKey: .rewrite)
        headers = try c.decodeIfPresent(RouteHeaderConfig.self, forKey: .headers)
        loadBalancingPolicy = try c.decodeIfPresent(LoadBalancingPolicy.self, forKey: .loadBalancingPolicy)
        healthCheck = try c.decodeIfPresent(HealthCheckConfig.self, forKey: .healthCheck)
        ipFilter = try c.decodeIfPresent(IPFilter.self, forKey: .ipFilter)
        compression = try c.decodeIfPresent(Bool.self, forKey: .compression)
        auth = try c.decodeIfPresent(RouteAuth.self, forKey: .auth)
        waf = try c.decodeIfPresent(WAFConfig.self, forKey: .waf)
        k8sBackend = try c.decodeIfPresent(K8sBackend.self, forKey: .k8sBackend)
        flushInterval = try c.decodeIfPresent(Int.self, forKey: .flushInterval)
        streamTimeoutSeconds = try c.decodeIfPresent(Int.self, forKey: .streamTimeoutSeconds)
        proxyTransport = try c.decodeIfPresent(ProxyTransport.self, forKey: .proxyTransport)
        proxyHeaders = try c.decodeIfPresent(ProxyHeaderConfig.self, forKey: .proxyHeaders)
        proxyMethod = try c.decodeIfPresent(String.self, forKey: .proxyMethod)
        trustedProxies = try c.decodeIfPresent([String].self, forKey: .trustedProxies)
        lbRetries = try c.decodeIfPresent(ProxyLBRetries.self, forKey: .lbRetries)
        terminal = try c.decodeIfPresent(Bool.self, forKey: .terminal)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(pathPrefix, forKey: .pathPrefix)
        try c.encode(upstreams, forKey: .upstreams)
        try c.encodeIfPresent(rewrite, forKey: .rewrite)
        try c.encodeIfPresent(headers, forKey: .headers)
        try c.encodeIfPresent(loadBalancingPolicy, forKey: .loadBalancingPolicy)
        try c.encodeIfPresent(healthCheck, forKey: .healthCheck)
        try c.encodeIfPresent(ipFilter, forKey: .ipFilter)
        try c.encodeIfPresent(compression, forKey: .compression)
        try c.encodeIfPresent(auth, forKey: .auth)
        try c.encodeIfPresent(waf, forKey: .waf)
        try c.encodeIfPresent(k8sBackend, forKey: .k8sBackend)
        try c.encodeIfPresent(flushInterval, forKey: .flushInterval)
        try c.encodeIfPresent(streamTimeoutSeconds, forKey: .streamTimeoutSeconds)
        try c.encodeIfPresent(proxyTransport, forKey: .proxyTransport)
        try c.encodeIfPresent(proxyHeaders, forKey: .proxyHeaders)
        try c.encodeIfPresent(proxyMethod, forKey: .proxyMethod)
        try c.encodeIfPresent(trustedProxies, forKey: .trustedProxies)
        try c.encodeIfPresent(lbRetries, forKey: .lbRetries)
        try c.encodeIfPresent(terminal, forKey: .terminal)
        // Omit the default to keep existing persisted JSON stable.
        if !enabled { try c.encode(false, forKey: .enabled) }
    }

    public var isEnabled: Bool { enabled }

    /// Move one route to an explicit final index. Source and destination are
    /// indexes in the original array; invalid or no-op moves return the
    /// original order unchanged.
    public static func movedRoute(from source: Int, to destination: Int, in routes: [Route]) -> [Route] {
        guard routes.indices.contains(source), routes.indices.contains(destination), source != destination else {
            return routes
        }
        var result = routes
        let route = result.remove(at: source)
        result.insert(route, at: destination)
        return result
    }

    /// A stable, most-specific-first rank for newly added routes. Existing
    /// route arrays are never silently sorted: users can explicitly reorder
    /// them in the listener editor.
    public static func precedenceRank(for route: Route) -> Int {
        let prefix = route.pathPrefix.trimmingCharacters(in: .whitespaces)
        let wildcardCount = prefix.split(separator: "*").count - 1
        let literalLength = prefix.filter { $0 != "*" }.count
        // More literal path characters first; fewer wildcards first. The
        // original index is the stable tie-breaker in insertionOrdering.
        return literalLength * 100 - wildcardCount
    }

    /// Insert using most-specific-first precedence. Equal ranks retain the
    /// existing order, making insertion deterministic.
    public func insertingByPrecedence(_ route: Route, into routes: [Route]) -> [Route] {
        let rank = Self.precedenceRank(for: route)
        let index = routes.firstIndex {
            Self.precedenceRank(for: $0) < rank
        } ?? routes.count
        var result = routes
        result.insert(route, at: index)
        return result
    }
}

/// Coraza WAF configuration for a route (SPEC: WAF feature). The runtime is the
/// pinned coraza-caddy build (`http.handlers.waf`). Two probe-verified modes:
/// - `.detect`: OWASP CRS in DetectionOnly — violations are logged, requests pass.
/// - `.block`: OWASP CRS with `SecRuleEngine On` — violations are denied (403).
///
/// `load_owasp_crs` only mounts the rule filesystem; the rules themselves are
/// Include-d by the engine (see ConfigEngine.wafDirectives). Probe-verified
/// 2026-12-06 against caddy v2.11.9 + coraza-caddy v2.6.1.
public struct WAFConfig: Codable, Sendable, Equatable {
    public enum Mode: String, Codable, Sendable, CaseIterable {
        /// Log violations but allow the request through (safe default).
        case detect
        /// Deny matching requests with 403.
        case block
    }
    public var mode: Mode
    /// Paranoia level (CRS 1–4). Higher = more aggressive, more false positives.
    public var paranoiaLevel: Int
    /// Optional extra ModSecurity-syntax directives appended after the CRS set.
    public var extraDirectives: String?

    public init(mode: Mode = .detect, paranoiaLevel: Int = 1, extraDirectives: String? = nil) {
        self.mode = mode
        self.paranoiaLevel = paranoiaLevel
        self.extraDirectives = extraDirectives
    }

    private enum CodingKeys: String, CodingKey {
        case mode, paranoiaLevel, extraDirectives
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(Mode.self, forKey: .mode) ?? .detect
        paranoiaLevel = try c.decodeIfPresent(Int.self, forKey: .paranoiaLevel) ?? 1
        extraDirectives = try c.decodeIfPresent(String.self, forKey: .extraDirectives)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(mode, forKey: .mode)
        try c.encode(paranoiaLevel, forKey: .paranoiaLevel)
        try c.encodeIfPresent(extraDirectives, forKey: .extraDirectives)
    }
}

public struct Upstream: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// host:port of the backend. M1 supports plain HTTP backends (VH-4 TLS backends: M2).
    public var dial: String

    public init(id: UUID = UUID(), dial: String) {
        self.id = id
        self.dial = dial
    }
}

// MARK: - Issue #19: advanced reverse-proxy options (collapsible "Advanced" UI)
//
// All fields are OPTIONAL on Route → M1/M2-era persisted JSON decodes unchanged
// (absent keys decode to nil). Durations are stored in SECONDS in the model and
// rendered to Caddy's canonical nanosecond integers by ConfigEngine (probe-
// verified 2026-12-13 against caddy v2.11.9: `caddy adapt` emits ns ints; the
// string form like "1h" also validates but is not canonical).

/// `transport` block of reverse_proxy (http transport). Timeouts in seconds.
public struct ProxyTransport: Codable, Sendable, Equatable {
    /// dial/read/write/response-header/expect-continue timeouts, seconds.
    public var dialTimeoutSeconds: Int?
    public var readTimeoutSeconds: Int?
    public var writeTimeoutSeconds: Int?
    public var responseHeaderTimeoutSeconds: Int?
    public var expectContinueTimeoutSeconds: Int?
    /// TLS-upstream options (only meaningful for https:// upstreams).
    public var tls: ProxyTransportTLS?

    public init(dialTimeoutSeconds: Int? = nil, readTimeoutSeconds: Int? = nil,
                writeTimeoutSeconds: Int? = nil, responseHeaderTimeoutSeconds: Int? = nil,
                expectContinueTimeoutSeconds: Int? = nil, tls: ProxyTransportTLS? = nil) {
        self.dialTimeoutSeconds = dialTimeoutSeconds
        self.readTimeoutSeconds = readTimeoutSeconds
        self.writeTimeoutSeconds = writeTimeoutSeconds
        self.responseHeaderTimeoutSeconds = responseHeaderTimeoutSeconds
        self.expectContinueTimeoutSeconds = expectContinueTimeoutSeconds
        self.tls = tls
    }

    public var isEmpty: Bool {
        dialTimeoutSeconds == nil && readTimeoutSeconds == nil && writeTimeoutSeconds == nil
            && responseHeaderTimeoutSeconds == nil && expectContinueTimeoutSeconds == nil && tls == nil
    }
}

public struct ProxyTransportTLS: Codable, Sendable, Equatable {
    public var insecureSkipVerify: Bool?
    public var serverName: String?
    public init(insecureSkipVerify: Bool? = nil, serverName: String? = nil) {
        self.insecureSkipVerify = insecureSkipVerify
        self.serverName = serverName
    }
}

/// Request/response header manipulation on the proxy (reverse_proxy `headers`).
/// Caddy's JSON shape uses arrays of values for `set`/`delete`.
public struct ProxyHeaderConfig: Codable, Sendable, Equatable {
    public struct Direction: Codable, Sendable, Equatable {
        /// field -> values to set (replaces existing).
        public var set: [String: [String]]?
        /// fields (or field: value) to delete.
        public var delete: [String]?
        public init(set: [String: [String]]? = nil, delete: [String]? = nil) {
            self.set = set
            self.delete = delete
        }
        public var isEmpty: Bool { (set?.isEmpty ?? true) && (delete?.isEmpty ?? true) }
    }
    public var request: Direction?
    public var response: Direction?
    public init(request: Direction? = nil, response: Direction? = nil) {
        self.request = request
        self.response = response
    }
    public var isEmpty: Bool { (request?.isEmpty ?? true) && (response?.isEmpty ?? true) }
}

/// Load-balancing retry tuning (reverse_proxy `load_balancing` retries/try).
/// Extends the existing loadBalancingPolicy selection policy. Durations seconds.
public struct ProxyLBRetries: Codable, Sendable, Equatable {
    public var retries: Int?
    public var tryDurationSeconds: Int?
    public var tryIntervalMillis: Int?
    public init(retries: Int? = nil, tryDurationSeconds: Int? = nil, tryIntervalMillis: Int? = nil) {
        self.retries = retries
        self.tryDurationSeconds = tryDurationSeconds
        self.tryIntervalMillis = tryIntervalMillis
    }
    public var isEmpty: Bool { retries == nil && tryDurationSeconds == nil && tryIntervalMillis == nil }
}

// MARK: - M8: Kubernetes route backends (SPEC VH-10)
//
// A route's back-end can be declared as a cluster+namespace+HTTPRoute instead
// of a fixed host:port. The watcher (K8sRouteWatcher) resolves the HTTPRoute's
// parentRefs → Gateway → status.addresses into concrete upstreams and writes
// them into Route.upstreams; ConfigEngine renders those like any bare-host
// back-end. The k8sBackend field is the *declaration* (which route to watch),
// kept alongside the resolved upstreams so the UI can show both and the
// watcher can re-resolve on cluster restarts (the kiac control-plane IP moves
// across restarts — a fixed dial breaks silently).
//
// Optional: M1-era persisted JSON decodes unchanged (absent key → nil), the
// exact M2 back-compat pattern.

/// Declaration of a Kubernetes-sourced back-end for a route (SPEC VH-10).
public struct K8sBackend: Codable, Sendable, Equatable {
    /// Path to the kubeconfig file (supports ~ expansion).
    public var kubeconfigPath: String
    /// Context name within the kubeconfig. Nil → the kubeconfig's
    /// current-context.
    public var context: String?
    /// Namespace of the HTTPRoute.
    public var namespace: String
    /// HTTPRoute name within the namespace.
    public var name: String

    public init(kubeconfigPath: String, context: String? = nil,
                namespace: String, name: String) {
        self.kubeconfigPath = kubeconfigPath
        self.context = context
        self.namespace = namespace
        self.name = name
    }
}

// MARK: - M2: route-level features (SPEC VH-5, VH-6, VH-7)
//
// All M2 fields are optional with nil/empty defaults so M1-era persisted
// JSON decodes unchanged (Codable optionals default when the key is absent).

/// Path rewriting for a route (VH-5). Rendered as Caddy `rewrite` handler
/// fields (verified 2.11.9): strip_path_prefix / strip_path_suffix /
/// path_regexp[{find,replace}]. Regex runs first, then strip, per Caddy order.
public struct PathRewrite: Codable, Sendable, Equatable {
    public var stripPrefix: String?
    public var stripSuffix: String?
    /// Regex `find` pattern; `replace` may reference groups as {name}.
    public var regexFind: String?
    public var regexReplace: String?

    public init(stripPrefix: String? = nil, stripSuffix: String? = nil,
                regexFind: String? = nil, regexReplace: String? = nil) {
        self.stripPrefix = stripPrefix
        self.stripSuffix = stripSuffix
        self.regexFind = regexFind
        self.regexReplace = regexReplace
    }

    public var isEmpty: Bool {
        stripPrefix == nil && stripSuffix == nil && regexFind == nil
    }
}

/// One header operation direction. Values render as Caddy's {"Header": ["value"]}
/// map shape; deletes render as {"~Header": ["delete"]} (verified against
/// caddy adapt output 2026-12-05).
///
/// NOTE: properties are named setHeaders/addHeaders/deleteHeaders because
/// bare `set`/`add`/`delete` collide with Swift setter/memberwise synthesis.
public struct HeaderRules: Codable, Sendable, Equatable {
    public var setHeaders: [String: String]
    public var addHeaders: [String: String]
    public var deleteHeaders: [String]

    public init(setHeaders: [String: String] = [:], addHeaders: [String: String] = [:],
                deleteHeaders: [String] = []) {
        self.setHeaders = setHeaders
        self.addHeaders = addHeaders
        self.deleteHeaders = deleteHeaders
    }

    public var isEmpty: Bool { setHeaders.isEmpty && addHeaders.isEmpty && deleteHeaders.isEmpty }
}

public struct RouteHeaderConfig: Codable, Sendable, Equatable {
    public var request: HeaderRules
    public var response: HeaderRules

    public init(request: HeaderRules = HeaderRules(), response: HeaderRules = HeaderRules()) {
        self.request = request
        self.response = response
    }

    public var isEmpty: Bool { request.isEmpty && response.isEmpty }
}

/// Load balancing selection policy (VH-6). Caddy JSON key is `policy`
/// (NOT `kind` — probe-verified 2.11.9).
public enum LoadBalancingPolicy: String, Codable, Sendable, CaseIterable {
    case roundRobin = "round_robin"
    case leastConn = "least_conn"
    case ipHash = "ip_hash"
    case first
}

/// Upstream health checking (VH-6). Durations are seconds in the model;
/// the engine renders integer NANOSECONDS (probe-verified). Active checks
/// accept uri + interval only in 2.11 (status_codes is rejected — probed).
public struct HealthCheckConfig: Codable, Sendable, Equatable {
    public var activeEnabled: Bool
    /// Active check URI, e.g. "/health".
    public var activeURI: String
    public var activeIntervalSeconds: Int
    public var passiveEnabled: Bool
    public var passiveFailDurationSeconds: Int
    public var passiveMaxFails: Int

    public init(activeEnabled: Bool = false, activeURI: String = "/health",
                activeIntervalSeconds: Int = 10,
                passiveEnabled: Bool = false,
                passiveFailDurationSeconds: Int = 30,
                passiveMaxFails: Int = 3) {
        self.activeEnabled = activeEnabled
        self.activeURI = activeURI
        self.activeIntervalSeconds = activeIntervalSeconds
        self.passiveEnabled = passiveEnabled
        self.passiveFailDurationSeconds = passiveFailDurationSeconds
        self.passiveMaxFails = passiveMaxFails
    }

    public var isEmpty: Bool { !activeEnabled && !passiveEnabled }
}

/// Issue #26: dedicated Prometheus scrape endpoint. All fields are persisted
/// so the UI can edit them without changing existing configs until enabled.
/// The safe default is loopback-only on an unused high port with a non-empty
/// loopback allowlist; no listener is rendered unless `enabled` is true.
public struct PrometheusConfig: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var bindAddress: String
    public var port: Int
    public var path: String
    public var allowedCIDRs: [String]
    public var perHost: Bool

    public init(enabled: Bool = false,
                bindAddress: String = "127.0.0.1",
                port: Int = 19091,
                path: String = "/metrics",
                allowedCIDRs: [String] = ["127.0.0.0/8", "::1/128"],
                perHost: Bool = false) {
        self.enabled = enabled
        self.bindAddress = bindAddress
        self.port = port
        self.path = path
        self.allowedCIDRs = allowedCIDRs
        self.perHost = perHost
    }

    private enum CodingKeys: String, CodingKey {
        case enabled, bindAddress, port, path, allowedCIDRs, perHost
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        bindAddress = try c.decodeIfPresent(String.self, forKey: .bindAddress) ?? "127.0.0.1"
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 19091
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? "/metrics"
        allowedCIDRs = try c.decodeIfPresent([String].self, forKey: .allowedCIDRs)
            ?? ["127.0.0.0/8", "::1/128"]
        perHost = try c.decodeIfPresent(Bool.self, forKey: .perHost) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(enabled, forKey: .enabled)
        try c.encode(bindAddress, forKey: .bindAddress)
        try c.encode(port, forKey: .port)
        try c.encode(path, forKey: .path)
        try c.encode(allowedCIDRs, forKey: .allowedCIDRs)
        try c.encode(perHost, forKey: .perHost)
    }
}

/// Client-IP access control for a route (VH-7). Caddy match shape:
/// {"remote_ip": {"ranges": [...]}} (probe-verified).
public struct IPFilter: Codable, Sendable, Equatable {
    public enum Mode: String, Codable, Sendable { case allow, deny }
    public var mode: Mode
    public var cidrs: [String]

    public init(mode: Mode = .allow, cidrs: [String] = []) {
        self.mode = mode
        self.cidrs = cidrs
    }

    public var isEmpty: Bool { cidrs.isEmpty }
}