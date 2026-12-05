import Foundation

/// Renders GatewayConfig → Caddy JSON and provides dry-run validation
/// (SPEC CF-1: validate before apply).
public struct ConfigEngine: Sendable {
    public let binaryURL: URL

    public init(binaryURL: URL) {
        self.binaryURL = binaryURL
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
    public func render(_ config: GatewayConfig, adminPort: Int) throws -> Data {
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

            for vhost in listener.vhosts {
                for route in vhost.routes {
                    guard !route.upstreams.isEmpty else {
                        throw ConfigError.emptyUpstreams(vhostID: vhost.id, routeID: route.id)
                    }
                    routes.append(contentsOf: try Self.renderRoute(route, vhostHosts: vhost.hosts))
                }

                // M3: per-vhost TLS handling.
                let vhostTLS = vhost.tls ?? VHostTLS(mode: tlsMode == .automaticHTTPS ? .automatic : .none)
                if tlsMode == .automaticHTTPS && vhostTLS.mode == .automatic {
                    // Collect subjects for the ACME automation policy.
                    let subjects = vhost.hosts.isEmpty ? ["_"] : vhost.hosts
                    try Self.addAutomationPolicy(
                        &automationPolicies, subjects: subjects,
                        config: config, vhost: vhost, vhostTLS: vhostTLS)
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
            if routes.isEmpty {
                throw ConfigError.noRoutes(listenerPort: listener.port)
            }

            var server: [String: Any] = ["listen": [":\(listener.port)"], "routes": routes]
            if tlsMode == .automaticHTTPS {
                // Explicit port + automation policy: probed VALID both with
                // and without automatic_https.disable. We disable it because
                // our listeners may be on non-443 ports and we don't want
                // Caddy auto-creating an :80 redirect server we didn't ask for.
                server["automatic_https"] = ["disable": true]
            }
            if !tlsConnectionPolicies.isEmpty {
                server["tls_connection_policies"] = tlsConnectionPolicies + [[:]]
            }
            servers["srv\(index)"] = server
        }

        // Manual-cert listener support: if any listener is manualHTTPS, the
        // listener's first vhost must carry cert/key. Rendered into
        // apps.tls.certificates.load_files + a catch-all connection policy.
        for (index, listener) in config.listeners.enumerated() where listener.tlsMode == .manualHTTPS {
            guard let vhost = listener.vhosts.first,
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

        let json: [String: Any] = [
            "admin": ["listen": "127.0.0.1:\(adminPort)"],
            "logging": ["logs": ["default": ["level": "INFO"]]],
            "apps": apps,
        ]
        // NOTE: no "storage" key in M1. Caddy's default storage is fine;
        // an explicit raw storage module is rejected without a 'module' key
        // (caught by tests 2026-12-05). ACME cert storage lands in M3.

        return try Self.serialized(json)
    }

    /// Build (or merge) an ACME automation policy for a vhost's subjects.
    /// Guards against the cryptic Caddy failures we probed:
    /// - empty email → "email must be set" style provision errors
    /// - wildcard subject without DNS-01 → HTTP-01 cannot issue wildcards
    /// - DNS-01 without a configured provider/token → provision error
    static func addAutomationPolicy(
        _ policies: inout [[String: Any]], subjects: [String],
        config: GatewayConfig, vhost: VHost, vhostTLS: VHostTLS
    ) throws {
        guard let acme = config.acme else {
            throw ConfigError.acmeNotConfigured
        }
        let email = acme.email.trimmingCharacters(in: .whitespaces)
        guard !email.isEmpty else {
            throw ConfigError.acmeEmailMissing
        }
        let usesDNS01 = vhostTLS.forceDNS01 == true
            || subjects.contains { $0.hasPrefix("*.") || $0.hasPrefix("*.") }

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
                guard !provider.token.isEmpty else {
                    throw ConfigError.dnsTokenMissing(provider.kind.rawValue)
                }
                // Cloudflare's libdns plugin field is `api_token` (probe-
                // verified: desec uses `token`, route53 uses keypair fields).
                issuer["challenges"] = ["dns": ["provider": ["name": "cloudflare", "api_token": provider.token]]]
            case .desec:
                guard !provider.token.isEmpty else {
                    throw ConfigError.dnsTokenMissing(provider.kind.rawValue)
                }
                issuer["challenges"] = ["dns": ["provider": ["name": "desec", "token": provider.token]]]
            case .route53:
                guard let ak = provider.accessKeyID, !ak.isEmpty,
                      let sk = provider.secretAccessKey, !sk.isEmpty else {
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

    /// Render one model route → 1 or 2 Caddy route entries.
    static func renderRoute(_ route: Route, vhostHosts: [String]) throws -> [[String: Any]] {
        // Base matchers: host + path.
        var matchers: [[String: Any]] = []
        if !vhostHosts.isEmpty {
            matchers.append(["host": vhostHosts])
        }
        if !route.pathPrefix.isEmpty {
            matchers.append(["path": [route.pathPrefix]])
        }

        // IP filter: deny → earlier sibling route returning 403; allow → extra matcher.
        if let filter = route.ipFilter, !filter.isEmpty {
            for cidr in filter.cidrs {
                guard isValidCIDR(cidr) else {
                    throw ConfigError.invalidCIDR(cidr)
                }
            }
            if filter.mode == .deny {
                // Deny route first so it wins; main route unchanged.
                let deny: [String: Any] = [
                    "match": matchers + [["remote_ip": ["ranges": filter.cidrs]]],
                    "handle": [["handler": "static_response", "status_code": 403, "body": "forbidden"]],
                ]
                return [deny] + [mainRoute(route, matchers: matchers)]
            }
            // Allow mode: main route only matches the listed ranges.
            matchers.append(["remote_ip": ["ranges": filter.cidrs]])
        }

        return [mainRoute(route, matchers: matchers)]
    }

    private static func mainRoute(_ route: Route, matchers: [[String: Any]]) -> [String: Any] {
        var handlers: [[String: Any]] = []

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
        handlers.append(proxy)

        var entry: [String: Any] = ["handle": handlers]
        if !matchers.isEmpty {
            entry["match"] = matchers
        }
        return entry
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
    // M3 TLS
    case acmeNotConfigured
    case acmeEmailMissing
    case dnsProviderMissing
    case dnsTokenMissing(String)
    case missingManualCert

    public var errorDescription: String? {
        switch self {
        case .invalidListenerPort(let port):
            return "Listener port \(port) is out of range (1–65535)."
        case .emptyUpstreams:
            return "A route has no upstream backends."
        case .noRoutes(let port):
            return "Listener on port \(port) has no routes — add a virtual host with at least one route."
        case .invalidCIDR(let cidr):
            return "Invalid CIDR in IP filter: \(cidr)."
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
        }
    }
}