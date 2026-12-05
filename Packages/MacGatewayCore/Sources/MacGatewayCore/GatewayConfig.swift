import Foundation

/// The gateway model — the single source of truth the UI edits.
/// Rendered to Caddy JSON by ConfigEngine (SPEC §3 "Config ownership").
/// One config per machine (SPEC §12.4).
public struct GatewayConfig: Codable, Sendable, Equatable {
    public var listeners: [Listener]

    public init(listeners: [Listener] = []) {
        self.listeners = listeners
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

    public init(id: UUID = UUID(), port: Int, vhosts: [VHost] = []) {
        self.id = id
        self.port = port
        self.vhosts = vhosts
    }
}

public struct VHost: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// Host matchers, e.g. ["localhost"] or ["*.example.com"]. Empty = match all hosts.
    public var hosts: [String]
    public var routes: [Route]

    public init(id: UUID = UUID(), hosts: [String] = [], routes: [Route] = []) {
        self.id = id
        self.hosts = hosts
        self.routes = routes
    }
}

public struct Route: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// Path prefix matcher, e.g. "/*" or "/api/*". Empty = match all paths.
    public var pathPrefix: String
    public var upstreams: [Upstream]

    public init(id: UUID = UUID(), pathPrefix: String = "/*", upstreams: [Upstream] = []) {
        self.id = id
        self.pathPrefix = pathPrefix
        self.upstreams = upstreams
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