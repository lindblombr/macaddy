import Foundation

// MARK: - K8sRouteResolver (SPEC VH-10)
//
// Resolves a route's back-end declaration into a Caddy-dialable address:
//
//   HTTPRoute (namespace/name)
//     → spec.parentRefs[]            (followed AS WRITTEN — cross-namespace
//                                     refs are legitimate: lab4t-web lives in
//                                     `default` while its Gateway lives in
//                                     `kiac-gateway`)
//     → Gateway (group/kind/name/namespace from the parentRef)
//     → spec.listeners[]             (first HTTP listener; the port comes
//                                     from the listener, falling back to the
//                                     caller's hint)
//     → status.addresses[]           (IPAddress preferred; Hostname accepted —
//                                     Caddy dials both)
//
// Pure logic over an injected KubeClient: testable with a stub, no cluster
// required. The watcher (K8sRouteWatcher) owns polling and last-known-good.

public enum K8sRouteResolverError: Error, Equatable, CustomStringConvertible {
    /// The HTTPRoute (or its Gateway) does not exist.
    case notFound(String)
    /// The Gateway has no status.addresses yet (not yet programmed).
    case noGatewayAddress(String)
    /// The Gateway has no HTTP listener to dial.
    case noHTTPListener(String)
    /// The parentRef points at something we can't resolve (unknown kind/group).
    case unsupportedParentRef(String)

    public var description: String {
        switch self {
        case .notFound(let what): return "kubernetes: \(what) not found"
        case .noGatewayAddress(let gw): return "kubernetes: Gateway \(gw) has no status.addresses yet"
        case .noHTTPListener(let gw): return "kubernetes: Gateway \(gw) has no HTTP listener"
        case .unsupportedParentRef(let ref): return "kubernetes: unsupported parentRef \(ref)"
        }
    }
}

public struct K8sRouteResolver: Sendable {
    public let client: KubeClient
    /// Gateway API group — the only group v1 supports for parentRefs.
    static let gatewayGroup = "gateway.networking.k8s.io"

    public init(client: KubeClient) {
        self.client = client
    }

    /// Resolve to a "host:port" dial string.
    ///
    /// - Parameters:
    ///   - namespace: HTTPRoute namespace.
    ///   - name: HTTPRoute name.
    ///   - portHint: fallback port when the Gateway's HTTP listener omits one.
    public func resolve(namespace: String, name: String, portHint: Int) async throws -> String {
        let routePath = "/apis/\(Self.gatewayGroup)/v1/namespaces/\(namespace)/httproutes/\(name)"
        let route: [String: Any]
        do {
            route = try await client.get(routePath)
        } catch let KubeClientError.api(status, message) where status == 404 {
            throw K8sRouteResolverError.notFound("HTTPRoute \(namespace)/\(name)")
        }

        // First parentRef wins (v1: single-Gateway routes; multiple parentRefs
        // on one HTTPRoute is rare and we fail loud rather than guess).
        let parentRefs = (route["spec"] as? [String: Any])?["parentRefs"] as? [[String: Any]] ?? []
        guard let ref = parentRefs.first else {
            throw K8sRouteResolverError.notFound("HTTPRoute \(namespace)/\(name) has no parentRefs")
        }
        let group = (ref["group"] as? String) ?? Self.gatewayGroup
        let kind = (ref["kind"] as? String) ?? "Gateway"
        guard group == Self.gatewayGroup, kind == "Gateway" else {
            throw K8sRouteResolverError.unsupportedParentRef("\(group)/\(kind)")
        }
        let gwName = (ref["name"] as? String) ?? ""
        // Cross-namespace refs are followed AS WRITTEN; absent namespace means
        // same-namespace (Gateway API semantics).
        let gwNamespace = (ref["namespace"] as? String) ?? namespace

        let gwPath = "/apis/\(Self.gatewayGroup)/v1/namespaces/\(gwNamespace)/gateways/\(gwName)"
        let gateway: [String: Any]
        do {
            gateway = try await client.get(gwPath)
        } catch let KubeClientError.api(status, _) where status == 404 {
            throw K8sRouteResolverError.notFound("Gateway \(gwNamespace)/\(gwName)")
        }

        let gwID = "\(gwNamespace)/\(gwName)"

        // Address: IPAddress preferred, Hostname acceptable (Caddy dials both).
        let addresses = (gateway["status"] as? [String: Any])?["addresses"] as? [[String: Any]] ?? []
        let ip = addresses.first { ($0["type"] as? String) == "IPAddress" }?["value"] as? String
        let host = addresses.first { ($0["type"] as? String) == "Hostname" }?["value"] as? String
        guard let address = ip ?? host else {
            throw K8sRouteResolverError.noGatewayAddress(gwID)
        }

        // Port: first HTTP listener's port; fall back to the hint.
        let listeners = (gateway["spec"] as? [String: Any])?["listeners"] as? [[String: Any]] ?? []
        let httpListener = listeners.first { ($0["protocol"] as? String) == "HTTP" }
        guard httpListener != nil else {
            throw K8sRouteResolverError.noHTTPListener(gwID)
        }
        let port = (httpListener?["port"] as? Int) ?? portHint

        return "\(address):\(port)"
    }
}