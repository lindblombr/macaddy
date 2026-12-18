import Testing
import Foundation
@testable import MacGatewayCore

/// Issue #19: advanced reverse-proxy options. The load-bearing test renders a
/// route carrying the full advanced option set and validates it against the
/// REAL pinned Caddy binary — the #10 lesson: shape-only tests miss schema
/// drift. Skipped when no runtime binary is present.
@Suite("M9: advanced proxy options (#19)")
struct AdvancedProxyTests {
    private func runtimeBinary() -> String? {
        let candidates = [
            "~/Library/Application Support/mac-gateway/runtime/caddy",
            ".build/runtime/caddy",
        ]
        let fm = FileManager.default
        for c in candidates {
            let expanded = (c as NSString).expandingTildeInPath
            if fm.fileExists(atPath: expanded) { return expanded }
        }
        return nil
    }

    /// The user-reported snippet: streaming (flush_interval -1) + 1h transport
    /// read/write timeouts + terminal route.
    @Test("Render: streaming + transport timeouts validate against the real binary")
    func streamingSnippetValidates() async throws {
        guard let binary = runtimeBinary() else { return } // no binary on CI
        var route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8000")])
        route.flushInterval = -1
        route.streamTimeoutSeconds = 3600
        route.proxyTransport = ProxyTransport(readTimeoutSeconds: 3600, writeTimeoutSeconds: 3600)
        route.terminal = true

        let config = GatewayConfig(listeners: [
            Listener(port: 443, vhosts: [VHost(hosts: ["omlx.example.com"], routes: [route])])
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        let data = try engine.render(config, adminPort: 19090)

        // Canonical ns durations must be present (not string "1h").
        let json = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let srv = (json["apps"] as! [String: Any])["http"] as! [String: Any]
        let servers = srv["servers"] as! [String: Any]
        // Find the reverse_proxy handler somewhere in the rendered routes.
        let rendered = try JSONSerialization.data(withJSONObject: servers)
        let s = String(data: rendered, encoding: .utf8)!
        #expect(s.contains("\"flush_interval\":-1"), "flush_interval -1 must render")
        #expect(s.contains("3600000000000"), "1h must render as ns (3600000000000)")
        #expect(!s.contains("\"1h\""), "must not emit string durations")
        #expect(s.contains("\"terminal\":true"), "terminal must render")

        // And the whole thing must validate against the real binary.
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "streaming snippet must validate: \(outcome.errors)")
    }

    @Test("Render: full advanced option set validates")
    func fullAdvancedSetValidates() async throws {
        guard let binary = runtimeBinary() else { return }
        var route = Route(pathPrefix: "/api/*", upstreams: [Upstream(dial: "10.0.0.5:8080")])
        route.flushInterval = -1
        route.streamTimeoutSeconds = 600
        route.proxyTransport = ProxyTransport(
            dialTimeoutSeconds: 5, readTimeoutSeconds: 600, writeTimeoutSeconds: 600,
            responseHeaderTimeoutSeconds: 300)
        route.proxyHeaders = ProxyHeaderConfig(
            request: .init(set: ["X-Proto": ["https"]], delete: ["X-Internal"]),
            response: .init(set: ["X-Served": ["macaddy"]]))
        route.proxyMethod = "GET"
        route.trustedProxies = ["10.0.0.0/8", "127.0.0.1/8"]
        route.lbRetries = ProxyLBRetries(retries: 3, tryDurationSeconds: 5, tryIntervalMillis: 250)
        route.loadBalancingPolicy = .leastConn
        route.terminal = true

        let config = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["api.example.com"], routes: [route])])
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        let data = try engine.render(config, adminPort: 19090)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "full advanced set must validate: \(outcome.errors)")
    }

    @Test("Back-compat: a route with NO advanced fields decodes and renders unchanged")
    func backCompatNoAdvancedFields() throws {
        // M1/M2-era JSON: no advanced keys at all.
        let legacyJSON = """
        {"id":"\(UUID().uuidString)","pathPrefix":"/*","upstreams":[{"id":"\(UUID().uuidString)","dial":"127.0.0.1:9000"}]}
        """
        let route = try JSONDecoder().decode(Route.self, from: Data(legacyJSON.utf8))
        #expect(route.flushInterval == nil)
        #expect(route.proxyTransport == nil)
        #expect(route.lbRetries == nil)
        #expect(route.terminal == nil)
        #expect(route.trustedProxies == nil)
        #expect(route.proxyHeaders == nil)
        #expect(route.proxyMethod == nil)
        #expect(route.streamTimeoutSeconds == nil)
    }

    @Test("Render: empty advanced fields emit nothing extra")
    func emptyAdvancedEmitsNothing() throws {
        var route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9000")])
        // Leave every advanced field nil.
        let config = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["x.example.com"], routes: [route])])
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))
        let data = try engine.render(config, adminPort: 19090)
        let s = String(data: data, encoding: .utf8)!
        #expect(!s.contains("flush_interval"))
        #expect(!s.contains("stream_timeout"))
        #expect(!s.contains("\"transport\""))
        #expect(!s.contains("trusted_proxies"))
        // Issue #22: vhost routes are terminal by default and a trailing 404
        // catch-all is present, so "terminal" now legitimately appears — the
        // old "no terminal key" assertion is obsolete. The point of this test
        // is that no ADVANCED PROXY field leaks in when unset.
    }
}