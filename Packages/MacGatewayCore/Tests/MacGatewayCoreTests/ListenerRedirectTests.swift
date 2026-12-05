import Testing
import Foundation
@testable import MacGatewayCore

@Suite("Listener redirect (SPEC L-2)")
struct ListenerRedirectTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    @Test("redirect listener renders catch-all static_response")
    func rendersRedirect() throws {
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 80, redirect: ListenerRedirect(
                uri: "https://lab4t.xyz:8443{http.request.uri}", statusCode: 301)),
        ]
        let data = try engine.render(cfg, adminPort: 19090)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let servers = ((json?["apps"] as? [String: Any])?["http"] as? [String: Any])?["servers"] as? [String: Any]
        let srv = try #require(servers?["srv0"] as? [String: Any])
        #expect(srv["listen"] as? [String] == [":80"])
        let routes = try #require(srv["routes"] as? [[String: Any]])
        #expect(routes.count == 1)
        let handle = try #require(routes[0]["handle"] as? [[String: Any]])
        #expect(handle[0]["handler"] as? String == "static_response")
        #expect(handle[0]["status_code"] as? Int == 301)
        let headers = try #require(handle[0]["headers"] as? [String: Any])
        #expect(headers["Location"] as? [String] == ["https://lab4t.xyz:8443{http.request.uri}"])
    }

    @Test("redirect listener coexists with a serving listener")
    func coexistsWithServingListener() throws {
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 80, redirect: ListenerRedirect(uri: "https://{host}:8443{uri}")),
            Listener(port: 8443, vhosts: [
                VHost(hosts: ["lab4t.xyz"], routes: [
                    Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8000")]),
                ]),
            ]),
        ]
        let data = try engine.render(cfg, adminPort: 19090)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let servers = ((json?["apps"] as? [String: Any])?["http"] as? [String: Any])?["servers"] as? [String: Any]
        #expect(servers?.count == 2)
        let srv0 = try #require(servers?["srv0"] as? [String: Any])
        #expect(srv0["listen"] as? [String] == [":80"])
        let srv1 = try #require(servers?["srv1"] as? [String: Any])
        #expect(srv1["listen"] as? [String] == [":8443"])
    }

    @Test("redirect listener with vhosts ignores them (no noRoutes error)")
    func redirectIgnoresVhosts() throws {
        var cfg = GatewayConfig.starterModel
        // A redirect listener with leftover vhosts must NOT throw noRoutes.
        cfg.listeners = [
            Listener(port: 80, vhosts: [VHost(hosts: ["x"])],
                     redirect: ListenerRedirect(uri: "https://{host}{uri}")),
        ]
        let data = try engine.render(cfg, adminPort: 19090)
        #expect(!data.isEmpty)
    }

    @Test("empty redirect URI falls through to normal rendering (noRoutes)")
    func emptyURIFallsThrough() async throws {
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 80, redirect: ListenerRedirect(uri: "")),
        ]
        await #expect(throws: ConfigError.noRoutes(listenerPort: 80)) {
            _ = try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("non-3xx redirect status is rejected")
    func invalidStatus() async throws {
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 80, redirect: ListenerRedirect(uri: "https://{host}{uri}", statusCode: 200)),
        ]
        await #expect(throws: ConfigError.invalidRedirectStatus(200)) {
            _ = try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("redirect survives model JSON round-trip")
    func codableRoundTrip() throws {
        let redirect = ListenerRedirect(uri: "https://lab4t.xyz:8443{http.request.uri}", statusCode: 302)
        let listener = Listener(port: 80, redirect: redirect)
        let cfg = GatewayConfig(listeners: [listener])
        let data = try JSONEncoder().encode(cfg)
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: data)
        #expect(decoded.listeners.first?.redirect == redirect)
    }

    @Test("legacy JSON without redirect decodes (back-compat)")
    func backCompat() throws {
        let id = UUID().uuidString
        let json = "{\"listeners\":[{\"id\":\"\(id)\",\"port\":8080,\"vhosts\":[]}]}"
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: Data(json.utf8))
        #expect(decoded.listeners.first?.redirect == nil)
    }

    @Test("default status code is 301")
    func defaultStatus() {
        #expect(ListenerRedirect(uri: "https://x").statusCode == 301)
    }
}

@Suite("Listener redirect validates against real Caddy binary")
struct ListenerRedirectValidateIT {
    static var binaryURL: URL? {
        let p = "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64"
        return FileManager.default.isExecutableFile(atPath: p) ? URL(fileURLWithPath: p) : nil
    }

    @Test("redirect listener render validates")
    func redirectValidates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 8080, redirect: ListenerRedirect(
                uri: "https://lab4t.xyz:8443{http.request.uri}", statusCode: 301)),
        ]
        let data = try engine.render(cfg, adminPort: 19090)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "redirect render must validate: \(outcome.errors)")
    }

    @Test("redirect + serving listener together validate")
    func redirectAndServingValidate() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 8080, redirect: ListenerRedirect(uri: "https://{host}:8443{uri}")),
            Listener(port: 8443, vhosts: [
                VHost(hosts: ["gw.test"], routes: [
                    Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")]),
                ]),
            ]),
        ]
        let data = try engine.render(cfg, adminPort: 19090)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "combined render must validate: \(outcome.errors)")
    }
}