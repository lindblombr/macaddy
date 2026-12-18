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

    // MARK: - Issue #22 follow-up: per-vhost redirect scoping

    @Test("redirect listener emits one route per vhost host + a 404 catch-all")
    func perVhostRedirectRoutes() throws {
        var cfg = GatewayConfig.starterModel
        cfg.listeners = [
            Listener(port: 8080, redirect: ListenerRedirect(
                uri: "https://lab4t.xyz:8443{http.request.uri}", statusCode: 301)),
            Listener(port: 8443, vhosts: [
                VHost(hosts: ["lab4t.xyz", "www.lab4t.xyz"], routes: [
                    Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8000")]),
                ]),
                VHost(hosts: ["registry.lab4t.xyz"], routes: [
                    Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:8675")]),
                ]),
            ]),
        ]
        let data = try engine.render(cfg, adminPort: 19090)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let servers = ((json?["apps"] as? [String: Any])?[("http")] as? [String: Any])?[("servers")] as? [String: Any]
        let srv0 = try #require(servers?["srv0"] as? [String: Any])
        let routes = try #require(srv0["routes"] as? [[String: Any]])
        // 3 vhost hosts -> 3 redirect routes + 1 trailing 404 catch-all = 4.
        #expect(routes.count == 4)
        // The last route is the matcher-less 404 catch-all.
        let last = routes[3]
        #expect(last["match"] == nil)
        #expect(last["terminal"] as? Bool == true)
        let lastHandle = try #require(last["handle"] as? [[String: Any]])
        #expect(lastHandle[0]["status_code"] as? Int == 404)
        // Each redirect route matches exactly one host and bakes it into Location.
        let expectedHosts: [[String]] = [["lab4t.xyz"], ["www.lab4t.xyz"], ["registry.lab4t.xyz"]]
        for (i, expected) in expectedHosts.enumerated() {
            let match = try #require(routes[i]["match"] as? [[String: Any]])
            #expect(match[0]["host"] as? [String] == expected)
            let handle = try #require(routes[i]["handle"] as? [[String: Any]])
            let headers = try #require(handle[0]["headers"] as? [String: Any])
            let loc = try #require(headers["Location"] as? [String])
            // The concrete host must appear in the Location (per-vhost, not first-vhost).
            #expect(loc[0].contains(expected[0]), "route \(i) Location must target \(expected[0]): \(loc[0])")
        }
    }

    @Test("redirectLocation substitutes {host} placeholder")
    func redirectLocationPlaceholder() {
        #expect(ConfigEngine.redirectLocation("https://{host}:8443{uri}", forHost: "api.example.com")
                == "https://api.example.com:8443{uri}")
    }

    @Test("redirectLocation rewrites a hardcoded authority to the vhost host")
    func redirectLocationHardcodedAuthority() {
        // The common live case: a single hardcoded target rewritten per-vhost,
        // preserving scheme, port, and path placeholders.
        #expect(ConfigEngine.redirectLocation("https://lab4t.xyz:8443{http.request.uri}", forHost: "registry.lab4t.xyz")
                == "https://registry.lab4t.xyz:8443{http.request.uri}")
        // No port.
        #expect(ConfigEngine.redirectLocation("https://lab4t.xyz{uri}", forHost: "www.lab4t.xyz")
                == "https://www.lab4t.xyz{uri}")
        // Userinfo is preserved.
        #expect(ConfigEngine.redirectLocation("https://user:pw@lab4t.xyz/x", forHost: "api.example.com")
                == "https://user:pw@api.example.com/x")
    }

    @Test("allVHostHosts collects + de-dupes hosts from serving listeners only")
    func allVHostHostsCollects() {
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8080, redirect: ListenerRedirect(uri: "https://x")),
            Listener(port: 8443, vhosts: [
                VHost(hosts: ["lab4t.xyz", "www.lab4t.xyz"], routes: []),
                VHost(hosts: ["lab4t.xyz", "registry.lab4t.xyz"], routes: []),
            ]),
        ])
        #expect(ConfigEngine.allVHostHosts(cfg) == ["lab4t.xyz", "www.lab4t.xyz", "registry.lab4t.xyz"])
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