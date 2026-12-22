import Testing
import Foundation
@testable import MacGatewayCore

@Suite("Issue #24: listener editor model and rendering")
struct ListenerEditorTests {
    private let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    private func renderedRoutes(_ config: GatewayConfig) throws -> [[String: Any]] {
        let data = try engine.render(config, adminPort: 19090)
        let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let servers = (((object["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])
        return (servers["srv0"] as! [String: Any])["routes"] as! [[String: Any]]
    }

    private func route(path: String, dial: String) -> Route {
        Route(pathPrefix: path, upstreams: [Upstream(dial: dial)])
    }

    @Test("old vhost and route JSON enables both")
    func enabledDefaultsForOldJSON() throws {
        let vhost = try JSONDecoder().decode(VHost.self, from: Data(#"{"id":"00000000-0000-0000-0000-000000000001","hosts":["old.example"],"routes":[{"id":"00000000-0000-0000-0000-000000000002","pathPrefix":"/*","upstreams":[{"id":"00000000-0000-0000-0000-000000000003","dial":"127.0.0.1:8000"}]}]}"#.utf8))
        #expect(vhost.enabled)
        #expect(vhost.routes[0].enabled)
    }

    @Test("disabled vhost is omitted from rendered routes")
    func disabledVHostOmitted() throws {
        var enabled = VHost(hosts: ["enabled.example"], routes: [route(path: "/*", dial: "127.0.0.1:8000")])
        var disabled = VHost(hosts: ["disabled.example"], routes: [route(path: "/*", dial: "127.0.0.1:8001")])
        disabled.enabled = false
        let routes = try renderedRoutes(GatewayConfig(listeners: [Listener(port: 8443, vhosts: [enabled, disabled])]))
        #expect(routes.count == 2) // enabled route + 404 catch-all
        let text = String(data: try JSONSerialization.data(withJSONObject: routes), encoding: .utf8)!
        #expect(text.contains("enabled.example"))
        #expect(!text.contains("disabled.example"))
    }

    @Test("disabled route is omitted and does not require an upstream")
    func disabledRouteOmitted() throws {
        var disabled = Route(pathPrefix: "/unfinished/*", upstreams: [])
        disabled.enabled = false
        let vhost = VHost(hosts: ["example.test"], routes: [disabled, route(path: "/*", dial: "127.0.0.1:8000")])
        let routes = try renderedRoutes(GatewayConfig(listeners: [Listener(port: 8443, vhosts: [vhost])]))
        #expect(routes.count == 2) // enabled route + 404 catch-all
        let text = String(data: try JSONSerialization.data(withJSONObject: routes), encoding: .utf8)!
        #expect(!text.contains("/unfinished/*"))
    }

    @Test("disabling every route renders a 404-only listener")
    func disablingLastRouteLeavesCatchAll() throws {
        var disabled = route(path: "/*", dial: "127.0.0.1:8000")
        disabled.enabled = false
        let vhost = VHost(hosts: ["example.test"], routes: [disabled])
        let routes = try renderedRoutes(GatewayConfig(listeners: [Listener(port: 8443, vhosts: [vhost])]))
        #expect(routes.count == 1)
        #expect(routes[0]["match"] == nil)
        let handle = try #require(routes[0]["handle"] as? [[String: Any]])
        #expect(handle[0]["status_code"] as? Int == 404)
    }

    @Test("disabled vhosts are excluded from redirect hosts and auth portal hosts")
    func disabledHostsExcludedEverywhere() throws {
        var active = VHost(hosts: ["active.example"], routes: [route(path: "/*", dial: "127.0.0.1:8000")])
        var disabled = VHost(hosts: ["disabled.example"], routes: [route(path: "/*", dial: "127.0.0.1:8001")])
        disabled.enabled = false
        let config = GatewayConfig(listeners: [
            Listener(port: 8080, redirect: ListenerRedirect(uri: "https://old.example{http.request.uri}")),
            Listener(port: 8443, vhosts: [active, disabled]),
        ])
        #expect(ConfigEngine.allVHostHosts(config) == ["active.example"])
        let data = try engine.render(config, adminPort: 19090)
        let text = String(data: data, encoding: .utf8)!
        #expect(!text.contains("disabled.example"))
    }

    @Test("redirect hosts exclude all-disabled routes but retain empty enabled vhosts")
    func redirectHostsRespectDisabledRoutes() {
        let active = VHost(hosts: ["active.example"], routes: [route(path: "/*", dial: "127.0.0.1:8000")])
        var allRoutesDisabled = VHost(hosts: ["disabled-routes.example"], routes: [route(path: "/*", dial: "127.0.0.1:8001")])
        allRoutesDisabled.routes[0].enabled = false
        let emptyEnabled = VHost(hosts: ["empty.example"])
        var disabledVHost = VHost(hosts: ["disabled-vhost.example"], routes: [route(path: "/*", dial: "127.0.0.1:8002")])
        disabledVHost.enabled = false
        let config = GatewayConfig(listeners: [Listener(port: 8443, vhosts: [active, allRoutesDisabled, emptyEnabled, disabledVHost])])
        #expect(ConfigEngine.allVHostHosts(config) == ["active.example", "empty.example"])
    }

    @Test("specificity ordering puts specific paths before wildcards without reordering renderer output")
    func insertionOrderingMostSpecificFirst() {
        let broad = route(path: "/*", dial: "127.0.0.1:8000")
        let medium = route(path: "/api/*", dial: "127.0.0.1:8001")
        let specific = route(path: "/api/v1/*", dial: "127.0.0.1:8002")
        #expect(Route.precedenceRank(for: specific) > Route.precedenceRank(for: medium))
        #expect(Route.precedenceRank(for: medium) > Route.precedenceRank(for: broad))
        let routes = [broad, medium, specific].sorted {
            Route.precedenceRank(for: $0) > Route.precedenceRank(for: $1)
        }
        #expect(routes.map(\.pathPrefix) == ["/api/v1/*", "/api/*", "/*"])
    }

    @Test("renderer preserves explicit route array order")
    func rendererPreservesRouteOrder() throws {
        let catchAll = route(path: "/*", dial: "127.0.0.1:8000")
        let specific = route(path: "/v1/*", dial: "127.0.0.1:8001")
        let vhost = VHost(hosts: ["example.test"], routes: [catchAll, specific])
        let routes = try renderedRoutes(GatewayConfig(listeners: [Listener(port: 8443, vhosts: [vhost])]))
        let text = String(data: try JSONSerialization.data(withJSONObject: routes), encoding: .utf8)!
        #expect(text.range(of: "127.0.0.1:8000")!.lowerBound < text.range(of: "127.0.0.1:8001")!.lowerBound)
    }

    @Test("disabled and all-disabled configurations validate against the real binary")
    func disabledConfigurationsValidate() async throws {
        let candidates = [
            "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64",
            "/Users/blindblom/Library/Application Support/mac-gateway/runtime/caddy",
        ]
        guard let binary = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let validator = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        var disabledRoute = route(path: "/unfinished/*", dial: "127.0.0.1:8001")
        disabledRoute.enabled = false
        disabledRoute.upstreams = []
        var disabledVHost = VHost(hosts: ["disabled.example"], routes: [route(path: "/*", dial: "127.0.0.1:8002")])
        disabledVHost.enabled = false
        let configs = [
            GatewayConfig(listeners: [Listener(port: 18443, vhosts: [
                VHost(hosts: ["enabled.example"], routes: [disabledRoute, route(path: "/*", dial: "127.0.0.1:8000")]),
                disabledVHost,
            ])]),
            GatewayConfig(listeners: [Listener(port: 18444, vhosts: [disabledVHost])]),
        ]
        for config in configs {
            let data = try validator.render(config, adminPort: 19090)
            let outcome = try await validator.validate(data)
            #expect(outcome.valid, "rendered disabled config must validate: \(outcome.errors)")
        }
    }
}