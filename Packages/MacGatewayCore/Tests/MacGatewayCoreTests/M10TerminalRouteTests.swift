import Testing
import Foundation
@testable import MacGatewayCore

/// Issue #22: routing hardening — terminal vhost routes + a default 404
/// catch-all so unknown domains get an explicit 404 (not an empty 200, not a
/// redirect into an auth flow). Portal routes stay non-terminal so the vhost
/// `/*` route still serves the rest of the host.
@Suite("M10: terminal routes + default 404 (#22)")
struct TerminalRouteTests {
    private func render(_ config: GatewayConfig) throws -> [String: Any] {
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))
        let data = try engine.render(config, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let servers = (((obj["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])
        return servers["srv0"] as! [String: Any]
    }

    private func routes(_ config: GatewayConfig) throws -> [[String: Any]] {
        try render(config)["routes"] as! [[String: Any]]
    }

    @Test("Vhost routes are terminal by default")
    func vhostRoutesTerminal() throws {
        let route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9000")])
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [route])])
        ])
        let rts = try routes(cfg)
        // Last route is the 404 catch-all; the vhost route is first and terminal.
        let vhostRoute = rts[0]
        #expect(vhostRoute["terminal"] as? Bool == true,
                "vhost route must be terminal so requests cannot fall through")
    }

    @Test("A trailing default-404 catch-all is appended")
    func default404CatchAll() throws {
        let route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9000")])
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [route])])
        ])
        let rts = try routes(cfg)
        let last = rts.last!
        // Matcher-less (catch-all) + terminal + 404 static_response.
        #expect(last["match"] == nil, "catch-all must have no matcher")
        #expect(last["terminal"] as? Bool == true)
        let handle = last["handle"] as! [[String: Any]]
        #expect(handle[0]["handler"] as? String == "static_response")
        #expect(handle[0]["status_code"] as? Int == 404)
    }

    @Test("Portal routes stay NON-terminal (vhost /* still serves the host)")
    func portalRoutesNonTerminal() throws {
        // Enable auth with one provider so the portal routes are emitted.
        let auth = AuthSettings(
            portal: AuthPortal(name: "gw-portal", providerNames: ["google"]),
            policy: AuthPolicy(name: "gw-policy", authURLPath: "/login"),
            providers: [IdentityProvider.googlePreset(clientID: "gid", clientSecret: "***")])
        // A GATED route (auth == nil -> inherit -> gated) so the portal routes
        // are emitted. (RouteAuth.none would opt the vhost out and suppress the
        // portal entirely — issue #5 behavior.)
        let route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9000")])
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [route])])
        ], auth: auth)
        let rts = try routes(cfg)
        // The portal route (matches /login*, /oauth2/*, ...) must NOT be terminal,
        // or the vhost /* route could never serve the rest of the host.
        let portal = rts.first { rt in
            let m = rt["match"] as? [[String: Any]]
            return m?.contains { ($0["path"] as? [String])?.contains("/oauth2/*") ?? false } ?? false
        }
        #expect(portal != nil, "portal route should be present when auth is enabled")
        if let portal {
            let isTerminal = portal["terminal"] as? Bool == true
            #expect(!isTerminal, "portal routes must stay non-terminal so vhost /* still serves")
        }
    }

    @Test("Redirect listener keeps its catch-all redirect (no 404 appended)")
    func redirectListenerUnchanged() throws {
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [],
                     redirect: ListenerRedirect(uri: "https://lab4t.xyz:8443{http.request.uri}", statusCode: 301))
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let servers = (((obj["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])
        let rts = servers["srv0"] as! [String: Any]
        let rs = rts["routes"] as! [[String: Any]]
        // Exactly one route: the catch-all redirect. No 404 appended.
        #expect(rs.count == 1)
        let handle = rs[0]["handle"] as! [[String: Any]]
        #expect(handle[0]["handler"] as? String == "static_response")
        #expect(handle[0]["status_code"] as? Int == 301)
    }

    @Test("Rendered config with terminal routes + 404 validates against the real binary")
    func validatesAgainstRealBinary() async throws {
        let candidates = [
            "~/Library/Application Support/mac-gateway/runtime/caddy",
            ".build/runtime/caddy",
        ]
        let fm = FileManager.default
        var binary: String?
        for c in candidates {
            let expanded = (c as NSString).expandingTildeInPath
            if fm.fileExists(atPath: expanded) { binary = expanded; break }
        }
        guard let binary else { return } // no binary on CI
        var route = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9000")])
        route.auth = RouteAuth.none
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8443, vhosts: [VHost(hosts: ["lab4t.xyz"], routes: [route])])
        ])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        let data = try engine.render(cfg, adminPort: 19090)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "terminal routes + 404 catch-all must validate: \(outcome.errors)")
    }
}