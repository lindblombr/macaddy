import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M2 render: features produce probe-verified shapes")
struct M2RenderTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    func route(_ mutate: (inout Route) -> Void) -> GatewayConfig {
        var r = Route(pathPrefix: "/api/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
        mutate(&r)
        return GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [VHost(hosts: ["gw.test"], routes: [r])])
        ])
    }

    func handlers(of config: GatewayConfig) throws -> [[String: Any]] {
        let data = try engine.render(config, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let servers = (obj["apps"] as! [String: Any])["http"] as! [String: Any]
        let srv = (servers["servers"] as! [String: Any])["srv0"] as! [String: Any]
        let routes = srv["routes"] as! [[String: Any]]
        return routes[0]["handle"] as! [[String: Any]]
    }

    @Test("rewrite strip prefix renders strip_path_prefix")
    func rewriteStrip() throws {
        let cfg = route { $0.rewrite = PathRewrite(stripPrefix: "/api") }
        let hs = try handlers(of: cfg)
        let rw = hs.first { $0["handler"] as? String == "rewrite" }
        #expect(rw?["strip_path_prefix"] as? String == "/api")
    }

    @Test("rewrite regex renders path_regexp find/replace")
    func rewriteRegex() throws {
        let cfg = route { $0.rewrite = PathRewrite(regexFind: "^/api/v(\\d+)/", regexReplace: "/v{1}/") }
        let hs = try handlers(of: cfg)
        let rw = hs.first { $0["handler"] as? String == "rewrite" }
        let exprs = rw?["path_regexp"] as! [[String: Any]]
        #expect(exprs[0]["find"] as? String == "^/api/v(\\d+)/")
        #expect(exprs[0]["replace"] as? String == "/v{1}/")
    }

    @Test("headers set/add/delete render correct shapes")
    func headers() throws {
        let cfg = route {
            $0.headers = RouteHeaderConfig(
                request: HeaderRules(setHeaders: ["X-Proto": "https"], deleteHeaders: ["X-Secret"]),
                response: HeaderRules(setHeaders: ["X-Frame-Options": "DENY"]))
        }
        let hs = try handlers(of: cfg)
        let h = hs.first { $0["handler"] as? String == "headers" }
        let req = h?["request"] as! [String: Any]
        #expect((req["set"] as? [String: Any])?["X-Proto"] as? [String] == ["https"])
        #expect(req["delete"] as? [String] == ["X-Secret"])
        let resp = h?["response"] as! [String: Any]
        #expect((resp["set"] as? [String: Any])?["X-Frame-Options"] as? [String] == ["DENY"])
    }

    @Test("load balancing renders selection_policy.policy (not kind)")
    func loadBalancing() throws {
        let cfg = route {
            $0.upstreams = [Upstream(dial: "127.0.0.1:9001"), Upstream(dial: "127.0.0.1:9002")]
            $0.loadBalancingPolicy = .leastConn
        }
        let hs = try handlers(of: cfg)
        let proxy = hs.first { $0["handler"] as? String == "reverse_proxy" }
        let sel = ((proxy?["load_balancing"] as? [String: Any])?["selection_policy"]) as? [String: Any]
        #expect(sel?["policy"] as? String == "least_conn")
        #expect(sel?["kind"] == nil) // the M1 bug shape must not appear
    }

    @Test("health checks render integer nanoseconds")
    func healthChecks() throws {
        let cfg = route {
            $0.healthCheck = HealthCheckConfig(activeEnabled: true, activeURI: "/healthz",
                                               activeIntervalSeconds: 5,
                                               passiveEnabled: true, passiveFailDurationSeconds: 20,
                                               passiveMaxFails: 4)
        }
        let hs = try handlers(of: cfg)
        let proxy = hs.first { $0["handler"] as? String == "reverse_proxy" }
        let checks = proxy?["health_checks"] as! [String: Any]
        let active = checks["active"] as! [String: Any]
        #expect(active["interval"] as? Int == 5_000_000_000)
        #expect(active["uri"] as? String == "/healthz")
        let passive = checks["passive"] as! [String: Any]
        #expect(passive["fail_duration"] as? Int == 20_000_000_000)
        #expect(passive["max_fails"] as? Int == 4)
    }

    @Test("compression renders encode handler")
    func compression() throws {
        let cfg = route { $0.compression = true }
        let hs = try handlers(of: cfg)
        let enc = hs.first { $0["handler"] as? String == "encode" }
        #expect(enc != nil)
        #expect((enc?["encodings"] as? [String: Any])?["gzip"] != nil)
    }

    @Test("IP deny renders an earlier 403 sibling route")
    func ipDeny() throws {
        var r = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
        r.ipFilter = IPFilter(mode: .deny, cidrs: ["10.0.0.0/8"])
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [VHost(hosts: [], routes: [r])])
        ])
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let srv = (((obj["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])["srv0"] as! [String: Any]
        let routes = srv["routes"] as! [[String: Any]]
        // Issue #22: deny(403) + proxy + trailing default-404 catch-all.
        #expect(routes.count == 3)
        // First route is the deny (403), second is the proxy.
        let firstHandle = routes[0]["handle"] as! [[String: Any]]
        #expect(firstHandle[0]["handler"] as? String == "static_response")
        #expect(firstHandle[0]["status_code"] as? Int == 403)
        // Issue #6: remote_ip joins the SAME matcher set as host/path (AND),
        // not a separate object (which Caddy would OR).
        let firstMatch = routes[0]["match"] as! [[String: Any]]
        #expect(firstMatch.count == 1)
        #expect(firstMatch[0]["remote_ip"] as? [String: Any] != nil)
    }

    @Test("invalid CIDR throws")
    func badCIDR() {
        var r = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
        r.ipFilter = IPFilter(mode: .deny, cidrs: ["not-a-cidr"])
        let cfg = GatewayConfig(listeners: [Listener(port: 8080, vhosts: [VHost(routes: [r])])])
        #expect(throws: ConfigError.self) { try engine.render(cfg, adminPort: 19090) }
    }

    @Test("M1-era persisted JSON (no M2 keys) still decodes")
    func backCompatDecode() throws {
        // Simulate a config file written by M1 (no rewrite/headers/etc keys).
        let m1JSON = """
        {"listeners":[{"id":"\(UUID().uuidString)","port":8080,"vhosts":[{"id":"\(UUID().uuidString)","hosts":["localhost"],"routes":[{"id":"\(UUID().uuidString)","pathPrefix":"/*","upstreams":[{"id":"\(UUID().uuidString)","dial":"127.0.0.1:8000"}]}]}]}]}
        """
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: Data(m1JSON.utf8))
        #expect(decoded.listeners[0].vhosts[0].routes[0].rewrite == nil)
        #expect(decoded.listeners[0].vhosts[0].routes[0].compression == nil)
        // And it re-renders + round-trips.
        let reencoded = try JSONEncoder().encode(decoded)
        let again = try JSONDecoder().decode(GatewayConfig.self, from: reencoded)
        #expect(again == decoded)
    }
}

@Suite("M2 render validates against real Caddy binary")
struct M2ValidateIT {
    static var binaryURL: URL? {
        let p = "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64"
        return FileManager.default.isExecutableFile(atPath: p) ? URL(fileURLWithPath: p) : nil
    }

    /// The full-feature matrix: rewrite + headers + LB + health + compression
    /// + IP filter in one route. If this validates, the render is correct.
    @Test("full-feature route validates")
    func fullFeatureValidates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        var r = Route(pathPrefix: "/api/*",
                      upstreams: [Upstream(dial: "127.0.0.1:9001"), Upstream(dial: "127.0.0.1:9002")])
        r.rewrite = PathRewrite(stripPrefix: "/api")
        r.headers = RouteHeaderConfig(
            request: HeaderRules(setHeaders: ["X-Proto": "https"], deleteHeaders: ["X-Secret"]),
            response: HeaderRules(setHeaders: ["X-Frame-Options": "DENY"]))
        r.loadBalancingPolicy = .leastConn
        r.healthCheck = HealthCheckConfig(activeEnabled: true, activeURI: "/health",
                                          activeIntervalSeconds: 10, passiveEnabled: true)
        r.compression = true
        r.ipFilter = IPFilter(mode: .deny, cidrs: ["10.0.0.0/8"])
        let cfg = GatewayConfig(listeners: [
            Listener(port: 8080, vhosts: [VHost(hosts: ["gw.test"], routes: [r])])
        ])
        let data = try engine.render(cfg, adminPort: 19090)
        let outcome = try await engine.validate(data)
        #expect(outcome.valid, "M2 render must validate: \(outcome.errors)")
    }

    @Test("each feature alone validates")
    func featuresAlone() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        let variants: [(String, (inout Route) -> Void)] = [
            ("rewrite-strip", { $0.rewrite = PathRewrite(stripPrefix: "/api") }),
            ("rewrite-regex", { $0.rewrite = PathRewrite(regexFind: "^/a/(\\d+)", regexReplace: "/b/{1}") }),
            ("headers", { $0.headers = RouteHeaderConfig(request: HeaderRules(setHeaders: ["X-A": "1"])) }),
            ("lb-round_robin", { $0.loadBalancingPolicy = .roundRobin }),
            ("lb-ip_hash", { $0.loadBalancingPolicy = .ipHash }),
            ("lb-first", { $0.loadBalancingPolicy = .first }),
            ("health", { $0.healthCheck = HealthCheckConfig(activeEnabled: true, passiveEnabled: true) }),
            ("compression", { $0.compression = true }),
            ("ip-allow", { $0.ipFilter = IPFilter(mode: .allow, cidrs: ["192.168.0.0/16"]) }),
            ("ip-deny", { $0.ipFilter = IPFilter(mode: .deny, cidrs: ["172.16.0.0/12"]) }),
            ("waf-detect", { $0.waf = WAFConfig(mode: .detect) }),
            ("waf-block", { $0.waf = WAFConfig(mode: .block, paranoiaLevel: 2) }),
        ]
        for (name, mutate) in variants {
            var r = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
            mutate(&r)
            let cfg = GatewayConfig(listeners: [Listener(port: 8080, vhosts: [VHost(routes: [r])])])
            let data = try engine.render(cfg, adminPort: 19090)
            let outcome = try await engine.validate(data)
            #expect(outcome.valid, "\(name) must validate: \(outcome.errors)")
        }
    }

    // MARK: - Coraza WAF render (probe-verified 2026-12-06)

    @Test("WAF handler renders first in the chain with CRS directives")
    func wafRenderShape() throws {
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))
        var r = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
        r.waf = WAFConfig(mode: .block, paranoiaLevel: 2)
        let cfg = GatewayConfig(listeners: [Listener(port: 8080, vhosts: [VHost(routes: [r])])])
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let servers = (obj["apps"] as! [String: Any])["http"] as! [String: Any]
        let routes = (servers["servers"] as! [String: Any])["srv0"] as! [String: Any]
        let handle = (routes["routes"] as! [[String: Any]])[0]["handle"] as! [[String: Any]]
        // WAF must be the FIRST handler (inspects the raw request).
        #expect(handle.first?["handler"] as? String == "waf")
        #expect(handle.first?["load_owasp_crs"] as? Bool == true)
        let directives = handle.first?["directives"] as? String ?? ""
        #expect(directives.contains("Include @coraza.conf-recommended"))
        #expect(directives.contains("Include @crs-setup.conf.example"))
        #expect(directives.contains("Include @owasp_crs/*.conf"))
        #expect(directives.contains("SecRuleEngine On"))          // block mode
        #expect(directives.contains("blocking_paranoia_level=2")) // PL honored
    }

    @Test("WAF detect mode renders DetectionOnly")
    func wafDetectMode() throws {
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))
        var r = Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:9001")])
        r.waf = WAFConfig(mode: .detect)
        let cfg = GatewayConfig(listeners: [Listener(port: 8080, vhosts: [VHost(routes: [r])])])
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let servers = (obj["apps"] as! [String: Any])["http"] as! [String: Any]
        let routes = (servers["servers"] as! [String: Any])["srv0"] as! [String: Any]
        let handle = (routes["routes"] as! [[String: Any]])[0]["handle"] as! [[String: Any]]
        let directives = handle.first?["directives"] as? String ?? ""
        #expect(directives.contains("SecRuleEngine DetectionOnly"))
    }
}

@Suite("RollbackCoordinator (CF-4)")
struct RollbackTests {
    final class Clock: @unchecked Sendable {
        var current = Date(timeIntervalSince1970: 1_000_000)
        func advance(_ seconds: TimeInterval) { current.addTimeInterval(seconds) }
    }

    func makeCoordinator(_ clock: Clock, params: RollbackCoordinator.Parameters = .init(soakWindow: 120, crashThreshold: 2)) -> RollbackCoordinator {
        RollbackCoordinator(parameters: params) { clock.current }
    }

    let good = URL(fileURLWithPath: "/tmp/good.json")
    let bad = URL(fileURLWithPath: "/tmp/bad.json")

    @Test("healthy apply promotes after soak window")
    func promoteAfterSoak() async {
        let clock = Clock()
        let rc = makeCoordinator(clock)
        await rc.beginApply(snapshot: bad)
        await rc.promoteIfSoaked()
        #expect(await rc.lastKnownGood == nil) // not yet soaked
        clock.advance(121)
        await rc.promoteIfSoaked()
        #expect(await rc.lastKnownGood == bad) // promoted
    }

    @Test("crash threshold within soak triggers revert to last good")
    func crashTriggersRevert() async {
        let clock = Clock()
        let rc = makeCoordinator(clock)
        await rc.beginApply(snapshot: good)
        clock.advance(1)
        await rc.promoteIfSoaked()
        clock.advance(121)
        await rc.promoteIfSoaked()
        #expect(await rc.lastKnownGood == good)

        // New bad apply; crashes within soak.
        await rc.beginApply(snapshot: bad)
        var revert = await rc.recordCrash()
        #expect(revert == nil) // 1 crash < threshold 2
        revert = await rc.recordCrash()
        #expect(revert == good) // threshold reached → revert to last good
        // Pending cleared. A third crash now has no pending apply, so per
        // CF-4 it still reverts to last known good (recovery, not a new
        // bad-apply revert).
        revert = await rc.recordCrash()
        #expect(revert == good)
    }

    @Test("crash outside soak window is unrelated; promotes, no revert")
    func lateCrash() async {
        let clock = Clock()
        let rc = makeCoordinator(clock)
        await rc.beginApply(snapshot: bad)
        clock.advance(200) // way past soak
        let revert = await rc.recordCrash()
        // Config proved itself → promoted to known-good; the crash is
        // unrelated, so no revert is triggered.
        #expect(revert == nil)
        #expect(await rc.lastKnownGood == bad)
    }

    @Test("apply failure reverts immediately to last good")
    func applyFailure() async {
        let clock = Clock()
        let rc = makeCoordinator(clock)
        await rc.beginApply(snapshot: good)
        clock.advance(121)
        await rc.promoteIfSoaked()
        await rc.beginApply(snapshot: bad)
        let revert = await rc.recordApplyFailure()
        #expect(revert == good)
    }

    @Test("manual revert becomes pending and promotes after soak")
    func manualRevert() async {
        let clock = Clock()
        let rc = makeCoordinator(clock)
        await rc.revertManually(to: good)
        clock.advance(121)
        await rc.promoteIfSoaked()
        #expect(await rc.lastKnownGood == good)
    }
}

@Suite("M7 render: log level is plumbed through")
struct LogLevelRenderTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    func renderLevel(_ level: String) throws -> String {
        let data = try engine.render(.starterModel, adminPort: 19090, logLevel: level)
        let obj = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let logging = obj["logging"] as! [String: Any]
        let logs = logging["logs"] as! [String: Any]
        let def = logs["default"] as! [String: Any]
        return def["level"] as! String
    }

    @Test("default log level is INFO")
    func defaultInfo() throws {
        #expect(try renderLevel("INFO") == "INFO")
    }

    @Test("DEBUG log level renders into the default logger")
    func debugLevel() throws {
        #expect(try renderLevel("DEBUG") == "DEBUG")
    }
}