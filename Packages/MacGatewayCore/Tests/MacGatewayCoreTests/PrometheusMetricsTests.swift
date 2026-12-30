import Testing
import Foundation
@testable import MacGatewayCore

@Suite("Issue #26: Prometheus metrics listener")
struct PrometheusMetricsTests {
    private let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    private func rendered(_ config: GatewayConfig) throws -> [String: Any] {
        let data = try engine.render(config, adminPort: 19090)
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    private func baseConfig() -> GatewayConfig {
        GatewayConfig.starterModel
    }

    @Test("metrics are disabled and no listener is rendered by default")
    func disabledByDefault() throws {
        let object = try rendered(baseConfig())
        let servers = ((object["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any]
        #expect(servers["prometheus"] == nil)
        #expect(servers["srv0"] as? [String: Any] == nil || (servers["srv0"] as? [String: Any])?["metrics"] == nil)
    }

    @Test("enabled listener renders bind address, path, metrics collection, and CIDR ACL")
    func enabledListenerRendering() throws {
        var config = baseConfig()
        config.prometheus = PrometheusConfig(
            enabled: true,
            bindAddress: "127.0.0.1",
            port: 19091,
            path: "/prometheus",
            allowedCIDRs: ["127.0.0.0/8", "192.168.64.0/24"],
            perHost: true)
        let object = try rendered(config)
        let servers = ((object["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any]
        let metricsServer = try #require(servers["prometheus"] as? [String: Any])
        #expect(metricsServer["listen"] as? [String] == ["127.0.0.1:19091"])
        let routes = try #require(metricsServer["routes"] as? [[String: Any]])
        #expect(routes.count == 2)
        let match = try #require(routes[0]["match"] as? [[String: Any]])
        #expect(match[0]["path"] as? [String] == ["/prometheus"])
        let remoteIP = try #require(match[0]["remote_ip"] as? [String: Any])
        #expect(remoteIP["ranges"] as? [String] == ["127.0.0.0/8", "192.168.64.0/24"])
        let handle = try #require(routes[0]["handle"] as? [[String: Any]])
        #expect(handle[0]["handler"] as? String == "metrics")
        let denied = try #require(routes[1]["handle"] as? [[String: Any]])
        #expect(denied[0]["status_code"] as? Int == 403)
        let proxyServer = try #require(servers["srv0"] as? [String: Any])
        let httpApp = try #require((object["apps"] as! [String: Any])["http"] as? [String: Any])
        let collection = try #require(httpApp["metrics"] as? [String: Any])
        #expect(collection["per_host"] as? Bool == true)
        #expect(proxyServer["metrics"] == nil)
    }

    @Test("IPv6 bind address and CIDR are supported")
    func ipv6Rendering() throws {
        var config = baseConfig()
        config.prometheus = PrometheusConfig(
            enabled: true,
            bindAddress: "::1",
            port: 19091,
            path: "/metrics",
            allowedCIDRs: ["::1/128"],
            perHost: false)
        let object = try rendered(config)
        let servers = ((object["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any]
        let metricsServer = try #require(servers["prometheus"] as? [String: Any])
        #expect(metricsServer["listen"] as? [String] == ["[::1]:19091"])
    }

    @Test("invalid metrics settings fail closed")
    func invalidSettings() {
        var config = baseConfig()
        config.prometheus = PrometheusConfig(enabled: true, allowedCIDRs: [])
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, allowedCIDRs: ["not-a-cidr"])
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, allowedCIDRs: ["999.1.1.1/24"])
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, allowedCIDRs: ["127.0.0.1/33"])
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, allowedCIDRs: ["::1/129"])
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, port: 0)
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, path: "metrics")
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
        config.prometheus = PrometheusConfig(enabled: true, port: 19090)
        #expect(throws: ConfigError.self) { try engine.render(config, adminPort: 19090) }
    }

    @Test("rendered metrics endpoint serves Prometheus and denies other paths")
    func endpointScrape() async throws {
        let candidates = [
            "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64",
            "/Users/blindblom/Library/Application Support/mac-gateway/runtime/caddy",
        ]
        guard let binary = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        var config = baseConfig()
        config.listeners = [Listener(port: 19296, vhosts: [VHost(hosts: ["127.0.0.1"], routes: [Route(pathPrefix: "/*", upstreams: [Upstream(dial: "127.0.0.1:1")])])])]
        config.prometheus = PrometheusConfig(enabled: true, bindAddress: "127.0.0.1", port: 19297,
                                             path: "/metrics", allowedCIDRs: ["127.0.0.0/8"])
        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        let data = try engine.render(config, adminPort: 19295)
        let temporary = FileManager.default.temporaryDirectory
            .appendingPathComponent("mac-gateway-prometheus-\(UUID().uuidString).json")
        try data.write(to: temporary)
        defer { try? FileManager.default.removeItem(at: temporary) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binary)
        process.arguments = ["run", "--config", temporary.path]
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        try process.run()
        defer {
            if process.isRunning { process.terminate() }
            try? process.waitUntilExit()
        }
        let url = URL(string: "http://127.0.0.1:19297/metrics")!
        var lastError: Error?
        for _ in 0..<30 {
            do {
                let (body, response) = try await URLSession.shared.data(from: url)
                let status = (response as? HTTPURLResponse)?.statusCode
                #expect(status == 200)
                #expect(String(decoding: body, as: UTF8.self).contains("caddy_"))
                let other = URL(string: "http://127.0.0.1:19297/other")!
                let (_, deniedResponse) = try await URLSession.shared.data(from: other)
                #expect((deniedResponse as? HTTPURLResponse)?.statusCode == 403)
                return
            } catch {
                lastError = error
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
        }
        throw lastError ?? ConfigError.noRoutes(listenerPort: 19297)
    }

    @Test("enabled metrics configuration validates against the real binary")
    func validatesAgainstRealBinary() async throws {
        let candidates = [
            "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64",
            "/Users/blindblom/Library/Application Support/mac-gateway/runtime/caddy",
        ]
        guard let binary = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            Issue.record("SKIP: no local caddy artifact")
            return
        }
        let validator = ConfigEngine(binaryURL: URL(fileURLWithPath: binary))
        var config = baseConfig()
        config.prometheus = PrometheusConfig(
            enabled: true,
            bindAddress: "127.0.0.1",
            port: 19091,
            path: "/metrics",
            allowedCIDRs: ["127.0.0.0/8"],
            perHost: true)
        let data = try validator.render(config, adminPort: 19090)
        let outcome = try await validator.validate(data)
        #expect(outcome.valid, "metrics listener must validate: \(outcome.errors)")
    }
}
