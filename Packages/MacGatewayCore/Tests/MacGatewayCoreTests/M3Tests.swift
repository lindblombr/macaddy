import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M3 render: TLS shapes")
struct M3RenderTests {
    let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"))

    func baseConfig(tlsMode: ListenerTLSMode = .automaticHTTPS,
                    hosts: [String] = ["gw.example.com"]) -> GatewayConfig {
        GatewayConfig(
            listeners: [Listener(port: 8443, tlsMode: tlsMode, vhosts: [
                VHost(hosts: hosts, routes: [Route(upstreams: [Upstream(dial: "127.0.0.1:8000")])])
            ])],
            acme: ACMEConfig(email: "admin@example.com"))
    }

    func topLevel(_ data: Data) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    @Test("automatic HTTPS renders automation policy with acme issuer")
    func automaticHTTPS() throws {
        let data = try engine.render(baseConfig(), adminPort: 19090)
        let obj = try topLevel(data)
        let tls = (obj["apps"] as! [String: Any])["tls"] as! [String: Any]
        let policies = tls["automation"] as! [String: Any]
        let list = policies["policies"] as! [[String: Any]]
        #expect(list.count == 1)
        #expect(list[0]["subjects"] as? [String] == ["gw.example.com"])
        let issuer = (list[0]["issuers"] as! [[String: Any]])[0]
        #expect(issuer["module"] as? String == "acme")
        #expect(issuer["email"] as? String == "admin@example.com")
        #expect(issuer["challenges"] == nil) // http-01 default → no challenges block
        // Server must NOT disable automatic HTTPS — the live DNS-01 E2E
        // (2026-12-05) proved disabling it suppresses the whole ACME
        // lifecycle. Explicit ports are fine with it enabled.
        let srv = (((obj["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])["srv0"] as! [String: Any]
        #expect(srv["automatic_https"] == nil)
    }

    @Test("staging CA renders ca override")
    func stagingCA() throws {
        var cfg = baseConfig()
        cfg.acme?.caURL = ACMEConfig.letsEncryptStaging
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try topLevel(data)
        let issuer = ((((obj["apps"] as! [String: Any])["tls"] as! [String: Any])["automation"] as! [String: Any])["policies"] as! [[String: Any]])[0]
        let iss = (issuer["issuers"] as! [[String: Any]])[0]
        #expect(iss["ca"] as? String == ACMEConfig.letsEncryptStaging)
    }

    @Test("wildcard host forces DNS-01 with cloudflare token")
    func wildcardDNS01() throws {
        var cfg = baseConfig(hosts: ["*.gw.example.com"])
        cfg.dnsProvider = DNSProviderConfig(kind: .cloudflare, token: "cf-token-123")
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try topLevel(data)
        let issuer = ((((obj["apps"] as! [String: Any])["tls"] as! [String: Any])["automation"] as! [String: Any])["policies"] as! [[String: Any]])[0]
        let iss = (issuer["issuers"] as! [[String: Any]])[0]
        let provider = (((iss["challenges"] as! [String: Any])["dns"] as! [String: Any])["provider"]) as! [String: Any]
        #expect(provider["name"] as? String == "cloudflare")
        #expect(provider["api_token"] as? String == "cf-token-123") // probe-verified field name
    }

    @Test("desec + route53 provider blocks render")
    func dnsProviders() throws {
        var cfgDesec = baseConfig(hosts: ["a.example.com"])
        cfgDesec.listeners[0].vhosts[0].tls = VHostTLS(mode: .automatic, forceDNS01: true)
        cfgDesec.dnsProvider = DNSProviderConfig(kind: .desec, token: "desec-token")
        let desecData = try engine.render(cfgDesec, adminPort: 19090)
        let desecIssuer = issuerOf(desecData)
        let desecProvider = providerOf(desecIssuer)
        #expect(desecProvider["name"] as? String == "desec")

        var cfgR53 = baseConfig(hosts: ["a.example.com"])
        cfgR53.listeners[0].vhosts[0].tls = VHostTLS(mode: .automatic, forceDNS01: true)
        cfgR53.dnsProvider = DNSProviderConfig(kind: .route53, accessKeyID: "AKIA", secretAccessKey: "***", region: "eu-west-1")
        let r53Data = try engine.render(cfgR53, adminPort: 19090)
        let r53Provider = providerOf(issuerOf(r53Data))
        #expect(r53Provider["name"] as? String == "route53")
        #expect(r53Provider["access_key_id"] as? String == "AKIA")
        #expect(r53Provider["region"] as? String == "eu-west-1")
    }

    private func issuerOf(_ data: Data) -> [String: Any] {
        let obj = (try? JSONSerialization.jsonObject(with: data)) as! [String: Any]
        let policies = (((obj["apps"] as! [String: Any])["tls"] as! [String: Any])["automation"] as! [String: Any])["policies"] as! [[String: Any]]
        return (policies[0]["issuers"] as! [[String: Any]])[0]
    }

    private func providerOf(_ issuer: [String: Any]) -> [String: Any] {
        (((issuer["challenges"] as! [String: Any])["dns"] as! [String: Any])["provider"]) as! [String: Any]
    }

    @Test("mTLS client auth renders tls_connection_policies")
    func mtls() throws {
        var cfg = baseConfig()
        cfg.listeners[0].vhosts[0].tls = VHostTLS(mode: .automatic, clientCAFile: "/tmp/ca.pem", clientAuthMode: "require_and_verify")
        let data = try engine.render(cfg, adminPort: 19090)
        let obj = try topLevel(data)
        let srv = (((obj["apps"] as! [String: Any])["http"] as! [String: Any])["servers"] as! [String: Any])["srv0"] as! [String: Any]
        let policies = srv["tls_connection_policies"] as! [[String: Any]]
        #expect(policies.count == 2) // sni policy + catch-all
        let clientAuth = policies[0]["client_authentication"] as! [String: Any]
        #expect(clientAuth["mode"] as? String == "require_and_verify")
        let ca = clientAuth["ca"] as! [String: Any]
        #expect(ca["provider"] as? String == "file")
        #expect(ca["pem_files"] as? [String] == ["/tmp/ca.pem"])
    }

    // MARK: - Guard tests (fail before Caddy sees bad input)

    @Test("automatic HTTPS without ACME config throws")
    func noACME() {
        var cfg = baseConfig()
        cfg.acme = nil
        #expect(throws: ConfigError.acmeNotConfigured) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("empty ACME email throws")
    func noEmail() {
        var cfg = baseConfig()
        cfg.acme?.email = "   "
        #expect(throws: ConfigError.acmeEmailMissing) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("wildcard without DNS provider throws")
    func wildcardNoProvider() {
        let cfg = baseConfig(hosts: ["*.gw.example.com"])
        #expect(throws: ConfigError.dnsProviderMissing) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("DNS-01 without token throws")
    func noToken() {
        var cfg = baseConfig(hosts: ["a.example.com"])
        cfg.listeners[0].vhosts[0].tls = VHostTLS(mode: .automatic, forceDNS01: true)
        cfg.dnsProvider = DNSProviderConfig(kind: .cloudflare, token: "")
        #expect(throws: ConfigError.dnsTokenMissing("cloudflare")) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("manual HTTPS without cert files throws")
    func manualNoCert() {
        let cfg = GatewayConfig(
            listeners: [Listener(port: 8443, tlsMode: .manualHTTPS, vhosts: [
                VHost(hosts: ["gw.example.com"], routes: [Route(upstreams: [Upstream(dial: "127.0.0.1:8000")])])
            ])])
        #expect(throws: ConfigError.missingManualCert) {
            try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("M2-era persisted JSON (no tls/acme keys) still decodes")
    func backCompat() throws {
        let json = """
        {"listeners":[{"id":"\(UUID().uuidString)","port":8080,"vhosts":[{"id":"\(UUID().uuidString)","hosts":["localhost"],"routes":[{"id":"\(UUID().uuidString)","pathPrefix":"/*","upstreams":[{"id":"\(UUID().uuidString)","dial":"127.0.0.1:8000"}]}]}]}]}
        """
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: Data(json.utf8))
        #expect(decoded.acme == nil)
        #expect(decoded.listeners[0].tlsMode == nil)
        #expect(decoded.listeners[0].vhosts[0].tls == nil)
        // Renders as plain HTTP exactly like M2.
        let data = try engine.render(decoded, adminPort: 19090)
        let obj = try topLevel(data)
        #expect(obj["apps"] != nil && (obj["apps"] as! [String: Any])["tls"] == nil)
    }
}

@Suite("M3 validate against real Caddy binary")
struct M3ValidateIT {
    static var binaryURL: URL? {
        let p = "/Users/blindblom/work/mac-gateway/dist/caddy-v2.11.9-darwin-arm64"
        return FileManager.default.isExecutableFile(atPath: p) ? URL(fileURLWithPath: p) : nil
    }

    @Test("automatic HTTPS config validates (no network needed)")
    func automaticValidates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        let cfg = GatewayConfig(
            listeners: [Listener(port: 8443, tlsMode: .automaticHTTPS, vhosts: [
                VHost(hosts: ["gw.example.com"], routes: [Route(upstreams: [Upstream(dial: "127.0.0.1:8000")])])
            ])],
            acme: ACMEConfig(email: "admin@example.com"))
        let outcome = try await engine.validate(try engine.render(cfg, adminPort: 19090))
        if !outcome.valid {
            Issue.record("config rejected: \(outcome.errors.joined(separator: "; "))")
        }
        #expect(outcome.valid)
    }

    @Test("DNS-01 config with non-empty token validates")
    func dns01Validates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)
        let cfg = GatewayConfig(
            listeners: [Listener(port: 8443, tlsMode: .automaticHTTPS, vhosts: [
                VHost(hosts: ["*.gw.example.com"], routes: [Route(upstreams: [Upstream(dial: "127.0.0.1:8000")])])
            ])],
            acme: ACMEConfig(email: "admin@example.com"),
            // Cloudflare's plugin validates token FORMAT at provision time
            // (probe 2026-12-05: 39–41 alnum passes; short/long/odd strings
            // rejected). We do NOT duplicate that rule client-side — Caddy's
            // own error text is surfaced via the Problems panel (CF-6).
            dnsProvider: DNSProviderConfig(kind: .cloudflare,
                                           token: "aB3dEfGhIjKlMnOpQrStUvWxYz0123456789abcd"))
        let outcome = try await engine.validate(try engine.render(cfg, adminPort: 19090))
        if !outcome.valid {
            Issue.record("config rejected: \(outcome.errors.joined(separator: "; "))")
        }
        #expect(outcome.valid)
    }

    @Test("manual certs with real files validate")
    func manualValidates() async throws {
        guard let binary = Self.binaryURL else { Issue.record("SKIP"); return }
        let engine = ConfigEngine(binaryURL: binary)

        // Generate a throwaway self-signed pair (openssl is present on macOS).
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("mg-m3-certs-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let cert = dir.appendingPathComponent("cert.pem")
        let key = dir.appendingPathComponent("key.pem")
        let openssl = Process()
        openssl.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        openssl.arguments = ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
                             "-keyout", key.path, "-out", cert.path, "-days", "1",
                             "-subj", "/CN=localhost",
                             "-addext", "subjectAltName=DNS:localhost"]
        try openssl.run()
        openssl.waitUntilExit()
        #expect(openssl.terminationStatus == 0)

        let cfg = GatewayConfig(
            listeners: [Listener(port: 8443, tlsMode: .manualHTTPS, vhosts: [
                VHost(hosts: ["localhost"],
                      routes: [Route(upstreams: [Upstream(dial: "127.0.0.1:8000")])],
                      tls: VHostTLS(mode: .manual, certFile: cert.path, keyFile: key.path))
            ])])
        let outcome = try await engine.validate(try engine.render(cfg, adminPort: 19090))
        if !outcome.valid {
            Issue.record("config rejected: \(outcome.errors.joined(separator: "; "))")
        }
        #expect(outcome.valid)
    }
}