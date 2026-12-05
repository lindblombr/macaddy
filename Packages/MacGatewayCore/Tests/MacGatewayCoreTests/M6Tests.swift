import Testing
import Foundation
@testable import MacGatewayCore

@Suite("M6: DDNS model + pure logic")
struct DDNSTests {
    @Test("DDNSConfig persists and decodes")
    func ddnsCodable() throws {
        let ddns = DDNSConfig(enabled: true, hostname: "gw.lab4t.xyz",
                              recordType: .a, pollIntervalSeconds: 120)
        let cfg = GatewayConfig(listeners: [], ddns: ddns)
        let data = try JSONEncoder().encode(cfg)
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: data)
        #expect(decoded.ddns == ddns)
    }

    @Test("GatewayConfig without ddns decodes (back-compat)")
    func backCompat() throws {
        let json = #"{"listeners":[]}"#
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: Data(json.utf8))
        #expect(decoded.ddns == nil)
    }

    @Test("IPv4 validation")
    func ipv4() {
        #expect(PublicIPResolver.isValidIP("47.196.247.146"))
        #expect(PublicIPResolver.isValidIP("255.255.255.255"))
        #expect(!PublicIPResolver.isValidIP("256.1.1.1"))
        #expect(!PublicIPResolver.isValidIP("1.2.3"))
        #expect(!PublicIPResolver.isValidIP("not-an-ip"))
        #expect(!PublicIPResolver.isValidIP(""))
    }

    @Test("IPv6 validation")
    func ipv6() {
        #expect(PublicIPResolver.isValidIP("2001:db8::1"))
        #expect(PublicIPResolver.isValidIP("fe80::1"))
        #expect(!PublicIPResolver.isValidIP("gggg::1"))
    }

    @Test("DDNSCoordinator builds from config + provider")
    func coordinatorBuilds() {
        let ddns = DDNSConfig(enabled: true, hostname: "gw.lab4t.xyz")
        let provider = DNSProviderConfig(kind: .cloudflare, token: "t")
        let coordinator = DDNSCoordinator(config: ddns, provider: provider)
        #expect(coordinator.config.hostname == "gw.lab4t.xyz")
        #expect(coordinator.records.provider.kind == .cloudflare)
    }

    @Test("unsupported provider is rejected at record ops")
    func unsupportedProvider() async {
        let ddns = DDNSConfig(enabled: true, hostname: "x.example")
        let provider = DNSProviderConfig(kind: .route53, accessKeyID: "a", secretAccessKey: "***")
        let coordinator = DDNSCoordinator(config: ddns, provider: provider)
        await #expect(throws: DNSRecordManager.RecordError.unsupportedProvider("route53")) {
            _ = try await coordinator.records.findRecord(hostname: "x.example", type: .a)
        }
    }
}