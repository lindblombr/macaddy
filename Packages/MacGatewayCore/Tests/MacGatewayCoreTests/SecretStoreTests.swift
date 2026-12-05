import Testing
import Foundation
@testable import MacGatewayCore

@Suite("A-7: keychain-backed secrets")
struct SecretStoreTests {
    @Test("InMemorySecretStore round-trips")
    func roundTrip() throws {
        let store = InMemorySecretStore()
        try store.set("hunter2", forKey: "dns.cloudflare.token")
        #expect(try store.get(forKey: "dns.cloudflare.token") == "hunter2")
        #expect(try store.get(forKey: "missing") == nil)
        try store.delete(forKey: "dns.cloudflare.token")
        #expect(try store.get(forKey: "dns.cloudflare.token") == nil)
    }

    @Test("DNS token: keychain mode resolves through the store")
    func dnsTokenKeychain() throws {
        let store = InMemorySecretStore()
        try store.set("cf-token-123", forKey: "dns.cloudflare.token")
        var p = DNSProviderConfig.keychainMode(kind: .cloudflare, tokenKey: "dns.cloudflare.token")
        #expect(p.token.isEmpty) // nothing inline on disk
        #expect(try p.resolveToken(from: store) == "cf-token-123")
    }

    @Test("DNS token: keychain ref with missing secret fails closed")
    func dnsTokenMissing() async throws {
        let store = InMemorySecretStore()
        let p = DNSProviderConfig.keychainMode(kind: .cloudflare, tokenKey: "dns.cloudflare.token")
        await #expect(throws: SecretResolutionError.missing("dns.cloudflare.token")) {
            _ = try p.resolveToken(from: store)
        }
    }

    @Test("DNS token: keychain ref without a store fails closed")
    func dnsTokenNoStore() async throws {
        let p = DNSProviderConfig.keychainMode(kind: .cloudflare, tokenKey: "dns.cloudflare.token")
        await #expect(throws: SecretResolutionError.storeUnavailable) {
            _ = try p.resolveToken(from: nil)
        }
    }

    @Test("DNS token: legacy inline still resolves (back-compat)")
    func dnsTokenInline() throws {
        let p = DNSProviderConfig(kind: .cloudflare, token: "inline-token")
        #expect(try p.resolveToken(from: nil) == "inline-token")
    }

    @Test("Route53 keypair: keychain mode resolves both halves")
    func route53Keychain() throws {
        let store = InMemorySecretStore()
        try store.set("AKIA123", forKey: "dns.route53.access_key_id")
        try store.set("s3cret", forKey: "dns.route53.secret_access_key")
        let p = DNSProviderConfig.keychainModeRoute53(
            accessKeyIDKey: "dns.route53.access_key_id",
            secretAccessKeyKey: "dns.route53.secret_access_key",
            region: "us-west-2")
        let (ak, sk) = try p.resolveRoute53Credentials(from: store)
        #expect(ak == "AKIA123")
        #expect(sk == "s3cret")
    }

    @Test("OAuth secret: keychain mode resolves through the store")
    func oauthSecretKeychain() throws {
        let store = InMemorySecretStore()
        try store.set("google-secret", forKey: "oidc.google.client_secret")
        let p = IdentityProvider.keychainMode(name: "google", driver: .google,
                                              clientID: "cid", clientSecretKey: "oidc.google.client_secret")
        #expect(p.clientSecret.isEmpty)
        #expect(try p.resolveClientSecret(from: store) == "google-secret")
    }

    @Test("OAuth secret: model JSON carries only the ref, never the value")
    func oauthSecretNotInJSON() throws {
        let store = InMemorySecretStore()
        try store.set("google-secret", forKey: "oidc.google.client_secret")
        let p = IdentityProvider.keychainMode(name: "google", driver: .google,
                                              clientID: "cid", clientSecretKey: "oidc.google.client_secret")
        let data = try JSONEncoder().encode(p)
        let json = String(data: data, encoding: .utf8)!
        #expect(!json.contains("google-secret"))
        #expect(json.contains("oidc.google.client_secret"))
        // Round-trip preserves the ref.
        let decoded = try JSONDecoder().decode(IdentityProvider.self, from: data)
        #expect(decoded.clientSecretKeyRef == "oidc.google.client_secret")
    }

    @Test("ConfigEngine renders keychain-resolved DNS token into Caddy JSON")
    func engineRendersKeychainToken() throws {
        let store = InMemorySecretStore()
        try store.set("cf-token-123", forKey: "dns.cloudflare.token")
        var cfg = GatewayConfig.starterModel
        cfg.acme = ACMEConfig(email: "admin@example.com")
        cfg.dnsProvider = DNSProviderConfig.keychainMode(kind: .cloudflare, tokenKey: "dns.cloudflare.token")
        var listener = Listener(port: 8443, tlsMode: .automaticHTTPS)
        var vhost = VHost(hosts: ["*.lab4t.xyz"])
        vhost.tls = VHostTLS(mode: .automatic, forceDNS01: true)
        vhost.routes = [Route(pathPrefix: "/", upstreams: [Upstream(dial: "127.0.0.1:9999")])]
        listener.vhosts = [vhost]
        cfg.listeners = [listener]

        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"), secrets: store)
        let data = try engine.render(cfg, adminPort: 19090)
        let json = String(data: data, encoding: .utf8)!
        #expect(json.contains("cf-token-123"))
        #expect(json.contains("cloudflare"))
    }

    @Test("ConfigEngine renders keychain-resolved OAuth client secret")
    func engineRendersKeychainOAuthSecret() throws {
        let store = InMemorySecretStore()
        try store.set("google-secret", forKey: "oidc.google.client_secret")
        var cfg = GatewayConfig.starterModel
        let provider = IdentityProvider.keychainMode(name: "google", driver: .google,
                                                     clientID: "cid", clientSecretKey: "oidc.google.client_secret")
        var auth = AuthSettings()
        auth.providers = [provider]
        auth.portal.providerNames = ["google"]
        cfg.auth = auth

        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"), secrets: store)
        let data = try engine.render(cfg, adminPort: 19090)
        let json = String(data: data, encoding: .utf8)!
        #expect(json.contains("google-secret"))
    }

    @Test("ConfigEngine fails with a specific error when a keychain secret is missing")
    func engineMissingSecret() async throws {
        let store = InMemorySecretStore() // empty
        var cfg = GatewayConfig.starterModel
        cfg.acme = ACMEConfig(email: "admin@example.com")
        cfg.dnsProvider = DNSProviderConfig.keychainMode(kind: .cloudflare, tokenKey: "dns.cloudflare.token")
        var listener = Listener(port: 8443, tlsMode: .automaticHTTPS)
        var vhost = VHost(hosts: ["*.lab4t.xyz"])
        vhost.tls = VHostTLS(mode: .automatic, forceDNS01: true)
        vhost.routes = [Route(pathPrefix: "/", upstreams: [Upstream(dial: "127.0.0.1:9999")])]
        listener.vhosts = [vhost]
        cfg.listeners = [listener]

        let engine = ConfigEngine(binaryURL: URL(fileURLWithPath: "/usr/bin/true"), secrets: store)
        await #expect(throws: SecretResolutionError.missing("dns.cloudflare.token")) {
            _ = try engine.render(cfg, adminPort: 19090)
        }
    }

    @Test("GatewayConfig with keychain-mode DNS provider survives JSON round-trip")
    func dnsConfigRoundTrip() throws {
        let p = DNSProviderConfig.keychainMode(kind: .cloudflare, tokenKey: "dns.cloudflare.token")
        var cfg = GatewayConfig.starterModel
        cfg.dnsProvider = p
        let data = try JSONEncoder().encode(cfg)
        let decoded = try JSONDecoder().decode(GatewayConfig.self, from: data)
        #expect(decoded.dnsProvider == p)
        // The inline token field must be empty in the persisted JSON.
        let json = String(data: data, encoding: .utf8)!
        #expect(!json.contains("\"token\": \"") || json.contains("\"token\": \"\""))
    }
}