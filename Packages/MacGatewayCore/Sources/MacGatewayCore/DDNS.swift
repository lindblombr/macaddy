import Foundation

/// M6: DDNS client (SPEC §6, DD-1..DD-6).
///
/// Maintains a DNS record pointing at the machine's current public IP:
/// poll an IP echo service → compare with the target record → update on
/// change → emit activity events. The same DNSProviderConfig credentials
/// power DNS-01 challenges (M3), so one onboarding covers both.
///
/// Data-path policy (§12.6): DDNS affects the CONTROL path only (where the
/// name points). Traffic still goes direct to the user's IP via their own
/// port-forward — no third-party relay, ever.

// MARK: - Model

public struct DDNSConfig: Codable, Sendable, Equatable {
    public var enabled: Bool
    /// The hostname to keep pointing at this machine, e.g. "gw.lab4t.xyz"
    /// or the apex "lab4t.xyz".
    public var hostname: String
    /// Record type to manage.
    public var recordType: RecordType
    /// Poll interval in seconds (DD-3 default 60).
    public var pollIntervalSeconds: Int
    /// Provider credentials (shared with DNS-01 via GatewayConfig.dnsProvider
    /// when nil — this field exists for a future dedicated DDNS credential).
    public init(enabled: Bool = false, hostname: String = "",
                recordType: RecordType = .a, pollIntervalSeconds: Int = 60) {
        self.enabled = enabled
        self.hostname = hostname
        self.recordType = recordType
        self.pollIntervalSeconds = pollIntervalSeconds
    }

    public enum RecordType: String, Codable, Sendable, CaseIterable {
        case a
        case aaaa
    }
}

// MARK: - IP detection

/// Resolves the machine's public IP by polling echo services in order until
/// one answers. Services are plain-text endpoints; we trim whitespace.
public struct PublicIPResolver: Sendable {
    public static let defaultServices = [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ]

    public let services: [String]

    public init(services: [String] = PublicIPResolver.defaultServices) {
        self.services = services
    }

    /// Returns the first valid IPv4/IPv6 answer, or nil if all failed.
    public func resolve() async -> String? {
        for service in services {
            guard let url = URL(string: service) else { continue }
            do {
                let (data, response) = try await URLSession.shared.data(from: url)
                guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else { continue }
                guard let text = String(data: data, encoding: .utf8)?
                        .trimmingCharacters(in: .whitespacesAndNewlines),
                      !text.isEmpty else { continue }
                // Basic sanity: IPv4 dotted-quad or contains ':' for IPv6.
                if Self.isValidIP(text) { return text }
            } catch {
                continue // try the next service
            }
        }
        return nil
    }

    static func isValidIP(_ s: String) -> Bool {
        if s.contains(":") {
            return s.unicodeScalars.allSatisfy { scalar in
                (scalar.value >= 0x30 && scalar.value <= 0x39)   // 0-9
                    || (scalar.value >= 0x41 && scalar.value <= 0x46) // A-F
                    || (scalar.value >= 0x61 && scalar.value <= 0x66) // a-f
                    || scalar == ":" || scalar == "."
            }
        }
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { p in
            guard let v = Int(p), (0...255).contains(v) else { return false }
            return true
        }
    }
}

// MARK: - DNS record management (Cloudflare)

/// Manages a single DNS record via a provider API. M6 implements Cloudflare
/// (probe-verified CRUD 2026-12-05); deSEC/Route53 adapters follow the same
/// shape and are wired when their live tests run.
public struct DNSRecordManager: Sendable {
    public let provider: DNSProviderConfig
    /// A-7: resolves keychain-backed tokens at request time. Nil = inline
    /// tokens only (tests/previews).
    public let secrets: (any SecretStore)?

    public init(provider: DNSProviderConfig, secrets: (any SecretStore)? = nil) {
        self.provider = provider
        self.secrets = secrets
    }

    /// Resolve the provider token (keychain or inline) for API calls.
    private func resolvedToken() throws -> String {
        try provider.resolveToken(from: secrets)
    }

    /// Cloudflare returns many extra fields (comment, tags, meta, …); Swift's
    /// Codable ignores unknown keys by default, so a minimal struct is enough.
    public struct CloudflareRecord: Codable, Sendable {
        public let id: String
        public let type: String
        public let name: String
        public let content: String
        public let ttl: Int?
    }

    struct CloudflareResponse<T: Codable & Sendable>: Codable, Sendable {
        let success: Bool
        let errors: [CloudError]?
        let result: T?
    }

    struct CloudError: Codable, Sendable { let message: String }

    public enum RecordError: Error, LocalizedError, Equatable {
        case unsupportedProvider(String)
        case apiError(String)
        case notFound

        public var errorDescription: String? {
            switch self {
            case .unsupportedProvider(let kind):
                return "DDNS provider '\(kind)' adapter not implemented yet."
            case .apiError(let msg):
                return "DNS API error: \(msg)"
            case .notFound:
                return "Record not found in the zone."
            }
        }
    }

    private var zoneAPI: String { "https://api.cloudflare.com/client/v4" }

    /// Find the record id for hostname+type, or nil.
    public func findRecord(hostname: String, type: DDNSConfig.RecordType) async throws -> CloudflareRecord? {
        guard provider.kind == .cloudflare else {
            throw RecordError.unsupportedProvider(provider.kind.rawValue)
        }
        guard let url = URL(string: "\(zoneAPI)/zones?per_page=50") else {
            throw RecordError.apiError("bad zone URL")
        }
        var req = URLRequest(url: url)
        req.setValue("Bearer \(try resolvedToken())", forHTTPHeaderField: "Authorization")
        let (data, _) = try await URLSession.shared.data(for: req)
        let zoneResp = try JSONDecoder().decode(CloudflareResponse<[Zone]>.self, from: data)
        guard zoneResp.success, let zone = zoneResp.result?.first(where: {
            hostname == $0.name || hostname.hasSuffix(".\($0.name)")
        }) else {
            throw RecordError.apiError(zoneResp.errors?.first?.message ?? "zone not found for \(hostname)")
        }
        var recReq = URLRequest(url: URL(string: "\(zoneAPI)/zones/\(zone.id)/dns_records?name=\(hostname)&type=\(type.rawValue.uppercased())")!)
        recReq.setValue("Bearer \(try resolvedToken())", forHTTPHeaderField: "Authorization")
        let (recData, _) = try await URLSession.shared.data(for: recReq)
        let recResp = try JSONDecoder().decode(CloudflareResponse<[CloudflareRecord]>.self, from: recData)
        guard recResp.success else {
            throw RecordError.apiError(recResp.errors?.first?.message ?? "record lookup failed")
        }
        return recResp.result?.first
    }

    /// Create or update the record to point at ip. Returns true if a change
    /// was made (false if it already pointed there).
    @discardableResult
    public func ensureRecord(hostname: String, type: DDNSConfig.RecordType, ip: String) async throws -> Bool {
        guard let existing = try await findRecord(hostname: hostname, type: type) else {
            // Create it.
            try await createRecord(hostname: hostname, type: type, ip: ip)
            return true
        }
        if existing.content == ip { return false }
        try await updateRecord(id: existing.id, hostname: hostname, type: type, ip: ip)
        return true
    }

    struct Zone: Codable, Sendable { let id: String; let name: String }

    private func createRecord(hostname: String, type: DDNSConfig.RecordType, ip: String) async throws {
        guard provider.kind == .cloudflare else {
            throw RecordError.unsupportedProvider(provider.kind.rawValue)
        }
        // Need the zone id: resolve from the hostname's zone.
        let zoneId = try await zoneID(for: hostname)
        var req = URLRequest(url: URL(string: "\(zoneAPI)/zones/\(zoneId)/dns_records")!)
        req.httpMethod = "POST"
        req.setValue("Bearer \(try resolvedToken())", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = ["type": type.rawValue.uppercased(), "name": hostname,
                                   "content": ip, "ttl": 120]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, _) = try await URLSession.shared.data(for: req)
        // Cloudflare returns the FULL record object as result (not a string
        // map) — decode the real shape or the numeric ttl breaks [String:String].
        let resp = try JSONDecoder().decode(CloudflareResponse<CloudflareRecord>.self, from: data)
        if !resp.success {
            throw RecordError.apiError(resp.errors?.first?.message ?? "create failed")
        }
    }

    private func updateRecord(id: String, hostname: String, type: DDNSConfig.RecordType, ip: String) async throws {
        guard provider.kind == .cloudflare else {
            throw RecordError.unsupportedProvider(provider.kind.rawValue)
        }
        var req = URLRequest(url: URL(string: "\(zoneAPI)/zones/\(try await zoneID(for: hostname))/dns_records/\(id)")!)
        req.httpMethod = "PUT"
        req.setValue("Bearer \(try resolvedToken())", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = ["type": type.rawValue.uppercased(), "name": hostname,
                                   "content": ip, "ttl": 120]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, _) = try await URLSession.shared.data(for: req)
        let resp = try JSONDecoder().decode(CloudflareResponse<CloudflareRecord>.self, from: data)
        if !resp.success {
            throw RecordError.apiError(resp.errors?.first?.message ?? "update failed")
        }
    }

    /// Resolve the zone id that owns hostname (longest-suffix match).
    private func zoneID(for hostname: String) async throws -> String {
        var req = URLRequest(url: URL(string: "\(zoneAPI)/zones?per_page=50")!)
        req.setValue("Bearer \(try resolvedToken())", forHTTPHeaderField: "Authorization")
        let (data, _) = try await URLSession.shared.data(for: req)
        let resp = try JSONDecoder().decode(CloudflareResponse<[Zone]>.self, from: data)
        guard resp.success, let zones = resp.result else {
            throw RecordError.apiError("zone list failed")
        }
        // Longest matching zone suffix.
        let match = zones
            .filter { hostname == $0.name || hostname.hasSuffix(".\($0.name)") }
            .max { $0.name.count < $1.name.count }
        guard let zone = match else {
            throw RecordError.apiError("no zone in account owns \(hostname)")
        }
        return zone.id
    }
}

// MARK: - DDNS coordinator

/// Drives the poll → compare → update loop and emits activity events.
/// The app model owns the timer; this type is the pure logic (testable).
public struct DDNSCoordinator: Sendable {
    public let config: DDNSConfig
    public let provider: DNSProviderConfig
    public let resolver: PublicIPResolver
    public let records: DNSRecordManager

    public init(config: DDNSConfig, provider: DNSProviderConfig,
                resolver: PublicIPResolver = PublicIPResolver(),
                secrets: (any SecretStore)? = nil) {
        self.config = config
        self.provider = provider
        self.resolver = resolver
        self.records = DNSRecordManager(provider: provider, secrets: secrets)
    }

    public enum Outcome: Sendable, Equatable {
        case updated(from: String, to: String)
        case unchanged(ip: String)
        case ipUnresolvable
        case error(String)
    }

    /// One poll cycle. Returns what happened so the caller can log it.
    public func pollOnce() async -> Outcome {
        guard let ip = await resolver.resolve() else { return .ipUnresolvable }
        do {
            let changed = try await records.ensureRecord(
                hostname: config.hostname, type: config.recordType, ip: ip)
            if changed {
                // Read back the previous value for the activity message.
                let previous = (try? await records.findRecord(hostname: config.hostname, type: config.recordType))?.content ?? "?"
                return .updated(from: previous, to: ip)
            }
            return .unchanged(ip: ip)
        } catch {
            return .error(error.localizedDescription)
        }
    }
}