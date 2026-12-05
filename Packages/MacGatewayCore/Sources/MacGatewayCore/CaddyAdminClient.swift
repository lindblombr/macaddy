import Foundation

/// Client for the Caddy admin API (SPEC §3: localhost-only, random port).
///
/// Behavior empirically verified against the pinned build 2026-12-05:
/// - GET  /config/  → 200 + current config JSON (also our health probe)
/// - POST /config/  → 200 on atomic apply; 500 + {"error": "..."} on invalid
///   config, with the running config left untouched.
/// - Content-Type: application/json is REQUIRED on POST (400 otherwise).
///
/// M1 deviation (documented): no bearer token yet — the API binds 127.0.0.1
/// only, which is the real boundary for a single-user personal app. Token +
/// Keychain storage lands with M5 hardening.
public struct CaddyAdminClient: Sendable {
    public let port: Int

    public init(port: Int) {
        self.port = port
    }

    private var baseURL: URL { URL(string: "http://127.0.0.1:\(port)")! }

    private func session(timeout: TimeInterval) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        return URLSession(configuration: config)
    }

    /// Health probe (LR-6): true when the admin API answers.
    public func healthy() async -> Bool {
        var request = URLRequest(url: baseURL.appendingPathComponent("config/"))
        request.timeoutInterval = 2
        do {
            let (data, response) = try await session(timeout: 2).data(for: request)
            return (response as? HTTPURLResponse)?.statusCode == 200 && !data.isEmpty
        } catch {
            return false
        }
    }

    public func currentConfig() async throws -> Data {
        let (data, response) = try await session(timeout: 5).data(from: baseURL.appendingPathComponent("config/"))
        try Self.ensureOK(response, data: data)
        return data
    }

    /// M7: scrape Prometheus metrics from the runtime (probe-verified live
    /// 2026-12-05: /metrics returns Prometheus text exposition).
    public func metrics() async throws -> Data {
        let (data, response) = try await session(timeout: 5).data(from: baseURL.appendingPathComponent("metrics"))
        try Self.ensureOK(response, data: data)
        return data
    }

    /// Apply a full config atomically. Throws AdminError with Caddy's own
    /// error message on rejection (CF-1/CF-6 surface path).
    public func apply(_ configJSON: Data) async throws {
        var request = URLRequest(url: baseURL.appendingPathComponent("config/"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = configJSON
        let (data, response) = try await session(timeout: 15).data(for: request)
        try Self.ensureOK(response, data: data)
    }

    struct AdminError: Error, LocalizedError {
        let statusCode: Int
        let message: String
        var errorDescription: String? { "proxy rejected config (HTTP \(statusCode)): \(message)" }
    }

    static func ensureOK(_ response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw AdminError(statusCode: -1, message: "no HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            var message = "HTTP \(http.statusCode)"
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let error = obj["error"] as? String {
                message = error
            } else if let text = String(data: data, encoding: .utf8), !text.isEmpty {
                message = text
            }
            throw AdminError(statusCode: http.statusCode, message: message)
        }
    }
}