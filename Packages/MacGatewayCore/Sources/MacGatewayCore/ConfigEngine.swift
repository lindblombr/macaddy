import Foundation

/// Renders GatewayConfig → Caddy JSON and provides dry-run validation
/// (SPEC CF-1: validate before apply).
public struct ConfigEngine: Sendable {
    public let binaryURL: URL

    public init(binaryURL: URL) {
        self.binaryURL = binaryURL
    }

    // MARK: - Render

    /// Deterministic render: sorted keys, stable formatting, so snapshots
    /// and diffs are meaningful (CF-3/CF-7 groundwork).
    public func render(_ config: GatewayConfig, adminPort: Int) throws -> Data {
        var servers: [String: Any] = [:]

        for (index, listener) in config.listeners.enumerated() {
            guard (1...65535).contains(listener.port) else {
                throw ConfigError.invalidListenerPort(listener.port)
            }
            var routes: [[String: Any]] = []
            for vhost in listener.vhosts {
                for route in vhost.routes {
                    guard !route.upstreams.isEmpty else {
                        throw ConfigError.emptyUpstreams(vhostID: vhost.id, routeID: route.id)
                    }
                    var matchers: [[String: Any]] = []
                    if !vhost.hosts.isEmpty {
                        matchers.append(["host": vhost.hosts])
                    }
                    if !route.pathPrefix.isEmpty {
                        matchers.append(["path": [route.pathPrefix]])
                    }
                    let upstreams = route.upstreams.map { ["dial": $0.dial] }
                    var entry: [String: Any] = [
                        "handle": [["handler": "reverse_proxy", "upstreams": upstreams]]
                    ]
                    if !matchers.isEmpty {
                        entry["match"] = matchers
                    }
                    routes.append(entry)
                }
            }
            if routes.isEmpty {
                throw ConfigError.noRoutes(listenerPort: listener.port)
            }
            servers["srv\(index)"] = ["listen": [":\(listener.port)"], "routes": routes]
        }

        let json: [String: Any] = [
            "admin": ["listen": "127.0.0.1:\(adminPort)"],
            "logging": ["logs": ["default": ["level": "INFO"]]],
            "apps": ["http": ["servers": servers]],
        ]
        // NOTE: no "storage" key in M1. Caddy's default storage is fine;
        // an explicit raw storage module is rejected without a 'module' key
        // (caught by tests 2026-12-05). ACME cert storage lands in M3.

        return try Self.serialized(json)
    }

    static func serialized(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
    }

    // MARK: - Validate (CF-1 dry run)

    public struct ValidationOutcome: Sendable {
        public let valid: Bool
        public let errors: [String]
        public init(valid: Bool, errors: [String]) {
            self.valid = valid
            self.errors = errors
        }
    }

    /// Runs `<binary> validate --config <tmp>` and parses structured errors.
    /// Empirically verified 2026-12-05: exit 0 = valid; exit 1 = invalid with
    /// JSON log lines on stderr carrying the reason.
    public func validate(_ configJSON: Data) async throws -> ValidationOutcome {
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("mac-gateway-validate-\(UUID().uuidString).json")
        try configJSON.write(to: tmp)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let process = Process()
        process.executableURL = binaryURL
        process.arguments = ["validate", "--config", tmp.path]
        let errPipe = Pipe()
        process.standardError = errPipe
        process.standardOutput = Pipe()

        do {
            try process.run()
        } catch {
            return ValidationOutcome(valid: false, errors: ["cannot run proxy binary: \(error.localizedDescription)"])
        }

        // Bounded wait so a hung validate can't wedge the UI.
        let deadline = Date().addingTimeInterval(20)
        while process.isRunning && Date() < deadline {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        if process.isRunning {
            process.terminate()
            return ValidationOutcome(valid: false, errors: ["validation timed out"])
        }

        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        if process.terminationStatus == 0 {
            return ValidationOutcome(valid: true, errors: [])
        }
        return ValidationOutcome(valid: false, errors: Self.parseErrors(from: errData))
    }

    /// Extract `msg` from Caddy's JSON error log lines; fall back to raw text.
    static func parseErrors(from data: Data) -> [String] {
        guard let text = String(data: data, encoding: .utf8) else {
            return ["(unparseable validator output)"]
        }
        var errors: [String] = []
        for line in text.split(separator: "\n") {
            guard let lineData = line.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                  let level = obj["level"] as? String, level == "error",
                  let msg = obj["msg"] as? String else { continue }
            errors.append(msg)
        }
        if errors.isEmpty {
            errors = [text.trimmingCharacters(in: .whitespacesAndNewlines)]
        }
        return errors
    }
}

public enum ConfigError: Error, LocalizedError {
    case invalidListenerPort(Int)
    case emptyUpstreams(vhostID: UUID, routeID: UUID)
    case noRoutes(listenerPort: Int)

    public var errorDescription: String? {
        switch self {
        case .invalidListenerPort(let port):
            return "Listener port \(port) is out of range (1–65535)."
        case .emptyUpstreams:
            return "A route has no upstream backends."
        case .noRoutes(let port):
            return "Listener on port \(port) has no routes — add a virtual host with at least one route."
        }
    }
}