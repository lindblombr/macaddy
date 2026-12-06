import Foundation

/// Filesystem layout for mac-gateway state (SPEC §3).
/// Root: ~/Library/Application Support/mac-gateway/
public struct GatewayPaths: Sendable {
    public let root: URL

    public init(root: URL) {
        self.root = root
    }

    public static var live: GatewayPaths {
        let base = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return GatewayPaths(root: base.appendingPathComponent("mac-gateway", isDirectory: true))
    }

    public var runtimeDir: URL { root.appendingPathComponent("runtime", isDirectory: true) }
    public var configDir: URL { root.appendingPathComponent("config", isDirectory: true) }
    public var historyDir: URL { configDir.appendingPathComponent("history", isDirectory: true) }
    public var logsDir: URL { root.appendingPathComponent("logs", isDirectory: true) }
    public var certsDir: URL { root.appendingPathComponent("certs", isDirectory: true) }

    /// Installed proxy binary (OC-1 target location).
    public var caddyBinary: URL { runtimeDir.appendingPathComponent("caddy") }
    /// Provenance record for the installed binary (UP-2).
    public var provenance: URL { runtimeDir.appendingPathComponent("provenance.json") }
    /// Installed update record (M5 UP-2/UP-5): version, sha256, changelog.
    public var updateRecord: URL { runtimeDir.appendingPathComponent("update-record.json") }
    /// Staging area for update downloads (M5 UP-4).
    public var stagingDir: URL { runtimeDir.appendingPathComponent("staging", isDirectory: true) }
    /// Persisted gateway model (single config per machine — SPEC §12.4).
    public var gatewayModel: URL { configDir.appendingPathComponent("gateway.json") }
    /// Settings (autoStart etc).
    public var settings: URL { configDir.appendingPathComponent("settings.json") }
    /// Last rendered Caddy JSON (what the runtime was started/reloaded with).
    public var caddyConfig: URL { configDir.appendingPathComponent("caddy.json") }
    /// Activity log (M5): JSONL, append-only.
    public var activityLog: URL { logsDir.appendingPathComponent("activity.jsonl") }
    /// HTTP access log (M7): Caddy JSON access records, tailed for metrics.
    public var accessLog: URL { logsDir.appendingPathComponent("access.log") }
    /// Persisted runtime log history (survives restarts; the in-memory ring
    /// is capped, this file keeps the tail across app launches).
    public var runtimeLog: URL { logsDir.appendingPathComponent("runtime.log") }
    /// PID file for the running proxy child (orphan-reap, see ProxyRuntime).
    public var caddyPID: URL { configDir.appendingPathComponent("caddy.pid") }

    public func ensureDirectories() throws {
        for dir in [root, runtimeDir, configDir, historyDir, logsDir, certsDir, stagingDir] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }
}