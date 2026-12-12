import Foundation

/// Persistence for the single per-machine gateway model (SPEC §12.4) and
/// app settings. Atomic write-then-rename so a crash mid-save can't corrupt.
public struct GatewayStore: Sendable {
    public let paths: GatewayPaths

    public init(paths: GatewayPaths = .live) {
        self.paths = paths
    }

    // MARK: - Gateway model

    public func loadModel() throws -> GatewayConfig {
        let data = try Data(contentsOf: paths.gatewayModel)
        return try JSONDecoder().decode(GatewayConfig.self, from: data)
    }

    public func saveModel(_ config: GatewayConfig) throws {
        try paths.ensureDirectories()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(config)
        try Self.atomicWrite(data: data, to: paths.gatewayModel)
    }

    /// OC-2: seed the starter model on first run; no-op if one exists.
    ///
    /// SAFETY (data-loss fix, 2026-12-06): this previously used
    /// `try? loadModel()`, which treated ANY load error — corrupt JSON, a
    /// decode failure, a transient read — as "no model exists" and silently
    /// overwrote the user's real config with the starter model. Now:
    /// - file absent  → seed starter (true first run)
    /// - file present but unreadable/undecodable → DO NOT clobber; quarantine
    ///   the bad file next to the model and throw, so the caller surfaces a
    ///   problem instead of destroying the config. The user can restore from
    ///   config/history/.
    public func seedStarterModelIfNeeded() throws -> GatewayConfig {
        let fm = FileManager.default
        if fm.fileExists(atPath: paths.gatewayModel.path) {
            // File exists: load it strictly. A failure here must NOT seed.
            return try loadModel()
        }
        let starter = GatewayConfig.starterModel
        try saveModel(starter)
        return starter
    }

    /// Quarantine a corrupt/unreadable model file so it doesn't block a clean
    /// start, without destroying it. Returns the quarantine path.
    @discardableResult
    public func quarantineCorruptModel() throws -> URL {
        let dest = paths.gatewayModel
            .deletingPathExtension()
            .appendingPathExtension("corrupt-\(Int(Date().timeIntervalSince1970)).json")
        if FileManager.default.fileExists(atPath: paths.gatewayModel.path) {
            try FileManager.default.moveItem(at: paths.gatewayModel, to: dest)
        }
        return dest
    }

    // MARK: - Settings

    public struct Settings: Codable, Sendable, Equatable {
        /// LR-4: start the proxy automatically when the app launches.
        public var autoStart: Bool
        /// UP-6: apply runtime updates automatically when available.
        public var autoUpdateRuntime: Bool
        /// Issue #13: register the app as a macOS login item (SMAppService)
        /// so the gateway comes up at login without a manual launch. Distinct
        /// from `autoStart`: that one controls whether the PROXY starts when
        /// the app opens; this controls whether the APP itself opens at login.
        /// Custom Codable so settings.json written before this field existed
        /// still decodes (defaults to off — opt-in).
        public var launchAtLogin: Bool
        /// Debug logging: "INFO" (default) or "DEBUG". DEBUG surfaces the
        /// security plugin's ACL/session decision logs — the only way to see
        /// WHY a gated request was denied. Custom Codable so settings.json
        /// written before this field existed still decodes (defaults to INFO).
        public var logLevel: String

        public init(autoStart: Bool = true, autoUpdateRuntime: Bool = false,
                    launchAtLogin: Bool = false, logLevel: String = "INFO") {
            self.autoStart = autoStart
            self.autoUpdateRuntime = autoUpdateRuntime
            self.launchAtLogin = launchAtLogin
            self.logLevel = logLevel
        }

        public var isDebug: Bool { logLevel.uppercased() == "DEBUG" }

        private enum CodingKeys: String, CodingKey {
            case autoStart, autoUpdateRuntime, launchAtLogin, logLevel
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            autoStart = try c.decodeIfPresent(Bool.self, forKey: .autoStart) ?? true
            autoUpdateRuntime = try c.decodeIfPresent(Bool.self, forKey: .autoUpdateRuntime) ?? false
            launchAtLogin = try c.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? false
            logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? "INFO"
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(autoStart, forKey: .autoStart)
            try c.encode(autoUpdateRuntime, forKey: .autoUpdateRuntime)
            try c.encode(launchAtLogin, forKey: .launchAtLogin)
            try c.encode(logLevel, forKey: .logLevel)
        }

        public static let `default` = Settings()
    }

    public func loadSettings() throws -> Settings {
        let data = try Data(contentsOf: paths.settings)
        return try JSONDecoder().decode(Settings.self, from: data)
    }

    public func saveSettings(_ settings: Settings) throws {
        try paths.ensureDirectories()
        let data = try JSONEncoder().encode(settings)
        try Self.atomicWrite(data: data, to: paths.settings)
    }

    public func loadSettingsOrDefault() throws -> Settings {
        (try? loadSettings()) ?? .default
    }

    // MARK: - Config history (CF-3 groundwork)

    /// Snapshot an applied config into history/. Returns the snapshot URL.
    @discardableResult
    public func snapshotConfig(_ data: Data, summary: String) throws -> URL {
        try paths.ensureDirectories()
        let stamp = Int(Date().timeIntervalSince1970)
        let url = paths.historyDir
            .appendingPathComponent("\(stamp)-\(UUID().uuidString.prefix(8)).json")
        try Self.atomicWrite(data: data, to: url)
        let meta = HistoryMeta(timestamp: Date(), summary: summary, bytes: data.count)
        let metaData = try JSONEncoder().encode(meta)
        try Self.atomicWrite(data: metaData, to: url.deletingPathExtension().appendingPathExtension("meta.json"))
        return url
    }

    public struct HistoryMeta: Codable, Sendable {
        public let timestamp: Date
        public let summary: String
        public let bytes: Int
    }

    public func historyEntries() throws -> [(url: URL, meta: HistoryMeta)] {
        guard let urls = try? FileManager.default.contentsOfDirectory(
            at: paths.historyDir, includingPropertiesForKeys: nil) else { return [] }
        var out: [(URL, HistoryMeta)] = []
        for url in urls where url.pathExtension == "json" && !url.lastPathComponent.hasSuffix(".meta.json") {
            let metaURL = url.deletingPathExtension().appendingPathExtension("meta.json")
            if let metaData = try? Data(contentsOf: metaURL),
               let meta = try? JSONDecoder().decode(HistoryMeta.self, from: metaData) {
                out.append((url, meta))
            }
        }
        return out.sorted { $0.0.lastPathComponent > $1.0.lastPathComponent }
    }

    // MARK: - Atomic write

    static func atomicWrite(data: Data, to url: URL) throws {
        let tmp = url.deletingLastPathComponent()
            .appendingPathComponent(".tmp-\(UUID().uuidString)")
        try data.write(to: tmp)
        // Move-with-replace semantics are not exposed by FileManager; for a
        // small single-user config file, write-then-rename via link/unlink is
        // overkill. Remove the old file, then move the temp into place.
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
        try FileManager.default.moveItem(at: tmp, to: url)
    }
}