import Foundation

/// Supervises the Caddy child process (SPEC LR-1..LR-6, §3 architecture).
///
/// Responsibilities:
/// - start/stop/restart + atomic config reload (via admin client)
/// - health probe after start (LR-6)
/// - watchdog with exponential backoff on crash (LR-3: 1s,2s,4s… cap 60s)
/// - log capture into an observable ring buffer (LM-1 groundwork)
///
/// All mutations serialize through `runLoop`; the UI observes `@Published`
/// state via the actor-isolated public surface.
public actor ProxyRuntime {
    public enum State: Sendable, Equatable {
        case stopped
        case starting
        case running(adminPort: Int)
        case stopping
        case crashed(String)          // watchdog waiting to retry
        case backoff(attempt: Int)    // about to restart
    }

    public let binaryURL: URL
    public let adminPort: Int
    public private(set) var state: State = .stopped

    /// Ring buffer cap (LM-1).
    public static let logCap = 2000
    public private(set) var recentLogs: [LogLine] = []

    /// Continuously updated as lines arrive; UI tames with its own slice.
    /// `nonisolated(unsafe)`: written only from actor-isolated code, but the
    /// UI thread needs to read/set them without awaiting the actor.
    public nonisolated(unsafe) var onLogLine: (@Sendable (LogLine) -> Void)?
    public nonisolated(unsafe) var onStateChanged: (@Sendable (State) -> Void)?

    private var process: Process?
    private var watchdogTask: Task<Void, Never>?
    private var crashCount = 0
    private var intentionalStop = false
    private let buffer = LineBuffer()
    /// Where the "last applied config" lives (rollback reference, CF-3).
    /// Injected for tests; defaults to the live app-support path.
    private let configURL: URL

    public init(binaryURL: URL, adminPort: Int, configURL: URL? = nil) {
        self.binaryURL = binaryURL
        self.adminPort = adminPort
        self.configURL = configURL ?? GatewayPaths.live.caddyConfig
    }

    public var isRunning: Bool {
        if case .running = state { return true }
        return false
    }

    /// The child process ID while running (0 when stopped). Exposed for
    /// supervision tests and the Doctor screen (LR-3, OC-3). Actor-isolated:
    /// external reads are `await runtime.processID`.
    public var processID: Int32 {
        process?.processIdentifier ?? 0
    }

    // MARK: - Lifecycle

    /// Start the runtime. Throws if the binary is missing or the health
    /// probe fails after launch (LR-6).
    public func start(configJSON: Data) async throws {
        guard !isRunning else { return }
        guard FileManager.default.isExecutableFile(atPath: binaryURL.path) else {
            throw RuntimeError.binaryMissing(binaryURL.path)
        }
        setState(.starting)

        // Persist the config we're about to run with (rollback reference, CF-3).
        try? configJSON.write(to: configURL)

        try launchProcess()
        try await probeHealthy()
        crashCount = 0
        intentionalStop = false
        setState(.running(adminPort: adminPort))
    }

    public func stop() async {
        intentionalStop = true
        watchdogTask?.cancel()
        watchdogTask = nil
        setState(.stopping)
        terminateProcess()
        setState(.stopped)
    }

    /// Restart: stop, then start with the current on-disk config.
    public func restart(configJSON: Data) async throws {
        await stop()
        try await start(configJSON: configJSON)
    }

    /// Zero-downtime config reload (LR-2/CF-2). The process keeps running;
    /// the admin API applies atomically. Throws with Caddy's error on reject.
    public func reload(configJSON: Data) async throws {
        guard isRunning else { throw RuntimeError.notRunning }
        let client = CaddyAdminClient(port: adminPort)
        try await client.apply(configJSON)
        try? configJSON.write(to: configURL)
    }

    // MARK: - Process plumbing

    private func launchProcess() throws {
        let process = Process()
        process.executableURL = binaryURL
        process.arguments = ["run", "--config", configURL.path]

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        process.standardInput = FileHandle.nullDevice

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else { return }
            Task { await self?.ingest(data) }
        }
        errPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else { return }
            Task { await self?.ingest(data) }
        }

        process.terminationHandler = { [weak self] proc in
            Task { await self?.handleTermination(status: proc.terminationStatus) }
        }

        try process.run()
        self.process = process
    }

    private func terminateProcess() {
        guard let process, process.isRunning else { return }
        process.terminate()
        // Bounded grace period, then kill (LR-5 default 10s is the app's knob;
        // here we just don't hang forever).
        let deadline = Date().addingTimeInterval(3)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if process.isRunning {
            kill(process.processIdentifier, SIGKILL)
        }
        process.terminationHandler = nil
        self.process = nil
    }

    private func ingest(_ data: Data) {
        let lines = buffer.append(data)
        guard !lines.isEmpty else { return }
        for line in lines {
            let parsed = LogLine.parse(line)
            recentLogs.append(parsed)
            if recentLogs.count > Self.logCap {
                recentLogs.removeFirst(recentLogs.count - Self.logCap)
            }
            onLogLine?(parsed)
        }
    }

    private func handleTermination(status: Int32) {
        buffer.flush().forEach { line in
            let parsed = LogLine.parse(line)
            recentLogs.append(parsed)
            onLogLine?(parsed)
        }
        guard !intentionalStop else { return }
        crashCount += 1
        let reason = "proxy exited with status \(status)"
        setState(.crashed(reason))
        onStateChanged?(state)
        scheduleWatchdog()
    }

    /// LR-3: exponential backoff 1s, 2s, 4s … capped at 60s.
    private func scheduleWatchdog() {
        watchdogTask?.cancel()
        let delay = min(pow(2.0, Double(crashCount - 1)), 60.0)
        setState(.backoff(attempt: crashCount))
        watchdogTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard !Task.isCancelled, let self else { return }
            await self.autoRestart()
        }
    }

    private func autoRestart() async {
        // Reload from the last-good on-disk config. If the config itself is
        // the problem, start() will still launch and the health probe will
        // fail — that's CF-4 territory (M2 wires automatic revert).
        guard let configData = try? Data(contentsOf: configURL) else {
            setState(.crashed("no config on disk to restart with"))
            return
        }
        do {
            try await start(configJSON: configData)
        } catch {
            crashCount += 1
            setState(.crashed(error.localizedDescription))
            scheduleWatchdog()
        }
    }

    /// LR-6: poll the admin API until healthy or timeout.
    private func probeHealthy() async throws {
        let client = CaddyAdminClient(port: adminPort)
        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline {
            if process?.isRunning == false {
                throw RuntimeError.exitedDuringStartup(
                    "process died during startup (status \(process?.terminationStatus ?? -1))")
            }
            if await client.healthy() { return }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
        throw RuntimeError.healthProbeTimeout
    }

    private func setState(_ newState: State) {
        state = newState
        onStateChanged?(newState)
    }

    public enum RuntimeError: Error, LocalizedError {
        case binaryMissing(String)
        case notRunning
        case exitedDuringStartup(String)
        case healthProbeTimeout

        public var errorDescription: String? {
            switch self {
            case .binaryMissing(let path):
                return "Proxy binary not found at \(path). Run 'Enable Gateway' first."
            case .notRunning:
                return "Proxy is not running."
            case .exitedDuringStartup(let why):
                return "Proxy failed to start: \(why)"
            case .healthProbeTimeout:
                return "Proxy started but the admin API never became healthy (10s timeout)."
            }
        }
    }
}