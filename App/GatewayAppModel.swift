import SwiftUI
import MacGatewayCore

/// M1 composition root. Owns:
/// - the gateway model (single per-machine config, SPEC §12.4)
/// - the ProxyRuntime actor (lifecycle, watchdog, logs)
/// - one-click enablement state (OC-1/OC-2)
@MainActor
@Observable
final class GatewayAppModel {
    // MARK: - Published state

    /// The gateway model. UI edits mutate this directly, then call
    /// applyConfig() which validates + pushes to the runtime.
    var config: GatewayConfig
    private(set) var runtimeState: ProxyRuntime.State = .stopped
    private(set) var logs: [LogLine] = []
    private(set) var problems: [String] = []
    private(set) var enablementPhase: EnablementPhase = .idle

    enum EnablementPhase: Equatable {
        case idle
        case installing
        case starting
        case ready
        case failed(String)
    }

    // MARK: - Dependencies

    let paths: GatewayPaths
    let store: GatewayStore
    let installer: RuntimeInstaller
    /// Local admin port for the Caddy API (localhost-only, SPEC §3).
    let adminPort = 19090

    private var runtime: ProxyRuntime?
    private let engine: ConfigEngine

    /// Convenience for lifecycle button gating.
    var isRuntimeRunning: Bool {
        if case .running = runtimeState { return true }
        return false
    }

    init(paths: GatewayPaths = .live) {
        self.paths = paths
        self.store = GatewayStore(paths: paths)
        self.installer = RuntimeInstaller(paths: paths)
        self.engine = ConfigEngine(binaryURL: paths.caddyBinary)
        self.config = (try? store.seedStarterModelIfNeeded()) ?? .starterModel
    }

    // MARK: - One-click enablement (OC-1)

    /// Install the verified runtime artifact from dist/ and start the proxy.
    /// The artifact + public key come from the repo checkout (M1: local
    /// build; M5 swaps the source for a verified remote feed, UP-1).
    func enableGateway(artifactURL: URL, signingPublicKey: URL) async {
        enablementPhase = .installing
        problems = []
        do {
            try paths.ensureDirectories()
            try await installer.installVerified(
                artifactURL: artifactURL, signingPublicKey: signingPublicKey)
            enablementPhase = .starting
            try await startRuntime()
            enablementPhase = .ready
        } catch {
            enablementPhase = .failed(error.localizedDescription)
            problems.append(error.localizedDescription)
        }
    }

    // MARK: - Lifecycle (LR-1..LR-6)

    func startRuntime() async throws {
        let rt = ProxyRuntime(
            binaryURL: paths.caddyBinary,
            adminPort: adminPort,
            configURL: paths.caddyConfig)
        rt.onStateChanged = { [weak self] state in
            Task { @MainActor in self?.runtimeState = state }
        }
        rt.onLogLine = { [weak self] line in
            Task { @MainActor in self?.appendLog(line) }
        }
        runtime = rt
        let json = try engine.render(config, adminPort: adminPort)
        try await rt.start(configJSON: json)
        do { try store.snapshotConfig(json, summary: "started") } catch {
            problems.append("History snapshot failed: \(error.localizedDescription)")
        }
    }

    func stopRuntime() async {
        await runtime?.stop()
    }

    func restartRuntime() async {
        guard let rt = runtime else { return }
        do {
            let json = try engine.render(config, adminPort: adminPort)
            try await rt.restart(configJSON: json)
            do { try store.snapshotConfig(json, summary: "restarted") } catch {
                problems.append("History snapshot failed: \(error.localizedDescription)")
            }
        } catch {
            problems.append(error.localizedDescription)
        }
    }

    /// Render → validate → atomic apply (CF-1/CF-2). Called on every UI edit.
    func applyConfig() async {
        problems.removeAll()
        guard let rt = runtime, await rt.isRunning else {
            // Not running: persist + snapshot only; start will pick it up.
            persistModel()
            return
        }
        do {
            let json = try engine.render(config, adminPort: adminPort)
            let outcome = try await engine.validate(json)
            guard outcome.valid else {
                problems.append(contentsOf: outcome.errors)
                return
            }
            try await rt.reload(configJSON: json)
            try store.snapshotConfig(json, summary: "applied")
            persistModel()
        } catch let ConfigError.invalidListenerPort(port) {
            problems.append("Listener port \(port) is invalid.")
        } catch {
            problems.append(error.localizedDescription)
        }
    }

    private func persistModel() {
        do { try store.saveModel(config) } catch {
            problems.append("Failed to save config: \(error.localizedDescription)")
        }
    }

    // MARK: - Model edits (each triggers apply)

    func addListener(port: Int) {
        config.listeners.append(Listener(port: port))
        Task { await applyConfig() }
    }

    func removeListener(id: UUID) {
        config.listeners.removeAll { $0.id == id }
        Task { await applyConfig() }
    }

    func addVHost(to listenerID: UUID, hosts: [String]) {
        guard let idx = config.listeners.firstIndex(where: { $0.id == listenerID }) else { return }
        config.listeners[idx].vhosts.append(VHost(hosts: hosts))
        Task { await applyConfig() }
    }

    func addRoute(to vhostID: UUID, in listenerID: UUID, pathPrefix: String, dial: String) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return }
        config.listeners[li].vhosts[vi].routes.append(
            Route(pathPrefix: pathPrefix, upstreams: [Upstream(dial: dial)]))
        Task { await applyConfig() }
    }

    func updateUpstream(_ upstream: Upstream, in listenerID: UUID, vhostID: UUID, routeID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }),
              let ri = config.listeners[li].vhosts[vi].routes.firstIndex(where: { $0.id == routeID }) else { return }
        config.listeners[li].vhosts[vi].routes[ri].upstreams = [upstream]
        Task { await applyConfig() }
    }

    func removeRoute(routeID: UUID, in listenerID: UUID, vhostID: UUID) {
        guard let li = config.listeners.firstIndex(where: { $0.id == listenerID }),
              let vi = config.listeners[li].vhosts.firstIndex(where: { $0.id == vhostID }) else { return }
        config.listeners[li].vhosts[vi].routes.removeAll { $0.id == routeID }
        Task { await applyConfig() }
    }

    // MARK: - Logs (LM-1 groundwork)

    private func appendLog(_ line: LogLine) {
        logs.append(line)
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
    }
}